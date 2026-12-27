import { describe, it, expect } from 'vitest';
import { detectCacheHit } from '../src/utils/cache';

describe('detectCacheHit', () => {
	it('detects Cloudflare HIT with Age header', () => {
		expect(detectCacheHit(new Headers({ 'cf-cache-status': 'HIT', age: '56664' }))).toEqual({
			hit: true,
			indicator: 'cf-cache-status: HIT',
			ageSeconds: 56664,
		});
		expect(detectCacheHit({ 'CF-Cache-Status': ' hit ', Age: '12' })).toEqual({
			hit: true,
			indicator: 'cf-cache-status: HIT',
			ageSeconds: 12,
		});
	});

	it('detects Cloudflare STALE and UPDATING as cache hits, but treats REVALIDATED as non-HIT', () => {
		for (const status of ['STALE', 'UPDATING']) {
			expect(detectCacheHit({ 'cf-cache-status': status })).toEqual({
				hit: true,
				indicator: `cf-cache-status: ${status}`,
			});
		}
		expect(detectCacheHit({ 'cf-cache-status': 'REVALIDATED' })).toBeUndefined();
		expect(detectCacheHit({ 'cf-cache-status': 'REVALIDATED', age: '45' })).toBeUndefined();
	});

	it('does not treat explicit Cloudflare non-HIT statuses as hits even when Age is positive', () => {
		expect(detectCacheHit({ 'cf-cache-status': 'MISS', age: '120' })).toBeUndefined();
		for (const status of ['DYNAMIC', 'BYPASS', 'EXPIRED', 'NONE']) {
			expect(detectCacheHit({ 'cf-cache-status': status, age: '30' })).toBeUndefined();
		}
	});

	it('handles x-cache and vendor cache status headers with comma-separated values', () => {
		expect(detectCacheHit({ 'x-cache': 'Hit from cloudfront' })).toEqual({
			hit: true,
			indicator: 'x-cache: Hit from cloudfront',
		});
		expect(detectCacheHit({ 'x-cache': 'TCP_HIT' })).toEqual({
			hit: true,
			indicator: 'x-cache: TCP_HIT',
		});
		expect(detectCacheHit({ 'x-cache': 'TCP_MEM_HIT' })).toEqual({
			hit: true,
			indicator: 'x-cache: TCP_MEM_HIT',
		});
		expect(detectCacheHit({ 'x-cache': 'MISS, HIT' })).toEqual({
			hit: true,
			indicator: 'x-cache: MISS, HIT',
		});
		expect(detectCacheHit({ 'x-cache': 'HIT, MISS' })).toEqual({
			hit: true,
			indicator: 'x-cache: HIT, MISS',
		});
		expect(detectCacheHit({ 'x-cache': 'Miss from cloudfront' })).toBeUndefined();
		expect(detectCacheHit({ 'x-cache': 'Miss from cloudfront', age: '10', 'x-cache-hits': '3' })).toBeUndefined();
		expect(detectCacheHit({ 'x-cache': 'TCP_REFRESH_HIT' })).toBeUndefined();
		expect(detectCacheHit({ 'x-cache': 'TCP_REFRESH_HIT', age: '3' })).toBeUndefined();
		expect(detectCacheHit({ 'x-cache': 'RefreshHit from cloudfront' })).toBeUndefined();
		expect(detectCacheHit({ 'x-cache': 'RefreshHit from cloudfront', age: '3' })).toBeUndefined();
		expect(detectCacheHit({ 'x-cache': 'hit-for-pass' })).toBeUndefined();
		expect(detectCacheHit({ 'x-cache': 'HIT-FOR-MISS', age: '10' })).toBeUndefined();
		expect(detectCacheHit({ 'x-cache': '"hit for pass"', 'x-cache-hits': '3' })).toBeUndefined();
		expect(detectCacheHit({ 'x-cache': 'REVALIDATED', age: '5' })).toBeUndefined();
		expect(detectCacheHit({ 'cdn-cache-status': 'HIT' })).toEqual({
			hit: true,
			indicator: 'cdn-cache-status: HIT',
		});
	});

	it('parses RFC 9211 cache-status header', () => {
		expect(detectCacheHit({ 'cache-status': '"CDN"; hit; ttl=60' })).toEqual({
			hit: true,
			indicator: 'cache-status: "CDN"; hit; ttl=60',
		});
		expect(detectCacheHit({ 'cache-status': 'Edge; hit=?1; ttl=30' })).toEqual({
			hit: true,
			indicator: 'cache-status: Edge; hit=?1; ttl=30',
		});
		expect(detectCacheHit({ 'cache-status': 'Edge; hit=?0; fwd=uri-miss', age: '4' })).toBeUndefined();
		expect(detectCacheHit({ 'cache-status': 'Edge; hit=?0', age: '4' })).toBeUndefined();
		expect(detectCacheHit({ 'cache-status': 'Edge; fwd=uri-miss', age: '4' })).toBeUndefined();
		expect(detectCacheHit({ 'cache-status': 'Edge; fwd=vary-miss', 'x-cache-hits': '3' })).toBeUndefined();
		expect(detectCacheHit({ 'cache-status': 'Edge; fwd=stale', age: '4' })).toBeUndefined();
		expect(detectCacheHit({ 'cache-status': '"CDN"; fwd=miss', age: '20' })).toBeUndefined();
	});

	it('checks x-cache-hits when no explicit non-HIT status is present', () => {
		expect(detectCacheHit({ 'x-cache-hits': '3' })).toEqual({
			hit: true,
			indicator: 'x-cache-hits: 3',
		});
		expect(detectCacheHit({ 'x-cache-hits': '0, 2' })).toEqual({
			hit: true,
			indicator: 'x-cache-hits: 0, 2',
		});
		expect(detectCacheHit({ 'x-cache-hits': '0' })).toBeUndefined();
		expect(detectCacheHit({ 'cf-cache-status': 'MISS', 'x-cache-hits': '3' })).toBeUndefined();
	});

	it('falls back to positive Age header only when no explicit non-HIT status exists', () => {
		expect(detectCacheHit({ age: '42' })).toEqual({
			hit: true,
			indicator: 'age: 42',
			ageSeconds: 42,
		});
		expect(detectCacheHit({ age: '0' })).toBeUndefined();
		expect(detectCacheHit({ age: 'not-a-number' })).toBeUndefined();
		expect(detectCacheHit(null)).toBeUndefined();
		expect(detectCacheHit(undefined)).toBeUndefined();
	});

	it('strips control characters and truncates overly long indicator values', () => {
		const longVal = 'HIT from edge\r\nX-Evil: 1 ' + 'a'.repeat(200);
		const info = detectCacheHit({ 'x-cache': longVal });
		expect(info).toBeDefined();
		expect(info!.hit).toBe(true);
		expect(info!.indicator).not.toMatch(/[\x00-\x1f\x7f]/);
		expect(info!.indicator.length).toBeLessThanOrEqual(128);
		expect(info!.indicator.endsWith('…')).toBe(true);
	});
});
