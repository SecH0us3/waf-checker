import { SELF } from 'cloudflare:test';
import { describe, it, expect } from 'vitest';
import { parseTxtData, normalizeDiscoveryDomain, handleOriginDiscover, DISCOVERY_RATE_LIMIT } from '../src/handlers/origin-discover';

describe('normalizeDiscoveryDomain', () => {
	it('reduces URLs and mixed case to a bare host name', () => {
		expect(normalizeDiscoveryDomain('Example.COM')).toBe('example.com');
		expect(normalizeDiscoveryDomain('https://www.example.com/path?x=1')).toBe('www.example.com');
		expect(normalizeDiscoveryDomain('example.com.')).toBe('example.com');
	});

	it('rejects IPs, local names, junk and restricted targets', () => {
		for (const bad of ['127.0.0.1', '8.8.8.8', 'localhost', 'internal', 'a b.com', 'exa_mple.com', 'http://', '', 'example.com/../x']) {
			expect(normalizeDiscoveryDomain(bad)).toBeNull();
		}
	});
});

describe('parseTxtData', () => {
	it('joins the quoted chunks of a TXT record', () => {
		expect(parseTxtData('"v=spf1 ip4:1.2.3.4 " "~all"')).toBe('v=spf1 ip4:1.2.3.4 ~all');
		expect(parseTxtData('"a\\"b"')).toBe('a"b');
		expect(parseTxtData('plain')).toBe('plain');
	});
});

describe('/api/origin-discover', () => {
	it('validates the domain before doing anything', async () => {
		expect((await SELF.fetch('https://example.com/api/origin-discover')).status).toBe(400);
		for (const d of ['127.0.0.1', 'localhost', '169.254.169.254', 'not a domain']) {
			const res = await SELF.fetch(`https://example.com/api/origin-discover?domain=${encodeURIComponent(d)}`);
			expect(res.status).toBe(400);
		}
	});

	it('refuses to scan its own deployment', async () => {
		const res = await SELF.fetch('https://example.com/api/origin-discover?domain=secmy.app');
		expect(res.status).toBe(422);
		expect((await res.json<{ code: string }>()).code).toBe('SELF_SCAN_REFUSED');
	});
});

describe('handleOriginDiscover rate limit', () => {
	it('answers 429 once the client used its hourly requests, without any lookup', async () => {
		const kv = {
			get: async () => JSON.stringify({ count: DISCOVERY_RATE_LIMIT.maxRequests, windowStart: Date.now() }),
			put: async () => {},
		};
		const req = new Request('https://example.com/api/origin-discover?domain=example.org', { headers: { 'cf-connecting-ip': '203.0.113.9' } });
		const res = await handleOriginDiscover(req, { MONITOR_KV: kv } as any, 'example.org');
		expect(res.status).toBe(429);
		const body = await res.json<{ code: string; error: string }>();
		expect(body.code).toBe('RATE_LIMITED');
		expect(body.error).toMatch(/CLI/);
		expect(res.headers.get('retry-after')).toBe(String(DISCOVERY_RATE_LIMIT.windowSeconds));
	});
});
