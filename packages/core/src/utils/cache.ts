import type { CacheHitInfo } from '../reports/types';

const MAX_CACHE_INDICATOR_LEN = 128;

const CF_HIT_VALUES = new Set(['HIT', 'STALE', 'UPDATING']);
const CF_NON_HIT_VALUES = new Set(['MISS', 'DYNAMIC', 'BYPASS', 'EXPIRED', 'NONE', 'REVALIDATED']);

const CACHE_STATUS_HEADERS = [
	'x-cache',
	'x-cdn-cache-status',
	'x-varnish-cache',
	'x-proxy-cache',
	'x-fastly-cache',
	'x-sucuri-cache',
	'x-nginx-cache',
	'x-litespeed-cache',
	'x-drupal-cache',
	'x-cache-status',
	'cdn-cache-status',
	'cloudfront-cache-status',
	'akamai-cache-status',
] as const;

const CACHE_HIT_SEGMENT_RE = /^(?:tcp_(?:mem_)?hit|hit|stale|updating)(?=$|[\s,;/])/i;
const CACHE_NON_HIT_SEGMENT_RE = /(?:^|[\s_,/-])(?:miss|bypass|pass|dynamic|expired|revalidated|refreshhit|tcp_refresh_hit)(?=$|[\s_,/-])|^hit[\s_-]+for[\s_-]+(?:pass|miss)\b/i;
const RFC9211_HIT_RE = /(?:^|;)\s*hit(?:\s*=\s*\?1)?(?=\s*(?:;|,|$))/i;
const RFC9211_NON_HIT_RE = /(?:^|;)\s*(?:hit\s*=\s*\?0(?=\s*(?:;|,|$))|fwd\s*=)/i;

function sanitizeCacheIndicator(headerName: string, rawValue: string): string {
	const cleanVal = String(rawValue ?? '')
		.replace(/[\x00-\x1f\x7f]+/g, ' ')
		.trim();
	const combined = `${headerName}: ${cleanVal}`;
	if (combined.length <= MAX_CACHE_INDICATOR_LEN) {
		return combined;
	}
	return combined.slice(0, MAX_CACHE_INDICATOR_LEN - 1) + '…';
}

function createHeaderLookup(headers: Headers | Record<string, string>): (name: string) => string | undefined {
	if (typeof (headers as Headers).get === 'function') {
		return (name: string) => {
			const v = (headers as Headers).get(name);
			return v === null || v === undefined ? undefined : String(v);
		};
	}
	const map: Record<string, string> = Object.create(null);
	for (const key of Object.keys(headers)) {
		const val = (headers as Record<string, unknown>)[key];
		if (val !== null && val !== undefined) {
			map[key.toLowerCase()] = String(val);
		}
	}
	return (name: string) => map[name.toLowerCase()];
}

/**
 * Detects whether an HTTP response was served from a CDN / reverse-proxy cache.
 * Supports both Fetch `Headers` instances and plain `Record<string, string>` objects.
 */
export function detectCacheHit(headers?: Headers | Record<string, string> | null): CacheHitInfo | undefined {
	if (!headers || typeof headers !== 'object') {
		return undefined;
	}
	try {
		const get = createHeaderLookup(headers);

		let ageSeconds: number | undefined;
		const ageRaw = get('age');
		if (ageRaw !== undefined) {
			const ageTrimmed = ageRaw.trim();
			if (/^\d+$/.test(ageTrimmed)) {
				const parsed = parseInt(ageTrimmed, 10);
				if (Number.isSafeInteger(parsed) && parsed > 0) {
					ageSeconds = parsed;
				}
			}
		}

		let indicator: string | undefined;
		let explicitNonHit = false;

		const cfStatus = get('cf-cache-status');
		if (cfStatus !== undefined) {
			const val = cfStatus.trim().toUpperCase();
			if (CF_HIT_VALUES.has(val)) {
				indicator = sanitizeCacheIndicator('cf-cache-status', val);
			} else if (CF_NON_HIT_VALUES.has(val)) {
				explicitNonHit = true;
			}
		}

		if (!indicator) {
			for (const name of CACHE_STATUS_HEADERS) {
				const raw = get(name);
				if (raw === undefined) continue;
				const segments = raw.split(',');
				let matchedHit = false;
				let matchedNonHit = false;
				for (const segment of segments) {
					const normalized = segment.trim().replace(/^["']+|["']+$/g, '').trim();
					if (!normalized) continue;
					if (CACHE_NON_HIT_SEGMENT_RE.test(normalized)) {
						matchedNonHit = true;
						continue;
					}
					if (CACHE_HIT_SEGMENT_RE.test(normalized)) {
						matchedHit = true;
						break;
					}
				}
				if (matchedHit) {
					indicator = sanitizeCacheIndicator(name, raw);
					break;
				}
				if (matchedNonHit) {
					explicitNonHit = true;
				}
			}
		}

		if (!indicator) {
			const cacheStatus = get('cache-status');
			if (cacheStatus !== undefined) {
				if (RFC9211_HIT_RE.test(cacheStatus)) {
					indicator = sanitizeCacheIndicator('cache-status', cacheStatus);
				} else if (RFC9211_NON_HIT_RE.test(cacheStatus)) {
					explicitNonHit = true;
				}
			}
		}

		if (!indicator && !explicitNonHit) {
			const xCacheHits = get('x-cache-hits');
			if (xCacheHits !== undefined) {
				const segments = xCacheHits.split(',');
				for (const segment of segments) {
					const trimmed = segment.trim();
					if (/^\d+$/.test(trimmed) && parseInt(trimmed, 10) > 0) {
						indicator = sanitizeCacheIndicator('x-cache-hits', xCacheHits);
						break;
					}
				}
			}
		}

		if (indicator) {
			return ageSeconds !== undefined ? { hit: true, indicator, ageSeconds } : { hit: true, indicator };
		}
		if (!explicitNonHit && ageSeconds !== undefined) {
			return { hit: true, indicator: 'age: ' + ageSeconds, ageSeconds };
		}
		return undefined;
	} catch {
		return undefined;
	}
}
