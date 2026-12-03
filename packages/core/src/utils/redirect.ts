import { normalizeHostname } from './security';

/** Default attacker-controlled host used in open redirect probes. */
export const DEFAULT_OPEN_REDIRECT_CANARY = 'evil.com';

/** True when `host` is the canary host or one of its subdomains. */
export function isCanaryHost(host: string, canaryHost: string): boolean {
	const h = normalizeHostname(host);
	const c = normalizeHostname(canaryHost);
	if (!h || !c) return false;
	return h === c || h.endsWith('.' + c);
}

/**
 * Resolve a redirect value the way a browser would, relative to the URL that
 * returned it. Returns null for values that cannot be resolved.
 */
export function resolveRedirectTarget(location: string, requestUrl: string): string | null {
	try {
		return new URL(location.trim(), requestUrl).toString();
	} catch {
		return null;
	}
}

/** Extract the URL from a `Refresh: 0; url=...` header (or meta refresh content). */
export function parseRefreshUrl(value: string | null | undefined): string | null {
	if (!value) return null;
	// Parsed by hand (no backtracking regex): `<delay>[;,] [url=]<quoted or bare URL>`.
	let rest = value.trim();
	const delay = /^[\d.]*/.exec(rest)![0];
	rest = rest.slice(delay.length).trim();
	if (rest.startsWith(';') || rest.startsWith(',')) rest = rest.slice(1).trim();
	else if (delay) return null; // `5` alone, or `5x`: no URL
	if (/^url\s*=/i.test(rest)) rest = rest.slice(rest.indexOf('=') + 1).trim();
	const quote = rest[0];
	if ((quote === '"' || quote === "'") && rest.endsWith(quote) && rest.length >= 2) rest = rest.slice(1, -1).trim();
	return rest || null;
}

/**
 * If a response sends the client to `canaryHost` (3xx Location, or a Refresh header),
 * return where it points. `requestUrl` is the URL that produced the response.
 */
export function findCanaryRedirect(
	status: number | string,
	headers: Headers | undefined,
	requestUrl: string,
	canaryHost: string = DEFAULT_OPEN_REDIRECT_CANARY,
): { location: string; target: string; via: 'location' | 'refresh' } | null {
	if (!headers) return null;
	const code = typeof status === 'number' ? status : parseInt(String(status), 10);
	const candidates: Array<[string | null, 'location' | 'refresh']> = [
		[code >= 300 && code < 400 ? headers.get('Location') : null, 'location'],
		[parseRefreshUrl(headers.get('Refresh')), 'refresh'],
	];
	for (const [location, via] of candidates) {
		if (!location) continue;
		const target = resolveRedirectTarget(location, requestUrl);
		if (target && isCanaryHost(new URL(target).hostname, canaryHost)) return { location, target, via };
	}
	return null;
}
