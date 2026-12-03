import { isValidTargetUrl, isInScopeRedirect, normalizeHostname } from './utils/security';
import { redactUrl } from './utils/payload-utils';
import { MAX_REDIRECTS } from './check';

/**
 * Path-based Open Redirect detection.
 *
 * The classic case: `https://example.com/%2fevil.com` — the server (or a proxy /
 * framework "add trailing slash" / "canonicalize path" rule) decodes `%2f` and
 * answers with `Location: //evil.com` (or `/\evil.com`, `https://evil.com/...`),
 * which a browser follows off-site. We send the probe without following the
 * off-site hop and only inspect where the target tells the client to go.
 */

/** Default attacker-controlled host injected into the probe paths. */
export const DEFAULT_OPEN_REDIRECT_CANARY = 'evil.com';

export interface OpenRedirectTechnique {
	/** Short identifier, e.g. `encoded-slash`. */
	id: string;
	/** Path appended to the target base, with `{HOST}` standing for the canary host. */
	path: string;
	description: string;
}

/**
 * Probe paths. Only percent-encoded forms (or `//`) are used: a literal `\` or tab
 * would be rewritten by the WHATWG URL parser in `fetch` before the request is sent.
 */
export const OPEN_REDIRECT_TECHNIQUES: OpenRedirectTechnique[] = [
	{ id: 'encoded-slash', path: '/%2f{HOST}', description: 'Encoded slash: /%2fevil.com decoded to //evil.com' },
	{ id: 'encoded-slash-trailing', path: '/%2f{HOST}/', description: 'Encoded slash with trailing slash (canonicalization redirect)' },
	{ id: 'encoded-slash-upper', path: '/%2F{HOST}', description: 'Upper-case encoded slash: /%2Fevil.com' },
	{ id: 'double-encoded-slash', path: '/%2f%2f{HOST}', description: 'Two encoded slashes: /%2f%2fevil.com' },
	{ id: 'protocol-relative', path: '//{HOST}/', description: 'Protocol-relative path: //evil.com/' },
	{ id: 'encoded-backslash', path: '/%5c{HOST}', description: 'Encoded backslash: /%5cevil.com decoded to /\\evil.com' },
	{ id: 'double-url-encoded-slash', path: '/%252f{HOST}', description: 'Double URL-encoded slash: /%252fevil.com' },
];

export interface OpenRedirectProbeResult {
	technique: string;
	description: string;
	/** Request URL sent to the target. */
	url: string;
	/** Status of the last response received from the target (or 'ERR' / 'BLOCKED'). */
	status: number | 'ERR' | 'BLOCKED';
	/** Raw Location (or Refresh URL) of the last response, if any. */
	location: string | null;
	/** Absolute URL the client would be sent to, resolved against the last request URL. */
	redirectTarget: string | null;
	/** In-scope hops followed before the decisive response (request URLs). */
	redirectChain: string[];
	vulnerable: boolean;
	/** Where the off-site redirect was found. */
	via: 'location' | 'refresh' | null;
	error?: string;
}

export interface OpenRedirectReport {
	target: string;
	canaryHost: string;
	vulnerable: boolean;
	/** Probes that redirected to the canary host. */
	findings: OpenRedirectProbeResult[];
	probes: OpenRedirectProbeResult[];
	timestamp: string;
}

export interface OpenRedirectOptions {
	fetch?: typeof fetch;
	allowLocal?: boolean;
	/** Host used as the redirect destination in probes. Default: evil.com. */
	canaryHost?: string;
	/** Restrict to these technique ids. Default: all. */
	techniques?: string[];
	headers?: Record<string, string>;
	timeoutMs?: number;
	/** Same-site redirect hops followed per probe before giving up. Default: MAX_REDIRECTS. */
	maxHops?: number;
	quiet?: boolean;
}

const HOST_RE = /^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;

/** True for a plain DNS name usable as a canary (no scheme, port, path or IP). */
export function isValidCanaryHost(host: string): boolean {
	return HOST_RE.test(host.toLowerCase()) && !/^[\d.]+$/.test(host);
}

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

/** Build the probe URLs for a target: at the origin root and, if different, under the target path. */
export function buildOpenRedirectProbeUrls(
	targetUrl: string,
	canaryHost: string = DEFAULT_OPEN_REDIRECT_CANARY,
	techniques: OpenRedirectTechnique[] = OPEN_REDIRECT_TECHNIQUES,
): { technique: OpenRedirectTechnique; url: string }[] {
	const u = new URL(targetUrl.replace(/\{PAYLOAD\}/g, ''));
	const bases = [u.origin];
	const dir = u.pathname.replace(/\/+$/, '');
	if (dir && dir !== '') bases.push(u.origin + dir);

	const seen = new Set<string>();
	const out: { technique: OpenRedirectTechnique; url: string }[] = [];
	for (const base of bases) {
		for (const technique of techniques) {
			const url = base + technique.path.replace(/\{HOST\}/g, canaryHost);
			if (seen.has(url)) continue;
			seen.add(url);
			out.push({ technique, url });
		}
	}
	return out;
}

async function probeOne(
	technique: OpenRedirectTechnique,
	probeUrl: string,
	canaryHost: string,
	options: OpenRedirectOptions,
): Promise<OpenRedirectProbeResult> {
	const fetchFn = options.fetch || globalThis.fetch;
	const result: OpenRedirectProbeResult = {
		technique: technique.id,
		description: technique.description,
		url: probeUrl,
		status: 'ERR',
		location: null,
		redirectTarget: null,
		redirectChain: [],
		vulnerable: false,
		via: null,
	};

	if (!isValidTargetUrl(probeUrl, { allowLocal: options.allowLocal })) {
		result.status = 'BLOCKED';
		result.error = 'ssrf_blocked';
		return result;
	}

	const controller = new AbortController();
	const timeoutId = setTimeout(() => controller.abort(), options.timeoutMs ?? 10000);
	try {
		let currentUrl = probeUrl;
		const maxHops = Math.max(0, options.maxHops ?? MAX_REDIRECTS);
		for (let hop = 0; hop <= maxHops; hop++) {
			const resp = await fetchFn(currentUrl, {
				method: 'GET',
				redirect: 'manual',
				headers: options.headers,
				signal: controller.signal,
			});
			result.status = resp.status;
			try {
				await resp.body?.cancel();
			} catch {}

			let raw: string | null = null;
			let via: 'location' | 'refresh' | null = null;
			if (resp.status >= 300 && resp.status < 400) {
				raw = resp.headers.get('Location');
				via = 'location';
			}
			if (!raw) {
				raw = parseRefreshUrl(resp.headers.get('Refresh'));
				via = raw ? 'refresh' : null;
			}
			result.location = raw;
			if (!raw) {
				result.redirectTarget = null;
				break;
			}

			const target = resolveRedirectTarget(raw, currentUrl);
			result.redirectTarget = target;
			if (!target) break;

			const targetHost = new URL(target).hostname;
			if (isCanaryHost(targetHost, canaryHost)) {
				result.vulnerable = true;
				result.via = via;
				break;
			}

			// Only keep following hops that stay on the target and pass SSRF checks;
			// the Refresh header is not followed.
			if (
				via !== 'location' ||
				hop === maxHops ||
				!isInScopeRedirect(currentUrl, target) ||
				!isValidTargetUrl(target, { allowLocal: options.allowLocal })
			) {
				break;
			}
			result.redirectChain.push(currentUrl);
			currentUrl = target;
		}
	} catch (e: any) {
		result.status = 'ERR';
		result.error = e?.name === 'AbortError' ? 'timeout' : 'network_error';
		if (!options.quiet) console.error(`Open redirect probe error for ${redactUrl(probeUrl)}: ${e?.message ?? e}`);
	} finally {
		clearTimeout(timeoutId);
	}
	return result;
}

/**
 * Probe a target for path-based open redirects (`https://host/%2fevil.com` → `Location: //evil.com`).
 * Off-site hops are never requested; a redirect whose resolved host is the canary is a finding.
 */
export async function detectOpenRedirect(targetUrl: string, options: OpenRedirectOptions = {}): Promise<OpenRedirectReport> {
	const canaryHost = (options.canaryHost || DEFAULT_OPEN_REDIRECT_CANARY).trim().toLowerCase();
	if (!isValidCanaryHost(canaryHost)) {
		throw new Error(`Invalid canary host "${canaryHost}"`);
	}
	const cleanTarget = targetUrl.replace(/\{PAYLOAD\}/g, '');
	if (!isValidTargetUrl(cleanTarget, { allowLocal: options.allowLocal })) {
		throw new Error('Invalid URL or restricted IP');
	}
	// A canary on the target's own domain would make every same-site redirect a finding.
	if (isInScopeRedirect(cleanTarget, `https://${canaryHost}/`)) {
		throw new Error('Canary host must not belong to the target domain');
	}

	const techniques = options.techniques?.length
		? OPEN_REDIRECT_TECHNIQUES.filter((t) => options.techniques!.includes(t.id))
		: OPEN_REDIRECT_TECHNIQUES;
	const plan = buildOpenRedirectProbeUrls(cleanTarget, canaryHost, techniques);
	const probes = await Promise.all(plan.map(({ technique, url }) => probeOne(technique, url, canaryHost, options)));
	const findings = probes.filter((p) => p.vulnerable);

	return {
		target: cleanTarget,
		canaryHost,
		vulnerable: findings.length > 0,
		findings,
		probes,
		timestamp: new Date().toISOString(),
	};
}
