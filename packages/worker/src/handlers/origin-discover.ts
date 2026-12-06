import { discoverOrigins, DiscoveryDeps, ProbeResponse, isValidTargetUrl, sendRequest } from '@waf-checker/core';
import { checkRateLimit } from '../services/rate-limiter';
import type { WorkerEnv } from '../types/monitor';

const JSON_HEADERS = { 'content-type': 'application/json; charset=UTF-8', 'cache-control': 'no-store' };

/**
 * Hard limits for one request. Every probe is a GET / sent to a third-party IP with
 * the domain's Host header, so the number of probes, name lookups and requests per
 * client is capped well below what the CLI does.
 */
export const WORKER_DISCOVERY_LIMITS = { maxProbes: 15, maxHosts: 60, concurrency: 4 } as const;
export const DISCOVERY_RATE_LIMIT = { maxRequests: 6, windowSeconds: 3600 } as const;

const DNS_TIMEOUT_MS = 5000;
const CT_TIMEOUT_MS = 20_000;
const BODY_LIMIT = 256 * 1024;

const DNS_TYPES = { A: 1, MX: 15, TXT: 16, AAAA: 28 } as const;

interface DohAnswer {
	type: number;
	data: string;
}

/** One DNS-over-HTTPS query to Cloudflare's resolver (the Worker has no system resolver). */
async function doh(name: string, type: keyof typeof DNS_TYPES): Promise<DohAnswer[]> {
	const res = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`, {
		headers: { accept: 'application/dns-json' },
		signal: AbortSignal.timeout(DNS_TIMEOUT_MS),
	});
	if (!res.ok) throw new Error(`DNS lookup answered HTTP ${res.status}`);
	const json = (await res.json()) as { Answer?: DohAnswer[] };
	return (json.Answer ?? []).filter((a) => a.type === DNS_TYPES[type]);
}

/** TXT data arrives as one or more quoted strings; join them back into the record. */
export function parseTxtData(data: string): string {
	const parts = [...data.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m) => m[1].replace(/\\(.)/g, '$1'));
	return parts.length ? parts.join('') : data;
}

export function workerDiscoveryDeps(): DiscoveryDeps {
	return {
		async ctNames(domain) {
			const res = await fetch(`https://crt.sh/?q=${encodeURIComponent('%.' + domain)}&output=json`, {
				headers: { accept: 'application/json' },
				signal: AbortSignal.timeout(CT_TIMEOUT_MS),
			});
			if (!res.ok) throw new Error(`crt.sh answered HTTP ${res.status}`);
			const rows = (await res.json()) as Array<{ name_value?: string; common_name?: string }>;
			return rows.flatMap((r) => [r.name_value ?? '', r.common_name ?? '']);
		},
		async resolveIps(host) {
			const [a, aaaa] = await Promise.allSettled([doh(host, 'A'), doh(host, 'AAAA')]);
			// No answer is []; both lookups failing is an outage and must not look like "does not resolve".
			if (a.status === 'rejected' && aaaa.status === 'rejected') throw a.reason;
			return [...(a.status === 'fulfilled' ? a.value : []), ...(aaaa.status === 'fulfilled' ? aaaa.value : [])].map((r) => r.data);
		},
		async resolveMx(domain) {
			return (await doh(domain, 'MX')).map((r) => r.data.split(/\s+/)[1] ?? '').filter(Boolean);
		},
		async resolveTxt(domain) {
			return (await doh(domain, 'TXT')).map((r) => parseTxtData(r.data));
		},
		async fetchHome(domain, ip): Promise<ProbeResponse | null> {
			// Same mechanism as the Origin IP Override of /api/check: cf.resolveOverride keeps
			// the URL (Host header and SNI) on the domain and steers only the connection.
			for (const scheme of ['https', 'http'] as const) {
				const res: any = await sendRequest(`${scheme}://${domain}/`, 'GET', undefined, undefined, undefined, false, false, undefined, undefined, {
					quiet: true,
					...(ip ? { originIpOverride: ip } : {}),
				});
				if (typeof res.status === 'number' && res.response) {
					return { status: res.status, headers: res.response.headers, body: String(res.bodyText ?? '').slice(0, BODY_LIMIT), scheme };
				}
			}
			return null;
		},
	};
}

/** `example.com` or `https://example.com/x` to a bare lower-case host name, or null (ports, IPs and local names are rejected). */
export function normalizeDiscoveryDomain(raw: string): string | null {
	let host = raw.trim();
	if (/^https?:\/\//i.test(host)) {
		try {
			host = new URL(host).hostname;
		} catch {
			return null;
		}
	}
	host = host.toLowerCase().replace(/\.$/, '');
	if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(host)) return null;
	if (!isValidTargetUrl(`https://${host}/`)) return null;
	return host;
}

export async function handleOriginDiscover(request: Request, env: WorkerEnv, domain: string): Promise<Response> {
	const clientIp = request.headers.get('cf-connecting-ip') || 'unknown';
	const rl = await checkRateLimit(env.MONITOR_KV, `rl:origin:${clientIp}`, DISCOVERY_RATE_LIMIT.maxRequests, DISCOVERY_RATE_LIMIT.windowSeconds);
	if (!rl.allowed) {
		return new Response(
			JSON.stringify({ error: `Origin discovery is limited to ${DISCOVERY_RATE_LIMIT.maxRequests} requests per hour. Use the CLI (waf-checker origin-discover) for more.`, code: 'RATE_LIMITED' }),
			{ status: 429, headers: { ...JSON_HEADERS, 'retry-after': String(DISCOVERY_RATE_LIMIT.windowSeconds) } },
		);
	}
	try {
		const report = await discoverOrigins(domain, workerDiscoveryDeps(), { ...WORKER_DISCOVERY_LIMITS });
		return new Response(JSON.stringify({ ...report, limits: WORKER_DISCOVERY_LIMITS }), { headers: JSON_HEADERS });
	} catch (error) {
		return new Response(
			JSON.stringify({ error: 'Origin discovery failed', message: error instanceof Error ? error.message : 'Unknown error' }),
			{ status: 500, headers: JSON_HEADERS },
		);
	}
}
