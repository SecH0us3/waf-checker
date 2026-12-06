/**
 * Origin discovery: find IPs that may serve the target directly, past its WAF/CDN.
 *
 * The most common real-world WAF bypass is not a clever payload but an origin
 * server that still accepts traffic from anywhere. Candidates come from passive
 * sources (Certificate Transparency subdomains, common origin host names, MX
 * hosts, SPF `ip4:`/`ip6:` entries). Each public candidate that is not the
 * front door itself or a known CDN edge is then asked for the target's home page
 * with the target's Host header, and its answer is compared with the answer
 * through the WAF. A match means the WAF can be skipped; `check --origin-ip`
 * confirms it with real payloads.
 *
 * All network access goes through {@link DiscoveryDeps}, so the logic is testable
 * and the CLI keeps control of DNS, TLS and proxy settings.
 */

import { computeBodySignature, areBodiesStructurallySimilar } from './baseline';
import { isValidOriginIp } from './utils/security';
import { WAFDetector } from './waf-detection';

export interface ProbeResponse {
	status: number;
	headers: Headers;
	body: string;
	/** Scheme that answered ('https' is tried first). */
	scheme: 'https' | 'http';
}

export interface DiscoveryDeps {
	/** Subdomain names from Certificate Transparency (may include wildcards). Throws on failure. */
	ctNames(domain: string): Promise<string[]>;
	/** A + AAAA records; empty when the name does not resolve. */
	resolveIps(host: string): Promise<string[]>;
	resolveMx(domain: string): Promise<string[]>;
	resolveTxt(domain: string): Promise<string[]>;
	/** GET / of the target domain; `ip` pins the connection to that IP (Host/SNI stay the domain). */
	fetchHome(domain: string, ip?: string): Promise<ProbeResponse | null>;
}

export interface DiscoveryOptions {
	/** Query Certificate Transparency (crt.sh). Default true. */
	useCt?: boolean;
	/** Extra host labels or names to try (e.g. from a wordlist). */
	extraNames?: string[];
	/** Most candidate IPs to probe. Default 40. */
	maxProbes?: number;
	/**
	 * Most candidate host names to resolve. Default unlimited. When capped, hosts are
	 * kept in this order: MX hosts, common origin names, then Certificate Transparency
	 * names (origin/direct/dev/... labels first).
	 */
	maxHosts?: number;
	/** Parallel DNS lookups / probes. Default 8. */
	concurrency?: number;
	/** Progress / warning sink. */
	log?: (msg: string) => void;
}

export type CandidateVerdict =
	/** Serves the same page as the WAF-fronted site: the WAF can be bypassed. */
	| 'origin'
	/** Answers HTTP for the domain but with different content (another vhost, default page, login wall). */
	| 'responds'
	/** Answers with CDN/WAF fingerprints: another edge node, not the origin. */
	| 'edge'
	/** No HTTP answer. */
	| 'unreachable';

export interface OriginCandidate {
	ip: string;
	/** Where the IP came from, e.g. `ct:dev.example.com`, `mx:mail.example.com`, `spf`. */
	sources: string[];
	verdict?: CandidateVerdict;
	status?: number;
	scheme?: 'https' | 'http';
	/** Why the verdict was reached. */
	reason?: string;
}

export interface DiscoveryReport {
	domain: string;
	/** IPs the domain itself resolves to (the WAF/CDN front door). */
	frontIps: string[];
	/** Status of the page served through the WAF, used as the reference. */
	referenceStatus?: number;
	/** Probed candidates, most promising first. */
	candidates: OriginCandidate[];
	/** Candidates dropped before probing, with the reason. */
	skipped: { ip: string; sources: string[]; reason: string }[];
	/** Candidates not probed because of maxProbes. */
	notProbed: number;
	warnings: string[];
}

/** Host labels that commonly point at an origin or at infrastructure on the same server. */
export const COMMON_ORIGIN_LABELS = [
	'origin',
	'origin-www',
	'direct',
	'direct-connect',
	'backend',
	'server',
	'www2',
	'web',
	'dev',
	'staging',
	'stage',
	'test',
	'uat',
	'beta',
	'old',
	'legacy',
	'api',
	'app',
	'admin',
	'cpanel',
	'whm',
	'webmail',
	'mail',
	'smtp',
	'ftp',
	'vpn',
];

// Cloudflare edge ranges (https://www.cloudflare.com/ips/). A candidate here is
// another Cloudflare edge, never the origin.
const CLOUDFLARE_V4 = [
	'173.245.48.0/20',
	'103.21.244.0/22',
	'103.22.200.0/22',
	'103.31.4.0/22',
	'141.101.64.0/18',
	'108.162.192.0/18',
	'190.93.240.0/20',
	'188.114.96.0/20',
	'197.234.240.0/22',
	'198.41.128.0/17',
	'162.158.0.0/15',
	'104.16.0.0/13',
	'104.24.0.0/14',
	'172.64.0.0/13',
	'131.0.72.0/22',
];
const CLOUDFLARE_V6 = ['2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32'];

function ipv4ToBigInt(ip: string): bigint | null {
	const parts = ip.split('.');
	if (parts.length !== 4) return null;
	let n = 0n;
	for (const p of parts) {
		if (!/^\d{1,3}$/.test(p) || Number(p) > 255) return null;
		n = (n << 8n) | BigInt(Number(p));
	}
	return n;
}

function ipv6ToBigInt(ip: string): bigint | null {
	const addr = ip.toLowerCase().replace(/^\[|\]$/g, '');
	if (!addr.includes(':') || addr.includes('.')) return null;
	const [head, tail, ...rest] = addr.split('::');
	if (rest.length) return null;
	const h = head ? head.split(':') : [];
	const t = tail !== undefined ? (tail ? tail.split(':') : []) : [];
	const fill = tail !== undefined ? 8 - h.length - t.length : 0;
	if (fill < 0 || (tail === undefined && h.length !== 8)) return null;
	const groups = [...h, ...Array(fill).fill('0'), ...t];
	let n = 0n;
	for (const g of groups) {
		if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
		n = (n << 16n) | BigInt(parseInt(g, 16));
	}
	return n;
}

/** True when `ip` falls inside the CIDR (IPv4 or IPv6). */
export function ipInCidr(ip: string, cidr: string): boolean {
	const [base, bitsStr] = cidr.split('/');
	const v6 = base.includes(':');
	const a = v6 ? ipv6ToBigInt(ip) : ipv4ToBigInt(ip);
	const b = v6 ? ipv6ToBigInt(base) : ipv4ToBigInt(base);
	if (a === null || b === null) return false;
	const width = v6 ? 128n : 32n;
	const bits = BigInt(Number(bitsStr));
	const shift = width - bits;
	return a >> shift === b >> shift;
}

/** Name of the CDN whose published edge range contains `ip`, if any. */
export function knownCdnEdge(ip: string): string | undefined {
	const ranges = ip.includes(':') ? CLOUDFLARE_V6 : CLOUDFLARE_V4;
	return ranges.some((c) => ipInCidr(ip, c)) ? 'Cloudflare' : undefined;
}

/** Subdomains of `domain` from CT names: lower-cased, wildcards stripped, other domains dropped. */
export function normalizeCtNames(names: string[], domain: string): string[] {
	const d = domain.toLowerCase();
	const out = new Set<string>();
	for (const raw of names) {
		for (const line of String(raw).split(/\s+/)) {
			const n = line.trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
			if (!n || n === d) continue;
			if (n.endsWith('.' + d) && /^[a-z0-9.-]+$/.test(n)) out.add(n);
		}
	}
	return [...out].sort();
}

/** Single-address `ip4:` / `ip6:` entries of SPF records (ranges wider than one host are ignored). */
export function spfAddresses(txtRecords: string[]): string[] {
	const out = new Set<string>();
	for (const rec of txtRecords) {
		if (!/^v=spf1\b/i.test(rec.trim())) continue;
		for (const term of rec.split(/\s+/)) {
			const m = /^[+~?-]?ip([46]):([^/\s]+)(?:\/(\d+))?$/i.exec(term);
			if (!m) continue;
			const [, fam, addr, bits] = m;
			if (bits !== undefined && Number(bits) !== (fam === '4' ? 32 : 128)) continue;
			out.add(addr.toLowerCase());
		}
	}
	return [...out];
}

/** Comparable form of a redirect's Location header (lower case, no trailing slash), or undefined. */
function redirectTarget(r: ProbeResponse): string | undefined {
	const loc = r.headers.get('location');
	return loc ? loc.trim().toLowerCase().replace(/\/+$/, '') : undefined;
}

function titleOf(body: string): string | undefined {
	const m = /<title[^>]*>([^<]{1,200})<\/title>/i.exec(body);
	return m ? m[1].trim().toLowerCase() : undefined;
}

/**
 * Classify a direct answer against the WAF-fronted reference page.
 * Exported for tests.
 */
export async function classifyProbe(probe: ProbeResponse | null, reference: ProbeResponse | null): Promise<{ verdict: CandidateVerdict; reason: string }> {
	if (!probe) return { verdict: 'unreachable', reason: 'no HTTP answer on 443 or 80' };

	const det = await WAFDetector.detectFromResponse({ status: probe.status, headers: probe.headers } as unknown as Response, probe.body);
	if (det.detected) return { verdict: 'edge', reason: `answers with ${det.wafType} fingerprints (another edge node)` };

	if (!reference) return { verdict: 'responds', reason: `HTTP ${probe.status}; no reference page through the WAF to compare with` };

	// An error or block page through the WAF (often a challenge for a datacenter client) says
	// nothing about what the real site serves, so nothing can be confirmed against it.
	if (reference.status >= 400) {
		return { verdict: 'responds', reason: `HTTP ${probe.status}; the page through the WAF was HTTP ${reference.status}, so it cannot be compared` };
	}
	// Two redirects match only if they lead to the same place: any server answers 301 to something,
	// and empty redirect bodies all look alike.
	if (reference.status >= 300) {
		const refTarget = redirectTarget(reference);
		if (probe.status === reference.status && refTarget && refTarget === redirectTarget(probe)) {
			return { verdict: 'origin', reason: `same redirect as through the WAF (to ${refTarget})` };
		}
		return { verdict: 'responds', reason: `HTTP ${probe.status}; the page through the WAF is a redirect that this answer does not repeat` };
	}

	const sameStatus = probe.status === reference.status;
	const similar = areBodiesStructurallySimilar(
		computeBodySignature(probe.body),
		probe.body.length,
		computeBodySignature(reference.body),
		reference.body.length,
	);
	const refTitle = titleOf(reference.body);
	const sameTitle = refTitle !== undefined && refTitle === titleOf(probe.body);
	if (sameStatus && (similar || sameTitle)) {
		return { verdict: 'origin', reason: similar ? 'same page as through the WAF' : `same <title> as through the WAF ("${refTitle}")` };
	}
	return { verdict: 'responds', reason: `HTTP ${probe.status}, content differs from the page through the WAF` };
}

async function mapLimit<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
	const out: R[] = new Array(items.length);
	let next = 0;
	const worker = async () => {
		while (next < items.length) {
			const i = next++;
			out[i] = await fn(items[i]);
		}
	};
	await Promise.all(Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, worker));
	return out;
}

const VERDICT_RANK: Record<CandidateVerdict, number> = { origin: 0, responds: 1, edge: 2, unreachable: 3 };

export async function discoverOrigins(domain: string, deps: DiscoveryDeps, options: DiscoveryOptions = {}): Promise<DiscoveryReport> {
	const log = options.log ?? (() => {});
	const concurrency = options.concurrency ?? 8;
	const maxProbes = options.maxProbes ?? 40;
	const d = domain.toLowerCase();
	const warnings: string[] = [];

	const frontIps = await deps.resolveIps(d).catch((err: any) => {
		warnings.push(`DNS lookup of ${d} failed: ${err?.message ?? err}`);
		return [] as string[];
	});
	if (frontIps.length === 0) warnings.push(`${d} does not resolve; the reference page through the WAF is unavailable.`);

	// 1. Candidate host names, in priority order (see maxHosts). A name found several
	// ways keeps its first, highest-priority source label.
	const hosts = new Map<string, string>(); // host -> source label
	const addHost = (host: string, source: string) => {
		if (!host || host === d) return;
		const existing = hosts.get(host);
		// Keep the first position, but a name seen in Certificate Transparency (proof it
		// exists) is labelled `ct:` rather than as a guessed common name.
		if (existing === undefined || (existing.startsWith('name:') && source.startsWith('ct:'))) hosts.set(host, source);
	};
	const mx = await deps.resolveMx(d).catch(() => [] as string[]);
	for (const m of mx) {
		const host = m.toLowerCase().replace(/\.$/, '');
		addHost(host, `mx:${host}`);
	}
	for (const label of [...(options.extraNames ?? []), ...COMMON_ORIGIN_LABELS]) {
		const l = label.trim().toLowerCase();
		if (!l) continue;
		addHost(l.endsWith('.' + d) || l === d ? l : `${l}.${d}`, `name:${l.endsWith('.' + d) ? l : `${l}.${d}`}`);
	}
	if (options.useCt !== false) {
		log('[+] Querying Certificate Transparency (crt.sh)...');
		try {
			const ct = normalizeCtNames(await deps.ctNames(d), d);
			const interesting = (h: string) => new RegExp(`^(?:[a-z0-9-]+\\.)*(?:${COMMON_ORIGIN_LABELS.join('|')})(?:[0-9]+)?\\.`).test(h);
			for (const n of [...ct.filter(interesting), ...ct.filter((h) => !interesting(h))]) addHost(n, `ct:${n}`);
		} catch (err: any) {
			warnings.push(`Certificate Transparency lookup failed: ${err?.message ?? err}`);
		}
	}
	if (options.maxHosts !== undefined && hosts.size > options.maxHosts) {
		warnings.push(`Only the first ${options.maxHosts} of ${hosts.size} candidate host names were resolved.`);
		for (const h of [...hosts.keys()].slice(options.maxHosts)) hosts.delete(h);
	}

	// 2. Resolve host names; add SPF addresses.
	const sources = new Map<string, Set<string>>();
	const add = (ip: string, src: string) => {
		const key = ip.toLowerCase();
		if (!sources.has(key)) sources.set(key, new Set());
		sources.get(key)!.add(src);
	};
	log(`[+] Resolving ${hosts.size} candidate host name(s)...`);
	const hostList = [...hosts.entries()];
	const resolved = await mapLimit(hostList, concurrency, ([h]) => deps.resolveIps(h).catch(() => [] as string[]));
	hostList.forEach(([, src], i) => resolved[i].forEach((ip) => add(ip, src)));
	const txt = await deps.resolveTxt(d).catch(() => [] as string[]);
	for (const ip of spfAddresses(txt)) add(ip, 'spf');

	// 3. Drop the front door, CDN edges and non-public addresses.
	const front = new Set(frontIps.map((x) => x.toLowerCase()));
	const skipped: DiscoveryReport['skipped'] = [];
	const toProbe: OriginCandidate[] = [];
	for (const [ip, srcs] of sources) {
		const srcList = [...srcs].sort();
		if (front.has(ip)) {
			skipped.push({ ip, sources: srcList, reason: 'same IP as the domain (front door)' });
			continue;
		}
		if (!isValidOriginIp(ip)) {
			skipped.push({ ip, sources: srcList, reason: 'not a public IP' });
			continue;
		}
		const cdn = knownCdnEdge(ip);
		if (cdn) {
			skipped.push({ ip, sources: srcList, reason: `${cdn} edge range` });
			continue;
		}
		toProbe.push({ ip, sources: srcList });
	}
	// Names that hint at an origin first, then IPs with more sources.
	const hint = (c: OriginCandidate) => (c.sources.some((s) => /(?:^|[:.])(origin|direct|backend)/.test(s)) ? 0 : 1);
	toProbe.sort((a, b) => hint(a) - hint(b) || b.sources.length - a.sources.length || a.ip.localeCompare(b.ip));
	const probing = toProbe.slice(0, maxProbes);

	// 4. Reference page through the WAF, then each candidate directly.
	const reference = frontIps.length ? await deps.fetchHome(d).catch(() => null) : null;
	if (frontIps.length && !reference) warnings.push(`No HTTP answer from ${d} through the WAF; candidates cannot be compared with it.`);
	if (reference && reference.status >= 400) {
		warnings.push(`The page through the WAF answered HTTP ${reference.status} (likely a block or challenge for this client), so candidates cannot be confirmed against it.`);
	}
	if (probing.length) log(`[+] Probing ${probing.length} candidate IP(s) with Host: ${d}...`);
	const candidates = await mapLimit(probing, concurrency, async (c) => {
		const probe = await deps.fetchHome(d, c.ip).catch(() => null);
		const { verdict, reason } = await classifyProbe(probe, reference);
		return { ...c, verdict, reason, ...(probe ? { status: probe.status, scheme: probe.scheme } : {}) };
	});
	candidates.sort((a, b) => VERDICT_RANK[a.verdict!] - VERDICT_RANK[b.verdict!] || a.ip.localeCompare(b.ip));

	return {
		domain: d,
		frontIps,
		...(reference ? { referenceStatus: reference.status } : {}),
		candidates,
		skipped,
		notProbed: toProbe.length - probing.length,
		warnings,
	};
}
