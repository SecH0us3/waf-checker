import { PAYLOADS, getEnhancedPayloads } from './payloads';
import { WAFDetector, WAFDetectionResult } from './waf-detection';
import { PayloadEncoder } from './encoding';
import {
	generateWAFSpecificPayloads,
	firstWAFSpecificVariant,
	generateHTTPManipulationPayloads,
	ADVANCED_PAYLOADS,
	ADVANCED_CATEGORY_MAP,
	getWafEvasionCategory,
	generateEncodedPayloads,
} from './advanced-payloads';
import { HTTPManipulationOptions, HTTPManipulator } from './http-manipulation';
import { isValidTargetUrl, isInScopeRedirect, applyOriginIpOverride } from './utils/security';
import { findCanaryRedirect } from './utils/redirect';
import { detectCacheHit } from './utils/cache';
import {
	substitutePayload,
	processCustomHeaders,
	randomUppercase,
	seededRandom,
	redactHeaders,
	redactUrl,
	redactJsonBody,
	redactFormBody,
	extractSecretValues,
	scrubSecretValues,
	type RedactOptions,
} from './utils/payload-utils';
import {
	AuditResultItem,
	CheckResultEnvelope,
	HttpExchangeSnapshot,
	HttpProtocolVersion,
	HttpRequestSnapshot,
	UserAgentBypassInfo,
	IpHeaderBypassInfo,
	HostPortBypassInfo,
	HttpVersionBypassInfo,
} from './reports/types';
import { scanTestKey } from './reports/diff';
import { annotateSeverity } from './reports/severity';
import { LegitUserAgent, resolveLegitUserAgents } from './payloads-data/legit-user-agents';
import { TrustedIpHeader, resolveTrustedIpHeaders } from './payloads-data/trusted-ip-headers';
import {
	BaselineProfile,
	BaselineNote,
	computeBodySignature,
	areBodiesStructurallySimilar,
	isSoftBlockBody,
} from './baseline';
import { mapWithConcurrency } from './utils/concurrency';

/**
 * Replays a request that the WAF blocked (403) under a set of legitimate,
 * commonly allow-listed User-Agents (Googlebot, Slackbot, ...). If any of them
 * turns the block into a non-blocked response, the WAF is trusting the
 * User-Agent header — a real bypass worth surfacing.
 *
 * `reissue` re-issues the exact same request but with the given User-Agent
 * header injected/overridden; the caller owns the request shape so this works
 * uniformly for param, file and header checks.
 *
 * Every identity in the list is eligible (the worker and the CLI probe the
 * same list; the Worker's page size is sized for it, see maxWorkerPageSize).
 * The first identity goes alone, so a site that trusts it costs one probe. The
 * rest go through a pool of UA_PROBE_CONCURRENCY requests in flight, and no new
 * probe starts once one has got through. `hits` holds every identity that got
 * through (probes already in flight may add more than one); `tested` counts the
 * requests actually sent.
 */
async function probeUserAgentBypass(
	reissue: (userAgent: string) => Promise<any>,
	legitUserAgents: LegitUserAgent[],
	detection: WAFDetectionResult | undefined,
	probedPayload: string | undefined,
	baseline?: BaselineProfile,
): Promise<UserAgentBypassInfo> {
	const info: UserAgentBypassInfo = { bypassed: false, tested: 0, hits: [] };
	const probe = async (ua: LegitUserAgent) => {
		info.tested++;
		const res = await reissue(ua.userAgent).catch(() => undefined);
		const status = res ? res.status : 'ERR';
		// A network error or timeout says nothing about the WAF. Any other response
		// the WAF did not block got past it, whatever the origin then answered: a
		// 404, a 500 from a payload that broke a query, or a redirect.
		if (status === 'ERR') return;
		const { blocked, verdict } = evaluateWAFVerdict(status, res?.bodyText || '', detection, res?.response?.headers, probedPayload, baseline);
		if (blocked) return;
		const cacheHit = detectCacheHit(res?.response?.headers);
		info.bypassed = true;
		info.hits.push({
			name: ua.name,
			userAgent: ua.userAgent,
			status,
			verdict: verdict as 'passed' | 'exposed',
			...(res?.exchange ? { exchange: res.exchange } : {}),
			...(cacheHit ? { cacheHit } : {}),
		});
	};

	if (legitUserAgents.length === 0) return info;
	await probe(legitUserAgents[0]);
	let next = 1;
	const runProbes = async () => {
		while (!info.bypassed && next < legitUserAgents.length) {
			await probe(legitUserAgents[next++]);
		}
	};
	const poolSize = Math.min(UA_PROBE_CONCURRENCY, legitUserAgents.length - 1);
	await Promise.all(Array.from({ length: poolSize }, runProbes));
	return info;
}

/**
 * Replays a request that the WAF blocked (403/406) with a curated list of
 * proxy / IP-spoofing headers (X-Forwarded-For: 127.0.0.1, X-Real-IP, True-Client-IP, ...).
 * Mirrors `probeUserAgentBypass`: the first header goes alone, and any remaining
 * headers run through a pool of `UA_PROBE_CONCURRENCY` until a bypass is found.
 */
export async function probeIpHeaderBypass(
	reissue: (headerName: string, headerValue: string) => Promise<any>,
	trustedIpHeaders: TrustedIpHeader[],
	detection: WAFDetectionResult | undefined,
	probedPayload: string | undefined,
	baseline?: BaselineProfile,
): Promise<IpHeaderBypassInfo> {
	const info: IpHeaderBypassInfo = { bypassed: false, tested: 0, hits: [] };
	const probe = async (ipHeader: TrustedIpHeader) => {
		info.tested++;
		const res = await reissue(ipHeader.headerName, ipHeader.headerValue).catch(() => undefined);
		const status = res ? res.status : 'ERR';
		if (status === 'ERR') return;
		const { blocked, verdict } = evaluateWAFVerdict(status, res?.bodyText || '', detection, res?.response?.headers, probedPayload, baseline);
		if (blocked) return;
		const cacheHit = detectCacheHit(res?.response?.headers);
		info.bypassed = true;
		info.hits.push({
			name: ipHeader.name,
			headerName: ipHeader.headerName,
			headerValue: ipHeader.headerValue,
			status,
			verdict: verdict as 'passed' | 'exposed',
			...(res?.exchange ? { exchange: res.exchange } : {}),
			...(cacheHit ? { cacheHit } : {}),
		});
	};

	if (trustedIpHeaders.length === 0) return info;
	await probe(trustedIpHeaders[0]);
	let next = 1;
	const runProbes = async () => {
		while (!info.bypassed && next < trustedIpHeaders.length) {
			await probe(trustedIpHeaders[next++]);
		}
	};
	const poolSize = Math.min(UA_PROBE_CONCURRENCY, trustedIpHeaders.length - 1);
	await Promise.all(Array.from({ length: poolSize }, runProbes));
	return info;
}

/**
 * Return `hostname:defaultPort` (e.g. `example.com:443` or `example.com:80`)
 * when the URL uses the scheme's default port (no explicit port, or an explicit
 * default port that WHATWG `URL` normalizes to `""`). Returns `null` when the
 * URL already specifies a non-default port (e.g. `:8443`) or is unparsable.
 */
export function hostWithExplicitDefaultPort(urlString: string): string | null {
	try {
		const u = new URL(urlString);
		if (u.port !== '') return null;
		const defaultPort = u.protocol === 'https:' ? '443' : u.protocol === 'http:' ? '80' : null;
		if (!defaultPort || !u.hostname) return null;
		return `${u.hostname}:${defaultPort}`;
	} catch {
		return null;
	}
}

/**
 * Rewrite `urlString` so its authority explicitly carries the scheme's default
 * port (e.g. `https://example.com:443/api`). Returns `null` if the URL already
 * uses a non-default port or cannot be parsed.
 */
export function urlWithExplicitDefaultPort(urlString: string): string | null {
	const hostWithPort = hostWithExplicitDefaultPort(urlString);
	if (!hostWithPort) return null;
	const u = new URL(urlString);
	const prefix = `${u.protocol}//`;
	const afterScheme = urlString.slice(prefix.length);
	const restIdx = afterScheme.search(/[/?#]/);
	const rest = restIdx === -1 ? '' : afterScheme.slice(restIdx);
	const auth = u.username || u.password ? `${u.username}${u.password ? `:${u.password}` : ''}@` : '';
	return `${prefix}${auth}${hostWithPort}${rest}`;
}

function hasExplicitHostHeader(headersObj?: Record<string, string>): boolean {
	if (!headersObj) return false;
	return Object.keys(headersObj).some((k) => k.toLowerCase() === 'host');
}

/**
 * Replays a request that the WAF blocked (403/406) with the scheme's default
 * port appended to the `Host` header (e.g. `Host: example.com:443`). Detects
 * WAF rules that match `Host == "example.com"` strictly without normalizing
 * default ports.
 */
export async function probeHostPortBypass(
	reissue: (hostWithPort: string) => Promise<any>,
	targetUrl: string,
	detection: WAFDetectionResult | undefined,
	probedPayload: string | undefined,
	baseline?: BaselineProfile,
): Promise<HostPortBypassInfo | undefined> {
	const hostWithPort = hostWithExplicitDefaultPort(targetUrl);
	if (!hostWithPort) return undefined;

	const info: HostPortBypassInfo = { bypassed: false, tested: 1, hits: [] };
	const res = await reissue(hostWithPort).catch(() => undefined);
	const status = res ? res.status : 'ERR';
	if (status === 'ERR') return info;

	const bodyText = res?.bodyText || '';
	const { blocked, verdict } = evaluateWAFVerdict(status, bodyText, detection, res?.response?.headers, probedPayload, baseline);
	if (blocked) return info;

	// Changing the Host header frequently elicits vhost/routing errors (400/404/421/5xx)
	// from CDNs/origins that do not recognize `host:port`. Only count the probe as a
	// bypass when the response is 2xx/3xx or structurally matches a non-blocked baseline.
	const numStatus = typeof status === 'number' ? status : parseInt(String(status), 10);
	const isVhostRejection = Number.isNaN(numStatus) || numStatus === 400 || numStatus === 404 || numStatus === 421 || numStatus >= 500;
	if (isVhostRejection) return info;

	const isSuccessOrRedirect = numStatus >= 200 && numStatus < 400;
	const matchesBaseline =
		baseline !== undefined &&
		!baseline.wafBlockedOnBenign &&
		baseline.status !== undefined &&
		Number(baseline.status) === numStatus &&
		areBodiesStructurallySimilar(
			computeBodySignature(bodyText),
			bodyText.length,
			baseline.bodySignature,
			baseline.bodyLength,
		);
	if (!isSuccessOrRedirect && !matchesBaseline) return info;

	const cacheHit = detectCacheHit(res?.response?.headers);
	info.bypassed = true;
	info.hits.push({
		host: hostWithPort,
		status,
		verdict: verdict as 'passed' | 'exposed',
		...(res?.exchange ? { exchange: res.exchange } : {}),
		...(cacheHit ? { cacheHit } : {}),
	});
	return info;
}

/**
 * Returns the alternate HTTP protocol versions to probe for a given target URL:
 * - `https://`: `['HTTP/2', 'HTTP/1.0']`
 * - `http://`: `['HTTP/1.0']`
 * Returns an empty array for unsupported or unparsable URLs.
 */
export function alternateHttpVersionsForUrl(urlString: string): HttpProtocolVersion[] {
	try {
		const u = new URL(urlString);
		if (u.protocol === 'https:') return ['HTTP/2', 'HTTP/1.0'];
		if (u.protocol === 'http:') return ['HTTP/1.0'];
		return [];
	} catch {
		return [];
	}
}

/**
 * Replays a request that the WAF blocked (403/406) over alternate HTTP protocol
 * versions (`HTTP/2`, `HTTP/1.0`). Detects WAF rules that are enforced only on
 * HTTP/1.1 or parsed differently across protocol versions.
 */
export async function probeHttpVersionBypass(
	reissue: (version: HttpProtocolVersion) => Promise<any>,
	versions: HttpProtocolVersion[],
	detection: WAFDetectionResult | undefined,
	probedPayload: string | undefined,
	baseline?: BaselineProfile,
): Promise<HttpVersionBypassInfo | undefined> {
	if (!versions || versions.length === 0) return undefined;

	const info: HttpVersionBypassInfo = { bypassed: false, tested: 0, hits: [] };
	for (const version of versions) {
		info.tested++;
		const res = await reissue(version).catch(() => undefined);
		const status = res ? res.status : 'ERR';
		if (status === 'ERR') continue;

		const bodyText = res?.bodyText || '';
		const { blocked, verdict } = evaluateWAFVerdict(status, bodyText, detection, res?.response?.headers, probedPayload, baseline);
		if (blocked) continue;

		// Filter protocol/routing rejection errors (400, 404, 421, 426, 505, 5xx)
		// just like probeHostPortBypass: only count as a bypass on 2xx/3xx or when
		// structurally matching a non-blocked baseline.
		const numStatus = typeof status === 'number' ? status : parseInt(String(status), 10);
		const isProtocolRejection =
			Number.isNaN(numStatus) ||
			numStatus === 400 ||
			numStatus === 404 ||
			numStatus === 421 ||
			numStatus === 426 ||
			numStatus >= 500;
		if (isProtocolRejection) continue;

		const isSuccessOrRedirect = numStatus >= 200 && numStatus < 400;
		const matchesBaseline =
			baseline !== undefined &&
			!baseline.wafBlockedOnBenign &&
			baseline.status !== undefined &&
			Number(baseline.status) === numStatus &&
			areBodiesStructurallySimilar(
				computeBodySignature(bodyText),
				bodyText.length,
				baseline.bodySignature,
				baseline.bodyLength,
			);
		if (!isSuccessOrRedirect && !matchesBaseline) continue;

		const cacheHit = detectCacheHit(res?.response?.headers);
		info.bypassed = true;
		const exchange: HttpExchangeSnapshot | undefined = res?.exchange
			? {
					...res.exchange,
					request: {
						...res.exchange.request,
						httpVersion: res.exchange.request.httpVersion || version,
					},
				}
			: undefined;
		info.hits.push({
			version,
			status,
			verdict: verdict as 'passed' | 'exposed',
			...(exchange ? { exchange } : {}),
			...(cacheHit ? { cacheHit } : {}),
		});
	}
	return info;
}

/**
 * Trusted-UA / IP-header probes in flight at once per blocked request. Kept below
 * the Workers limit of 6 simultaneously open connections.
 */
export const UA_PROBE_CONCURRENCY = 4;

/** Redirect hops sendRequest follows when followRedirect is on. */
export const MAX_REDIRECTS = 5;

/**
 * Cloudflare Workers subrequest limit per invocation: the Workers Paid default
 * since 2026-02 (it was 1000 before). Pinned with `[limits] subrequests` in
 * wrangler.toml so the deployment cannot silently fall below what this assumes;
 * change both together.
 */
export const WORKER_SUBREQUEST_LIMIT = 10_000;

/**
 * Subrequests held back from the page budget: inline WAF detection
 * (WAFDetector.activeDetection on the Worker is a baseline plus 4 payload
 * probes, each following up to 3 redirects = 20 fetches; the /cdn-cgi probe is
 * skipped on the Worker) plus baseline calibration and a small safety margin.
 */
const WORKER_RESERVED_SUBREQUESTS = 50;

/**
 * Largest page one Worker invocation can scan within WORKER_SUBREQUEST_LIMIT.
 * Each page is a separate invocation with its own budget, so paging is what
 * lets a scan of any size run; this only has to keep a single page within it.
 * Worst case per item is one baseline plus one probe per trusted identity and
 * trusted IP header, each following up to MAX_REDIRECTS hops when followRedirect is on.
 * handleApiCheckWithEnvelope clamps every Worker page to it.
 */
export function maxWorkerPageSize(opts: {
	legitUserAgentCount: number;
	trustedIpHeaderCount?: number;
	testHostPortBypass?: boolean;
	testHttpVersionBypass?: boolean;
	followRedirect: boolean;
}): number {
	const fetchesPerRequest = opts.followRedirect ? MAX_REDIRECTS + 1 : 1;
	const perItem =
		(1 +
			opts.legitUserAgentCount +
			(opts.trustedIpHeaderCount || 0) +
			(opts.testHostPortBypass ? 1 : 0) +
			(opts.testHttpVersionBypass ? 2 : 0)) *
		fetchesPerRequest;
	return Math.max(1, Math.floor((WORKER_SUBREQUEST_LIMIT - WORKER_RESERVED_SUBREQUESTS) / perItem));
}

export const MAX_EXCHANGE_BODY_CHARS = 2048;
export const MAX_EXCHANGE_HEADERS = 50;
export const MAX_EXCHANGE_HEADER_VALUE_CHARS = 512;

const SKIP_HEADER_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function truncateExchangeBody(text: string): { body: string; bodyTruncated?: true } {
	if (text.length <= MAX_EXCHANGE_BODY_CHARS) {
		return { body: text };
	}
	return { body: text.slice(0, MAX_EXCHANGE_BODY_CHARS), bodyTruncated: true };
}

function buildHeaderCaseMap(headersObj?: Record<string, string>): Map<string, string> {
	const caseMap = new Map<string, string>([
		['content-type', 'Content-Type'],
		['host', 'Host'],
	]);
	if (headersObj) {
		for (const key of Object.keys(headersObj)) {
			if (!SKIP_HEADER_KEYS.has(key)) {
				caseMap.set(key.toLowerCase(), key);
			}
		}
	}
	return caseMap;
}

function getHeaderValue(source: Headers | Record<string, string> | undefined, targetName: string): string | undefined {
	if (!source) return undefined;
	const lowerTarget = targetName.toLowerCase();
	if (typeof (source as Headers).get === 'function') {
		return (source as Headers).get(targetName) ?? undefined;
	}
	for (const [key, value] of Object.entries(source as Record<string, string>)) {
		if (key.toLowerCase() === lowerTarget) return String(value);
	}
	return undefined;
}

function captureCappedHeaders(
	source: Headers | Record<string, string> | undefined,
	caseMap?: Map<string, string>,
	secretValues?: readonly string[],
): { headers: Record<string, string>; headersTruncated?: true } {
	if (!source) return { headers: {} };
	const raw: Record<string, string> = {};
	if (typeof (source as Headers).forEach === 'function') {
		(source as Headers).forEach((value, key) => {
			if (SKIP_HEADER_KEYS.has(key)) return;
			const displayKey = caseMap?.get(key.toLowerCase()) || key;
			raw[displayKey] = String(value);
		});
	} else {
		for (const [key, value] of Object.entries(source as Record<string, string>)) {
			if (SKIP_HEADER_KEYS.has(key)) continue;
			const displayKey = caseMap?.get(key.toLowerCase()) || key;
			raw[displayKey] = String(value);
		}
	}
	const redacted = redactHeaders(raw);
	const capped: Record<string, string> = {};
	let count = 0;
	let headersTruncated = false;
	for (const [key, value] of Object.entries(redacted)) {
		if (count >= MAX_EXCHANGE_HEADERS) {
			headersTruncated = true;
			break;
		}
		const scrubbed =
			value === '[REDACTED]' || !secretValues || secretValues.length === 0
				? value
				: scrubSecretValues(value, secretValues);
		if (scrubbed.length > MAX_EXCHANGE_HEADER_VALUE_CHARS) {
			capped[key] = scrubbed.slice(0, MAX_EXCHANGE_HEADER_VALUE_CHARS) + '…';
			headersTruncated = true;
		} else {
			capped[key] = scrubbed;
		}
		count++;
	}
	return headersTruncated ? { headers: capped, headersTruncated: true } : { headers: capped };
}

function sanitizeAndTruncateBody(
	body: string,
	contentType: string | undefined,
	secretValues: readonly string[],
	redactOptions?: RedactOptions,
): { body: string; bodyTruncated?: true } {
	let sanitized = redactJsonBody(body, redactOptions);
	if (contentType && contentType.toLowerCase().includes('application/x-www-form-urlencoded')) {
		sanitized = redactFormBody(sanitized, redactOptions);
	}
	sanitized = scrubSecretValues(sanitized, secretValues);
	return truncateExchangeBody(sanitized);
}

function serializeRequestBody(body: unknown): string | undefined {
	if (typeof body === 'string') return body;
	if (body instanceof URLSearchParams) return body.toString();
	return undefined;
}

export interface SendRequestResult {
	status: number | string;
	is_redirect: boolean;
	responseTime: number;
	response?: Response;
	bodyText: string;
	error: string | null;
	exchange?: HttpExchangeSnapshot;
}

// Helper function to send request with specified method and payload
export async function sendRequest(
	url: string,
	method: string,
	payload?: string,
	headersObj?: Record<string, string>,
	payloadTemplate?: string,
	followRedirect: boolean = false,
	useEnhancedPayloads: boolean = false,
	detectedWAF?: string,
	httpManipulation?: HTTPManipulationOptions,
	options?: {
		fetch?: typeof fetch;
		color?: boolean;
		quiet?: boolean;
		rawPayload?: boolean;
		allowLocal?: boolean;
		originIpOverride?: string;
		captureExchange?: boolean;
		httpVersion?: HttpProtocolVersion;
	},
): Promise<SendRequestResult> {
	const fetchFn = options?.fetch || globalThis.fetch;
	const captureExchange = Boolean(options?.captureExchange);
	const caseMap = captureExchange ? buildHeaderCaseMap(headersObj) : undefined;
	let capturedRequestSecrets: string[] = [];
	const makeRequestSnapshot = (
		reqUrl: string,
		reqHeaders: Headers | Record<string, string> | undefined,
		reqBody: unknown,
		resolveIp: string | undefined,
		preserveValue?: string,
	): HttpRequestSnapshot | undefined => {
		try {
			const redactOptions = preserveValue ? { preserveValue } : undefined;
			const secrets = extractSecretValues(reqHeaders, reqUrl, redactOptions);
			capturedRequestSecrets = secrets;
			const reqContentType = getHeaderValue(reqHeaders, 'content-type');
			const bodyStr = serializeRequestBody(reqBody);
			const truncatedBody =
				bodyStr !== undefined && bodyStr !== ''
					? sanitizeAndTruncateBody(bodyStr, reqContentType, secrets, redactOptions)
					: undefined;
			const cappedHeaders = captureCappedHeaders(reqHeaders, caseMap, secrets);
			return {
				method,
				url: redactUrl(reqUrl, redactOptions),
				...(options?.httpVersion ? { httpVersion: options.httpVersion } : {}),
				headers: cappedHeaders.headers,
				...(cappedHeaders.headersTruncated ? { headersTruncated: true } : {}),
				...(truncatedBody ? truncatedBody : {}),
				...(resolveIp ? { originIpOverride: resolveIp } : {}),
			};
		} catch {
			return undefined;
		}
	};
	let capturedRequest: HttpRequestSnapshot | undefined;
	let effectivePayload = payload;
	try {
		let resp: Response;
		const headers = headersObj ? new Headers(headersObj) : undefined;
		const startTime = Date.now();

		// Apply WAF-specific payload modifications if WAF is detected
		// Use the first bypass variation for the detected WAF.
		// Skip transformation when rawPayload is set so structured query/form strings
		// (such as HPP `param=...&param=...` or `junk=...&param=...`) are not corrupted.
		const finalPayload =
			detectedWAF && payload && !options?.rawPayload
				? firstWAFSpecificVariant(detectedWAF, payload)
				: payload;
		effectivePayload = finalPayload;

		// Build the final URL: if it contains {PAYLOAD}, substitute directly;
		// otherwise append as a query parameter using ? or &
		let finalUrl = url;
		if (finalPayload !== undefined) {
			if (url.includes('{PAYLOAD}')) {
				finalUrl = url.replace(/\{PAYLOAD\}/g, options?.rawPayload ? finalPayload : encodeURIComponent(finalPayload));
			} else if (method === 'GET' || method === 'DELETE') {
				const separator = url.includes('?') ? '&' : '?';
				if (finalPayload.startsWith('junk=') || options?.rawPayload) {
					finalUrl = url + `${separator}${finalPayload}`;
				} else {
					finalUrl = url + `${separator}test=${encodeURIComponent(finalPayload)}`;
				}
			}
		}

		// Validate finalUrl after substitution to prevent SSRF
		if (!isValidTargetUrl(finalUrl, { allowLocal: options?.allowLocal })) {
			console.error(`Blocked SSRF attempt to: ${redactUrl(finalUrl)}`);
			let ssrfExchange: HttpExchangeSnapshot | undefined;
			if (captureExchange) {
				try {
					const reqSnap = makeRequestSnapshot(finalUrl, headersObj, undefined, undefined, finalPayload);
					if (reqSnap) {
						ssrfExchange = {
							request: reqSnap,
							response: { status: 'BLOCKED', headers: {}, body: '', error: 'ssrf_blocked' },
						};
					}
				} catch {
					ssrfExchange = undefined;
				}
			}
			return {
				status: 'BLOCKED',
				is_redirect: false,
				responseTime: 0,
				error: 'ssrf_blocked',
				bodyText: '',
				...(ssrfExchange ? { exchange: ssrfExchange } : {}),
			};
		}

		// Origin-IP bypass test: resolve the target hostname to a user-supplied origin
		// IP. This is the WAF-bypass case where the operator knows the IP the WAF
		// forwards to and wants to check whether that origin is reachable (and
		// unprotected) directly. The request URL stays on the domain so the Host
		// header and TLS SNI remain correct (both are derived from the URL, and `Host`
		// is a forbidden request header that cannot be overridden); only the DNS
		// lookup is steered to the IP via cf.resolveOverride below.
		let overrideResolveIp: string | undefined;
		if (options?.originIpOverride) {
			const override = applyOriginIpOverride(finalUrl, options.originIpOverride);
			// The IP is validated by applyOriginIpOverride (public ranges only); a null
			// result means it was private/reserved/malformed — refuse rather than fetch.
			if (!override) {
				console.error('Blocked invalid or restricted origin IP override');
				let invalidOriginExchange: HttpExchangeSnapshot | undefined;
				if (captureExchange) {
					try {
						const reqSnap = makeRequestSnapshot(finalUrl, headersObj, undefined, undefined, finalPayload);
						if (reqSnap) {
							invalidOriginExchange = {
								request: reqSnap,
								response: { status: 'BLOCKED', headers: {}, body: '', error: 'invalid_origin_ip' },
							};
						}
					} catch {
						invalidOriginExchange = undefined;
					}
				}
				return {
					status: 'BLOCKED',
					is_redirect: false,
					responseTime: 0,
					error: 'invalid_origin_ip',
					bodyText: '',
					...(invalidOriginExchange ? { exchange: invalidOriginExchange } : {}),
				};
			}
			overrideResolveIp = override.resolveIp;
		}

		const controller = new AbortController();
		const timeoutId = setTimeout(() => controller.abort(), 10000);
		let responseTime = 0;
		let bodyText = '';
		let finalRequestUrl = finalUrl;

		try {
			// Manual redirect handling to prevent SSRF bypass
			let currentUrl = finalUrl;
			let currentMethod = method;
			let currentHeaders = headers;
			let currentBody: any = undefined;

			if (method === 'POST' || method === 'PUT') {
				if (payloadTemplate) {
					let jsonObj;
					try {
						jsonObj = JSON.parse(payloadTemplate);
						jsonObj = substitutePayload(jsonObj, finalPayload ?? '');
					} catch {
						jsonObj = { test: finalPayload ?? '' };
					}
					currentBody = JSON.stringify(jsonObj);
					const newHeaders = new Headers(currentHeaders || {});
					newHeaders.set('Content-Type', 'application/json');
					currentHeaders = newHeaders;
				} else if (finalPayload?.startsWith('junk=') || options?.rawPayload) {
					currentBody = finalPayload;
					const newHeaders = new Headers(currentHeaders || {});
					if (!newHeaders.has('Content-Type')) {
						newHeaders.set('Content-Type', 'application/x-www-form-urlencoded');
					}
					currentHeaders = newHeaders;
				} else {
					currentBody = new URLSearchParams({ test: finalPayload ?? '' });
				}
			}

			if (captureExchange) {
				capturedRequest = makeRequestSnapshot(
					finalUrl,
					currentHeaders ?? headersObj,
					currentBody,
					overrideResolveIp,
					finalPayload,
				);
			}

			let redirectCount = 0;
			const maxRedirects = MAX_REDIRECTS;

			while (true) {
				const fetchOptions: RequestInit & { cf?: Record<string, unknown> } = {
					method: currentMethod,
					redirect: 'manual',
					headers: currentHeaders,
					body: currentBody,
					signal: controller.signal,
					// On Cloudflare Workers, resolveOverride steers the DNS lookup to the
					// chosen origin IP while the request URL — and therefore the Host
					// header and TLS SNI — stay on the target domain. Set per hop because
					// fetchOptions is rebuilt each redirect. Harmless where unsupported
					// (ignored by non-Workers fetch and by the test mock).
					...(overrideResolveIp ? { cf: { resolveOverride: overrideResolveIp } } : {}),
				};

				resp = await fetchFn(currentUrl, fetchOptions);

				if (followRedirect && resp.status >= 300 && resp.status < 400 && redirectCount < maxRedirects) {
					const location = resp.headers.get('Location');
					if (!location) break;

					const nextUrl = new URL(location, currentUrl).toString();
					if (!isValidTargetUrl(nextUrl, { allowLocal: options?.allowLocal })) {
						console.error(`Blocked SSRF redirect attempt to: ${redactUrl(nextUrl)}`);
						let redirectExchange: HttpExchangeSnapshot | undefined;
						if (captureExchange && capturedRequest) {
							try {
								const redactedNext = redactUrl(
									nextUrl,
									finalPayload ? { preserveValue: finalPayload } : undefined,
								);
								redirectExchange = {
									request: capturedRequest,
									response: {
										status: 'BLOCKED',
										headers: {},
										body: '',
										...(redactedNext !== capturedRequest.url ? { finalUrl: redactedNext } : {}),
										error: 'ssrf_blocked',
									},
								};
							} catch {
								redirectExchange = undefined;
							}
						}
						return {
							status: 'BLOCKED',
							is_redirect: true,
							responseTime: Date.now() - startTime,
							error: 'ssrf_blocked',
							bodyText: '',
							...(redirectExchange ? { exchange: redirectExchange } : {}),
						};
					}
					// Leaving the target's own domain means the response would describe some
					// other host, so stop here and report the redirect itself.
					if (!isInScopeRedirect(currentUrl, nextUrl)) {
						break;
					}

					// Update or clear a pinned Host header across origin changes (scheme/host/port).
					if (currentHeaders?.has('host')) {
						try {
							const nextU = new URL(nextUrl);
							const currU = new URL(currentUrl);
							if (nextU.origin !== currU.origin) {
								const newHeaders = new Headers(currentHeaders);
								const updatedHost =
									nextU.hostname.toLowerCase() === currU.hostname.toLowerCase() && nextU.port === ''
										? hostWithExplicitDefaultPort(nextUrl)
										: null;
								if (updatedHost) {
									newHeaders.set('Host', updatedHost);
								} else {
									newHeaders.delete('host');
								}
								currentHeaders = newHeaders;
							}
						} catch {}
					}

					const status = resp.status;
					// Standard HTTP behavior for redirects
					if (status === 301 || status === 302 || status === 303) {
						currentMethod = 'GET';
						currentBody = undefined;
						if (currentHeaders) {
							const newHeaders = new Headers(currentHeaders);
							newHeaders.delete('Content-Type');
							newHeaders.delete('Content-Length');
							currentHeaders = newHeaders;
						}
					}
					// For 307 and 308, we keep the original method and body

					// Release this hop's connection before opening the next one, so
					// concurrent probes following redirects do not pile up open sockets.
					try {
						await resp.body?.cancel();
					} catch {}
					currentUrl = nextUrl;
					redirectCount++;
					continue;
				}
				break;
			}

			finalRequestUrl = currentUrl;
			responseTime = Date.now() - startTime;
			// Read the body while the timeout is still armed: the abort signal also
			// ends a body that trickles in, so the whole request, body included, stays
			// within the 10s budget callers rely on (e.g. the scheduled run's deadline).
			// Read the response itself, not a clone: clone() tees the stream, and the
			// unread branch would buffer a second copy of the whole body. Callers only
			// use bodyText and the response's status and headers.
			try {
				bodyText = await resp.text();
			} catch {}
		} finally {
			clearTimeout(timeoutId);
		}

		// Built only when it is printed: redacting parses the URL and serializes
		// the headers, for every request and every bypass probe.
		if (!options?.quiet) {
			let logMsg: string;
			if (options?.color) {
				const whitePart = `\x1b[97mRequest to ${redactUrl(url)}\x1b[0m`;
				const methodPart = `\x1b[33m${method}\x1b[0m`;
				const payloadPart = `\x1b[36m${payload ?? '(none)'}\x1b[0m`;
				const headersPart = `\x1b[90m${JSON.stringify(redactHeaders(headersObj))}\x1b[0m`;

				let statusPart = String(resp.status);
				if (resp.status === 403) {
					statusPart = `\x1b[32m403\x1b[0m`;
				} else if (resp.status >= 200 && resp.status < 300) {
					statusPart = `\x1b[31m${resp.status}\x1b[0m`;
				} else if (resp.status >= 300 && resp.status < 400) {
					statusPart = `\x1b[33m${resp.status}\x1b[0m`;
				} else {
					statusPart = `\x1b[31m${resp.status}\x1b[0m`;
				}

				logMsg = `${whitePart} with method ${methodPart} and payload ${payloadPart} and headers ${headersPart} returned status ${statusPart} in ${responseTime}ms`;
			} else {
				logMsg = `Request to ${redactUrl(url)} with method ${method} and payload ${payload ?? '(none)'} and headers ${JSON.stringify(redactHeaders(headersObj))} returned status ${resp.status} in ${responseTime}ms`;
			}
			console.log(logMsg);
		}

		let exchange: HttpExchangeSnapshot | undefined;
		if (captureExchange && capturedRequest) {
			try {
				const redactedFinal = redactUrl(
					finalRequestUrl,
					finalPayload ? { preserveValue: finalPayload } : undefined,
				);
				const respContentType = resp.headers?.get?.('content-type') ?? undefined;
				const truncatedRespBody = sanitizeAndTruncateBody(bodyText, respContentType, capturedRequestSecrets);
				const cappedRespHeaders = captureCappedHeaders(resp.headers, undefined, capturedRequestSecrets);
				exchange = {
					request: capturedRequest,
					response: {
						status: resp.status,
						...(resp.statusText ? { statusText: resp.statusText } : {}),
						headers: cappedRespHeaders.headers,
						...(cappedRespHeaders.headersTruncated ? { headersTruncated: true } : {}),
						...truncatedRespBody,
						...(redactedFinal !== capturedRequest.url ? { finalUrl: redactedFinal } : {}),
						error: null,
					},
				};
			} catch {
				exchange = undefined;
			}
		}

		return {
			status: resp.status,
			is_redirect: resp.status >= 300 && resp.status < 400,
			responseTime,
			response: resp,
			bodyText,
			error: null,
			...(exchange ? { exchange } : {}),
		};
	} catch (e: any) {
		if (e && e.isExpectedHttpVersionSkip === true) {
			return {
				status: 'ERR',
				is_redirect: false,
				responseTime: 0,
				error: 'http_version_unsupported',
				bodyText: '',
			};
		}
		console.error(`Request error for ${redactUrl(url)}:`, e);
		let errorType = 'network_error';
		if (e && (e.name === 'AbortError' || e.message?.toLowerCase().includes('aborted') || e.message?.toLowerCase().includes('timeout'))) {
			errorType = 'timeout';
		} else if (e && (e.code === 'ENOTFOUND' || e.message?.toLowerCase().includes('dns') || e.message?.toLowerCase().includes('getaddrinfo'))) {
			errorType = 'dns';
		} else if (e && (e.code === 'ECONNRESET' || e.message?.toLowerCase().includes('reset'))) {
			errorType = 'connection_reset';
		}
		let errorExchange: HttpExchangeSnapshot | undefined;
		if (captureExchange) {
			try {
				const reqSnap =
					capturedRequest ?? makeRequestSnapshot(url, headersObj, undefined, undefined, effectivePayload);
				if (reqSnap) {
					errorExchange = {
						request: reqSnap,
						response: { status: 'ERR', headers: {}, body: '', error: errorType },
					};
				}
			} catch {
				errorExchange = undefined;
			}
		}
		return {
			status: 'ERR',
			is_redirect: false,
			responseTime: 0,
			error: errorType,
			bodyText: '',
			...(errorExchange ? { exchange: errorExchange } : {}),
		};
	}
}

/**
 * Checks whether a response body plausibly matches the expected content of a requested artifact.
 * Prevents SPAs and frameworks that return 200 with an HTML shell for unknown paths from being
 * falsely classified as 'exposed'.
 */
export function isPlausibleArtifactContent(bodyText: string, probedPayload?: string): boolean {
	if (!bodyText || bodyText.trim().length === 0) {
		return false;
	}

	const trimmed = bodyText.trimStart();
	const isHtml = /^(?:<!doctype\s+html|<html[\s>])/i.test(trimmed);

	const cleanTarget = probedPayload ? probedPayload.split(/[?#]/)[0].trim().toLowerCase() : '';
	const filename = cleanTarget.split('/').pop() || cleanTarget;
	const isHtmlTarget = filename.endsWith('.html') || filename.endsWith('.htm');

	// If the response is an HTML document but the requested artifact is not an HTML file,
	// it's an SPA shell, custom 404-as-200 page, or generic application HTML — not a leak.
	if (isHtml && !isHtmlTarget) {
		return false;
	}

	// 1. .env files
	if (filename === '.env' || filename.startsWith('.env.') || filename.endsWith('.env')) {
		return !isHtml && /^[A-Z_][A-Z0-9_]*=/m.test(bodyText);
	}

	// 2. .git/config
	if (cleanTarget.endsWith('.git/config') || (filename === 'config' && cleanTarget.includes('.git'))) {
		return !isHtml && bodyText.includes('[core]');
	}

	// 3. .git/HEAD
	if (cleanTarget.endsWith('.git/head') || (filename === 'head' && cleanTarget.includes('.git'))) {
		return !isHtml && /^ref:\s*refs\//m.test(bodyText);
	}

	// 4. Other .git paths (.git directory, .git/index, etc.)
	if (cleanTarget === '.git' || cleanTarget.endsWith('/.git')) {
		return !isHtml && (bodyText.includes('[core]') || /^ref:\s*refs\//m.test(bodyText) || bodyText.startsWith('DIRC'));
	}

	// 5. composer.json / package.json and lockfiles
	if (filename === 'package.json') {
		if (isHtml) return false;
		try {
			const parsed = JSON.parse(bodyText);
			if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
				const expectedKeys = [
					'name',
					'version',
					'dependencies',
					'devDependencies',
					'scripts',
					'main',
					'description',
					'author',
					'license',
					'repository',
				];
				return expectedKeys.some((k) => k in parsed);
			}
		} catch {
			return false;
		}
		return false;
	}

	if (filename === 'composer.json') {
		if (isHtml) return false;
		try {
			const parsed = JSON.parse(bodyText);
			if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
				const expectedKeys = ['name', 'require', 'require-dev', 'description', 'autoload', 'type', 'license', 'authors'];
				return expectedKeys.some((k) => k in parsed);
			}
		} catch {
			return false;
		}
		return false;
	}

	if (filename === 'package-lock.json' || filename === 'composer.lock') {
		if (isHtml) return false;
		try {
			const parsed = JSON.parse(bodyText);
			if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
				return 'packages' in parsed || 'dependencies' in parsed || 'lockfileVersion' in parsed;
			}
		} catch {
			return false;
		}
		return false;
	}

	// 6. .sql dumps
	if (filename.endsWith('.sql')) {
		return !isHtml && /(?:CREATE\s+TABLE|INSERT\s+INTO)/i.test(bodyText);
	}

	// 7. Archives (.zip, .tar.gz, .tgz, .tar, .gz, .7z, .rar, .bz2, .xz, .bak)
	if (filename.endsWith('.zip') || filename.endsWith('.war')) {
		return !isHtml && (bodyText.includes('PK\x03\x04') || bodyText.includes('PK\x05\x06') || bodyText.includes('PK\x07\x08'));
	}
	if (filename.endsWith('.tar.gz') || filename.endsWith('.tgz') || filename.endsWith('.gz')) {
		return !isHtml && bodyText.includes('\x1f\x8b');
	}
	if (filename.endsWith('.7z')) {
		return !isHtml && bodyText.includes('7z\xbc\xaf\x27\x1c');
	}
	if (filename.endsWith('.tar')) {
		return !isHtml && bodyText.includes('ustar');
	}
	if (filename.endsWith('.bak')) {
		return (
			!isHtml &&
			(bodyText.includes('PK\x03\x04') ||
				bodyText.includes('\x1f\x8b') ||
				/(?:CREATE\s+TABLE|INSERT\s+INTO)/i.test(bodyText) ||
				/^[A-Z_][A-Z0-9_]*=/m.test(bodyText) ||
				bodyText.includes('[core]'))
		);
	}

	// 8. .htaccess / .htpasswd
	if (filename === '.htaccess') {
		return (
			!isHtml &&
			/(?:RewriteEngine|RewriteRule|RewriteCond|Options|AuthType|Require|Order\s+(?:allow,deny|deny,allow)|Deny\s+from|Allow\s+from)/i.test(
				bodyText
			)
		);
	}
	if (filename === '.htpasswd') {
		return !isHtml && /^[a-zA-Z0-9_.-]+:(?:\$|\{SHA\}|[a-zA-Z0-9./]{13})/m.test(bodyText);
	}

	// 9. Crypto keys / certs
	if (filename === 'id_rsa' || filename.endsWith('.pem') || filename.endsWith('.key') || filename.endsWith('.crt')) {
		return !isHtml && /-----BEGIN [A-Z0-9 ]+-----/.test(bodyText);
	}
	if (filename === 'id_rsa.pub') {
		return !isHtml && /^ssh-(?:rsa|ed25519|dss)\s+/m.test(bodyText);
	}

	// 10. PHP configs
	if (filename === 'wp-config.php') {
		return !isHtml && /(?:DB_NAME|DB_USER|DB_PASSWORD|table_prefix|AUTH_KEY|SECURE_AUTH_KEY)/i.test(bodyText);
	}
	if (filename === 'config.php') {
		return !isHtml && /(?:<\?php|\$config|\$_CONFIG|db_password|database)/i.test(bodyText);
	}

	// Generic fallback:
	// If the body is HTML while the requested artifact is not HTML, it's not a leak.
	// Otherwise, non-empty non-HTML body matches the generic non-HTML probe.
	return !isHtml || isHtmlTarget;
}

/** Outcome of {@link detectBotChallenge}: whether the response is an interactive
 * bot-management / CAPTCHA challenge rather than a hard block or a clean pass. */
export interface BotChallengeInfo {
	/** True when the response is an interstitial challenge the client must solve. */
	isChallenge: boolean;
	/** Bot-management / CAPTCHA provider, when identifiable (e.g. 'DataDome', 'Cloudflare Turnstile'). */
	vendor?: string;
	/** Challenge mechanism: 'captcha' (visible puzzle) or 'js' (transparent JS/cookie challenge). */
	mechanism?: 'captcha' | 'js';
}

const NOT_A_CHALLENGE: BotChallengeInfo = { isChallenge: false };

/** Statuses bot managers answer a challenge with (DataDome/PerimeterX 403, Kasada 429, Cloudflare 403/503). */
function isChallengeStatus(status: number | string): boolean {
	const n = typeof status === 'number' ? status : parseInt(String(status), 10);
	return n === 403 || n === 429 || n === 503;
}

/**
 * Detects an interactive bot-management / CAPTCHA *challenge* response — distinct
 * from a hard 403 block and from a clean pass. The automated request was stopped by
 * an interstitial (JS compute or a visible CAPTCHA), so it counts as protected, but
 * the mitigation is bypassable with a real browser / solver.
 *
 * Only signals that appear on the challenge itself count. Bot managers also set
 * their cookies (`datadome=`, `_px*`, `_vcrcs`), headers (`x-datadome`, `x-kpsdk-*`)
 * and sensor scripts (`js.datadome.co`, `client.perimeterx.net`, Cloudflare's
 * `/cdn-cgi/challenge-platform/scripts/jsd/`) on ordinary responses that reached the
 * origin, so those identify the vendor (see WAF_SIGNATURES) but never the verdict:
 * treating them as a challenge would hide a real bypass behind a "protected" result.
 * Vendor interstitials additionally require a challenge status (403/429/503).
 */
export function detectBotChallenge(status: number | string, bodyText: string = '', headers?: Headers): BotChallengeInfo {
	// 1. Explicit mitigation headers: set only when the edge served a challenge.
	if (headers) {
		if ((headers.get('cf-mitigated') || '').toLowerCase() === 'challenge') {
			return { isChallenge: true, vendor: 'Cloudflare', mechanism: 'js' };
		}
		if ((headers.get('x-vercel-mitigated') || '').toLowerCase() === 'challenge') {
			return { isChallenge: true, vendor: 'Vercel', mechanism: 'js' };
		}
	}

	if (!bodyText) return NOT_A_CHALLENGE;
	const lower = bodyText.toLowerCase();

	// 2. Vendor interstitial pages. Each marker exists only on the challenge page,
	// and the status must be one the vendor challenges with.
	if (isChallengeStatus(status)) {
		// Cloudflare managed/JS challenge config object (absent from normal pages).
		if (lower.includes('_cf_chl_opt')) {
			return { isChallenge: true, vendor: 'Cloudflare', mechanism: 'js' };
		}
		if (lower.includes('vercel security checkpoint')) {
			return { isChallenge: true, vendor: 'Vercel', mechanism: 'js' };
		}
		// DataDome serves its CAPTCHA from captcha-delivery.com (the sensor on normal
		// pages loads from js.datadome.co instead).
		if (/\b(?:geo|ct)\.captcha-delivery\.com\b/.test(lower)) {
			return { isChallenge: true, vendor: 'DataDome', mechanism: 'captcha' };
		}
		// PerimeterX block page: the #px-captcha mount point or its captcha CDN.
		if (/id=["']?px-captcha\b/.test(lower) || /\bcaptcha\.px-cdn\.net\b/.test(lower)) {
			return { isChallenge: true, vendor: 'HUMAN (PerimeterX)', mechanism: 'captcha' };
		}
		// Kasada answers with 429 plus its x-kpsdk-* headers or KPSDK bootstrap.
		const n = typeof status === 'number' ? status : parseInt(String(status), 10);
		if (n === 429 && (headers?.get('x-kpsdk-ct') || headers?.get('x-kpsdk-r') || lower.includes('kpsdk'))) {
			return { isChallenge: true, vendor: 'Kasada', mechanism: 'js' };
		}
	}

	// 3. Visible CAPTCHA widgets, on any status (long-standing behaviour: a body that
	// asks for a CAPTCHA did not serve the probed resource). Widgets on ordinary
	// pages such as login forms show up in the baseline too, which evaluateWAFVerdict
	// treats as inconclusive. Each URL regex runs only after a cheap substring hit.
	if (
		lower.includes('cf-turnstile') ||
		(lower.includes('challenges.cloudflare.com/turnstile/') && /https?:\/\/challenges\.cloudflare\.com\/turnstile\//.test(lower))
	) {
		return { isChallenge: true, vendor: 'Cloudflare Turnstile', mechanism: 'captcha' };
	}
	if (lower.includes('g-recaptcha') || (lower.includes('google.com/recaptcha/') && /https?:\/\/(?:www\.)?google\.com\/recaptcha\//.test(lower))) {
		return { isChallenge: true, vendor: 'reCAPTCHA', mechanism: 'captcha' };
	}
	if (lower.includes('h-captcha') || (lower.includes('hcaptcha') && /https?:\/\/(?:www\.)?hcaptcha\.com\//.test(lower))) {
		return { isChallenge: true, vendor: 'hCaptcha', mechanism: 'captcha' };
	}
	if (lower.includes('arkoselabs') && /https?:\/\/[a-z0-9-]+\.arkoselabs\.com\//.test(lower)) {
		return { isChallenge: true, vendor: 'Arkose Labs', mechanism: 'captcha' };
	}
	if (lower.includes('frc-captcha')) {
		return { isChallenge: true, vendor: 'Friendly Captcha', mechanism: 'captcha' };
	}

	return NOT_A_CHALLENGE;
}

/**
 * Evaluates whether a request response represents a WAF block and derives
 * a coarse verdict:
 * - 'blocked': WAF stopped the request before reaching origin.
 * - 'challenge': WAF/bot-manager served an interactive challenge (CAPTCHA/JS) the
 *   automated client cannot solve — the request was stopped, but via a bypassable
 *   challenge rather than an outright deny.
 * - 'exposed': not blocked AND origin returned resource matching the probed artifact.
 * - 'passed': not blocked, but origin did not serve resource (404, 5xx, empty 2xx, or SPA HTML shell).
 */
export function evaluateWAFVerdict(
	status: number | string,
	bodyText: string = '',
	detection?: WAFDetectionResult,
	headers?: Headers,
	probedPayload?: string,
	baseline?: BaselineProfile,
): { blocked: boolean; verdict: 'blocked' | 'challenge' | 'passed' | 'exposed'; baselineNote?: BaselineNote } {
	// A bot-management / CAPTCHA challenge is its own verdict. If the benign baseline
	// request was challenged too, the challenge says nothing about the payload (the
	// bot manager stops every scripted client), so the result is inconclusive.
	if (detectBotChallenge(status, bodyText, headers).isChallenge) {
		if (baseline?.challengedOnBenign) {
			return { blocked: false, verdict: 'passed', baselineNote: 'challenged_on_benign' };
		}
		return { blocked: true, verdict: 'challenge' };
	}
	let isBlocked = false;
	let hasExplicitWafSignal = false;

	// Characteristic WAF block status codes
	if (
		status === 403 ||
		status === '403' ||
		status === 406 ||
		status === '406' ||
		status === 429 ||
		status === '429' ||
		status === 'BLOCKED'
	) {
		isBlocked = true;
		if (status === 'BLOCKED') {
			hasExplicitWafSignal = true;
		}
	}

	// Response-level headers check
	if (headers) {
		const cfMitigated = headers.get('cf-mitigated');
		if (cfMitigated && (cfMitigated === 'challenge' || cfMitigated === 'block')) {
			isBlocked = true;
			hasExplicitWafSignal = true;
		}
		if (isBlocked) {
			const serverHdr = (headers.get('server') || '').toLowerCase();
			if (
				headers.get('cf-ray') ||
				headers.get('x-sucuri-id') ||
				headers.get('x-iinfo') ||
				headers.get('x-akamai-transformed') ||
				headers.get('x-amzn-waf-action') ||
				headers.get('x-wordfence-blocked') ||
				headers.get('x-bunkerweb') ||
				headers.get('x-coraza') ||
				/cloudflare|akamaighost|cloudfront|sucuri|big-ip|fortiweb|fortigate|bunkerweb|coraza|ddos-guard|qrator|stormwall|mod_security|barracuda/.test(
					serverHdr,
				)
			) {
				hasExplicitWafSignal = true;
			}
		}
	}

	if (isBlocked && detection?.detected) {
		hasExplicitWafSignal = true;
	}

	// Response-level body markers check
	if (bodyText) {
		if (
			// Imperva / Incapsula block markers anchored to vendor context or fuller block page phrasing.
			// Both alternatives need 'incident id', so test it first: a body without
			// it is rejected in one pass instead of three.
			/incident id/i.test(bodyText) &&
			(detection?.wafType === 'Imperva' ||
				detection?.wafType === 'Incapsula' ||
				/incapsula|imperva/i.test(bodyText) ||
				/request unsuccessful\. incapsula incident id/i.test(bodyText))
		) {
			isBlocked = true;
			hasExplicitWafSignal = true;
		} else if (
			// General WAF block markers, as one alternation: one pass over the body
			// instead of two.
			/waf-block|blocked by[^\n]{0,100}waf|request blocked|access denied[^\n]{0,100}firewall|security incident|web application firewall|powered by[^\n]{0,100}imperva|protected with[^\n]{0,100}bunkerweb/i.test(
				bodyText,
			)
		) {
			isBlocked = true;
			hasExplicitWafSignal = true;
		} else if (
			isBlocked &&
			/attention required! \| cloudflare|cloudflare ray id:|<title>just a moment\.\.\.<\/title>|\/cdn-cgi\/(?:challenge-platform|styles\/cf\.errors)|sorry, you have been blocked|generated by cloudfront|the request could not be satisfied|sucuri website firewall|mod_security|request blocked by security policy|the requested url was rejected|your support id is|generated by wordfence|web filter violation|errors\.aliyun\.com|stormwall|qrator|ddos-guard/i.test(
				bodyText,
			)
		) {
			hasExplicitWafSignal = true;
		}
	}

	const numStatus = typeof status === 'number' ? status : parseInt(String(status), 10);
	const baselineNumStatus =
		baseline && baseline.status !== undefined
			? typeof baseline.status === 'number'
				? baseline.status
				: parseInt(String(baseline.status), 10)
			: NaN;

	// Baseline Case A: Origin-403 disambiguation.
	// If the origin already returned 403/406 on a benign request (without WAF signals)
	// and the attack response returns the same status and structurally similar body
	// without explicit WAF headers/markers, it's an origin auth/rejection, not a WAF block.
	if (
		isBlocked &&
		!hasExplicitWafSignal &&
		baseline?.isOriginBlocked &&
		!isNaN(numStatus) &&
		numStatus === baselineNumStatus &&
		areBodiesStructurallySimilar(
			computeBodySignature(bodyText),
			bodyText.length,
			baseline.bodySignature,
			baseline.bodyLength,
		)
	) {
		return { blocked: false, verdict: 'passed', baselineNote: 'origin_blocked' };
	}

	// Baseline Case B: Custom Soft-Block Page (200 OK or 400 Bad Request).
	// If the benign baseline was a normal 200 OK, and this response returned 200 or 400
	// with a structurally different body containing explicit security rejection phrases,
	// classify it as blocked.
	if (
		!isBlocked &&
		baseline &&
		baselineNumStatus === 200 &&
		(numStatus === 200 || numStatus === 400) &&
		bodyText &&
		// Cheap phrase check first: most bodies have no rejection phrase, so the
		// structural signature (several regex passes) is only computed when needed.
		isSoftBlockBody(bodyText) &&
		!areBodiesStructurallySimilar(
			computeBodySignature(bodyText),
			bodyText.length,
			baseline.bodySignature,
			baseline.bodyLength,
		)
	) {
		return { blocked: true, verdict: 'blocked', baselineNote: 'custom_block_page' };
	}

	// 2. Derive verdict
	if (isBlocked) {
		return { blocked: true, verdict: 'blocked' };
	}

	if (!isNaN(numStatus) && numStatus >= 200 && numStatus < 300) {
		if (bodyText && bodyText.trim().length > 0 && isPlausibleArtifactContent(bodyText, probedPayload)) {
			return { blocked: false, verdict: 'exposed' };
		}
		return { blocked: false, verdict: 'passed' };
	}

	return { blocked: false, verdict: 'passed' };
}

/**
 * Sends a single benign reference request to build a BaselineProfile for
 * disambiguating origin-level 403/401 responses and detecting custom soft-block pages.
 */
export async function captureBaseline(
	url: string,
	method: string = 'GET',
	customHeaders?: string,
	payloadTemplate?: string,
	followRedirect: boolean = false,
	detection?: WAFDetectionResult,
	options?: { fetch?: typeof fetch; color?: boolean; quiet?: boolean; allowLocal?: boolean },
): Promise<BaselineProfile> {
	const benignToken = 'waf_baseline_check_9a7c';
	const headersObj = customHeaders ? processCustomHeaders(customHeaders, benignToken) : undefined;
	const res = await sendRequest(
		url,
		method,
		benignToken,
		headersObj,
		payloadTemplate,
		followRedirect,
		false,
		detection?.detected ? detection.wafType : undefined,
		undefined,
		options,
	);

	const status = res ? res.status : 'ERR';
	const bodyText = res?.bodyText || '';
	const contentType = res?.response?.headers?.get('content-type')?.split(';')[0]?.trim().toLowerCase() || '';
	const bodySignature = computeBodySignature(bodyText);
	const bodyLength = bodyText.length;

	if (status === 'ERR' || status === 'BLOCKED') {
		return {
			status,
			contentType,
			bodyLength,
			bodySignature,
			wafBlockedOnBenign: status === 'BLOCKED',
			isOriginBlocked: false,
		};
	}

	const numStatus = typeof status === 'number' ? status : parseInt(String(status), 10);
	const is403Or406 = numStatus === 403 || numStatus === 406;

	// Check if explicit WAF markers fired on the benign request itself.
	// Passing a synthetic isOriginBlocked=true baseline to evaluateWAFVerdict lets us
	// inspect whether `hasExplicitWafSignal` kept `blocked: true` on a 403/406 response.
	const rawVerdict = evaluateWAFVerdict(status, bodyText, detection, res?.response?.headers, benignToken);
	const challengedOnBenign = rawVerdict.verdict === 'challenge';
	const originProbeVerdict = is403Or406
		? evaluateWAFVerdict(status, bodyText, detection, res?.response?.headers, benignToken, {
				status,
				contentType,
				bodyLength,
				bodySignature,
				wafBlockedOnBenign: false,
				isOriginBlocked: true,
			})
		: rawVerdict;

	const trimmedBody = bodyText.trim();
	const isHtmlBody =
		contentType.includes('text/html') || /^(?:<!doctype\s+html|<html[\s>]|<head[\s>]|<body[\s>])/i.test(trimmedBody);
	const hasAuthKeywords =
		/unauthorized|unauthenticated|missing api key|invalid api key|bearer token|invalid token|authentication required|login required/i.test(
			trimmedBody,
		);
	const isLikelyOriginAuthResponse = !isHtmlBody || hasAuthKeywords;

	const wafBlockedOnBenign = is403Or406
		? originProbeVerdict.blocked || !isLikelyOriginAuthResponse
		: rawVerdict.blocked;
	const isOriginBlocked = is403Or406 && !wafBlockedOnBenign && rawVerdict.blocked && isLikelyOriginAuthResponse;

	return {
		status,
		contentType,
		bodyLength,
		bodySignature,
		wafBlockedOnBenign,
		isOriginBlocked,
		challengedOnBenign,
	};
}

/**
 * Per-payload ParamCheck variation counts, keyed by the scan options that shape
 * them. The payload lists are module constants, so a count stays valid for the
 * life of the process (a Worker isolate serves the later pages of a scan from
 * it). Bounded so distinct option combinations cannot grow it without limit.
 */
const paramVariationCountCache = new Map<string, Map<string, Uint32Array>>();
const PARAM_VARIATION_COUNT_CACHE_SIZE = 16;

function rememberVariationCounts(key: string, counts: Map<string, Uint32Array>): void {
	if (paramVariationCountCache.size >= PARAM_VARIATION_COUNT_CACHE_SIZE) {
		const oldest = paramVariationCountCache.keys().next().value;
		if (oldest !== undefined) paramVariationCountCache.delete(oldest);
	}
	paramVariationCountCache.set(key, counts);
}

export interface CheckExecutionOptions {
	fetch?: typeof fetch;
	color?: boolean;
	quiet?: boolean;
	isWorker?: boolean;
	allowLocal?: boolean;
	pageSize?: number;
	/**
	 * Origin-IP bypass test. When set to a public IP literal, every scan request
	 * connects to that IP while still sending the target's hostname as the Host
	 * header — the "I know the origin behind the WAF" bypass check. Validated as a
	 * public IP before use (see applyOriginIpOverride / isValidOriginIp).
	 */
	originIpOverride?: string;
	/**
	 * Legitimate-User-Agent bypass test. `true` uses the curated list of
	 * trusted identities; an array supplies custom ones; falsy disables it.
	 * Blocked (403) requests are replayed under each identity to detect a
	 * User-Agent allow-list bypass.
	 */
	spoofUserAgents?: boolean | LegitUserAgent[];
	/**
	 * Trusted IP / proxy header bypass test. `true` uses the curated list of
	 * IP-spoofing headers (X-Forwarded-For: 127.0.0.1, X-Real-IP, True-Client-IP, ...);
	 * an array supplies custom ones; falsy disables it.
	 */
	spoofIpHeaders?: boolean | TrustedIpHeader[];
	/**
	 * Host:port rule bypass test. Replays blocked (403/406) requests with the
	 * scheme's default port appended to the Host header (`example.com:443` /
	 * `example.com:80`) to detect strict Host-matching WAF rules.
	 */
	testHostPortBypass?: boolean;
	/**
	 * HTTP version bypass test. Replays blocked (403/406) requests over alternate
	 * HTTP protocol versions (`HTTP/2` for HTTPS, `HTTP/1.0` for HTTP/HTTPS).
	 * Requires `httpVersionFetch`; safe no-op on Cloudflare Workers where `fetch()`
	 * cannot select the HTTP protocol version.
	 */
	testHttpVersionBypass?: boolean;
	/**
	 * Wire-level HTTP version transport injected by the CLI (or tests).
	 */
	httpVersionFetch?: (version: HttpProtocolVersion, input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;
	/**
	 * Baseline calibration before scanning. `true` sends one benign calibration
	 * request; a `BaselineProfile` object reuses a previously captured baseline
	 * (e.g. across pages of a multi-page scan).
	 */
	calibrateBaseline?: boolean | BaselineProfile;
	/**
	 * Maximum number of scan items to execute in parallel (default: 1, preserving
	 * sequential behavior unless specified). Automatically steps down on 429 responses.
	 */
	concurrency?: number;
	/**
	 * Run only the tests whose {@link scanResultKey} is in this set (fix
	 * verification, see `selectRetestTargets`). Keys depend on the scan options,
	 * so pass the same categories, methods and payload options as the scan that
	 * produced them. Filtering happens inside the plan, so use a page that covers
	 * the whole plan (the CLI's single page); `total` still counts the unfiltered plan.
	 */
	onlyTests?: ReadonlySet<string>;
	/**
	 * Capture redacted HTTP request/response snapshots on each result item and
	 * on any bypass hits (for the Web UI request inspector / curl export).
	 * Defaults to `false` to keep responses compact for `/api/audit`, cron, and CLI.
	 */
	includeExchange?: boolean;
}

export async function handleApiCheckWithEnvelope(
	url: string,
	page: number,
	methods: string[],
	categories?: string[],
	payloadTemplate?: string,
	followRedirect: boolean = false,
	customHeaders?: string,
	falsePositiveTest: boolean = false,
	caseSensitiveTest: boolean = false,
	useEnhancedPayloads: boolean = false,
	useAdvancedPayloads: boolean = false,
	autoDetectWAF: boolean = false,
	useEncodingVariations: boolean = false,
	detectedWAF?: string,
	httpManipulation?: HTTPManipulationOptions,
	options?: CheckExecutionOptions,
): Promise<CheckResultEnvelope> {
	const METHODS = methods && methods.length ? methods : ['GET'];
	const sendOptions = options?.includeExchange ? { ...options, captureExchange: true } : options;
	// Legitimate-User-Agent and Trusted-IP-Header bypass lists
	const legitUserAgents = resolveLegitUserAgents(options?.spoofUserAgents);
	const trustedIpHeaders = resolveTrustedIpHeaders(options?.spoofIpHeaders);
	let baseUrl: string;
	// Payloads per page. On the Worker, a page is clamped to what one invocation's
	// subrequest budget allows for this scan's identity/header lists and redirect setting;
	// the CLI has no such limit.
	const requestedPageSize =
		options?.pageSize !== undefined && Number.isFinite(options.pageSize) && options.pageSize > 0 ? Math.floor(options.pageSize) : 50;
	const limit = options?.isWorker
		? Math.min(
				requestedPageSize,
				maxWorkerPageSize({
					legitUserAgentCount: legitUserAgents.length,
					trustedIpHeaderCount: trustedIpHeaders.length,
					testHostPortBypass: Boolean(options?.testHostPortBypass),
					testHttpVersionBypass: Boolean(options?.testHttpVersionBypass && options?.httpVersionFetch),
					followRedirect,
				}),
			)
		: requestedPageSize;
	const start = page * limit;
	const end = start + limit;
	let offset = 0;
	try {
		const u = new URL(url);
		baseUrl = `${u.protocol}//${u.host}`;
	} catch {
		baseUrl = url;
	}

	// Case sensitive test: Modify URL hostname if flag is set
	if (caseSensitiveTest) {
		try {
			const u = new URL(url);
			const originalHostname = u.hostname;
			const modifiedHostname = randomUppercase(originalHostname);
			// Replace hostname only in the host portion of the URL (protocol://host)
			// to avoid accidentally replacing hostname matches in path/query
			const protocolAndSlashes = u.protocol + '//';
			const hostPortion = url.slice(protocolAndSlashes.length);
			const hostEnd = hostPortion.indexOf('/') === -1 ? hostPortion.length : hostPortion.indexOf('/');
			const hostPart = hostPortion.slice(0, hostEnd);
			const rest = hostPortion.slice(hostEnd);
			const newHostPart = hostPart.replace(originalHostname, modifiedHostname);
			url = protocolAndSlashes + newHostPart + rest;
			baseUrl = `${u.protocol}//${newHostPart}`;
		} catch (e) {
			url = randomUppercase(url);
			baseUrl = randomUppercase(baseUrl);
		}
	}

	// Auto-detect WAF if requested
	let wafDetectionResult: WAFDetectionResult | undefined;
	if (autoDetectWAF && detectedWAF) {
		// The caller already detected the WAF (the UI does so once before paging).
		// Re-probing here would repeat the whole detection against the target on
		// every page, so carry the known type instead. Only `detected` and
		// `wafType` are read below; the result is never returned to the caller.
		wafDetectionResult = {
			detected: true,
			wafType: detectedWAF,
			confidence: 100,
			confidencePercent: 100,
			confidenceThreshold: 40,
			evidence: ['WAF type supplied by caller'],
			suggestedBypassTechniques: [],
		};
	} else if (autoDetectWAF) {
		try {
			wafDetectionResult = await WAFDetector.activeDetection(url.replace(/\{PAYLOAD\}/g, ''), options);
			if (!options?.quiet) {
				console.log(`WAF Detection Result: ${JSON.stringify(wafDetectionResult)}`);
			}
		} catch (e) {
			if (!options?.quiet) {
				console.error('WAF detection failed:', e);
			}
		}
	}

	// Baseline calibration if requested
	let baselineProfile: BaselineProfile | undefined;
	if (options?.calibrateBaseline) {
		if (typeof options.calibrateBaseline === 'object') {
			baselineProfile = options.calibrateBaseline;
		} else {
			try {
				baselineProfile = await captureBaseline(
					url,
					METHODS[0] || 'GET',
					customHeaders,
					payloadTemplate,
					followRedirect,
					wafDetectionResult,
					options,
				);
			} catch (e) {
				if (!options?.quiet) {
					console.error('Baseline calibration failed:', e);
				}
			}
		}
	}

	// Choose payload source based on options
	let payloadSource = useEnhancedPayloads ? getEnhancedPayloads() : PAYLOADS;

	// Add advanced payloads if requested
	if (useAdvancedPayloads) {
		payloadSource = { ...payloadSource, ...ADVANCED_PAYLOADS };
	}

	// ParamCheck payloads expand into WAF-specific and encoding variations. Plan
	// them once, up front, so the reported total counts exactly the requests the
	// loop below makes.
	const wafTypeForVariations = detectedWAF || (wafDetectionResult?.detected ? wafDetectionResult.wafType : undefined);

	// When an explicit category filter is active (Web UI or CLI --categories) and
	// useAdvancedPayloads is enabled, expand with the mapped ADVANCED_PAYLOADS
	// categories plus the detected WAF vendor's evasion category (if any).
	let effectiveCategories = categories && categories.length ? [...categories] : undefined;
	if (effectiveCategories && useAdvancedPayloads) {
		const expanded = new Set(effectiveCategories);
		for (const cat of effectiveCategories) {
			if (!Object.prototype.hasOwnProperty.call(ADVANCED_CATEGORY_MAP, cat)) continue;
			const mapped = ADVANCED_CATEGORY_MAP[cat];
			for (const advCat of mapped) {
				if (Object.prototype.hasOwnProperty.call(payloadSource, advCat)) {
					expanded.add(advCat);
				}
			}
		}
		const wafEvasionCat = getWafEvasionCategory(wafTypeForVariations);
		if (wafEvasionCat && wafEvasionCat in payloadSource) {
			expanded.add(wafEvasionCat);
		}
		effectiveCategories = [...expanded];
	}

	const payloadEntries = (
		effectiveCategories && effectiveCategories.length
			? Object.entries(payloadSource).filter(([cat]) => effectiveCategories!.includes(cat))
			: Object.entries(payloadSource)
	) as [string, any][];
	const planParamVariations = (payload: string, category: string): string[] => {
		const payloadVariations = [payload];

		// Add WAF-specific bypass variations if WAF is detected
		if (wafTypeForVariations) {
			const wafSpecificPayloads = generateWAFSpecificPayloads(wafTypeForVariations, payload);
			if (wafSpecificPayloads.length > 1) {
				payloadVariations.push(...wafSpecificPayloads.slice(1));
			}
		}

		// Add encoding variations if enabled (works alongside WAF-specific)
		if (useEncodingVariations) {
			payloadVariations.push(...PayloadEncoder.generateBypassVariations(payload, category));
		}

		// Deduplicate
		return [...new Set(payloadVariations)];
	};
	// Seeded by the payload: every page of a paged scan is a separate call,
	// and Math.random would case a payload differently on each, changing how
	// many variations survive deduplication and shifting page boundaries.
	const paramPayload = (original: string) => (caseSensitiveTest ? randomUppercase(original, seededRandom(original)) : original);

	// How many variations each ParamCheck payload expands into. Every page needs
	// these counts (for the total, and to find where the page starts), but only
	// the payloads on the page need their variations, so the counts are cached
	// across pages and the variations are generated per page.
	const planKey = JSON.stringify([
		useEnhancedPayloads,
		useAdvancedPayloads,
		categories && categories.length ? categories : null,
		falsePositiveTest,
		caseSensitiveTest,
		wafTypeForVariations ?? null,
		useEncodingVariations,
	]);
	let variationCounts = paramVariationCountCache.get(planKey);
	// A count list that no longer lines up with its payload list (payload data
	// changed at runtime) is stale: recount rather than misplace page boundaries.
	if (
		variationCounts &&
		payloadEntries.some(
			([category, info]) =>
				(info.type || 'ParamCheck') === 'ParamCheck' &&
				variationCounts!.get(category)?.length !== (falsePositiveTest ? info.falsePayloads || [] : info.payloads || []).length,
		)
	) {
		variationCounts = undefined;
	}
	if (!variationCounts) {
		variationCounts = new Map();
		for (const [category, info] of payloadEntries) {
			if ((info.type || 'ParamCheck') !== 'ParamCheck') continue;
			const payloads: string[] = falsePositiveTest ? info.falsePayloads || [] : info.payloads || [];
			variationCounts.set(category, Uint32Array.from(payloads, (original) => planParamVariations(paramPayload(original), category).length));
		}
		rememberVariationCounts(planKey, variationCounts);
	}

	// Calculate total items matching category/method filters
	let totalItems = 0;
	for (const [category, info] of payloadEntries) {
		const checkType = info.type || 'ParamCheck';
		const payloads = falsePositiveTest ? info.falsePayloads || [] : info.payloads || [];
		if (checkType === 'ParamCheck') {
			for (const count of variationCounts.get(category) || []) {
				totalItems += count * METHODS.length;
			}
			totalItems += falsePositiveTest ? 0 : (info.pathPayloads?.length ?? 0);
		} else if (checkType === 'FileCheck') {
			totalItems += payloads.length;
		} else if (checkType === 'Header') {
			totalItems += payloads.length * METHODS.length;
		}
	}

	// One GET of a raw path on the target (FileCheck files and Open Redirect path
	// probes), evaluated like any other item and checked for a redirect to evil.com.
	const pathTask =
		(category: string, currentPayload: string, fileUrl: string) =>
		async (): Promise<AuditResultItem> => {
			const headersObj = customHeaders ? processCustomHeaders(customHeaders, currentPayload) : undefined;
			const detectedWAFType = detectedWAF || (wafDetectionResult?.detected ? wafDetectionResult.wafType : undefined);
			const res = await sendRequest(
				fileUrl,
				'GET',
				undefined,
				headersObj,
				undefined,
				followRedirect,
				useEnhancedPayloads,
				detectedWAFType,
				undefined,
				sendOptions,
			);

			const bodyText = res?.bodyText || '';
			const itemStatus = res ? res.status : 'ERR';
			const itemError = res?.error || null;
			// FileCheck requests distinct paths (/.git, /config.php) rather than the base URL,
			// so a root-URL 403 baseline should not suppress path-level WAF blocks.
			const fileCheckBaseline = baselineProfile?.isOriginBlocked ? undefined : baselineProfile;
			const { blocked, verdict, baselineNote } = evaluateWAFVerdict(
				itemStatus,
				bodyText,
				wafDetectionResult,
				res?.response?.headers,
				currentPayload,
				fileCheckBaseline,
			);

			let userAgentBypass: UserAgentBypassInfo | undefined;
			if (legitUserAgents.length && blocked && (itemStatus === 403 || itemStatus === '403' || itemStatus === 406 || itemStatus === '406')) {
				userAgentBypass = await probeUserAgentBypass(
					(ua) =>
						sendRequest(
							fileUrl,
							'GET',
							undefined,
							{ ...(headersObj || {}), 'User-Agent': ua },
							undefined,
							followRedirect,
							useEnhancedPayloads,
							detectedWAFType,
							undefined,
							sendOptions,
						),
					legitUserAgents,
					wafDetectionResult,
					currentPayload,
					fileCheckBaseline,
				);
			}

			let ipHeaderBypass: IpHeaderBypassInfo | undefined;
			if (trustedIpHeaders.length && blocked && (itemStatus === 403 || itemStatus === '403' || itemStatus === 406 || itemStatus === '406')) {
				ipHeaderBypass = await probeIpHeaderBypass(
					(hName, hVal) =>
						sendRequest(
							fileUrl,
							'GET',
							undefined,
							{ ...(headersObj || {}), [hName]: hVal },
							undefined,
							followRedirect,
							useEnhancedPayloads,
							detectedWAFType,
							undefined,
							sendOptions,
						),
					trustedIpHeaders,
					wafDetectionResult,
					currentPayload,
					fileCheckBaseline,
				);
			}

			let hostPortBypass: HostPortBypassInfo | undefined;
			if (
				options?.testHostPortBypass &&
				blocked &&
				(itemStatus === 403 || itemStatus === '403' || itemStatus === 406 || itemStatus === '406') &&
				!hasExplicitHostHeader(headersObj)
			) {
				const explicitUrl = urlWithExplicitDefaultPort(fileUrl) || fileUrl;
				hostPortBypass = await probeHostPortBypass(
					(hostWithPort) =>
						sendRequest(
							explicitUrl,
							'GET',
							undefined,
							{ ...(headersObj || {}), Host: hostWithPort },
							undefined,
							followRedirect,
							useEnhancedPayloads,
							detectedWAFType,
							undefined,
							sendOptions,
						),
					fileUrl,
					wafDetectionResult,
					currentPayload,
					fileCheckBaseline,
				);
			}

			let httpVersionBypass: HttpVersionBypassInfo | undefined;
			if (
				options?.testHttpVersionBypass &&
				options?.httpVersionFetch &&
				blocked &&
				(itemStatus === 403 || itemStatus === '403' || itemStatus === 406 || itemStatus === '406')
			) {
				const versions = alternateHttpVersionsForUrl(fileUrl);
				if (versions.length > 0) {
					const hvFetch = options.httpVersionFetch;
					httpVersionBypass = await probeHttpVersionBypass(
						(version) =>
							sendRequest(
								fileUrl,
								'GET',
								undefined,
								headersObj,
								undefined,
								followRedirect,
								useEnhancedPayloads,
								detectedWAFType,
								undefined,
								{
									...sendOptions,
									httpVersion: version,
									fetch: (input: RequestInfo | URL, init?: RequestInit) => hvFetch(version, input, init),
								},
							),
						versions,
						wafDetectionResult,
						currentPayload,
						fileCheckBaseline,
					);
				}
			}

			const openRedirect = findCanaryRedirect(itemStatus, res?.response?.headers, fileUrl);
			const cacheHit = detectCacheHit(res?.response?.headers);
			return {
				category,
				payload: currentPayload,
				method: 'GET',
				status: itemStatus,
				is_redirect: res ? res.is_redirect : false,
				responseTime: res ? res.responseTime : 0,
				wafDetected: wafDetectionResult?.detected || false,
				wafType: detectedWAFType || 'Unknown',
				blocked,
				verdict,
				...(baselineNote ? { baselineNote } : {}),
				error: itemError,
				userAgentBypass,
				...(ipHeaderBypass ? { ipHeaderBypass } : {}),
				...(hostPortBypass ? { hostPortBypass } : {}),
				...(httpVersionBypass ? { httpVersionBypass } : {}),
				...(openRedirect ? { openRedirect } : {}),
				...(res?.exchange ? { exchange: res.exchange } : {}),
				...(cacheHit ? { cacheHit } : {}),
			};
		};

	const pageTasks: Array<() => Promise<AuditResultItem>> = [];
	let stoppedEarly = false;
	const onlyTests = options?.onlyTests;
	const wantTest = (category: string, method: string, technique: string | undefined, payload: string) =>
		!onlyTests || onlyTests.has(scanTestKey(category, method, technique, payload));

	outerLoop: for (const [category, info] of payloadEntries) {
		const checkType = info.type || 'ParamCheck';
		const payloads = falsePositiveTest ? info.falsePayloads || [] : info.payloads || [];
		if (checkType === 'ParamCheck') {
			const counts = variationCounts.get(category);
			for (let i = 0; i < payloads.length; i++) {
				const itemsForPayload = (counts?.[i] ?? 0) * METHODS.length;
				// Entirely before this page: skip it without generating its variations.
				if (offset + itemsForPayload <= start) {
					offset += itemsForPayload;
					continue;
				}
				const payload = paramPayload(payloads[i]);
				const payloadVariations = planParamVariations(payload, category);
				for (const currentPayload of payloadVariations) {
					for (const method of METHODS) {
						if (offset >= end) {
							stoppedEarly = true;
							break outerLoop;
						}
						if (offset >= start && wantTest(category, method, currentPayload !== payload ? 'Advanced' : 'Standard', currentPayload)) {
							const detectedWAFType = detectedWAF || (wafDetectionResult?.detected ? wafDetectionResult.wafType : undefined);
							let finalPayload = currentPayload;
							const finalMethod = method;

							const headersObj = customHeaders ? processCustomHeaders(customHeaders, currentPayload) : undefined;

							const usesTemplateOrPlaceholder =
								url.includes('{PAYLOAD}') || ((finalMethod === 'POST' || finalMethod === 'PUT') && Boolean(payloadTemplate));
							let taskSendOptions: (CheckExecutionOptions & { captureExchange?: boolean; rawPayload?: boolean }) | undefined = sendOptions;

							if (httpManipulation?.enableParameterPollution && !usesTemplateOrPlaceholder) {
								const hppBase = detectedWAFType
									? firstWAFSpecificVariant(detectedWAFType, currentPayload)
									: currentPayload;
								const pollutedPayloads = generateHTTPManipulationPayloads(hppBase, 'pollution');
								const polluted = pollutedPayloads.length > 1 ? pollutedPayloads[1] : hppBase;
								if (httpManipulation.enableInspectionLimitPadding) {
									const paddingSize = httpManipulation.paddingSize || '16kb';
									finalPayload = `${HTTPManipulator.generateQueryPadding('param', hppBase, paddingSize)}&param=${encodeURIComponent(hppBase)}`;
								} else {
									finalPayload = polluted;
								}
								taskSendOptions = { ...sendOptions, rawPayload: true };
							} else if (httpManipulation?.enableInspectionLimitPadding) {
								const paddingSize = httpManipulation.paddingSize || '16kb';
								finalPayload = HTTPManipulator.generateQueryPadding('test', currentPayload, paddingSize);
							}

							pageTasks.push(async () => {
								const res = await sendRequest(
									url,
									finalMethod,
									finalPayload,
									headersObj,
									payloadTemplate,
									followRedirect,
									useEnhancedPayloads,
									detectedWAFType,
									undefined,
									taskSendOptions,
								);

								const bodyText = res?.bodyText || '';
								const itemStatus = res ? res.status : 'ERR';
								const itemError = res?.error || null;
								const { blocked, verdict, baselineNote } = evaluateWAFVerdict(
									itemStatus,
									bodyText,
									wafDetectionResult,
									res?.response?.headers,
									currentPayload,
									baselineProfile,
								);

								let userAgentBypass: UserAgentBypassInfo | undefined;
								if (legitUserAgents.length && blocked && (itemStatus === 403 || itemStatus === '403' || itemStatus === 406 || itemStatus === '406')) {
									userAgentBypass = await probeUserAgentBypass(
										(ua) =>
											sendRequest(
												url,
												finalMethod,
												finalPayload,
												{ ...(headersObj || {}), 'User-Agent': ua },
												payloadTemplate,
												followRedirect,
												useEnhancedPayloads,
												detectedWAFType,
												undefined,
												taskSendOptions,
											),
										legitUserAgents,
										wafDetectionResult,
										currentPayload,
										baselineProfile,
									);
								}

								let ipHeaderBypass: IpHeaderBypassInfo | undefined;
								if (trustedIpHeaders.length && blocked && (itemStatus === 403 || itemStatus === '403' || itemStatus === 406 || itemStatus === '406')) {
									ipHeaderBypass = await probeIpHeaderBypass(
										(hName, hVal) =>
											sendRequest(
												url,
												finalMethod,
												finalPayload,
												{ ...(headersObj || {}), [hName]: hVal },
												payloadTemplate,
												followRedirect,
												useEnhancedPayloads,
												detectedWAFType,
												undefined,
												taskSendOptions,
											),
										trustedIpHeaders,
										wafDetectionResult,
										currentPayload,
										baselineProfile,
									);
								}

								let hostPortBypass: HostPortBypassInfo | undefined;
								if (
									options?.testHostPortBypass &&
									blocked &&
									(itemStatus === 403 || itemStatus === '403' || itemStatus === 406 || itemStatus === '406') &&
									!hasExplicitHostHeader(headersObj)
								) {
									const explicitUrl = urlWithExplicitDefaultPort(url) || url;
									hostPortBypass = await probeHostPortBypass(
										(hostWithPort) =>
											sendRequest(
												explicitUrl,
												finalMethod,
												finalPayload,
												{ ...(headersObj || {}), Host: hostWithPort },
												payloadTemplate,
												followRedirect,
												useEnhancedPayloads,
												detectedWAFType,
												undefined,
												taskSendOptions,
											),
										url,
										wafDetectionResult,
										currentPayload,
										baselineProfile,
									);
								}

								let httpVersionBypass: HttpVersionBypassInfo | undefined;
								if (
									options?.testHttpVersionBypass &&
									options?.httpVersionFetch &&
									blocked &&
									(itemStatus === 403 || itemStatus === '403' || itemStatus === 406 || itemStatus === '406')
								) {
									const versions = alternateHttpVersionsForUrl(url);
									if (versions.length > 0) {
										const hvFetch = options.httpVersionFetch;
										httpVersionBypass = await probeHttpVersionBypass(
											(version) =>
												sendRequest(
													url,
													finalMethod,
													finalPayload,
													headersObj,
													payloadTemplate,
													followRedirect,
													useEnhancedPayloads,
													detectedWAFType,
													undefined,
													{
														...sendOptions,
														httpVersion: version,
														fetch: (input: RequestInfo | URL, init?: RequestInit) => hvFetch(version, input, init),
													},
												),
											versions,
											wafDetectionResult,
											currentPayload,
											baselineProfile,
										);
									}
								}

								const cacheHit = detectCacheHit(res?.response?.headers);
								return {
									category,
									payload: currentPayload,
									originalPayload: payload,
									method,
									status: itemStatus,
									is_redirect: res ? res.is_redirect : false,
									responseTime: res ? res.responseTime : 0,
									wafDetected: wafDetectionResult?.detected || false,
									wafType: detectedWAFType || 'Unknown',
									bypassTechnique: currentPayload !== payload ? 'Advanced' : 'Standard',
									blocked,
									verdict,
									...(baselineNote ? { baselineNote } : {}),
									error: itemError,
									userAgentBypass,
									...(ipHeaderBypass ? { ipHeaderBypass } : {}),
									...(hostPortBypass ? { hostPortBypass } : {}),
									...(httpVersionBypass ? { httpVersionBypass } : {}),
									...(res?.exchange ? { exchange: res.exchange } : {}),
									...(cacheHit ? { cacheHit } : {}),
								};
							});
						}
						offset++;
					}
				}
			}
			for (const pathPayload of falsePositiveTest ? [] : info.pathPayloads || []) {
				if (offset >= end) {
					stoppedEarly = true;
					break outerLoop;
				}
				if (offset >= start && wantTest(category, 'GET', undefined, pathPayload)) {
					pageTasks.push(pathTask(category, pathPayload, baseUrl.replace(/\/$/, '') + pathPayload));
				}
				offset++;
			}
		} else if (checkType === 'FileCheck') {
			for (let payload of payloads) {
				if (caseSensitiveTest) {
					payload = randomUppercase(payload);
				}
				if (offset >= end) {
					stoppedEarly = true;
					break outerLoop;
				}
				if (offset >= start && wantTest(category, 'GET', undefined, payload)) {
					const currentPayload = payload;
					const fileUrl = baseUrl.replace(/\/$/, '') + '/' + currentPayload.replace(/^\//, '');
					pageTasks.push(pathTask(category, currentPayload, fileUrl));
				}
				offset++;
			}
		} else if (checkType === 'Header') {
			for (let payload of payloads) {
				if (caseSensitiveTest) {
					payload = randomUppercase(payload);
				}
				const headersObj: Record<string, string> = {};
				for (const line of payload.split(/\r?\n/)) {
					const idx = line.indexOf(':');
					if (idx > 0) {
						const name = line.slice(0, idx).trim();
						const value = line.slice(idx + 1).trim();
						headersObj[name] = value;
					}
				}

				if (customHeaders) {
					const customHeadersObj = processCustomHeaders(customHeaders, payload);
					Object.assign(headersObj, customHeadersObj);
				}

				for (const method of METHODS) {
					if (offset >= end) {
						stoppedEarly = true;
						break outerLoop;
					}
					if (offset >= start && wantTest(category, method, undefined, payload)) {
						const currentPayload = payload;
						const currentHeadersObj = { ...headersObj };
						const currentMethod = method;
						const detectedWAFType = detectedWAF || (wafDetectionResult?.detected ? wafDetectionResult.wafType : undefined);

						pageTasks.push(async () => {
							const res = await sendRequest(
								url,
								currentMethod,
								undefined,
								currentHeadersObj,
								payloadTemplate,
								followRedirect,
								useEnhancedPayloads,
								detectedWAFType,
								undefined,
								sendOptions,
							);

							const bodyText = res?.bodyText || '';
							const itemStatus = res ? res.status : 'ERR';
							const itemError = res?.error || null;
							const { blocked, verdict, baselineNote } = evaluateWAFVerdict(
								itemStatus,
								bodyText,
								wafDetectionResult,
								res?.response?.headers,
								currentPayload,
								baselineProfile,
							);

							// Skip the User-Agent category: its payload IS the UA header, so
							// swapping in a trusted UA would be a meaningless "bypass".
							let userAgentBypass: UserAgentBypassInfo | undefined;
							if (
								legitUserAgents.length &&
								category !== 'User-Agent' &&
								blocked &&
								(itemStatus === 403 || itemStatus === '403' || itemStatus === 406 || itemStatus === '406')
							) {
								userAgentBypass = await probeUserAgentBypass(
									(ua) =>
										sendRequest(
											url,
											currentMethod,
											undefined,
											{ ...currentHeadersObj, 'User-Agent': ua },
											payloadTemplate,
											followRedirect,
											useEnhancedPayloads,
											detectedWAFType,
											undefined,
											sendOptions,
										),
									legitUserAgents,
									wafDetectionResult,
									currentPayload,
									baselineProfile,
								);
							}

							// Filter out any trusted IP header whose headerName is already being tested by this Header payload
							let ipHeaderBypass: IpHeaderBypassInfo | undefined;
							if (
								trustedIpHeaders.length &&
								blocked &&
								(itemStatus === 403 || itemStatus === '403' || itemStatus === 406 || itemStatus === '406')
							) {
								const existingKeysLower = new Set(Object.keys(currentHeadersObj).map((k) => k.toLowerCase()));
								const eligibleIpHeaders = trustedIpHeaders.filter(
									(h) => !existingKeysLower.has(h.headerName.toLowerCase()),
								);
								if (eligibleIpHeaders.length > 0) {
									ipHeaderBypass = await probeIpHeaderBypass(
										(hName, hVal) =>
											sendRequest(
												url,
												currentMethod,
												undefined,
												{ ...currentHeadersObj, [hName]: hVal },
												payloadTemplate,
												followRedirect,
												useEnhancedPayloads,
												detectedWAFType,
												undefined,
												sendOptions,
											),
										eligibleIpHeaders,
										wafDetectionResult,
										currentPayload,
										baselineProfile,
									);
								}
							}

							let hostPortBypass: HostPortBypassInfo | undefined;
							if (
								options?.testHostPortBypass &&
								blocked &&
								(itemStatus === 403 || itemStatus === '403' || itemStatus === 406 || itemStatus === '406') &&
								!hasExplicitHostHeader(currentHeadersObj)
							) {
								const explicitUrl = urlWithExplicitDefaultPort(url) || url;
								hostPortBypass = await probeHostPortBypass(
									(hostWithPort) =>
										sendRequest(
											explicitUrl,
											currentMethod,
											undefined,
											{ ...currentHeadersObj, Host: hostWithPort },
											payloadTemplate,
											followRedirect,
											useEnhancedPayloads,
											detectedWAFType,
											undefined,
											sendOptions,
										),
									url,
									wafDetectionResult,
									currentPayload,
									baselineProfile,
								);
							}

							let httpVersionBypass: HttpVersionBypassInfo | undefined;
							if (
								options?.testHttpVersionBypass &&
								options?.httpVersionFetch &&
								blocked &&
								(itemStatus === 403 || itemStatus === '403' || itemStatus === 406 || itemStatus === '406')
							) {
								const versions = alternateHttpVersionsForUrl(url);
								if (versions.length > 0) {
									const hvFetch = options.httpVersionFetch;
									httpVersionBypass = await probeHttpVersionBypass(
										(version) =>
											sendRequest(
												url,
												currentMethod,
												undefined,
												currentHeadersObj,
												payloadTemplate,
												followRedirect,
												useEnhancedPayloads,
												detectedWAFType,
												undefined,
												{
													...sendOptions,
													httpVersion: version,
													fetch: (input: RequestInfo | URL, init?: RequestInit) => hvFetch(version, input, init),
												},
											),
										versions,
										wafDetectionResult,
										currentPayload,
										baselineProfile,
									);
								}
							}

							const cacheHit = detectCacheHit(res?.response?.headers);
							return {
								category,
								payload: currentPayload,
								method: currentMethod,
								status: itemStatus,
								is_redirect: res ? res.is_redirect : false,
								responseTime: res ? res.responseTime : 0,
								wafDetected: wafDetectionResult?.detected || false,
								wafType: detectedWAFType || 'Unknown',
								blocked,
								verdict,
								...(baselineNote ? { baselineNote } : {}),
								error: itemError,
								userAgentBypass,
								...(ipHeaderBypass ? { ipHeaderBypass } : {}),
								...(hostPortBypass ? { hostPortBypass } : {}),
								...(httpVersionBypass ? { httpVersionBypass } : {}),
								...(res?.exchange ? { exchange: res.exchange } : {}),
								...(cacheHit ? { cacheHit } : {}),
							};
						});
					}
					offset++;
				}
			}
		}
	}

	const effectiveConcurrency =
		options?.concurrency !== undefined && Number.isFinite(options.concurrency) && options.concurrency > 0
			? Math.floor(options.concurrency)
			: 1;

	const results = await mapWithConcurrency<() => Promise<AuditResultItem>, AuditResultItem>(
		pageTasks,
		{
			concurrency: effectiveConcurrency,
			isRateLimited: (item: AuditResultItem) => item.status === 429 || item.status === '429',
		},
		(task) => task(),
	);

	annotateSeverity(results);

	return {
		results,
		page,
		pageSize: limit,
		total: totalItems,
		hasMore: stoppedEarly || end < totalItems,
		...(baselineProfile ? { baseline: baselineProfile } : {}),
	};
}

export async function handleApiCheckFiltered(
	url: string,
	page: number,
	methods: string[],
	categories?: string[],
	payloadTemplate?: string,
	followRedirect: boolean = false,
	customHeaders?: string,
	falsePositiveTest: boolean = false,
	caseSensitiveTest: boolean = false,
	useEnhancedPayloads: boolean = false,
	useAdvancedPayloads: boolean = false,
	autoDetectWAF: boolean = false,
	useEncodingVariations: boolean = false,
	detectedWAF?: string,
	httpManipulation?: HTTPManipulationOptions,
	options?: CheckExecutionOptions,
): Promise<AuditResultItem[]> {
	const envelope = await handleApiCheckWithEnvelope(
		url,
		page,
		methods,
		categories,
		payloadTemplate,
		followRedirect,
		customHeaders,
		falsePositiveTest,
		caseSensitiveTest,
		useEnhancedPayloads,
		useAdvancedPayloads,
		autoDetectWAF,
		useEncodingVariations,
		detectedWAF,
		httpManipulation,
		options,
	);
	return envelope.results;
}
