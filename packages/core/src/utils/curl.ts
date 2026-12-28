import type { AuditResultItem, CacheHitInfo, HttpExchangeSnapshot, HttpProtocolVersion, HttpRequestSnapshot, HttpResponseSnapshot } from '../reports/types';
import {
	redactHeaders,
	redactUrl,
	redactJsonBody,
	redactFormBody,
	extractSecretValues,
	scrubSecretValues,
} from './payload-utils';
import { detectCacheHit } from './cache';

export interface NormalizedBypassHit {
	kind: 'ua' | 'ip' | 'host-port' | 'http-version';
	label: string;
	status: number | string;
	verdict?: string;
	headerName: string;
	headerValue: string;
	httpVersion?: HttpProtocolVersion;
	exchange?: HttpExchangeSnapshot;
	cacheHit?: CacheHitInfo;
	raw: any;
}

export interface EffectiveDisplayStatus {
	status: number | string;
	isRedirect: boolean;
	bypassed: boolean;
	baselineStatus: number | string;
	primaryHit: NormalizedBypassHit | null;
	cacheHit?: CacheHitInfo;
}

export interface InspectorRowMeta {
	status: string;
	isUaBypass: boolean;
	isIpBypass: boolean;
	isHostPortBypass: boolean;
	isHttpVersionBypass?: boolean;
}

export interface InspectorFilterState {
	checkedStatuses: Iterable<string>;
	hasBypassFilterUI: boolean;
	uaFilterOn: boolean;
	ipFilterOn: boolean;
	hostPortFilterOn: boolean;
	httpVersionFilterOn?: boolean;
}

export interface InspectorVariant {
	id: string;
	label: string;
	isBypass: boolean;
	status: number | string;
	verdict?: string;
	exchange: { request: HttpRequestSnapshot; response: HttpResponseSnapshot | null };
	captured: boolean;
	cacheHit?: CacheHitInfo;
}

/**
 * Returns true when the scanned target was detected as Cloudflare via `wafType`.
 * Does not inspect `cf-ray` or `server: cloudflare` headers because Cloudflare
 * Workers' `fetch()` injects those headers on responses from non-Cloudflare origins.
 */
export function isCloudflareTarget(
	item?: AuditResultItem | null,
	_variant?: InspectorVariant | { exchange?: { response?: HttpResponseSnapshot | null } } | null,
): boolean {
	return String(item?.wafType || '').toLowerCase().includes('cloudflare');
}

/**
 * Safely quotes a string for POSIX shells (bash/zsh/sh).
 * Plain strings without ASCII control characters use single quotes.
 * Strings containing any control character ([\x00-\x1f\x7f]) use ANSI-C
 * $'...' quoting so raw CR/LF/NUL bytes can never appear in a curl command.
 */
export function shellQuote(value: string): string {
	const str = String(value ?? '');
	if (/[\x00-\x1f\x7f]/.test(str)) {
		let out = "$'";
		for (let i = 0; i < str.length; i++) {
			const ch = str[i];
			const code = str.charCodeAt(i);
			if (ch === '\\') out += '\\\\';
			else if (ch === "'") out += '\\x27';
			else if (ch === '\r') out += '\\r';
			else if (ch === '\n') out += '\\n';
			else if (ch === '\t') out += '\\t';
			else if (code < 0x20 || code === 0x7f) out += '\\x' + code.toString(16).padStart(2, '0');
			else out += ch;
		}
		return out + "'";
	}
	return "'" + str.replace(/'/g, "'\\''") + "'";
}

function extractPathAndQuery(urlStr: string): string {
	const schemeEnd = urlStr.indexOf('://');
	if (schemeEnd <= 0 || !/^[a-z][a-z0-9+.-]*$/i.test(urlStr.slice(0, schemeEnd))) {
		return urlStr;
	}
	const afterScheme = schemeEnd + 3;
	let pathStart = urlStr.length;
	for (const sep of ['/', '?', '#']) {
		const idx = urlStr.indexOf(sep, afterScheme);
		if (idx !== -1 && idx < pathStart) pathStart = idx;
	}
	const rest = urlStr.slice(pathStart);
	const hashIdx = rest.indexOf('#');
	return hashIdx >= 0 ? rest.slice(0, hashIdx) : rest;
}

function needsPathAsIs(urlStr: string): boolean {
	const pathAndQuery = extractPathAndQuery(urlStr);
	const qIdx = pathAndQuery.indexOf('?');
	const pathPart = qIdx >= 0 ? pathAndQuery.slice(0, qIdx) : pathAndQuery;
	return /(?:\.\.|%2f|%5c|\\)/i.test(pathPart);
}

function stripDefaultPortFromUrl(urlStr: string): string {
	const lower = urlStr.toLowerCase();
	let schemeLen = 0;
	let defaultPort = '';
	if (lower.startsWith('https://')) {
		schemeLen = 8;
		defaultPort = '443';
	} else if (lower.startsWith('http://')) {
		schemeLen = 7;
		defaultPort = '80';
	} else {
		return urlStr;
	}
	let authEnd = urlStr.length;
	for (const sep of ['/', '?', '#']) {
		const idx = urlStr.indexOf(sep, schemeLen);
		if (idx !== -1 && idx < authEnd) authEnd = idx;
	}
	const scheme = urlStr.slice(0, schemeLen);
	const authority = urlStr.slice(schemeLen, authEnd);
	const rest = urlStr.slice(authEnd);
	const atIdx = authority.lastIndexOf('@');
	const userinfo = atIdx >= 0 ? authority.slice(0, atIdx + 1) : '';
	const hostPort = atIdx >= 0 ? authority.slice(atIdx + 1) : authority;
	const suffix = ':' + defaultPort;
	if (hostPort.endsWith(suffix)) {
		const hostOnly = hostPort.slice(0, -suffix.length);
		if (hostOnly && ((hostOnly.startsWith('[') && hostOnly.endsWith(']')) || !hostOnly.includes(':'))) {
			return scheme + userinfo + hostOnly + rest;
		}
	}
	return urlStr;
}

/**
 * Generates a copy-paste-safe curl command reproducing the captured HTTP request.
 */
export function buildCurlCommand(
	exchange: HttpExchangeSnapshot | { request: HttpRequestSnapshot },
	options?: { followRedirect?: boolean; forceHttp11?: boolean },
): string {
	const req = exchange.request;
	const method = String(req.method || 'GET').trim() || 'GET';
	const isHead = method === 'HEAD';
	const forceHttp11 = options?.forceHttp11 !== false;
	const httpVersionFlag =
		req.httpVersion === 'HTTP/2'
			? '--http2'
			: req.httpVersion === 'HTTP/1.0'
				? '--http1.0'
				: forceHttp11
					? '--http1.1'
					: null;
	const parts: string[] = httpVersionFlag
		? isHead
			? ['curl', httpVersionFlag, '-I', '-g']
			: ['curl', httpVersionFlag, '-i', '-g']
		: isHead
			? ['curl', '-I', '-g']
			: ['curl', '-i', '-g'];

	if (options?.followRedirect === true) {
		parts.push('-L');
	}

	const rawUrl = String(req.url ?? '');
	if (needsPathAsIs(rawUrl)) {
		parts.push('--path-as-is');
	}

	if (method !== 'GET' && !isHead) {
		if (/^[A-Za-z0-9_-]+$/.test(method)) {
			parts.push('-X', method);
		} else {
			parts.push('-X', shellQuote(method));
		}
	}

	const originIp = req.originIpOverride ? String(req.originIpOverride).trim() : '';
	if (originIp) {
		try {
			const u = new URL(rawUrl);
			if ((u.protocol === 'http:' || u.protocol === 'https:') && u.hostname) {
				const port = u.port || (u.protocol === 'https:' ? '443' : '80');
				const bareIp = originIp.startsWith('[') && originIp.endsWith(']') ? originIp.slice(1, -1) : originIp;
				const addr = bareIp.includes(':') ? `[${bareIp}]` : bareIp;
				parts.push('--resolve', shellQuote(`${u.hostname}:${port}:${addr}`));
			}
		} catch {}
	}

	let hasExplicitHost = false;
	const headers = req.headers || {};
	for (const [name, value] of Object.entries(headers)) {
		if (!name || !name.trim()) continue;
		if (value === undefined || value === null || String(value) === '') continue;
		if (name.toLowerCase() === 'host') hasExplicitHost = true;
		parts.push('-H', shellQuote(`${name}: ${value}`));
	}

	if (req.body !== undefined && req.body !== '') {
		parts.push('--data-raw', shellQuote(String(req.body)));
	}

	const finalUrl = hasExplicitHost ? stripDefaultPortFromUrl(rawUrl) : rawUrl;
	if (finalUrl.startsWith('-')) {
		parts.push('--');
	}
	parts.push(shellQuote(finalUrl));

	return parts.join(' ');
}

/**
 * Formats an HttpRequestSnapshot as readable raw HTTP/1.1 text.
 */
export function formatRawHttpRequest(request: HttpRequestSnapshot): string {
	const method = String(request.method || 'GET');
	const rawUrl = String(request.url ?? '');
	let derivedHost = '';
	try {
		derivedHost = new URL(rawUrl).host;
	} catch {}
	const pathAndQuery = rawUrl ? extractPathAndQuery(rawUrl) || '/' : '/';
	const httpVersion = request.httpVersion || 'HTTP/1.1';
	const lines: string[] = [`${method} ${pathAndQuery} ${httpVersion}`];

	const headers = request.headers || {};
	const hasHost = Object.keys(headers).some((k) => k.toLowerCase() === 'host');
	if (!hasHost && derivedHost) {
		lines.push(`Host: ${derivedHost}`);
	}
	for (const [name, value] of Object.entries(headers)) {
		if (!name || !name.trim()) continue;
		lines.push(`${name}: ${value}`);
	}
	if (request.headersTruncated) {
		lines.push('[... request headers truncated ...]');
	}
	if (request.body !== undefined && request.body !== '') {
		lines.push('');
		lines.push(String(request.body));
		if (request.bodyTruncated) {
			lines.push('');
			lines.push('[... request body truncated ...]');
		}
	}
	return lines.join('\n');
}

/**
 * Formats an HttpResponseSnapshot as readable raw HTTP/1.1 text.
 */
export function formatRawHttpResponse(response: HttpResponseSnapshot | null | undefined): string {
	if (!response) {
		return 'Response body/headers were not captured for this result.';
	}
	const lines: string[] = [];
	if ((response.status === 'ERR' || response.status === 'BLOCKED') && response.error) {
		lines.push(`HTTP/1.1 ${response.status} (${response.error})`);
	} else {
		const statusText = response.statusText ? ` ${response.statusText}` : '';
		lines.push(`HTTP/1.1 ${response.status}${statusText}`);
	}
	const headers = response.headers || {};
	for (const [name, value] of Object.entries(headers)) {
		if (!name || !name.trim()) continue;
		lines.push(`${name}: ${value}`);
	}
	if (response.headersTruncated) {
		lines.push('[... response headers truncated ...]');
	}
	lines.push('');
	if (response.body) {
		lines.push(String(response.body));
		if (response.bodyTruncated) {
			lines.push('');
			lines.push('[... response body truncated ...]');
		}
	} else if (response.error) {
		lines.push(`(no response body — ${response.error})`);
	} else {
		lines.push('(empty body)');
	}
	return lines.join('\n');
}

/**
 * Collects all bypass hits (User-Agent, IP header, Host:port) in a uniform shape.
 * Supports both core's `headerName`/`headerValue` and legacy `header`/`value` IP hit shapes.
 */
export function getBypassHits(r: AuditResultItem): NormalizedBypassHit[] {
	const hits: NormalizedBypassHit[] = [];
	if (!r) return hits;

	if (r.userAgentBypass && r.userAgentBypass.bypassed) {
		for (const h of r.userAgentBypass.hits || []) {
			const cacheHit = h.cacheHit || detectCacheHit(h.exchange?.response?.headers);
			hits.push({
				kind: 'ua',
				label: 'UA bypass: ' + (h.name || 'Bot'),
				status: h.status,
				verdict: h.verdict,
				headerName: 'User-Agent',
				headerValue: h.userAgent || '',
				exchange: h.exchange,
				...(cacheHit ? { cacheHit } : {}),
				raw: h,
			});
		}
	}
	if (r.ipHeaderBypass && r.ipHeaderBypass.bypassed) {
		for (const h of (r.ipHeaderBypass.hits || []) as any[]) {
			const hName = h.headerName ?? h.header ?? '';
			const hVal = h.headerValue ?? h.value ?? '';
			const cacheHit = h.cacheHit || detectCacheHit(h.exchange?.response?.headers);
			hits.push({
				kind: 'ip',
				label: 'IP bypass: ' + hName + ': ' + hVal,
				status: h.status,
				verdict: h.verdict,
				headerName: hName,
				headerValue: hVal,
				exchange: h.exchange,
				...(cacheHit ? { cacheHit } : {}),
				raw: h,
			});
		}
	}
	if (r.hostPortBypass && r.hostPortBypass.bypassed) {
		for (const h of r.hostPortBypass.hits || []) {
			const cacheHit = h.cacheHit || detectCacheHit(h.exchange?.response?.headers);
			hits.push({
				kind: 'host-port',
				label: 'Host:port bypass: ' + (h.host || ''),
				status: h.status,
				verdict: h.verdict,
				headerName: 'Host',
				headerValue: h.host || '',
				exchange: h.exchange,
				...(cacheHit ? { cacheHit } : {}),
				raw: h,
			});
		}
	}
	if (r.httpVersionBypass && r.httpVersionBypass.bypassed) {
		for (const h of r.httpVersionBypass.hits || []) {
			const cacheHit = h.cacheHit || detectCacheHit(h.exchange?.response?.headers);
			hits.push({
				kind: 'http-version',
				label: 'HTTP version bypass: ' + (h.version || ''),
				status: h.status,
				verdict: h.verdict,
				headerName: '',
				headerValue: '',
				httpVersion: h.version,
				exchange: h.exchange,
				...(cacheHit ? { cacheHit } : {}),
				raw: h,
			});
		}
	}
	return hits;
}

function selectPrimaryBypassHit(hits: NormalizedBypassHit[]): NormalizedBypassHit | null {
	if (hits.length === 0) return null;
	return (
		hits.find((h) => h.verdict === 'exposed') ||
		hits.find((h) => {
			const n = parseInt(String(h.status), 10);
			return !Number.isNaN(n) && n >= 200 && n < 300;
		}) ||
		hits.find((h) => {
			const n = parseInt(String(h.status), 10);
			return !Number.isNaN(n) && n >= 300 && n < 400;
		}) ||
		hits[0]
	);
}

/**
 * Computes the effective display status for a result row in the UI.
 * Core's `AuditResultItem.status` always stays the baseline request's status.
 */
export function getEffectiveDisplayStatus(r: AuditResultItem, falsePositiveMode: boolean = false): EffectiveDisplayStatus {
	if (falsePositiveMode) {
		const cacheHit = r.cacheHit || detectCacheHit(r.exchange?.response?.headers);
		return {
			status: r.status,
			isRedirect: Boolean(r.is_redirect),
			bypassed: false,
			baselineStatus: r.status,
			primaryHit: null,
			...(cacheHit ? { cacheHit } : {}),
		};
	}
	const hits = getBypassHits(r);
	const primaryHit = selectPrimaryBypassHit(hits);
	if (!primaryHit) {
		const cacheHit = r.cacheHit || detectCacheHit(r.exchange?.response?.headers);
		return {
			status: r.status,
			isRedirect: Boolean(r.is_redirect),
			bypassed: false,
			baselineStatus: r.status,
			primaryHit: null,
			...(cacheHit ? { cacheHit } : {}),
		};
	}
	const effNum = parseInt(String(primaryHit.status), 10);
	return {
		status: primaryHit.status,
		isRedirect: !Number.isNaN(effNum) && effNum >= 300 && effNum < 400,
		bypassed: true,
		baselineStatus: r.status,
		primaryHit,
		...(primaryHit.cacheHit ? { cacheHit: primaryHit.cacheHit } : {}),
	};
}

/**
 * Decides whether a table row passes the status and bypass quick-filter checkboxes.
 */
export function shouldShowResultRow(rowMeta: InspectorRowMeta, filterState: InspectorFilterState): boolean {
	const checkedSet = filterState.checkedStatuses instanceof Set
		? filterState.checkedStatuses
		: new Set(Array.from(filterState.checkedStatuses || [], (s) => String(s)));
	const statusVisible = checkedSet.has(String(rowMeta.status));
	const isAnyBypass = rowMeta.isUaBypass || rowMeta.isIpBypass || rowMeta.isHostPortBypass || Boolean(rowMeta.isHttpVersionBypass);
	if (!isAnyBypass || !filterState.hasBypassFilterUI) {
		return statusVisible;
	}
	return (
		(rowMeta.isUaBypass && Boolean(filterState.uaFilterOn)) ||
		(rowMeta.isIpBypass && Boolean(filterState.ipFilterOn)) ||
		(rowMeta.isHostPortBypass && Boolean(filterState.hostPortFilterOn)) ||
		(Boolean(rowMeta.isHttpVersionBypass) && Boolean(filterState.httpVersionFilterOn))
	);
}

/**
 * Returns a shallow copy of an AuditResultItem with `exchange` stripped from
 * the item and from all bypass hits (never mutating the input).
 */
export function stripExchangeFromResult<T extends AuditResultItem>(r: T): T {
	if (!r || typeof r !== 'object') return r;
	const copy: any = { ...r };
	delete copy.exchange;
	if (copy.userAgentBypass && typeof copy.userAgentBypass === 'object') {
		copy.userAgentBypass = {
			...copy.userAgentBypass,
			hits: Array.isArray(copy.userAgentBypass.hits)
				? copy.userAgentBypass.hits.map((h: any) => {
						if (!h || typeof h !== 'object') return h;
						const hc = { ...h };
						delete hc.exchange;
						return hc;
					})
				: copy.userAgentBypass.hits,
		};
	}
	if (copy.ipHeaderBypass && typeof copy.ipHeaderBypass === 'object') {
		copy.ipHeaderBypass = {
			...copy.ipHeaderBypass,
			hits: Array.isArray(copy.ipHeaderBypass.hits)
				? copy.ipHeaderBypass.hits.map((h: any) => {
						if (!h || typeof h !== 'object') return h;
						const hc = { ...h };
						delete hc.exchange;
						return hc;
					})
				: copy.ipHeaderBypass.hits,
		};
	}
	if (copy.hostPortBypass && typeof copy.hostPortBypass === 'object') {
		copy.hostPortBypass = {
			...copy.hostPortBypass,
			hits: Array.isArray(copy.hostPortBypass.hits)
				? copy.hostPortBypass.hits.map((h: any) => {
						if (!h || typeof h !== 'object') return h;
						const hc = { ...h };
						delete hc.exchange;
						return hc;
					})
				: copy.hostPortBypass.hits,
		};
	}
	if (copy.httpVersionBypass && typeof copy.httpVersionBypass === 'object') {
		copy.httpVersionBypass = {
			...copy.httpVersionBypass,
			hits: Array.isArray(copy.httpVersionBypass.hits)
				? copy.httpVersionBypass.hits.map((h: any) => {
						if (!h || typeof h !== 'object') return h;
						const hc = { ...h };
						delete hc.exchange;
						return hc;
					})
				: copy.httpVersionBypass.hits,
		};
	}
	return copy;
}

export function stripExchangeFromResults<T extends AuditResultItem>(results: T[]): T[] {
	return Array.isArray(results) ? results.map(stripExchangeFromResult) : [];
}

/**
 * Synthesizes a redacted fallback request when `exchange` was not captured.
 */
export function buildFallbackExchange(
	item: AuditResultItem,
	options?: { targetUrl?: string; hit?: NormalizedBypassHit | null },
): { request: HttpRequestSnapshot; response: null } {
	const rawTarget = (options?.targetUrl || 'https://example.com').trim() || 'https://example.com';
	const method = String(item?.method || 'GET').toUpperCase() || 'GET';
	const payload = item?.payload !== undefined && item?.payload !== null ? String(item.payload) : '';
	const headers: Record<string, string> = {};
	let reqUrl = rawTarget;
	let body: string | undefined;

	const isPathPayload = payload.startsWith('/') && !String(item?.category || '').toLowerCase().includes('param');
	if (item?.category === 'Sensitive Files' || (isPathPayload && method === 'GET' && !rawTarget.includes('{PAYLOAD}'))) {
		try {
			const u = new URL(rawTarget);
			reqUrl = `${u.protocol}//${u.host}/${payload.replace(/^\//, '')}`;
		} catch {
			reqUrl = rawTarget.replace(/\/$/, '') + '/' + payload.replace(/^\//, '');
		}
	} else if (
		payload &&
		payload.includes(':') &&
		(item?.category === 'User-Agent' || item?.category === 'IP Bypass' || item?.category === 'JWT Attack (Header)')
	) {
		for (const line of payload.split(/\r?\n/)) {
			const idx = line.indexOf(':');
			if (idx > 0) {
				headers[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
			}
		}
	} else if (rawTarget.includes('{PAYLOAD}')) {
		reqUrl = rawTarget.replace(/\{PAYLOAD\}/g, encodeURIComponent(payload));
	} else if (method === 'POST' || method === 'PUT') {
		headers['Content-Type'] = 'application/x-www-form-urlencoded';
		body = new URLSearchParams({ test: payload }).toString();
	} else if (payload) {
		const sep = rawTarget.includes('?') ? '&' : '?';
		reqUrl = `${rawTarget}${sep}test=${encodeURIComponent(payload)}`;
	}

	if (options?.hit && options.hit.headerName) {
		for (const existingKey of Object.keys(headers)) {
			if (existingKey.toLowerCase() === options.hit.headerName.toLowerCase()) {
				delete headers[existingKey];
			}
		}
		headers[options.hit.headerName] = options.hit.headerValue ?? '';
	}

	const redactOptions = payload ? { preserveValue: payload } : undefined;
	const secretValues = extractSecretValues(headers, reqUrl, redactOptions);
	let sanitizedBody = body;
	if (sanitizedBody !== undefined && sanitizedBody !== '') {
		sanitizedBody = redactJsonBody(sanitizedBody, redactOptions);
		const contentTypeKey = Object.keys(headers).find((k) => k.toLowerCase() === 'content-type');
		if (contentTypeKey && headers[contentTypeKey].toLowerCase().includes('application/x-www-form-urlencoded')) {
			sanitizedBody = redactFormBody(sanitizedBody, redactOptions);
		}
		sanitizedBody = scrubSecretValues(sanitizedBody, secretValues);
	}

	const request: HttpRequestSnapshot = {
		method,
		url: redactUrl(reqUrl, redactOptions),
		...(options?.hit?.httpVersion ? { httpVersion: options.hit.httpVersion } : {}),
		headers: redactHeaders(headers),
		...(sanitizedBody !== undefined && sanitizedBody !== '' ? { body: sanitizedBody } : {}),
	};
	return { request, response: null };
}

/**
 * Builds the ordered list of request/response variants shown in the inspector.
 * Primary bypass hit comes first by default; the initial baseline request comes last.
 */
export function buildInspectorVariants(
	item: AuditResultItem,
	options?: { targetUrl?: string; falsePositiveMode?: boolean },
): InspectorVariant[] {
	const falsePositiveMode = Boolean(options?.falsePositiveMode);
	const targetUrl = options?.targetUrl;
	const variants: InspectorVariant[] = [];
	const hits = falsePositiveMode ? [] : getBypassHits(item);

	if (hits.length > 0) {
		const primaryHit = selectPrimaryBypassHit(hits);
		const orderedHits: NormalizedBypassHit[] = [];
		if (primaryHit) orderedHits.push(primaryHit);
		for (const h of hits) {
			if (h !== primaryHit) orderedHits.push(h);
		}
		for (let i = 0; i < orderedHits.length; i++) {
			const h = orderedHits[i];
			const hasExchange = Boolean(h.exchange && h.exchange.request);
			const exchange = hasExchange
				? h.httpVersion && !h.exchange!.request.httpVersion
					? { ...h.exchange!, request: { ...h.exchange!.request, httpVersion: h.httpVersion } }
					: h.exchange!
				: buildFallbackExchange(item, { targetUrl, hit: h });
			variants.push({
				id: `bypass-${i}`,
				label: h.label,
				isBypass: true,
				status: h.status,
				verdict: h.verdict,
				exchange,
				captured: hasExchange,
				...(h.cacheHit ? { cacheHit: h.cacheHit } : {}),
			});
		}
	}

	const hasBaseExchange = Boolean(item?.exchange && item.exchange.request);
	const baseCacheHit = item?.cacheHit || detectCacheHit(item?.exchange?.response?.headers);
	const baseLabel = hits.length > 0 ? `Initial blocked (${item.status})` : `Initial request (${item.status})`;
	variants.push({
		id: 'baseline',
		label: baseLabel,
		isBypass: false,
		status: item.status,
		verdict: item.verdict,
		exchange: hasBaseExchange ? item.exchange! : buildFallbackExchange(item, { targetUrl }),
		captured: hasBaseExchange,
		...(baseCacheHit ? { cacheHit: baseCacheHit } : {}),
	});

	return variants;
}
