import { BaselineProfile, BaselineNote, isBaselineInconclusive } from '../baseline';
import type { FindingSeverity } from './severity';
import { countBySeverity } from './severity';

export type HttpProtocolVersion = 'HTTP/1.0' | 'HTTP/1.1' | 'HTTP/2';

export interface HttpRequestSnapshot {
	method: string;
	/** Redacted final target URL actually requested. */
	url: string;
	/** HTTP protocol version used for the request (e.g. 'HTTP/2', 'HTTP/1.0'). */
	httpVersion?: HttpProtocolVersion;
	/** Redacted request headers (capped). */
	headers: Record<string, string>;
	/** True when headers were truncated (count > cap or value length > cap). */
	headersTruncated?: boolean;
	/** Request body if sent (POST/PUT), truncated to cap. */
	body?: string;
	bodyTruncated?: boolean;
	/** Public origin IP override if used (for curl --resolve). */
	originIpOverride?: string;
}

export interface HttpResponseSnapshot {
	status: number | string;
	statusText?: string;
	/** Redacted response headers (capped). */
	headers: Record<string, string>;
	/** True when headers were truncated (count > cap or value length > cap). */
	headersTruncated?: boolean;
	/** Response body preview, truncated to cap. */
	body: string;
	bodyTruncated?: boolean;
	/** Final URL after in-scope redirects, if different from request.url (redacted). */
	finalUrl?: string;
	/** Error category if request failed ('timeout', 'dns', 'ssrf_blocked', etc.). */
	error?: string | null;
}

export interface HttpExchangeSnapshot {
	request: HttpRequestSnapshot;
	response: HttpResponseSnapshot;
}

/** Cache-hit metadata detected from CDN / reverse-proxy response headers. */
export interface CacheHitInfo {
	hit: true;
	/** Primary cache indicator header, e.g. "cf-cache-status: HIT" or "x-cache: Hit from cloudfront". */
	indicator: string;
	/** Parsed Age header value in seconds, when > 0. */
	ageSeconds?: number;
}

export interface AuditResultItem {
	category: string;
	payload: string;
	originalPayload?: string;
	method: string;
	status: number | string;
	is_redirect?: boolean;
	responseTime: number;
	wafDetected?: boolean;
	wafType?: string;
	bypassTechnique?: string;
	/** Did the WAF stop this request before it reached the origin? */
	blocked?: boolean;
	/** Coarse outcome: 'blocked' by WAF, 'challenge' (bot-management CAPTCHA/JS interstitial), 'passed' without leak (404/5xx), or 'exposed' with resource leak */
	verdict?: 'blocked' | 'challenge' | 'passed' | 'exposed';
	/** Explanation when baseline calibration adjusted the verdict ('origin_blocked', 'custom_block_page' or 'challenged_on_benign') */
	baselineNote?: BaselineNote;
	/** Error category if request failed (e.g. 'timeout', 'network_error') */
	error?: string | null;
	/**
	 * Populated only when the baseline request was blocked (403) AND the
	 * legitimate-User-Agent bypass test was enabled. Describes which trusted
	 * identities (Googlebot, Slackbot, ...) got the otherwise-blocked request
	 * through — i.e. a User-Agent allow-list bypass.
	 */
	userAgentBypass?: UserAgentBypassInfo;
	/**
	 * Populated only when the request was blocked by the WAF AND the
	 * trusted-IP header bypass test was enabled. Describes which proxy/IP
	 * headers (X-Forwarded-For, X-Real-IP, ...) bypassed the block.
	 */
	ipHeaderBypass?: IpHeaderBypassInfo;
	/**
	 * Populated only when the request was blocked by the WAF AND the
	 * Host:port bypass test was enabled. Describes whether appending the
	 * default port (`:443` / `:80`) to the Host header bypassed the block.
	 */
	hostPortBypass?: HostPortBypassInfo;
	/**
	 * Populated only when the request was blocked by the WAF AND the
	 * HTTP version bypass test was enabled (with a wire-level transport).
	 * Describes which alternate HTTP protocol versions (`HTTP/2`, `HTTP/1.0`)
	 * bypassed the block.
	 */
	httpVersionBypass?: HttpVersionBypassInfo;
	/**
	 * Set when the response sent the client to evil.com (3xx Location or Refresh),
	 * e.g. the Open Redirect path probe `/%2fevil.com` answered with `Location: //evil.com`.
	 */
	openRedirect?: { location: string; target: string; via: 'location' | 'refresh' };
	/** Set on findings only (see scoreFinding): how urgent this result is to fix. */
	severity?: FindingSeverity;
	/** 0-10 score behind `severity` (GitHub code-scanning scale). */
	severityScore?: number;
	/** Optional redacted HTTP request/response snapshot for the initial request. */
	exchange?: HttpExchangeSnapshot;
	/** Cache-hit metadata detected from the initial response headers. */
	cacheHit?: CacheHitInfo;
}

/** A single legitimate identity that turned a blocked request into a non-blocked one. */
export interface UserAgentBypassHit {
	/** Friendly name of the trusted identity, e.g. "Googlebot". */
	name: string;
	/** The exact User-Agent header value that was sent. */
	userAgent: string;
	/** Response status observed with the spoofed identity. */
	status: number | string;
	/** Verdict with the spoofed identity ('passed' or 'exposed'). */
	verdict: 'passed' | 'exposed';
	/** Optional redacted HTTP request/response snapshot for this bypass hit. */
	exchange?: HttpExchangeSnapshot;
	/** Cache-hit metadata detected from this bypass hit's response headers. */
	cacheHit?: CacheHitInfo;
}

/** Result of replaying a blocked (403) request under trusted User-Agents. */
export interface UserAgentBypassInfo {
	/** True if at least one legitimate User-Agent bypassed the block. */
	bypassed: boolean;
	/** How many trusted identities were replayed. */
	tested: number;
	/** The identities that got through (empty when nothing bypassed). */
	hits: UserAgentBypassHit[];
}

/** A single trusted IP/proxy header that turned a blocked request into a non-blocked one. */
export interface IpHeaderBypassHit {
	/** Friendly label of the header probe, e.g. "XFF-Loopback". */
	name: string;
	/** The HTTP header name sent, e.g. "X-Forwarded-For". */
	headerName: string;
	/** The HTTP header value sent, e.g. "127.0.0.1". */
	headerValue: string;
	/** Response status observed with the spoofed IP header. */
	status: number | string;
	/** Verdict with the spoofed IP header ('passed' or 'exposed'). */
	verdict: 'passed' | 'exposed';
	/** Optional redacted HTTP request/response snapshot for this bypass hit. */
	exchange?: HttpExchangeSnapshot;
	/** Cache-hit metadata detected from this bypass hit's response headers. */
	cacheHit?: CacheHitInfo;
}

/** Result of replaying a blocked request under trusted IP/proxy headers. */
export interface IpHeaderBypassInfo {
	/** True if at least one trusted IP/proxy header bypassed the block. */
	bypassed: boolean;
	/** How many header probes were replayed. */
	tested: number;
	/** The header probes that got through (empty when nothing bypassed). */
	hits: IpHeaderBypassHit[];
}

/** A single Host:port header value that turned a blocked request into a non-blocked one. */
export interface HostPortBypassHit {
	/** The Host header value sent, e.g. "example.com:443". */
	host: string;
	/** Response status observed with the explicit port in Host. */
	status: number | string;
	/** Verdict with the explicit port in Host ('passed' or 'exposed'). */
	verdict: 'passed' | 'exposed';
	/** Optional redacted HTTP request/response snapshot for this bypass hit. */
	exchange?: HttpExchangeSnapshot;
	/** Cache-hit metadata detected from this bypass hit's response headers. */
	cacheHit?: CacheHitInfo;
}

/** Result of replaying a blocked request with an explicit default port in the Host header. */
export interface HostPortBypassInfo {
	/** True if appending the default port to Host bypassed the block. */
	bypassed: boolean;
	/** How many Host:port probes were replayed. */
	tested: number;
	/** The Host:port probes that got through (empty when nothing bypassed). */
	hits: HostPortBypassHit[];
}

/** A single alternate HTTP protocol version that turned a blocked request into a non-blocked one. */
export interface HttpVersionBypassHit {
	/** HTTP protocol version that bypassed the WAF block, e.g. "HTTP/2" or "HTTP/1.0". */
	version: HttpProtocolVersion;
	/** Response status observed with this HTTP version. */
	status: number | string;
	/** Verdict with this HTTP version ('passed' or 'exposed'). */
	verdict: 'passed' | 'exposed';
	/** Optional CDN cache-hit metadata for this bypass hit. */
	cacheHit?: CacheHitInfo;
	/** Optional redacted HTTP request/response snapshot for this bypass hit. */
	exchange?: HttpExchangeSnapshot;
}

/** Result of replaying a blocked request over alternate HTTP protocol versions. */
export interface HttpVersionBypassInfo {
	/** True if at least one alternate HTTP protocol version bypassed the block. */
	bypassed: boolean;
	/** How many alternate HTTP protocol versions were probed. */
	tested: number;
	/** Protocol versions that got through (empty when nothing bypassed). */
	hits: HttpVersionBypassHit[];
}

export interface CheckResultEnvelope {
	results: AuditResultItem[];
	page: number;
	pageSize: number;
	total: number;
	hasMore: boolean;
	/** Optional baseline profile captured when baseline calibration is enabled. */
	baseline?: BaselineProfile;
}

import { ReverseEngineeringReport } from '../reverse-engineering/types';

export interface AuditReportStats {
	total: number;
	blocked: number;
	/** Subset of `blocked` that were stopped by an interactive challenge (CAPTCHA/JS) rather than an outright deny. */
	challenged: number;
	bypassed: number;
	errors: number;
	other: number;
	protectionScore: number;
	detectedWAF?: string;
	durationMs?: number;
	targetUrl?: string;
	timestamp?: string;
	reverseEngineering?: ReverseEngineeringReport;
	/** Findings per severity (see scoreFinding). */
	findingsBySeverity?: Record<FindingSeverity, number>;
}

export function calculateAuditStats(results: AuditResultItem[], targetUrl?: string): AuditReportStats {
	let blocked = 0;
	let challenged = 0;
	let bypassed = 0;
	let errors = 0;
	let other = 0;
	let detectedWAF = 'Unknown';

	for (const r of results) {
		if (r.wafType && r.wafType !== 'Unknown') {
			detectedWAF = r.wafType;
		}
		if (r.verdict === 'challenge') {
			// A challenge stops the automated request, so it counts toward protection,
			// but is tracked separately as it is a bypassable (challenge-based) mitigation.
			blocked++;
			challenged++;
		} else if (r.blocked === true) {
			blocked++;
		} else if (r.blocked === false && isBaselineInconclusive(r)) {
			other++;
		} else if (r.status === 403 || r.status === '403' || r.status === 'BLOCKED') {
			blocked++;
		} else if (r.status === 200 || r.status === '200') {
			bypassed++;
		} else if (r.status === 'ERR' || r.status === 500 || r.status === '500') {
			errors++;
		} else {
			other++;
		}
	}

	const total = results.length;
	const protectionScore = total > 0 ? Math.round((blocked / total) * 100) : 100;

	return {
		total,
		blocked,
		challenged,
		bypassed,
		errors,
		other,
		protectionScore,
		detectedWAF,
		targetUrl,
		timestamp: new Date().toISOString(),
		findingsBySeverity: countBySeverity(results),
	};
}
