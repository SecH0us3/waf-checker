/**
 * Finding severity and "fix first" priorities.
 *
 * A scan can return hundreds of unblocked payloads, and a raw list treats an
 * unblocked SQL injection that the origin answered with content the same as an
 * unblocked spreadsheet-formula payload that hit a 404. This module scores each
 * finding (category impact plus how far the request got) and groups findings
 * into a short, ordered list of things to fix.
 *
 * Scores use the GitHub code-scanning scale (0-10: >= 9 critical, 7-8.9 high,
 * 4-6.9 medium, < 4 low). As in the SARIF report, a payload bypass on its own is
 * a missing compensating control, not a confirmed vulnerability, so it never
 * reaches critical; only an allow-list bypass (any blocked request goes through
 * by claiming to be a trusted bot or proxy) does.
 */

import type { AuditResultItem } from './types';
import { isBaselineInconclusive } from '../baseline';

export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low';

/**
 * Category impact, first match wins: what the payload class typically leads to
 * if the origin is vulnerable.
 */
const CATEGORY_TIERS: ReadonlyArray<{ pattern: RegExp; score: number }> = [
	// Server-side code execution, data store access, or reaching internal resources.
	{
		pattern: /sql|command|rce|log4shell|jndi|ssti|template|xxe|ssrf|traversal|file inclusion|lfi|rfi|smuggling|deserializ/i,
		score: 8.0,
	},
	// Client-side injection, narrower server-side injection, auth/allow-list and inspection bypasses.
	{
		pattern: /xss|ldap|xpath|graphql|jwt|sensitive file|prototype|cache poison|padding|inspection limit|ip bypass|user-agent/i,
		score: 7.0,
	},
	// Low direct impact on their own, or helper/obfuscation techniques.
	{ pattern: /open redirect|crlf|parameter pollution|unicode|utf-?8|formula/i, score: 5.0 },
];
/** Unknown category: any bypass is still treated as high. */
const DEFAULT_CATEGORY_SCORE = 7.0;

/** Impact score (0-10) of a payload category, used for SARIF `security-severity` too. */
export function categorySeverityScore(category: string): number {
	for (const tier of CATEGORY_TIERS) {
		if (tier.pattern.test(category)) return tier.score;
	}
	return DEFAULT_CATEGORY_SCORE;
}

export function severityForScore(score: number): FindingSeverity {
	if (score >= 9) return 'critical';
	if (score >= 7) return 'high';
	if (score >= 4) return 'medium';
	return 'low';
}

/** How a finding got past the WAF, from most to least concrete. */
export type FindingKind = 'allow-list bypass' | 'open redirect' | 'exposed' | 'not blocked';

export interface FindingScore {
	severity: FindingSeverity;
	score: number;
	kind: FindingKind;
}

/**
 * Score one result, or undefined when it is not a finding (blocked, challenged,
 * errored, or inconclusive against the baseline).
 *
 * - allow-list bypass (User-Agent / IP header / Host:port): 9.5, critical — every blocked
 *   request can be replayed past the WAF (stays 9.5 even on CDN cache hits, because the
 *   403 -> 200 transition proves the WAF was bypassed before cache).
 * - open redirect served to the client: 6.0, medium (unchanged on cache hits).
 * - exposed (2xx with content): category score + 0.5 (lowered by 3.0, floor 1.0 on cache hits).
 * - not blocked, origin served nothing (404, 5xx, empty): category score - 2
 *   (lowered by 3.0, floor 1.0 on cache hits).
 */
export function scoreFinding(r: AuditResultItem): FindingScore | undefined {
	const make = (score: number, kind: FindingKind): FindingScore => ({ score, kind, severity: severityForScore(score) });
	if (r.userAgentBypass?.bypassed || r.ipHeaderBypass?.bypassed || r.hostPortBypass?.bypassed || r.httpVersionBypass?.bypassed) {
		return make(9.5, 'allow-list bypass');
	}
	if (r.openRedirect) return make(6.0, 'open redirect');
	if (r.error || r.blocked === true || isBaselineInconclusive(r)) return undefined;

	const adjustForCache = (rawScore: number): number => (r.cacheHit?.hit === true ? Math.max(1.0, rawScore - 3.0) : rawScore);
	const base = categorySeverityScore(r.category);
	if (r.verdict === 'exposed') return make(adjustForCache(base + 0.5), 'exposed');
	if (r.verdict === 'passed') return make(adjustForCache(Math.max(0, base - 2)), 'not blocked');
	// Older results without a verdict: fall back to the status.
	const s = typeof r.status === 'number' ? r.status : parseInt(String(r.status), 10);
	if (s === 200) return make(adjustForCache(base + 0.5), 'exposed');
	if (s === 403 || r.status === 'BLOCKED' || Number.isNaN(s)) return undefined;
	return make(adjustForCache(Math.max(0, base - 2)), 'not blocked');
}

/** Add `severity` and `severityScore` to every finding in place; returns the same array. */
export function annotateSeverity<T extends AuditResultItem>(results: T[]): T[] {
	for (const r of results) {
		const f = scoreFinding(r);
		if (f) {
			r.severity = f.severity;
			r.severityScore = f.score;
		} else {
			delete r.severity;
			delete r.severityScore;
		}
	}
	return results;
}

export interface PriorityItem {
	category: string;
	kind: FindingKind;
	severity: FindingSeverity;
	/** Highest finding score in the group. */
	score: number;
	/** Findings in the group. */
	count: number;
	/** Distinct payloads, up to 3, most severe first. */
	examples: string[];
	/** What to do about it. */
	action: string;
}

function actionFor(category: string, kind: FindingKind, sample: AuditResultItem): string {
	switch (kind) {
		case 'allow-list bypass': {
			if (
				sample.httpVersionBypass?.bypassed &&
				!sample.userAgentBypass?.bypassed &&
				!sample.ipHeaderBypass?.bypassed &&
				!sample.hostPortBypass?.bypassed
			) {
				const versions = (sample.httpVersionBypass.hits ?? []).map((h) => h.version).slice(0, 2).join(', ');
				return `Apply WAF rules consistently across all HTTP protocol versions (HTTP/1.0, HTTP/1.1, HTTP/2) instead of inspecting only one version${versions ? ` (bypassed via HTTP version ${versions})` : ''}.`;
			}
			if (
				sample.hostPortBypass?.bypassed &&
				!sample.userAgentBypass?.bypassed &&
				!sample.ipHeaderBypass?.bypassed &&
				!sample.httpVersionBypass?.bypassed
			) {
				const hosts = (sample.hostPortBypass.hits ?? []).map((h) => h.host).slice(0, 2).join(', ');
				return `Normalize the Host header (strip default :80/:443 ports or match hostname without port) in WAF rules instead of exact matching against the raw Host header${hosts ? ` (bypassed via ${hosts})` : ''}.`;
			}
			const via = [
				...(sample.userAgentBypass?.hits ?? []).map((h) => `User-Agent "${h.name}"`),
				...(sample.ipHeaderBypass?.hits ?? []).map((h) => `${h.headerName}: ${h.headerValue}`),
				...(sample.hostPortBypass?.hits ?? []).map((h) => `Host: ${h.host}`),
				...(sample.httpVersionBypass?.hits ?? []).map((h) => `HTTP version ${h.version}`),
			];
			return `Stop exempting requests by client-supplied identity${via.length ? ` (${via.slice(0, 2).join(', ')})` : ''}: verify bots by reverse DNS / published IP ranges and only trust forwarding headers set by your own proxy.`;
		}
		case 'open redirect':
			return 'Fix redirect handling at the origin: only redirect to relative paths or an allow-list of hosts; a WAF rule for the probe path is a stopgap.';
		case 'exposed':
			return `Enable or tighten the WAF rules for ${category} (managed ruleset, higher paranoia level); \`--patch\` generates virtual patches for these payloads. The origin answered with content, so also check the application itself.`;
		default:
			return `Enable or tighten the WAF rules for ${category}; \`--patch --patch-include-misses\` generates virtual patches for these payloads.`;
	}
}

/**
 * Group findings by category and kind into an ordered "fix first" list: highest
 * score first, then the larger group.
 */
export function prioritizeFindings(results: AuditResultItem[], limit = 5): PriorityItem[] {
	const groups = new Map<string, { category: string; kind: FindingKind; items: { r: AuditResultItem; f: FindingScore }[] }>();
	for (const r of results) {
		const f = scoreFinding(r);
		if (!f) continue;
		const key = `${r.category}\u0000${f.kind}`;
		if (!groups.has(key)) groups.set(key, { category: r.category, kind: f.kind, items: [] });
		groups.get(key)!.items.push({ r, f });
	}

	const items: PriorityItem[] = [];
	for (const g of groups.values()) {
		g.items.sort((a, b) => b.f.score - a.f.score);
		const top = g.items[0];
		items.push({
			category: g.category,
			kind: g.kind,
			severity: top.f.severity,
			score: top.f.score,
			count: g.items.length,
			examples: [...new Set(g.items.map((i) => i.r.payload))].slice(0, 3),
			action: actionFor(g.category, g.kind, top.r),
		});
	}
	items.sort((a, b) => b.score - a.score || b.count - a.count || a.category.localeCompare(b.category));
	return limit > 0 ? items.slice(0, limit) : items;
}

/** Number of findings per severity. */
export function countBySeverity(results: AuditResultItem[]): Record<FindingSeverity, number> {
	const counts: Record<FindingSeverity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
	for (const r of results) {
		const f = scoreFinding(r);
		if (f) counts[f.severity]++;
	}
	return counts;
}
