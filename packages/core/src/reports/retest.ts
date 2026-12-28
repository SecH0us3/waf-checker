/**
 * Fix verification ("retest"): replay only the tests that got past the WAF in a
 * previous scan and report which of them are now closed.
 *
 * The usual loop is scan -> deploy virtual patches -> retest. Re-running the
 * whole scan to check a handful of fixes wastes requests and buries the answer,
 * so the previous report selects the tests to send (by {@link scanResultKey})
 * and {@link summarizeRetest} compares each one with its new outcome.
 */

import { AuditResultItem } from './types';
import { classifyScanStatus, scanResultKey, ScanStatus } from './diff';
import { isBaselineInconclusive } from '../baseline';

export interface RetestSelectionOptions {
	/**
	 * Also retest WAF misses (404 and 5xx answers that were not blocked), matching
	 * `generateVirtualPatches({ includeMisses: true })`. By default only the
	 * results virtual patches are generated for are retested: 200 responses that
	 * were not blocked, plus User-Agent / IP-header allow-list bypasses and open
	 * redirects.
	 */
	includeMisses?: boolean;
}

function statusCode(r: AuditResultItem): number {
	return typeof r.status === 'number' ? r.status : parseInt(String(r.status), 10);
}

/** Did this result get past the WAF in a way a fix should close? */
export function isOpenFinding(r: AuditResultItem, options: RetestSelectionOptions = {}): boolean {
	if (r.userAgentBypass?.bypassed || r.ipHeaderBypass?.bypassed || r.hostPortBypass?.bypassed || r.httpVersionBypass?.bypassed || r.openRedirect) return true;
	if (r.error || r.blocked === true || isBaselineInconclusive(r)) return false;
	const s = statusCode(r);
	if (s === 200) return true;
	return Boolean(options.includeMisses) && (s === 404 || (s >= 500 && s < 600));
}

/** Results of a previous scan that a retest should replay. */
export function selectRetestTargets(previous: AuditResultItem[], options: RetestSelectionOptions = {}): AuditResultItem[] {
	const seen = new Set<string>();
	const targets: AuditResultItem[] = [];
	for (const r of previous) {
		if (!isOpenFinding(r, options)) continue;
		const key = scanResultKey(r);
		if (seen.has(key)) continue;
		seen.add(key);
		targets.push(r);
	}
	return targets;
}

/** Test keys to pass as `CheckExecutionOptions.onlyTests`. */
export function retestKeys(targets: AuditResultItem[]): Set<string> {
	return new Set(targets.map(scanResultKey));
}

export interface RetestEntry {
	category: string;
	method: string;
	payload: string;
	bypassTechnique?: string;
	/** Outcome in the retest (undefined when the test was not run). */
	now?: ScanStatus;
	/** HTTP status in the retest. */
	status?: number | string;
}

export interface RetestSummary {
	/** Findings the retest no longer reproduces: blocked now, with no allow-list bypass or redirect. */
	closed: RetestEntry[];
	/** Findings that still get past the WAF. */
	stillOpen: RetestEntry[];
	/** Retested, but the outcome says nothing about the WAF (network error, origin block, baseline challenge). */
	inconclusive: RetestEntry[];
	/**
	 * Findings the retest did not send: the scan options differ from the previous
	 * run (categories, methods, encoding variations, detected WAF), so the planner
	 * no longer produces that exact test.
	 */
	notRetested: RetestEntry[];
	/** Number of findings selected from the previous report. */
	total: number;
}

function entry(r: AuditResultItem, current?: AuditResultItem): RetestEntry {
	const e: RetestEntry = { category: r.category, method: r.method, payload: r.payload };
	if (r.bypassTechnique) e.bypassTechnique = r.bypassTechnique;
	if (current) {
		e.now = classifyScanStatus(current);
		e.status = current.status;
	}
	return e;
}

/** Compare the selected findings with the retest's results. */
export function summarizeRetest(targets: AuditResultItem[], current: AuditResultItem[]): RetestSummary {
	const currMap = new Map<string, AuditResultItem>();
	for (const c of current) currMap.set(scanResultKey(c), c);

	const summary: RetestSummary = { closed: [], stillOpen: [], inconclusive: [], notRetested: [], total: targets.length };
	for (const t of targets) {
		const c = currMap.get(scanResultKey(t));
		if (!c) {
			summary.notRetested.push(entry(t));
			continue;
		}
		const now = classifyScanStatus(c);
		const bypassedAnyway = Boolean(
			c.userAgentBypass?.bypassed ||
			c.ipHeaderBypass?.bypassed ||
			c.hostPortBypass?.bypassed ||
			c.httpVersionBypass?.bypassed ||
			c.openRedirect,
		);
		if (bypassedAnyway || now === 'exposed' || now === 'passed') {
			summary.stillOpen.push(entry(t, c));
		} else if (now === 'blocked') {
			summary.closed.push(entry(t, c));
		} else {
			summary.inconclusive.push(entry(t, c));
		}
	}
	return summary;
}
