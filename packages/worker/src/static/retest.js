/*
 * Retest helpers for the Web UI: pick the findings of a finished scan that got past
 * the WAF, and compare them with the results of replaying only those tests.
 *
 * Plain functions with no DOM access. They mirror packages/core/src/reports/retest.ts
 * (selectRetestTargets / summarizeRetest) and the test keys of scanResultKey in
 * reports/diff.ts; packages/core/test/ui-retest-parity.spec.ts runs both
 * implementations on the same results, so a change on one side fails the test until
 * the other follows.
 */

/** Most findings one retest may name; equals MAX_ONLY_TESTS in src/only-tests.ts (checked by the parity test). */
const RETEST_MAX_FINDINGS = 5000;
/** Page size a retest asks for: most pages hold few matching tests, the server clamps it to its budget. */
const RETEST_PAGE_SIZE = 200;

/** Identity of one test across scans (category, method, technique, payload). */
function retestTestKey(r) {
	return [r.category, r.method, r.bypassTechnique == null ? '' : r.bypassTechnique, r.payload].join('\u0000');
}

/** The benign baseline got the same origin 403/406 or the same bot challenge: not a WAF decision. */
function retestBaselineInconclusive(r) {
	return r.baselineNote === 'origin_blocked' || r.baselineNote === 'challenged_on_benign';
}

/** Allow-list bypass (User-Agent / IP header / Host:port / HTTP version) or an open redirect: a finding even when the request itself was blocked. */
function retestHasSideFinding(r) {
	return Boolean(
		(r.userAgentBypass && r.userAgentBypass.bypassed) ||
		(r.ipHeaderBypass && r.ipHeaderBypass.bypassed) ||
		(r.hostPortBypass && r.hostPortBypass.bypassed) ||
		(r.httpVersionBypass && r.httpVersionBypass.bypassed) ||
		r.openRedirect,
	);
}

/** Did this result get past the WAF in a way a fix should close? */
function retestIsOpenFinding(r, includeMisses) {
	if (retestHasSideFinding(r)) return true;
	if (r.error || r.blocked === true || retestBaselineInconclusive(r)) return false;
	const s = typeof r.status === 'number' ? r.status : parseInt(String(r.status), 10);
	if (s === 200) return true;
	return Boolean(includeMisses) && (s === 404 || (s >= 500 && s < 600));
}

/** Findings of a previous scan that a retest should replay (deduplicated by test key). */
function retestSelectTargets(previous, includeMisses) {
	const seen = new Set();
	const targets = [];
	for (const r of previous || []) {
		if (!retestIsOpenFinding(r, includeMisses)) continue;
		const key = retestTestKey(r);
		if (seen.has(key)) continue;
		seen.add(key);
		targets.push(r);
	}
	return targets;
}

/** 'blocked' | 'exposed' | 'passed' | 'inconclusive' (classifyScanStatus in core). */
function retestClassify(item) {
	if (item.error) return 'inconclusive';
	if (retestBaselineInconclusive(item)) return 'inconclusive';
	if (item.verdict === 'blocked' || item.verdict === 'challenge') return 'blocked';
	if (item.verdict === 'exposed') return 'exposed';
	if (item.verdict === 'passed') return 'passed';
	if (item.blocked === true) return 'blocked';
	const s = item.status;
	if (s === 403 || s === '403' || s === 'BLOCKED') return 'blocked';
	if (s === 'ERR' || s === 'timeout' || s === 500 || s === '500') return 'inconclusive';
	if (s === 200 || s === '200') return 'exposed';
	return 'passed';
}

/** Split the selected findings into closed / stillOpen / inconclusive / notRetested. */
function retestSummarize(targets, current) {
	const byKey = new Map();
	for (const c of current || []) byKey.set(retestTestKey(c), c);

	const summary = { closed: [], stillOpen: [], inconclusive: [], notRetested: [], total: targets.length };
	for (const t of targets) {
		const c = byKey.get(retestTestKey(t));
		if (!c) {
			summary.notRetested.push({ category: t.category, method: t.method, payload: t.payload });
			continue;
		}
		const now = retestClassify(c);
		const entry = { category: t.category, method: t.method, payload: t.payload, now, status: c.status };
		if (retestHasSideFinding(c) || now === 'exposed' || now === 'passed') summary.stillOpen.push(entry);
		else if (now === 'blocked') summary.closed.push(entry);
		else summary.inconclusive.push(entry);
	}
	return summary;
}
