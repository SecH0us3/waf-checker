import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { selectRetestTargets, summarizeRetest } from '../src/reports/retest';
import { scanResultKey, classifyScanStatus } from '../src/reports/diff';
import { AuditResultItem } from '../src/reports/types';

/**
 * The Web UI's retest.js re-implements the retest selection and summary as plain
 * browser code. Run both on the same inputs so the two cannot drift apart.
 */
const source = readFileSync(fileURLToPath(new URL('../../worker/src/static/retest.js', import.meta.url)), 'utf8');
const ui: any = vm.createContext({});
vm.runInContext(source, ui);
const plain = <T>(v: T): T => JSON.parse(JSON.stringify(v));

function buildResults(): AuditResultItem[] {
	const statuses: Array<number | string> = [200, '200', 403, 404, 500, 502, 'ERR', 'BLOCKED', 302];
	const verdicts = [undefined, 'blocked', 'challenge', 'passed', 'exposed'] as const;
	const blockeds = [undefined, true, false];
	const errors = [null, 'timeout'];
	const notes = [undefined, 'origin_blocked', 'challenged_on_benign', 'custom_block_page'] as const;
	const sides = ['none', 'ua', 'ip', 'hostPort', 'redirect'];
	const out: AuditResultItem[] = [];
	let i = 0;
	for (const status of statuses)
		for (const verdict of verdicts)
			for (const blocked of blockeds)
				for (const error of errors)
					for (const baselineNote of notes)
						for (const side of sides) {
							const item: any = {
								category: i % 3 === 0 ? 'SQL Injection' : 'XSS',
								payload: `p${i}`,
								method: i % 2 ? 'GET' : 'POST',
								bypassTechnique: i % 5 === 0 ? undefined : 'Standard',
								status,
								responseTime: 1,
								verdict,
								blocked,
								error,
								baselineNote,
							};
							if (side === 'ua') item.userAgentBypass = { bypassed: true, tested: 1, hits: [] };
							if (side === 'ip') item.ipHeaderBypass = { bypassed: i % 2 === 0, tested: 1, hits: [] };
							if (side === 'hostPort') item.hostPortBypass = { bypassed: i % 2 === 0, tested: 1, hits: [] };
							if (side === 'redirect') item.openRedirect = { location: '//evil.com', target: 'evil.com', via: 'location' };
							out.push(item);
							i++;
						}
	return out;
}

describe('Web UI retest.js parity with core', () => {
	it('allows as many findings as the server accepts', () => {
		const serverSource = readFileSync(fileURLToPath(new URL('../../worker/src/only-tests.ts', import.meta.url)), 'utf8');
		const serverMax = Number(/MAX_ONLY_TESTS = (\d[\d_]*)/.exec(serverSource)?.[1].replace(/_/g, ''));
		expect(serverMax).toBeGreaterThan(0);
		expect(vm.runInContext('RETEST_MAX_FINDINGS', ui)).toBe(serverMax);
	});

	const results = buildResults();

	it('builds the same test key as scanResultKey', () => {
		for (const r of results.slice(0, 500)) expect(ui.retestTestKey(r)).toBe(scanResultKey(r));
	});

	it('classifies like classifyScanStatus', () => {
		for (const r of results) expect(ui.retestClassify(r)).toBe(classifyScanStatus(r));
	});

	it('selects the same findings, with and without misses', () => {
		for (const includeMisses of [false, true]) {
			const core = selectRetestTargets(results, { includeMisses }).map((r) => r.payload);
			const browser = plain(ui.retestSelectTargets(results, includeMisses)).map((r: any) => r.payload);
			expect(browser).toEqual(core);
			expect(core.length).toBeGreaterThan(100);
		}
	});

	it('summarizes a retest the same way', () => {
		const targets = selectRetestTargets(results);
		// Pair every target with a different result, and leave every 11th one out.
		const current = targets
			.map((t, i) => ({ ...results[(i * 7 + 3) % results.length], category: t.category, method: t.method, payload: t.payload, bypassTechnique: t.bypassTechnique }))
			.filter((_, i) => i % 11 !== 0);
		const core = summarizeRetest(targets, current);
		const browser = plain(ui.retestSummarize(targets, current));
		const names = (entries: Array<{ payload: string }>) => entries.map((e) => e.payload);
		expect(browser.total).toBe(core.total);
		expect(names(browser.closed)).toEqual(names(core.closed));
		expect(names(browser.stillOpen)).toEqual(names(core.stillOpen));
		expect(names(browser.inconclusive)).toEqual(names(core.inconclusive));
		expect(names(browser.notRetested)).toEqual(names(core.notRetested));
		expect(core.closed.length).toBeGreaterThan(0);
		expect(core.stillOpen.length).toBeGreaterThan(0);
		expect(core.inconclusive.length).toBeGreaterThan(0);
		expect(core.notRetested.length).toBeGreaterThan(0);
	});
});
