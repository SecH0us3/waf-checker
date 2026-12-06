import { describe, it, expect, vi } from 'vitest';
import { handleApiCheckFiltered } from '../src/check';
import { selectRetestTargets, retestKeys, summarizeRetest, isOpenFinding } from '../src/reports/retest';
import { scanResultKey } from '../src/reports/diff';
import { AuditResultItem } from '../src/reports/types';

const item = (over: Partial<AuditResultItem>): AuditResultItem => ({
	category: 'SQL Injection',
	payload: "' OR 1=1",
	method: 'GET',
	status: 200,
	responseTime: 1,
	bypassTechnique: 'Standard',
	blocked: false,
	verdict: 'exposed',
	...over,
});

describe('selectRetestTargets', () => {
	it('picks 200 bypasses, allow-list bypasses and open redirects, not blocks or misses', () => {
		const previous = [
			item({ payload: 'a' }),
			item({ payload: 'b', status: 403, blocked: true, verdict: 'blocked' }),
			item({ payload: 'c', status: 404, verdict: 'passed' }),
			item({
				payload: 'd',
				status: 403,
				blocked: true,
				verdict: 'blocked',
				userAgentBypass: { bypassed: true, tested: 1, hits: [] } as any,
			}),
			item({ payload: 'e', status: 302, verdict: 'passed', openRedirect: { location: '//evil.com', target: 'evil.com', via: 'location' } }),
			item({ payload: 'f', status: 200, blocked: false, verdict: 'passed', baselineNote: 'challenged_on_benign' }),
			item({ payload: 'g', status: 'ERR', error: 'timeout' }),
		];
		expect(selectRetestTargets(previous).map((r) => r.payload)).toEqual(['a', 'd', 'e']);
	});

	it('adds 404/5xx misses with includeMisses', () => {
		const previous = [item({ payload: 'a' }), item({ payload: 'c', status: 404, verdict: 'passed' }), item({ payload: 'x', status: 502, verdict: 'passed' })];
		expect(selectRetestTargets(previous, { includeMisses: true }).map((r) => r.payload)).toEqual(['a', 'c', 'x']);
	});

	it('does not count a soft-blocked 200 as open', () => {
		expect(isOpenFinding(item({ status: 200, blocked: true, verdict: 'blocked', baselineNote: 'custom_block_page' }))).toBe(false);
	});

	it('deduplicates repeated tests', () => {
		expect(selectRetestTargets([item({}), item({})])).toHaveLength(1);
	});
});

describe('summarizeRetest', () => {
	it('splits findings into closed, still open, inconclusive and not retested', () => {
		const targets = [item({ payload: 'closed' }), item({ payload: 'open' }), item({ payload: 'err' }), item({ payload: 'gone' }), item({ payload: 'ua' })];
		const current = [
			item({ payload: 'closed', status: 403, blocked: true, verdict: 'blocked' }),
			item({ payload: 'open', status: 200 }),
			item({ payload: 'err', status: 'ERR', error: 'timeout' }),
			item({
				payload: 'ua',
				status: 403,
				blocked: true,
				verdict: 'blocked',
				userAgentBypass: { bypassed: true, tested: 1, hits: [] } as any,
			}),
		];
		const s = summarizeRetest(targets, current);
		expect(s.total).toBe(5);
		expect(s.closed.map((e) => e.payload)).toEqual(['closed']);
		expect(s.stillOpen.map((e) => e.payload)).toEqual(['open', 'ua']);
		expect(s.inconclusive.map((e) => e.payload)).toEqual(['err']);
		expect(s.notRetested.map((e) => e.payload)).toEqual(['gone']);
		expect(s.closed[0].status).toBe(403);
	});
});

describe('handleApiCheckFiltered — onlyTests', () => {
	const run = (fetchStub: any, onlyTests?: Set<string>) =>
		handleApiCheckFiltered(
			'http://example.com/api',
			0,
			['GET', 'POST'],
			['SQL Injection', 'Sensitive Files'],
			undefined,
			false,
			undefined,
			false,
			false,
			false,
			false,
			false,
			false,
			undefined,
			undefined,
			{ fetch: fetchStub, quiet: true, pageSize: 100_000, ...(onlyTests ? { onlyTests } : {}) },
		);

	it('sends only the selected tests, and they keep the same keys', async () => {
		const okFetch = vi.fn(async () => new Response('ok', { status: 200 }));
		const full = await run(okFetch);
		expect(full.length).toBeGreaterThan(4);

		const sqli = full.find((r) => r.category === 'SQL Injection' && r.method === 'POST')!;
		const file = full.find((r) => r.category === 'Sensitive Files')!;
		const keys = retestKeys([sqli, file]);

		const blockFetch = vi.fn(async () => new Response('Forbidden', { status: 403 }));
		const retest = await run(blockFetch, keys);
		expect(blockFetch).toHaveBeenCalledTimes(2);
		expect(retest.map(scanResultKey).sort()).toEqual([...keys].sort());

		const summary = summarizeRetest([sqli, file], retest);
		expect(summary.closed).toHaveLength(2);
		expect(summary.stillOpen).toHaveLength(0);
	});

	it('sends nothing when no planned test matches', async () => {
		const fetchStub = vi.fn(async () => new Response('ok', { status: 200 }));
		const results = await run(fetchStub, new Set(['nope']));
		expect(results).toEqual([]);
		expect(fetchStub).not.toHaveBeenCalled();
	});
});
