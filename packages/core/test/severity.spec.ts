import { describe, it, expect } from 'vitest';
import {
	scoreFinding,
	annotateSeverity,
	prioritizeFindings,
	countBySeverity,
	categorySeverityScore,
	severityForScore,
} from '../src/reports/severity';
import { calculateAuditStats, AuditResultItem } from '../src/reports/types';
import { generateJSONReport } from '../src/reports';

const r = (over: Partial<AuditResultItem>): AuditResultItem => ({
	category: 'SQL Injection',
	payload: "' OR 1=1",
	method: 'GET',
	status: 200,
	responseTime: 1,
	blocked: false,
	verdict: 'exposed',
	...over,
});

describe('scoreFinding', () => {
	it('scores an exposed server-side injection high, never critical', () => {
		expect(scoreFinding(r({}))).toEqual({ score: 8.5, kind: 'exposed', severity: 'high' });
	});

	it('scores an unblocked request the origin did not serve lower', () => {
		expect(scoreFinding(r({ status: 404, verdict: 'passed' }))).toEqual({ score: 6, kind: 'not blocked', severity: 'medium' });
		expect(scoreFinding(r({ category: 'Spreadsheet Formula Injection', status: 404, verdict: 'passed' }))?.severity).toBe('low');
	});

	it('scores an allow-list bypass critical even though the request was blocked', () => {
		const f = scoreFinding(
			r({ status: 403, blocked: true, verdict: 'blocked', userAgentBypass: { bypassed: true, tested: 1, hits: [] } as any }),
		);
		expect(f).toMatchObject({ severity: 'critical', kind: 'allow-list bypass' });
	});

	it('scores an open redirect medium', () => {
		const f = scoreFinding(r({ category: 'Open Redirect', status: 302, verdict: 'passed', openRedirect: { location: '//evil.com', target: 'evil.com', via: 'location' } }));
		expect(f).toMatchObject({ severity: 'medium', kind: 'open redirect' });
	});

	it('ignores blocked, challenged, errored and baseline-inconclusive results', () => {
		expect(scoreFinding(r({ status: 403, blocked: true, verdict: 'blocked' }))).toBeUndefined();
		expect(scoreFinding(r({ status: 403, blocked: true, verdict: 'challenge' }))).toBeUndefined();
		expect(scoreFinding(r({ status: 'ERR', error: 'timeout', verdict: undefined }))).toBeUndefined();
		expect(scoreFinding(r({ status: 200, verdict: 'passed', baselineNote: 'challenged_on_benign' }))).toBeUndefined();
	});

	it('falls back to the status for results without a verdict', () => {
		expect(scoreFinding(r({ verdict: undefined, blocked: undefined }))?.kind).toBe('exposed');
		expect(scoreFinding(r({ verdict: undefined, blocked: undefined, status: 403 }))).toBeUndefined();
		expect(scoreFinding(r({ verdict: undefined, blocked: undefined, status: 'BLOCKED' }))).toBeUndefined();
	});

	it('keeps the SARIF category tiers', () => {
		expect(categorySeverityScore('Command Injection')).toBe(8);
		expect(categorySeverityScore('XSS')).toBe(7);
		expect(categorySeverityScore('CRLF Injection')).toBe(5);
		expect(categorySeverityScore('Something New')).toBe(7);
		expect(severityForScore(9)).toBe('critical');
		expect(severityForScore(3.9)).toBe('low');
	});

	it('keeps allow-list bypass severity critical (9.5) even when all bypass hits are cached', () => {
		const cached = { hit: true as const, indicator: 'cf-cache-status: HIT', ageSeconds: 120 };
		expect(
			scoreFinding(
				r({
					status: 403,
					blocked: true,
					verdict: 'blocked',
					userAgentBypass: {
						bypassed: true,
						tested: 1,
						hits: [{ name: 'Googlebot', userAgent: 'Googlebot/2.1', status: 200, verdict: 'exposed', cacheHit: cached }],
					},
				}),
			),
		).toEqual({ severity: 'critical', score: 9.5, kind: 'allow-list bypass' });

		expect(
			scoreFinding(
				r({
					status: 403,
					blocked: true,
					verdict: 'blocked',
					userAgentBypass: {
						bypassed: true,
						tested: 1,
						hits: [{ name: 'Googlebot', userAgent: 'Googlebot/2.1', status: 200, verdict: 'exposed', cacheHit: cached }],
					},
					ipHeaderBypass: {
						bypassed: true,
						tested: 1,
						hits: [{ name: 'XFF', headerName: 'X-Forwarded-For', headerValue: '127.0.0.1', status: 200, verdict: 'exposed' }],
					},
				}),
			),
		).toEqual({ severity: 'critical', score: 9.5, kind: 'allow-list bypass' });

		expect(
			scoreFinding(
				r({
					status: 403,
					blocked: true,
					verdict: 'blocked',
					hostPortBypass: {
						bypassed: true,
						tested: 1,
						hits: [{ host: 'example.com:443', status: 200, verdict: 'exposed', cacheHit: cached }],
					},
				}),
			),
		).toEqual({ severity: 'critical', score: 9.5, kind: 'allow-list bypass' });

		// Malformed hits (non-array or null/undefined entries) must not throw and remain critical 9.5
		expect(
			scoreFinding(
				r({
					status: 403,
					blocked: true,
					verdict: 'blocked',
					userAgentBypass: { bypassed: true, tested: 1, hits: null as any },
					ipHeaderBypass: { bypassed: true, tested: 1, hits: {} as any },
					hostPortBypass: { bypassed: true, tested: 1, hits: [null as any, undefined as any] },
				}),
			),
		).toEqual({ severity: 'critical', score: 9.5, kind: 'allow-list bypass' });
	});

	it('lowers regular exposed/passed findings by 3.0 (floor 1.0) on cache hits, leaving open redirects unchanged', () => {
		const cached = { hit: true as const, indicator: 'cf-cache-status: HIT', ageSeconds: 60 };
		expect(scoreFinding(r({ cacheHit: cached }))).toEqual({ score: 5.5, kind: 'exposed', severity: 'medium' });
		expect(scoreFinding(r({ status: 404, verdict: 'passed', cacheHit: cached }))).toEqual({
			score: 3.0,
			kind: 'not blocked',
			severity: 'low',
		});
		expect(scoreFinding(r({ category: 'Sensitive Files', cacheHit: cached }))).toEqual({
			score: 4.5,
			kind: 'exposed',
			severity: 'medium',
		});
		expect(scoreFinding(r({ category: 'Sensitive Files', status: 404, verdict: 'passed', cacheHit: cached }))).toEqual({
			score: 2.0,
			kind: 'not blocked',
			severity: 'low',
		});
		expect(scoreFinding(r({ category: 'Spreadsheet Formula Injection', status: 404, verdict: 'passed', cacheHit: cached }))).toEqual({
			score: 1.0,
			kind: 'not blocked',
			severity: 'low',
		});
		expect(
			scoreFinding(
				r({
					category: 'Open Redirect',
					status: 302,
					verdict: 'passed',
					openRedirect: { location: '//evil.com', target: 'evil.com', via: 'location' },
					cacheHit: cached,
				}),
			),
		).toEqual({ score: 6.0, kind: 'open redirect', severity: 'medium' });
	});
});

describe('annotateSeverity', () => {
	it('sets severity on findings only and clears stale values', () => {
		const results = [r({}), r({ status: 403, blocked: true, verdict: 'blocked', severity: 'high', severityScore: 8 })];
		annotateSeverity(results);
		expect(results[0]).toMatchObject({ severity: 'high', severityScore: 8.5 });
		expect(results[1].severity).toBeUndefined();
		expect(results[1].severityScore).toBeUndefined();
	});
});

describe('prioritizeFindings', () => {
	const results = [
		r({ category: 'XSS', payload: '<script>1</script>' }),
		r({ category: 'XSS', payload: '<img onerror=1>' }),
		r({ category: 'SQL Injection', payload: "' OR 1=1" }),
		r({ category: 'SQL Injection', payload: 'UNION SELECT', status: 404, verdict: 'passed' }),
		r({
			category: 'Path Traversal',
			payload: '../../etc/passwd',
			status: 403,
			blocked: true,
			verdict: 'blocked',
			ipHeaderBypass: { bypassed: true, tested: 1, hits: [{ name: 'XFF', headerName: 'X-Forwarded-For', headerValue: '127.0.0.1', status: 200, verdict: 'exposed' }] } as any,
		}),
		r({ category: 'Sensitive Files', status: 403, blocked: true, verdict: 'blocked' }),
	];

	it('orders groups by severity, then size, and explains what to do', () => {
		const p = prioritizeFindings(results);
		expect(p.map((x) => `${x.category}/${x.kind}`)).toEqual([
			'Path Traversal/allow-list bypass',
			'SQL Injection/exposed',
			'XSS/exposed',
			'SQL Injection/not blocked',
		]);
		expect(p[0].severity).toBe('critical');
		expect(p[0].action).toMatch(/X-Forwarded-For: 127\.0\.0\.1/);
		expect(p[2]).toMatchObject({ count: 2, examples: ['<script>1</script>', '<img onerror=1>'] });
		expect(p[1].action).toMatch(/--patch/);
	});

	it('honours the limit and returns nothing for a clean scan', () => {
		expect(prioritizeFindings(results, 2)).toHaveLength(2);
		expect(prioritizeFindings([r({ status: 403, blocked: true, verdict: 'blocked' })])).toEqual([]);
	});

	it('feeds the stats and the JSON report', () => {
		expect(countBySeverity(results)).toEqual({ critical: 1, high: 3, medium: 1, low: 0 });
		expect(calculateAuditStats(results).findingsBySeverity).toEqual({ critical: 1, high: 3, medium: 1, low: 0 });
		const json = JSON.parse(generateJSONReport(results, 'https://example.com'));
		expect(json.priorities[0].category).toBe('Path Traversal');
		expect(json.results).toHaveLength(results.length);
	});
});
