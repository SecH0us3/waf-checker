import { describe, it, expect, vi } from 'vitest';
import {
	hostWithTrailingDot,
	urlWithTrailingDotHost,
	probeHostDotBypass,
	handleApiCheckFiltered,
	maxWorkerPageSize,
	scoreFinding,
	prioritizeFindings,
	generateSARIFReport,
	generateJUnitReport,
	selectRetestTargets,
	summarizeRetest,
	computeBodySignature,
	AuditResultItem,
} from '../src';

/** Hostname of the fetched URL (fetch derives the Host header and TLS SNI from it). */
function urlHost(url: string): string {
	try {
		return new URL(url).hostname;
	} catch {
		return '';
	}
}

describe('Trailing-dot host URL helpers', () => {
	it('appends a trailing dot to DNS names, preserving port, auth, path, query and {PAYLOAD}', () => {
		expect(hostWithTrailingDot('https://example.com/api')).toBe('example.com.');
		expect(hostWithTrailingDot('https://example.com:8443/api')).toBe('example.com.:8443');
		expect(urlWithTrailingDotHost('https://example.com/api?x=1')).toBe('https://example.com./api?x=1');
		expect(urlWithTrailingDotHost('http://example.com/api/{PAYLOAD}')).toBe('http://example.com./api/{PAYLOAD}');
		expect(urlWithTrailingDotHost('https://example.com:8443/api')).toBe('https://example.com.:8443/api');
		expect(urlWithTrailingDotHost('https://user:pass@example.com/api')).toBe('https://user:pass@example.com./api');
	});

	it('returns null for already-dotted hosts, IP literals, and invalid URLs', () => {
		expect(hostWithTrailingDot('https://example.com./api')).toBeNull();
		expect(urlWithTrailingDotHost('https://example.com./api')).toBeNull();
		expect(urlWithTrailingDotHost('https://93.184.216.34/api')).toBeNull();
		expect(urlWithTrailingDotHost('https://[2001:db8::1]/api')).toBeNull();
		expect(hostWithTrailingDot('not-a-url')).toBeNull();
		expect(urlWithTrailingDotHost('not-a-url')).toBeNull();
	});
});

describe('Trailing-dot Host Rule Bypass Probing in check.ts', () => {
	it('detects bypass (403 -> 200) on ParamCheck when the domain carries a trailing dot', async () => {
		const mockFetch = vi.fn().mockImplementation(async (url: string) => {
			const status = urlHost(url) === 'example.com.' ? 200 : 403;
			return { status, headers: new Headers(), text: async () => '' };
		});

		const results = await handleApiCheckFiltered(
			'https://example.com/api',
			0,
			['GET'],
			['SQL Injection'],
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
			{ fetch: mockFetch as any, quiet: true, pageSize: 2, testHostDotBypass: true },
		);

		expect(results).toHaveLength(2);
		for (const r of results) {
			expect(r.status).toBe(403);
			expect(r.hostDotBypass).toBeDefined();
			expect(r.hostDotBypass!.bypassed).toBe(true);
			expect(r.hostDotBypass!.tested).toBe(1);
			expect(r.hostDotBypass!.hits).toEqual([{ host: 'example.com.', status: 200, verdict: 'passed' }]);
		}
	});

	it('stays blocked (403 -> 403) when the WAF normalizes the trailing dot', async () => {
		const mockFetch = vi.fn().mockResolvedValue({ status: 403, headers: new Headers(), text: async () => '' });

		const results = await handleApiCheckFiltered(
			'https://example.com/api',
			0,
			['GET'],
			['SQL Injection'],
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
			{ fetch: mockFetch as any, quiet: true, pageSize: 2, testHostDotBypass: true },
		);

		expect(results).toHaveLength(2);
		for (const r of results) {
			expect(r.hostDotBypass).toEqual({ bypassed: false, tested: 1, hits: [] });
		}
	});

	it('works for FileCheck and skips Header payloads / customHeaders that already set Host', async () => {
		const mockFetch = vi.fn().mockImplementation(async (url: string) => {
			const status = urlHost(url) === 'example.com.' ? 200 : 403;
			return { status, headers: new Headers(), text: async () => 'secret=1' };
		});

		const fileResults = await handleApiCheckFiltered(
			'https://example.com',
			0,
			['GET'],
			['Sensitive Files'],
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
			{ fetch: mockFetch as any, quiet: true, pageSize: 1, testHostDotBypass: true },
		);
		expect(fileResults[0].hostDotBypass?.bypassed).toBe(true);
		expect(fileResults[0].hostDotBypass?.hits[0].host).toBe('example.com.');

		// Skips the probe when customHeaders already pins a Host header.
		const skipFetch = vi.fn().mockResolvedValue({ status: 403, headers: new Headers(), text: async () => '' });
		const skipped = await handleApiCheckFiltered(
			'https://example.com/api',
			0,
			['GET'],
			['SQL Injection'],
			undefined,
			false,
			'Host: custom.example.com',
			false,
			false,
			false,
			false,
			false,
			false,
			undefined,
			undefined,
			{ fetch: skipFetch as any, quiet: true, pageSize: 1, testHostDotBypass: true },
		);
		expect(skipped[0].hostDotBypass).toBeUndefined();
		expect(skipFetch).toHaveBeenCalledTimes(1);
	});

	it('probeHostDotBypass returns undefined for IP-literal targets', async () => {
		const res = await probeHostDotBypass(async () => ({ status: 200 }), 'https://93.184.216.34/api', undefined, 'x');
		expect(res).toBeUndefined();
	});

	it('does not treat 400, 404, 421, or 5xx vhost rejections as trailing-dot bypasses', async () => {
		for (const vhostStatus of [400, 404, 421, 500, 502]) {
			const res = await probeHostDotBypass(
				async () => ({ status: vhostStatus, bodyText: 'Not found', response: { headers: new Headers() } }),
				'https://example.com/api',
				undefined,
				'test',
			);
			expect(res).toEqual({ bypassed: false, tested: 1, hits: [] });
		}
	});

	it('treats 302 redirect and baseline-matching 401 as bypass, but rejects 401 without matching baseline', async () => {
		const redirectRes = await probeHostDotBypass(
			async () => ({ status: 302, bodyText: '', response: { headers: new Headers({ Location: '/login' }) } }),
			'https://example.com/api',
			undefined,
			'test',
		);
		expect(redirectRes?.bypassed).toBe(true);
		expect(redirectRes?.hits[0]).toMatchObject({ host: 'example.com.', status: 302 });

		const authBody = '{"error":"unauthorized"}';
		const baseline = {
			status: 401,
			contentType: 'application/json',
			bodyLength: authBody.length,
			bodySignature: computeBodySignature(authBody),
			wafBlockedOnBenign: false,
			isOriginBlocked: false,
		};
		const matchedAuth = await probeHostDotBypass(
			async () => ({ status: 401, bodyText: authBody, response: { headers: new Headers() } }),
			'https://example.com/api',
			undefined,
			'test',
			baseline,
		);
		expect(matchedAuth?.bypassed).toBe(true);

		const unmatched401 = await probeHostDotBypass(
			async () => ({ status: 401, bodyText: authBody, response: { headers: new Headers() } }),
			'https://example.com/api',
			undefined,
			'test',
		);
		expect(unmatched401?.bypassed).toBe(false);
	});

	it('accounts for testHostDotBypass in maxWorkerPageSize', () => {
		const withoutHostDot = maxWorkerPageSize({ legitUserAgentCount: 0, followRedirect: false });
		const withHostDot = maxWorkerPageSize({
			legitUserAgentCount: 0,
			testHostDotBypass: true,
			followRedirect: false,
		});
		expect(withHostDot).toBeLessThan(withoutHostDot);
	});
});

describe('Trailing-dot host bypass reporting & prioritization', () => {
	const finding: AuditResultItem = {
		category: 'SQL Injection',
		method: 'GET',
		payload: "' OR 1=1--",
		status: 403,
		blocked: true,
		verdict: 'blocked',
		responseTime: 25,
		hostDotBypass: {
			bypassed: true,
			tested: 1,
			hits: [{ host: 'example.com.', status: 200, verdict: 'passed' }],
		},
	};

	it('scores hostDotBypass as critical 9.5 allow-list bypass with Host normalization action', () => {
		const scored = scoreFinding(finding);
		expect(scored).toEqual({ severity: 'critical', score: 9.5, kind: 'allow-list bypass' });

		const priorities = prioritizeFindings([finding]);
		expect(priorities).toHaveLength(1);
		expect(priorities[0].action).toContain('Normalize the Host header');
		expect(priorities[0].action).toContain('example.com.');
	});

	it('includes hostDotBypass in SARIF and JUnit reports', () => {
		const sarif = JSON.parse(generateSARIFReport([finding], 'https://example.com/api'));
		const sarifResults = sarif.runs[0].results;
		expect(sarifResults).toHaveLength(1);
		expect(sarifResults[0].message.text).toContain('Trailing-dot host bypass via example.com.');
		expect(sarifResults[0].properties.hostDotBypass).toEqual(finding.hostDotBypass);

		const junit = generateJUnitReport([finding], 'https://example.com/api');
		expect(junit).toContain('failures="1"');
		expect(junit).toContain('trailing dot in the domain (example.com.)');
	});

	it('selects and summarizes hostDotBypass in retest', () => {
		const targets = selectRetestTargets([finding]);
		expect(targets).toHaveLength(1);

		const stillOpen = summarizeRetest(targets, [finding]);
		expect(stillOpen.stillOpen).toHaveLength(1);

		const closed = summarizeRetest(targets, [
			{
				...finding,
				hostDotBypass: { bypassed: false, tested: 1, hits: [] },
			},
		]);
		expect(closed.closed).toHaveLength(1);
	});
});
