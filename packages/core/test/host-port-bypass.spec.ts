import { describe, it, expect, vi } from 'vitest';
import {
	hostWithExplicitDefaultPort,
	urlWithExplicitDefaultPort,
	probeHostPortBypass,
	handleApiCheckFiltered,
	sendRequest,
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

function readHeader(options: any, name: string): string | undefined {
	const h = options?.headers;
	if (!h) return undefined;
	if (typeof h.get === 'function') return h.get(name) ?? undefined;
	const foundKey = Object.keys(h).find((k) => k.toLowerCase() === name.toLowerCase());
	return foundKey ? h[foundKey] : undefined;
}

describe('Host:port URL helpers', () => {
	it('computes explicit default port for https, http, IPv6, and already-explicit default port', () => {
		expect(hostWithExplicitDefaultPort('https://example.com/api')).toBe('example.com:443');
		expect(hostWithExplicitDefaultPort('http://example.com/api')).toBe('example.com:80');
		expect(hostWithExplicitDefaultPort('https://example.com:443/api')).toBe('example.com:443');
		expect(hostWithExplicitDefaultPort('http://example.com:80/api')).toBe('example.com:80');
		expect(hostWithExplicitDefaultPort('https://[2001:db8::1]/api')).toBe('[2001:db8::1]:443');
	});

	it('returns null for non-default ports or invalid URLs', () => {
		expect(hostWithExplicitDefaultPort('https://example.com:8443/api')).toBeNull();
		expect(hostWithExplicitDefaultPort('http://example.com:8080/api')).toBeNull();
		expect(hostWithExplicitDefaultPort('ftp://example.com/file')).toBeNull();
		expect(hostWithExplicitDefaultPort('not-a-url')).toBeNull();
	});

	it('rewrites URL with explicit default port without double-appending ports and preserves {PAYLOAD}', () => {
		expect(urlWithExplicitDefaultPort('https://example.com/api?x=1')).toBe('https://example.com:443/api?x=1');
		expect(urlWithExplicitDefaultPort('https://example.com:443/api')).toBe('https://example.com:443/api');
		expect(urlWithExplicitDefaultPort('http://example.com/api/{PAYLOAD}')).toBe('http://example.com:80/api/{PAYLOAD}');
		expect(urlWithExplicitDefaultPort('https://example.com:8443/api')).toBeNull();
		expect(urlWithExplicitDefaultPort('https://[::1]/api')).toBe('https://[::1]:443/api');
		expect(urlWithExplicitDefaultPort('https://[2001:db8::1]/api?x=1')).toBe('https://[2001:db8::1]:443/api?x=1');
		expect(urlWithExplicitDefaultPort('https://user:pass@example.com/api')).toBe('https://user:pass@example.com:443/api');
	});
});

describe('Host:port Rule Bypass Probing in check.ts', () => {
	it('detects bypass (403 -> 200) on ParamCheck when Host has explicit :443', async () => {
		const mockFetch = vi.fn().mockImplementation(async (_url: string, options: any) => {
			const host = readHeader(options, 'Host');
			const status = host === 'example.com:443' ? 200 : 403;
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
			{ fetch: mockFetch as any, quiet: true, pageSize: 2, testHostPortBypass: true },
		);

		expect(results).toHaveLength(2);
		for (const r of results) {
			expect(r.status).toBe(403);
			expect(r.hostPortBypass).toBeDefined();
			expect(r.hostPortBypass!.bypassed).toBe(true);
			expect(r.hostPortBypass!.tested).toBe(1);
			expect(r.hostPortBypass!.hits).toEqual([{ host: 'example.com:443', status: 200, verdict: 'passed' }]);
		}
	});

	it('stays blocked (403 -> 403) when WAF normalizes Host:port', async () => {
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
			{ fetch: mockFetch as any, quiet: true, pageSize: 2, testHostPortBypass: true },
		);

		expect(results).toHaveLength(2);
		for (const r of results) {
			expect(r.hostPortBypass).toEqual({ bypassed: false, tested: 1, hits: [] });
		}
	});

	it('skips probe when target URL uses a non-default port like :8443', async () => {
		const mockFetch = vi.fn().mockResolvedValue({ status: 403, headers: new Headers(), text: async () => '' });

		const results = await handleApiCheckFiltered(
			'https://example.com:8443/api',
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
			{ fetch: mockFetch as any, quiet: true, pageSize: 2, testHostPortBypass: true },
		);

		expect(results).toHaveLength(2);
		expect(mockFetch).toHaveBeenCalledTimes(2);
		for (const r of results) {
			expect(r.hostPortBypass).toBeUndefined();
		}
	});

	it('works for FileCheck and skips Header payloads that already specify Host', async () => {
		const mockFetch = vi.fn().mockImplementation(async (_url: string, options: any) => {
			const host = readHeader(options, 'Host');
			const status = host === 'example.com:80' ? 200 : 403;
			return { status, headers: new Headers(), text: async () => 'secret=1' };
		});

		const fileResults = await handleApiCheckFiltered(
			'http://example.com',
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
			{ fetch: mockFetch as any, quiet: true, pageSize: 1, testHostPortBypass: true },
		);
		expect(fileResults[0].hostPortBypass?.bypassed).toBe(true);
		expect(fileResults[0].hostPortBypass?.hits[0].host).toBe('example.com:80');

		// Header check works normally, and skips hostPortBypass when Host is already set
		const headerResults = await handleApiCheckFiltered(
			'https://example.com',
			0,
			['GET'],
			['IP Bypass'],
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
			{ fetch: mockFetch as any, quiet: true, pageSize: 1, testHostPortBypass: true },
		);
		expect(headerResults).toHaveLength(1);
		expect(headerResults[0].hostPortBypass?.bypassed).toBe(false);

		const headerPayloadFetch = vi.fn().mockResolvedValue({ status: 403, headers: new Headers(), text: async () => '' });
		const skippedHeaderResults = await handleApiCheckFiltered(
			'https://example.com',
			0,
			['GET'],
			['IP Bypass'],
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
			{ fetch: headerPayloadFetch as any, quiet: true, pageSize: 1, testHostPortBypass: true },
		);
		expect(skippedHeaderResults).toHaveLength(1);
		expect(skippedHeaderResults[0].hostPortBypass).toBeUndefined();
		expect(headerPayloadFetch).toHaveBeenCalledTimes(1);
	});

	it('probeHostPortBypass returns undefined on non-default port', async () => {
		const res = await probeHostPortBypass(async () => ({ status: 200 }), 'https://example.com:8443', undefined, 'x');
		expect(res).toBeUndefined();
	});

	it('does not treat 400, 404, 421, or 5xx vhost rejections as Host:port bypasses', async () => {
		for (const vhostStatus of [400, 404, 421, 500, 502]) {
			const res = await probeHostPortBypass(
				async () => ({ status: vhostStatus, bodyText: 'Not found', response: { headers: new Headers() } }),
				'https://example.com/api',
				undefined,
				'test',
			);
			expect(res).toEqual({ bypassed: false, tested: 1, hits: [] });
		}
	});

	it('treats 302 redirect and baseline-matching 401 as bypass, but rejects 401 without matching baseline', async () => {
		const redirectRes = await probeHostPortBypass(
			async () => ({ status: 302, bodyText: '', response: { headers: new Headers({ Location: '/login' }) } }),
			'https://example.com/api',
			undefined,
			'test',
		);
		expect(redirectRes?.bypassed).toBe(true);
		expect(redirectRes?.hits[0]).toMatchObject({ host: 'example.com:443', status: 302 });

		const authBody = '{"error":"unauthorized"}';
		const baseline = {
			status: 401,
			contentType: 'application/json',
			bodyLength: authBody.length,
			bodySignature: computeBodySignature(authBody),
			wafBlockedOnBenign: false,
			isOriginBlocked: false,
		};
		const matchedAuth = await probeHostPortBypass(
			async () => ({ status: 401, bodyText: authBody, response: { headers: new Headers() } }),
			'https://example.com/api',
			undefined,
			'test',
			baseline,
		);
		expect(matchedAuth?.bypassed).toBe(true);

		const unmatched401 = await probeHostPortBypass(
			async () => ({ status: 401, bodyText: authBody, response: { headers: new Headers() } }),
			'https://example.com/api',
			undefined,
			'test',
		);
		expect(unmatched401?.bypassed).toBe(false);
	});

	it('skips hostPortBypass on ParamCheck and FileCheck when customHeaders already sets Host', async () => {
		const mockFetch = vi.fn().mockResolvedValue({ status: 403, headers: new Headers(), text: async () => '' });

		const paramRes = await handleApiCheckFiltered(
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
			{ fetch: mockFetch as any, quiet: true, pageSize: 1, testHostPortBypass: true },
		);
		expect(paramRes[0].hostPortBypass).toBeUndefined();

		const fileRes = await handleApiCheckFiltered(
			'https://example.com',
			0,
			['GET'],
			['Sensitive Files'],
			undefined,
			false,
			'host: custom.example.com',
			false,
			false,
			false,
			false,
			false,
			false,
			undefined,
			undefined,
			{ fetch: mockFetch as any, quiet: true, pageSize: 1, testHostPortBypass: true },
		);
		expect(fileRes[0].hostPortBypass).toBeUndefined();
		expect(mockFetch).toHaveBeenCalledTimes(2);
	});

	it('accounts for testHostPortBypass in maxWorkerPageSize', () => {
		const withoutHostPort = maxWorkerPageSize({ legitUserAgentCount: 0, followRedirect: false });
		const withHostPort = maxWorkerPageSize({
			legitUserAgentCount: 0,
			testHostPortBypass: true,
			followRedirect: false,
		});
		expect(withHostPort).toBeLessThan(withoutHostPort);
	});

	it('updates Host to :443 on same-host http->https redirect and drops Host on subdomain redirect', async () => {
		const seenHosts: Array<string | undefined> = [];
		const mockFetch = vi.fn().mockImplementation(async (url: string, options: any) => {
			seenHosts.push(readHeader(options, 'Host'));
			const parsed = new URL(url);
			if (parsed.protocol === 'http:' && parsed.hostname === 'example.com') {
				return { status: 301, headers: new Headers({ Location: 'https://example.com/api' }), text: async () => '' };
			}
			if (parsed.origin === 'https://example.com' && parsed.pathname === '/api') {
				return { status: 302, headers: new Headers({ Location: 'https://www.example.com/api' }), text: async () => '' };
			}
			return { status: 200, headers: new Headers(), text: async () => 'ok' };
		});

		const res = await sendRequest(
			'http://example.com:80/api',
			'GET',
			undefined,
			{ Host: 'example.com:80' },
			undefined,
			true,
			false,
			undefined,
			undefined,
			{ fetch: mockFetch as any, quiet: true },
		);

		expect(res.status).toBe(200);
		expect(seenHosts).toEqual(['example.com:80', 'example.com:443', undefined]);
	});
});

describe('Host:port bypass reporting & prioritization', () => {
	const finding: AuditResultItem = {
		category: 'SQL Injection',
		method: 'GET',
		payload: "' OR 1=1--",
		status: 403,
		blocked: true,
		verdict: 'blocked',
		responseTime: 25,
		hostPortBypass: {
			bypassed: true,
			tested: 1,
			hits: [{ host: 'example.com:443', status: 200, verdict: 'passed' }],
		},
	};

	it('scores hostPortBypass as critical 9.5 allow-list bypass with Host normalization action', () => {
		const scored = scoreFinding(finding);
		expect(scored).toEqual({ severity: 'critical', score: 9.5, kind: 'allow-list bypass' });

		const priorities = prioritizeFindings([finding]);
		expect(priorities).toHaveLength(1);
		expect(priorities[0].action).toContain('Normalize the Host header');
		expect(priorities[0].action).toContain('example.com:443');
	});

	it('includes hostPortBypass in SARIF and JUnit reports', () => {
		const sarif = JSON.parse(generateSARIFReport([finding], 'https://example.com/api'));
		const sarifResults = sarif.runs[0].results;
		expect(sarifResults).toHaveLength(1);
		expect(sarifResults[0].message.text).toContain('Host:port bypass via example.com:443');
		expect(sarifResults[0].properties.hostPortBypass).toEqual(finding.hostPortBypass);

		const junit = generateJUnitReport([finding], 'https://example.com/api');
		expect(junit).toContain('failures="1"');
		expect(junit).toContain('explicit port in Host header (example.com:443)');
	});

	it('selects and summarizes hostPortBypass in retest', () => {
		const targets = selectRetestTargets([finding]);
		expect(targets).toHaveLength(1);

		const stillOpen = summarizeRetest(targets, [finding]);
		expect(stillOpen.stillOpen).toHaveLength(1);

		const closed = summarizeRetest(targets, [
			{
				...finding,
				hostPortBypass: { bypassed: false, tested: 1, hits: [] },
			},
		]);
		expect(closed.closed).toHaveLength(1);
	});

	it('combines multiple bypass reasons in SARIF and JUnit failure messages', () => {
		const combined: AuditResultItem = {
			...finding,
			ipHeaderBypass: {
				bypassed: true,
				tested: 1,
				hits: [{ name: 'XFF-Loopback', headerName: 'X-Forwarded-For', headerValue: '127.0.0.1', status: 200, verdict: 'passed' }],
			},
		};
		const sarif = JSON.parse(generateSARIFReport([combined], 'https://example.com/api'));
		const msg = sarif.runs[0].results[0].message.text;
		expect(msg).toContain('IP Header bypass via X-Forwarded-For: 127.0.0.1');
		expect(msg).toContain('Host:port bypass via example.com:443');

		const junit = generateJUnitReport([combined], 'https://example.com/api');
		expect(junit).toContain('request allowed under a trusted IP header (X-Forwarded-For: 127.0.0.1); request allowed with explicit port in Host header (example.com:443)');
	});
});
