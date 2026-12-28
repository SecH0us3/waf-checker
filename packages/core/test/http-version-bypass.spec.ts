import { describe, it, expect, vi } from 'vitest';
import {
	alternateHttpVersionsForUrl,
	probeHttpVersionBypass,
	handleApiCheckFiltered,
	maxWorkerPageSize,
	scoreFinding,
	prioritizeFindings,
	generateSARIFReport,
	generateJUnitReport,
	selectRetestTargets,
	summarizeRetest,
	buildCurlCommand,
	formatRawHttpRequest,
	buildInspectorVariants,
	getBypassHits,
	getEffectiveDisplayStatus,
	stripExchangeFromResult,
	computeBodySignature,
	AuditResultItem,
	HttpProtocolVersion,
} from '../src';

describe('alternateHttpVersionsForUrl', () => {
	it('returns HTTP/2 and HTTP/1.0 for https://', () => {
		expect(alternateHttpVersionsForUrl('https://example.com/api')).toEqual(['HTTP/2', 'HTTP/1.0']);
	});

	it('returns only HTTP/1.0 for http://', () => {
		expect(alternateHttpVersionsForUrl('http://example.com/api')).toEqual(['HTTP/1.0']);
	});

	it('returns empty array for unsupported or invalid URLs', () => {
		expect(alternateHttpVersionsForUrl('ftp://example.com/file')).toEqual([]);
		expect(alternateHttpVersionsForUrl('not-a-url')).toEqual([]);
	});
});

describe('probeHttpVersionBypass', () => {
	it('detects 403 -> 200 bypass over HTTP/2 and preserves cacheHit and exchange.request.httpVersion', async () => {
		const info = await probeHttpVersionBypass(
			async (version) => {
				if (version === 'HTTP/2') {
					return {
						status: 200,
						bodyText: '<html>ok</html>',
						response: { headers: new Headers({ 'cf-cache-status': 'HIT' }) },
						exchange: {
							request: { method: 'GET', url: 'https://example.com/api?test=1', headers: {} },
							response: { status: 200, headers: { 'cf-cache-status': 'HIT' }, body: 'ok' },
						},
					};
				}
				return { status: 403, bodyText: 'blocked', response: { headers: new Headers() } };
			},
			['HTTP/2', 'HTTP/1.0'],
			undefined,
			"' OR 1=1--",
		);

		expect(info).toBeDefined();
		expect(info!.bypassed).toBe(true);
		expect(info!.tested).toBe(2);
		expect(info!.hits).toHaveLength(1);
		expect(info!.hits[0].version).toBe('HTTP/2');
		expect(info!.hits[0].status).toBe(200);
		expect(info!.hits[0].cacheHit?.hit).toBe(true);
		expect(info!.hits[0].exchange?.request.httpVersion).toBe('HTTP/2');
	});

	it('filters out protocol/routing rejection statuses (400, 404, 421, 426, 505, 5xx) and ERR', async () => {
		for (const status of [400, 404, 421, 426, 500, 502, 505, 'ERR'] as const) {
			const info = await probeHttpVersionBypass(
				async () => ({ status, bodyText: 'error', response: { headers: new Headers() } }),
				['HTTP/2', 'HTTP/1.0'],
				undefined,
				'payload',
			);
			expect(info?.bypassed, `status ${status} must not be counted as bypass`).toBe(false);
			expect(info?.hits).toHaveLength(0);
		}
	});

	it('counts non-2xx/3xx status when it structurally matches a non-blocked baseline', async () => {
		const body = '<html>item not found on app</html>';
		const baseline = {
			status: 404,
			bodyLength: body.length,
			bodySignature: computeBodySignature(body),
			wafBlockedOnBenign: false,
		};
		// 404 is explicitly filtered as protocol rejection; test 410 Gone instead.
		const goneBody = '<html>resource gone</html>';
		const goneBaseline = {
			status: 410,
			bodyLength: goneBody.length,
			bodySignature: computeBodySignature(goneBody),
			wafBlockedOnBenign: false,
		};
		const info = await probeHttpVersionBypass(
			async () => ({ status: 410, bodyText: goneBody, response: { headers: new Headers() } }),
			['HTTP/1.0'],
			undefined,
			'payload',
			goneBaseline,
		);
		expect(info?.bypassed).toBe(true);
		expect(info?.hits[0].status).toBe(410);

		const info404 = await probeHttpVersionBypass(
			async () => ({ status: 404, bodyText: body, response: { headers: new Headers() } }),
			['HTTP/1.0'],
			undefined,
			'payload',
			baseline,
		);
		expect(info404?.bypassed).toBe(false);
	});
});

describe('HTTP version bypass integration in check.ts', () => {
	it('runs probeHttpVersionBypass on blocked ParamCheck when httpVersionFetch is provided', async () => {
		const mockFetch = vi.fn().mockResolvedValue({ status: 403, headers: new Headers(), text: async () => '' });
		const httpVersionFetch = vi.fn().mockImplementation(async (version: HttpProtocolVersion) => ({
			status: version === 'HTTP/1.0' ? 200 : 403,
			headers: new Headers(),
			text: async () => (version === 'HTTP/1.0' ? 'bypassed' : 'blocked'),
		}));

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
			{
				fetch: mockFetch as any,
				quiet: true,
				pageSize: 1,
				testHttpVersionBypass: true,
				httpVersionFetch: httpVersionFetch as any,
				includeExchange: true,
			},
		);

		expect(results).toHaveLength(1);
		expect(results[0].status).toBe(403);
		expect(results[0].httpVersionBypass?.bypassed).toBe(true);
		expect(results[0].httpVersionBypass?.tested).toBe(2);
		expect(results[0].httpVersionBypass?.hits[0].version).toBe('HTTP/1.0');
		expect(results[0].httpVersionBypass?.hits[0].exchange?.request.httpVersion).toBe('HTTP/1.0');
	});

	it('is a safe no-op when httpVersionFetch is omitted (Cloudflare Workers)', async () => {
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
			{
				fetch: mockFetch as any,
				quiet: true,
				pageSize: 1,
				isWorker: true,
				testHttpVersionBypass: true,
			},
		);

		expect(results).toHaveLength(1);
		expect(results[0].httpVersionBypass).toBeUndefined();
		expect(mockFetch).toHaveBeenCalledTimes(1);
	});

	it('silently skips expected HttpVersionSkipError without noisy console.error', async () => {
		const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
		try {
			const mockFetch = vi.fn().mockResolvedValue({ status: 403, headers: new Headers(), text: async () => '' });
			const skipErr = Object.assign(new Error('ALPN unsupported'), { isExpectedHttpVersionSkip: true });
			const httpVersionFetch = vi.fn().mockImplementation(async (version: HttpProtocolVersion) => {
				if (version === 'HTTP/2') throw skipErr;
				return { status: 403, headers: new Headers(), text: async () => 'blocked' };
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
				{
					fetch: mockFetch as any,
					quiet: true,
					pageSize: 1,
					testHttpVersionBypass: true,
					httpVersionFetch: httpVersionFetch as any,
				},
			);

			expect(results[0].httpVersionBypass?.bypassed).toBe(false);
			expect(errorSpy).not.toHaveBeenCalled();
		} finally {
			errorSpy.mockRestore();
		}
	});

	it('accounts for testHttpVersionBypass in maxWorkerPageSize', () => {
		const without = maxWorkerPageSize({ legitUserAgentCount: 0, followRedirect: false });
		const withHv = maxWorkerPageSize({ legitUserAgentCount: 0, testHttpVersionBypass: true, followRedirect: false });
		expect(withHv).toBeLessThan(without);
	});
});

describe('Severity, reports, retest, and curl for httpVersionBypass', () => {
	const item: AuditResultItem = {
		category: 'SQL Injection',
		method: 'GET',
		payload: "' OR 1=1--",
		status: 403,
		blocked: true,
		verdict: 'blocked',
		responseTime: 50,
		httpVersionBypass: {
			bypassed: true,
			tested: 2,
			hits: [
				{
					version: 'HTTP/2',
					status: 200,
					verdict: 'exposed',
					cacheHit: { hit: true, indicator: 'cf-cache-status: HIT' },
					exchange: {
						request: { method: 'GET', url: 'https://example.com/api?test=1', httpVersion: 'HTTP/2', headers: {} },
						response: { status: 200, headers: {}, body: 'ok' },
					},
				},
			],
		},
	};

	it('scores httpVersionBypass as 9.5 critical even on Cache HIT', () => {
		const scored = scoreFinding(item);
		expect(scored).toEqual({ score: 9.5, severity: 'critical', kind: 'allow-list bypass' });

		const priorities = prioritizeFindings([item]);
		expect(priorities[0].action).toContain('HTTP version HTTP/2');
	});

	it('includes httpVersionBypass in SARIF, JUnit, and retest', () => {
		const sarif = JSON.parse(generateSARIFReport([item], 'https://example.com'));
		expect(sarif.runs[0].results).toHaveLength(1);
		expect(sarif.runs[0].results[0].message.text).toContain('HTTP version bypass via HTTP/2');
		expect(sarif.runs[0].results[0].properties.httpVersionBypass.bypassed).toBe(true);

		const junit = generateJUnitReport([item], 'https://example.com');
		expect(junit).toContain('failures="1"');
		expect(junit).toContain('alternate HTTP version (HTTP/2)');

		const targets = selectRetestTargets([item]);
		expect(targets).toHaveLength(1);
		const summary = summarizeRetest(targets, [item]);
		expect(summary.stillOpen).toHaveLength(1);
		expect(summary.closed).toHaveLength(0);
	});

	it('emits --http2 and --http1.0 flags in buildCurlCommand and protocol version in formatRawHttpRequest', () => {
		expect(buildCurlCommand({ request: { method: 'GET', url: 'https://example.com/', httpVersion: 'HTTP/2', headers: {} } })).toContain('curl --http2 ');
		expect(buildCurlCommand({ request: { method: 'GET', url: 'https://example.com/', httpVersion: 'HTTP/1.0', headers: {} } })).toContain('curl --http1.0 ');
		expect(buildCurlCommand({ request: { method: 'GET', url: 'https://example.com/', httpVersion: 'HTTP/2', headers: {} } }, { forceHttp11: true })).toContain('curl --http2 ');
		expect(buildCurlCommand({ request: { method: 'GET', url: 'https://example.com/', httpVersion: 'HTTP/1.0', headers: {} } }, { forceHttp11: false })).toContain('curl --http1.0 ');

		expect(formatRawHttpRequest({ method: 'GET', url: 'https://example.com/a', httpVersion: 'HTTP/2', headers: {} })).toMatch(/^GET \/a HTTP\/2/);
		expect(formatRawHttpRequest({ method: 'GET', url: 'https://example.com/a', httpVersion: 'HTTP/1.0', headers: {} })).toMatch(/^GET \/a HTTP\/1\.0/);

		const hits = getBypassHits(item);
		expect(hits[0].kind).toBe('http-version');
		expect(hits[0].label).toBe('HTTP version bypass: HTTP/2');
		expect(getEffectiveDisplayStatus(item).bypassed).toBe(true);
		expect(buildInspectorVariants(item)[0].exchange.request.httpVersion).toBe('HTTP/2');
		expect(stripExchangeFromResult(item).httpVersionBypass?.hits[0].exchange).toBeUndefined();
	});
});
