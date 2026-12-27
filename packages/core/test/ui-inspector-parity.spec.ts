import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import {
	shellQuote,
	buildCurlCommand,
	isCloudflareTarget,
	formatRawHttpRequest,
	formatRawHttpResponse,
	getBypassHits,
	getEffectiveDisplayStatus,
	shouldShowResultRow,
	stripExchangeFromResults,
	buildFallbackExchange,
	buildInspectorVariants,
} from '../src/utils/curl';
import { detectCacheHit } from '../src/utils/cache';
import { AuditResultItem } from '../src/reports/types';
import {
	isSensitiveFieldName,
	redactHeaders,
	redactJsonBody,
	redactUrl,
	MAX_JSON_REDACT_DEPTH,
	DEEPLY_NESTED_JSON_REDACTED,
} from '../src/utils/payload-utils';

/**
 * The Web UI's inspector.js mirrors packages/core/src/utils/curl.ts as plain
 * browser code. Run both on identical inputs so the two cannot drift apart.
 */
const source = readFileSync(fileURLToPath(new URL('../../worker/src/static/inspector.js', import.meta.url)), 'utf8');
const ui: any = vm.createContext({ URL, URLSearchParams, Headers });
vm.runInContext(source, ui);
const plain = <T>(v: T): T => JSON.parse(JSON.stringify(v));

describe('Web UI inspector.js parity with core', () => {
	it('matches shellQuote across plain, single-quote, and control-char inputs', () => {
		const samples = [
			'',
			'simple',
			"it's 'quoted'",
			'$(id)`whoami`;ls',
			'line1\nline2\r\n\t\0\x1b\x7f',
			'unicode-тест-🔒',
		];
		for (const s of samples) {
			expect(ui.shellQuote(s)).toBe(shellQuote(s));
		}
	});

	it('matches buildCurlCommand, formatRawHttpRequest, and formatRawHttpResponse', () => {
		const exchanges = [
			{
				request: {
					method: 'GET',
					url: 'https://example.com/api?test=1',
					headers: { 'User-Agent': 'Googlebot/2.1' },
				},
				response: {
					status: 200,
					statusText: 'OK',
					headers: { 'Content-Type': 'text/html' },
					body: '<h1>ok</h1>',
				},
			},
			{
				request: {
					method: 'POST',
					url: 'https://example.com:443/..%2fadmin',
					headers: { Host: 'example.com:443', 'Content-Type': 'application/json', 'X-Evil': "a'b\nc" },
					headersTruncated: true,
					body: '{"q":"1\n2"}',
					bodyTruncated: true,
					originIpOverride: '2001:db8::1',
				},
				response: {
					status: 'BLOCKED',
					headers: { Location: '/login?access_token=%5BREDACTED%5D' },
					headersTruncated: true,
					body: '',
					error: 'ssrf_blocked',
				},
			},
			{
				request: {
					method: 'HEAD',
					url: 'https://example.com/api?filter[name]=x',
					headers: {},
				},
				response: {
					status: 200,
					headers: {},
					body: '',
				},
			},
		];
		for (const ex of exchanges) {
			for (const followRedirect of [false, true]) {
				for (const forceHttp11 of [undefined, true, false]) {
					expect(ui.buildCurlCommand(ex, { followRedirect, forceHttp11 })).toBe(
						buildCurlCommand(ex, { followRedirect, forceHttp11 }),
					);
				}
			}
			expect(ui.formatRawHttpRequest(ex.request)).toBe(formatRawHttpRequest(ex.request));
			expect(ui.formatRawHttpResponse(ex.response)).toBe(formatRawHttpResponse(ex.response));
		}
		expect(ui.formatRawHttpResponse(null)).toBe(formatRawHttpResponse(null));
	});

	it('matches getBypassHits and getEffectiveDisplayStatus for UA, IP (new + legacy), Host:port, priority, and falsePositiveMode', () => {
		const items: any[] = [
			{ category: 'SQL Injection', method: 'GET', payload: 'p1', status: 403, responseTime: 10 },
			{
				category: 'SQL Injection',
				method: 'GET',
				payload: 'p2',
				status: 403,
				responseTime: 10,
				userAgentBypass: {
					bypassed: true,
					tested: 1,
					hits: [{ name: 'Googlebot', userAgent: 'Googlebot/2.1', status: 404, verdict: 'passed' }],
				},
			},
			{
				category: 'XSS',
				method: 'GET',
				payload: 'p3',
				status: 403,
				responseTime: 10,
				ipHeaderBypass: {
					bypassed: true,
					tested: 1,
					hits: [{ name: 'XFF', headerName: 'X-Forwarded-For', headerValue: '127.0.0.1', status: 200, verdict: 'passed' }],
				},
			},
			{
				category: 'XSS',
				method: 'GET',
				payload: 'p4',
				status: 403,
				responseTime: 10,
				ipHeaderBypass: {
					bypassed: true,
					tested: 1,
					hits: [{ header: 'X-Real-IP', value: '10.0.0.1', status: 302, verdict: 'passed' }],
				},
			},
			{
				category: 'Sensitive Files',
				method: 'GET',
				payload: '/.env',
				status: 403,
				responseTime: 10,
				userAgentBypass: {
					bypassed: true,
					tested: 1,
					hits: [{ name: 'Slackbot', userAgent: 'Slackbot', status: 302, verdict: 'passed' }],
				},
				ipHeaderBypass: {
					bypassed: true,
					tested: 1,
					hits: [{ name: 'XFF', headerName: 'X-Forwarded-For', headerValue: '127.0.0.1', status: 200, verdict: 'passed' }],
				},
				hostPortBypass: {
					bypassed: true,
					tested: 1,
					hits: [{ host: 'example.com:443', status: 200, verdict: 'exposed' }],
				},
			},
			{
				category: 'Path Traversal',
				method: 'GET',
				payload: '/..',
				status: 403,
				responseTime: 10,
				hostPortBypass: {
					bypassed: true,
					tested: 1,
					hits: [
						{ host: 'example.com:443', status: 500, verdict: 'passed' },
						{ host: 'example.com:80', status: 302, verdict: 'passed' },
					],
				},
			},
		];

		for (const item of items) {
			expect(plain(ui.getBypassHits(item))).toEqual(plain(getBypassHits(item)));
			for (const fp of [false, true]) {
				expect(plain(ui.getEffectiveDisplayStatus(item, fp))).toEqual(plain(getEffectiveDisplayStatus(item, fp)));
				expect(
					plain(ui.buildInspectorVariants(item, { targetUrl: 'https://example.com/api', falsePositiveMode: fp })),
				).toEqual(
					plain(buildInspectorVariants(item, { targetUrl: 'https://example.com/api', falsePositiveMode: fp })),
				);
			}
		}

		// Exposed hit wins over 200 passed and 302 passed
		const multiEff = getEffectiveDisplayStatus(items[4], false);
		expect(multiEff.bypassed).toBe(true);
		expect(multiEff.status).toBe(200);
		expect(multiEff.primaryHit?.kind).toBe('host-port');
		expect(multiEff.primaryHit?.verdict).toBe('exposed');

		// 3xx wins over 500 when no exposed or 2xx
		const redirEff = getEffectiveDisplayStatus(items[5], false);
		expect(redirEff.status).toBe(302);
		expect(redirEff.isRedirect).toBe(true);

		// falsePositiveMode ignores bypass hits
		const fpEff = getEffectiveDisplayStatus(items[4], true);
		expect(fpEff.bypassed).toBe(false);
		expect(fpEff.status).toBe(403);
	});

	it('matches shouldShowResultRow across all filter combinations', () => {
		const rowMetas = [
			{ status: '200', isUaBypass: false, isIpBypass: false, isHostPortBypass: false },
			{ status: '403', isUaBypass: false, isIpBypass: false, isHostPortBypass: false },
			{ status: '200', isUaBypass: true, isIpBypass: false, isHostPortBypass: false },
			{ status: '200', isUaBypass: false, isIpBypass: true, isHostPortBypass: false },
			{ status: '200', isUaBypass: true, isIpBypass: true, isHostPortBypass: false },
			{ status: '302', isUaBypass: false, isIpBypass: false, isHostPortBypass: true },
		];
		const states = [
			{ checkedStatuses: ['200', '403', '302'], hasBypassFilterUI: false, uaFilterOn: false, ipFilterOn: false, hostPortFilterOn: false },
			{ checkedStatuses: ['200', '403'], hasBypassFilterUI: true, uaFilterOn: true, ipFilterOn: true, hostPortFilterOn: true },
			{ checkedStatuses: ['200', '403'], hasBypassFilterUI: true, uaFilterOn: false, ipFilterOn: true, hostPortFilterOn: true },
			{ checkedStatuses: [], hasBypassFilterUI: true, uaFilterOn: true, ipFilterOn: false, hostPortFilterOn: false },
			{ checkedStatuses: ['403'], hasBypassFilterUI: true, uaFilterOn: false, ipFilterOn: false, hostPortFilterOn: false },
		];
		for (const row of rowMetas) {
			for (const state of states) {
				expect(ui.shouldShowResultRow(row, state)).toBe(shouldShowResultRow(row, state));
			}
		}

		// Explicit contract assertions
		expect(
			shouldShowResultRow(rowMetas[2], { checkedStatuses: ['200'], hasBypassFilterUI: true, uaFilterOn: false, ipFilterOn: true, hostPortFilterOn: true }),
		).toBe(false);
		expect(
			shouldShowResultRow(rowMetas[2], { checkedStatuses: [], hasBypassFilterUI: true, uaFilterOn: true, ipFilterOn: false, hostPortFilterOn: false }),
		).toBe(true);
		expect(
			shouldShowResultRow(rowMetas[4], { checkedStatuses: ['200'], hasBypassFilterUI: true, uaFilterOn: false, ipFilterOn: true, hostPortFilterOn: false }),
		).toBe(true);
		expect(
			shouldShowResultRow(rowMetas[4], { checkedStatuses: ['200'], hasBypassFilterUI: true, uaFilterOn: false, ipFilterOn: false, hostPortFilterOn: false }),
		).toBe(false);
	});

	it('matches stripExchangeFromResults and buildFallbackExchange without mutating input', () => {
		const sample: AuditResultItem = {
			category: 'SQL Injection',
			method: 'POST',
			payload: "' OR 1=1--",
			status: 403,
			responseTime: 25,
			exchange: {
				request: { method: 'POST', url: 'https://example.com', headers: {}, body: 'x=1' },
				response: { status: 403, headers: {}, body: 'blocked' },
			},
			userAgentBypass: {
				bypassed: true,
				tested: 1,
				hits: [
					{
						name: 'Googlebot',
						userAgent: 'Googlebot/2.1',
						status: 200,
						verdict: 'passed',
						exchange: {
							request: { method: 'POST', url: 'https://example.com', headers: { 'User-Agent': 'Googlebot/2.1' } },
							response: { status: 200, headers: {}, body: 'ok' },
						},
					},
				],
			},
		};
		const coreStripped = stripExchangeFromResults([sample]);
		const uiStripped = plain(ui.stripExchangeFromResults([sample]));
		expect(uiStripped).toEqual(plain(coreStripped));
		expect(coreStripped[0].exchange).toBeUndefined();
		expect(coreStripped[0].userAgentBypass?.hits[0].exchange).toBeUndefined();
		expect(sample.exchange).toBeDefined();
		expect(sample.userAgentBypass?.hits[0].exchange).toBeDefined();

		const sampleBodyPwd = 'cccc-4444';
		const fallbackItems: AuditResultItem[] = [
			{ category: 'SQL Injection', method: 'GET', payload: "' OR 1=1", status: 403, responseTime: 10 },
			{ category: 'Sensitive Files', method: 'GET', payload: '/.env', status: 200, responseTime: 10 },
			{
				category: 'IP Bypass',
				method: 'GET',
				payload:
					'X-Forwarded-For: 127.0.0.1\nAuthorization: Bearer demo-tok\nX-Vault-Token: demo-vault\nLocation: /cb?access_token=demo-loc',
				status: 403,
				responseTime: 10,
			},
			{ category: 'XSS', method: 'POST', payload: '<script>1</script>', status: 200, responseTime: 10 },
			{
				category: 'SQL Injection',
				method: 'POST',
				payload: JSON.stringify({ password: sampleBodyPwd, ok: '1' }),
				status: 200,
				responseTime: 10,
			},
		];
		const target = 'https://user:demopass@example.com/search?token=demo123&api_key=demo456&password=demo-p&session=demo-s';
		for (const item of fallbackItems) {
			expect(plain(ui.buildFallbackExchange(item, { targetUrl: target }))).toEqual(
				plain(buildFallbackExchange(item, { targetUrl: target })),
			);
		}
		const ipFallback = buildFallbackExchange(fallbackItems[2], { targetUrl: target });
		expect(ipFallback.request.headers['Authorization']).toBe('[REDACTED]');
		expect(ipFallback.request.headers['X-Vault-Token']).toBe('[REDACTED]');
		expect(ipFallback.request.headers['Location']).toBe('/cb?access_token=%5BREDACTED%5D');
		expect(ipFallback.request.url).not.toContain('demo-p');
		expect(ipFallback.request.url).not.toContain('demo-s');
		expect(ipFallback.request.url).toContain('%5BREDACTED%5D');
	});

	it('matches iterative deeply-nested JSON handling, word-boundary key/auth rules, and payload preservation', () => {
		const nested5000 = '['.repeat(5000) + ']'.repeat(5000);
		const nested100000 = '['.repeat(100000) + ']'.repeat(100000);
		expect(ui.inspectorRedactJsonBody(nested5000)).toBe(redactJsonBody(nested5000));
		expect(ui.inspectorRedactJsonBody(nested100000)).toBe(redactJsonBody(nested100000));
		expect(ui.inspectorRedactJsonBody(nested5000)).toBe(DEEPLY_NESTED_JSON_REDACTED);

		const atLimit = '['.repeat(MAX_JSON_REDACT_DEPTH) + ']'.repeat(MAX_JSON_REDACT_DEPTH);
		const overLimit = '['.repeat(MAX_JSON_REDACT_DEPTH + 1) + ']'.repeat(MAX_JSON_REDACT_DEPTH + 1);
		expect(ui.inspectorRedactJsonBody(atLimit)).toBe(redactJsonBody(atLimit));
		expect(ui.inspectorRedactJsonBody(overLimit)).toBe(redactJsonBody(overLimit));

		const fieldNames = [
			'keyword',
			'keywords',
			'author',
			'author_id',
			'X-Author',
			'X-Bypass',
			'key',
			'api_key',
			'apikey',
			'apiKey',
			'x-api-key',
			'x-auth-key',
			'X-Goog-Api-Key',
			'Private-Token',
			'X-Vault-Token',
			'X-Amz-Security-Token',
			'CF-Access-Client-Secret',
			'X-Session-Id',
		];
		for (const name of fieldNames) {
			expect(ui.inspectorIsSensitiveFieldName(name)).toBe(isSensitiveFieldName(name));
		}

		const sampleHeaders = {
			'X-Author': 'bob',
			'X-Keyword': 'test',
			'x-auth-key': 'demo-ak',
			'X-Goog-Api-Key': 'demo-gk',
			'X-Vault-Token': 'demo-vt',
			'CF-Access-Client-Secret': 'demo-cf',
			'X-Session-Id': 'demo-si',
		};
		expect(plain(ui.inspectorRedactHeaders(sampleHeaders))).toEqual(plain(redactHeaders(sampleHeaders)));

		const payload = 'probe-token-value-1';
		const urlCases = [
			`https://example.com/search?keyword=${encodeURIComponent(payload)}&token=demo-tok`,
			`https://example.com/search?key=${encodeURIComponent(payload)}&api_key=demo-key`,
		];
		for (const u of urlCases) {
			expect(ui.inspectorRedactUrl(u, { preserveValue: payload })).toBe(redactUrl(u, { preserveValue: payload }));
		}

		const fallbackItem: AuditResultItem = {
			category: 'SQL Injection',
			method: 'GET',
			payload,
			status: 403,
			responseTime: 10,
		};
		const targets = [
			'https://example.com/search?keyword={PAYLOAD}&token=demo-tok',
			'https://example.com/search?key={PAYLOAD}&api_key=demo-key',
		];
		for (const t of targets) {
			const coreFb = buildFallbackExchange(fallbackItem, { targetUrl: t });
			const uiFb = plain(ui.buildFallbackExchange(fallbackItem, { targetUrl: t }));
			expect(uiFb).toEqual(plain(coreFb));
			expect(ui.buildCurlCommand(uiFb)).toBe(buildCurlCommand(coreFb));
			expect(coreFb.request.url).toContain(payload);
			expect(coreFb.request.url).toContain('%5BREDACTED%5D');
		}
	});

	it('matches detectCacheHit, isCloudflareTarget, and cacheHit propagation across bypass helpers', () => {
		const headerSamples: any[] = [
			null,
			undefined,
			{ 'cf-cache-status': 'HIT', age: '56664' },
			{ 'cf-cache-status': 'REVALIDATED', age: '45' },
			new Headers({ 'cf-cache-status': 'MISS', age: '120' }),
			{ 'x-cache': 'Hit from cloudfront' },
			{ 'x-cache': 'MISS, TCP_MEM_HIT' },
			{ 'x-cache': 'TCP_REFRESH_HIT', age: '3' },
			{ 'x-cache': 'RefreshHit from cloudfront', age: '3' },
			{ 'x-cache': 'hit-for-pass' },
			{ 'x-cache': 'HIT-FOR-MISS', age: '10' },
			{ 'x-cache': '"hit for pass"', 'x-cache-hits': '3' },
			{ 'x-cache': 'Miss from cloudfront', 'x-cache-hits': '5' },
			{ 'cache-status': '"CDN"; hit; ttl=60' },
			{ 'cache-status': 'Edge; hit=?1; ttl=30' },
			{ 'cache-status': 'Edge; hit=?0; fwd=uri-miss', age: '4' },
			{ 'cache-status': 'Edge; fwd=uri-miss', age: '4' },
			{ 'cache-status': 'Edge; fwd=vary-miss', 'x-cache-hits': '3' },
			{ 'cache-status': 'Edge; fwd=stale', age: '4' },
			{ 'x-cache-hits': '3' },
			{ 'x-cache-hits': '0' },
			{ age: '42' },
			{ age: '0' },
			{ 'x-cache': 'HIT\r\n' + 'x'.repeat(200) },
		];
		for (const sample of headerSamples) {
			expect(plain(ui.detectCacheHit(sample) ?? null)).toEqual(plain(detectCacheHit(sample) ?? null));
		}

		const cfCases: Array<[any, any]> = [
			[{ category: 'SQLi', method: 'GET', payload: '1', status: 403, responseTime: 1, wafType: 'Cloudflare' }, null],
			[
				{ category: 'SQLi', method: 'GET', payload: '1', status: 403, responseTime: 1, wafType: 'Unknown' },
				{ exchange: { response: { status: 200, headers: { 'cf-ray': '123-AMS', server: 'cloudflare' }, body: '' } } },
			],
			[
				{
					category: 'SQLi',
					method: 'GET',
					payload: '1',
					status: 403,
					responseTime: 1,
					exchange: { request: { method: 'GET', url: 'https://a.test', headers: {} }, response: { status: 403, headers: { server: 'cloudflare', 'cf-ray': '999-FRA' }, body: '' } },
				},
				null,
			],
			[
				{
					category: 'SQLi',
					method: 'GET',
					payload: '1',
					status: 403,
					responseTime: 1,
					wafType: 'AWS WAF',
					exchange: { request: { method: 'GET', url: 'https://a.test', headers: {} }, response: { status: 403, headers: { server: 'nginx' }, body: '' } },
				},
				{ exchange: { response: { status: 200, headers: { server: 'nginx' }, body: '' } } },
			],
		];
		for (const [item, variant] of cfCases) {
			expect(ui.isCloudflareTarget(item, variant)).toBe(isCloudflareTarget(item, variant));
		}
		expect(isCloudflareTarget(cfCases[1][0], cfCases[1][1])).toBe(false);
		expect(isCloudflareTarget(cfCases[2][0], cfCases[2][1])).toBe(false);

		const cachedBypassItem: AuditResultItem = {
			category: 'SQL Injection',
			method: 'GET',
			payload: 'p',
			status: 403,
			responseTime: 12,
			exchange: {
				request: { method: 'GET', url: 'https://example.com', headers: {} },
				response: { status: 403, headers: { 'cf-cache-status': 'MISS' }, body: 'blocked' },
			},
			userAgentBypass: {
				bypassed: true,
				tested: 1,
				hits: [
					{
						name: 'Googlebot',
						userAgent: 'Googlebot/2.1',
						status: 200,
						verdict: 'exposed',
						exchange: {
							request: { method: 'GET', url: 'https://example.com', headers: { 'User-Agent': 'Googlebot/2.1' } },
							response: { status: 200, headers: { 'cf-cache-status': 'HIT', age: '300' }, body: 'cached' },
						},
					},
				],
			},
		};
		expect(plain(ui.getBypassHits(cachedBypassItem))).toEqual(plain(getBypassHits(cachedBypassItem)));
		expect(plain(ui.getEffectiveDisplayStatus(cachedBypassItem, false))).toEqual(
			plain(getEffectiveDisplayStatus(cachedBypassItem, false)),
		);
		expect(plain(ui.buildInspectorVariants(cachedBypassItem, { targetUrl: 'https://example.com', falsePositiveMode: false }))).toEqual(
			plain(buildInspectorVariants(cachedBypassItem, { targetUrl: 'https://example.com', falsePositiveMode: false })),
		);
		expect(getEffectiveDisplayStatus(cachedBypassItem, false).cacheHit).toEqual({
			hit: true,
			indicator: 'cf-cache-status: HIT',
			ageSeconds: 300,
		});
	});
});
