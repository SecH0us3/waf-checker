import { describe, it, expect } from 'vitest';
import {
	handleApiCheckWithEnvelope,
	ADVANCED_PAYLOADS,
	ADVANCED_CATEGORY_MAP,
	WAF_EVASION_CATEGORY_MAP,
	getWafEvasionCategory,
	buildCurlCommand,
	formatRawHttpRequest,
	scanTestKey,
} from '../src';

describe('HTTP Manipulation (HPP) wire behavior', () => {
	it('sends duplicated param=...&param=... on GET and POST form requests with accurate exchange/curl', async () => {
		const captured: Array<{ url: string; method: string; contentType: string | null; body?: string }> = [];
		const mockFetch: typeof fetch = async (input, init) => {
			const headers = new Headers(init?.headers);
			const body =
				init?.body instanceof URLSearchParams
					? init.body.toString()
					: typeof init?.body === 'string'
						? init.body
						: undefined;
			captured.push({
				url: String(input),
				method: String(init?.method || 'GET'),
				contentType: headers.get('content-type'),
				body,
			});
			return new Response('ok', { status: 200 });
		};

		const env = await handleApiCheckWithEnvelope(
			'https://example.com/search?q=1',
			0,
			['GET', 'POST'],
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
			{ enableParameterPollution: true },
			{ fetch: mockFetch, quiet: true, pageSize: 2, includeExchange: true },
		);

		expect(captured).toHaveLength(2);
		const getUrl = new URL(captured[0].url);
		expect(getUrl.searchParams.get('q')).toBe('1');
		expect(getUrl.searchParams.getAll('param')).toHaveLength(2);
		expect(getUrl.searchParams.has('test')).toBe(false);

		expect(captured[1].method).toBe('POST');
		expect(captured[1].contentType).toContain('application/x-www-form-urlencoded');
		expect(captured[1].body).toMatch(/^param=.+&param=.+$/);

		const getCurl = buildCurlCommand(env.results[0].exchange!);
		const getRaw = formatRawHttpRequest(env.results[0].exchange!.request);
		expect(getCurl).toContain('param=');
		expect(getCurl).toContain('&param=');
		expect(getRaw).toMatch(/^GET \/search\?q=1&param=.+&param=.+ HTTP\/1\.1/m);

		const postRaw = formatRawHttpRequest(env.results[1].exchange!.request);
		expect(postRaw).toMatch(/\n\nparam=.+&param=.+$/);
	});

	it('preserves {PAYLOAD} URL placeholder and POST JSON payloadTemplate without rawPayload HPP wrapping', async () => {
		const captured: Array<{ url: string; method: string; body?: string }> = [];
		const mockFetch: typeof fetch = async (input, init) => {
			captured.push({
				url: String(input),
				method: String(init?.method || 'GET'),
				body: typeof init?.body === 'string' ? init.body : undefined,
			});
			return new Response('ok', { status: 200 });
		};

		await handleApiCheckWithEnvelope(
			'https://example.com/item/{PAYLOAD}',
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
			{ enableParameterPollution: true },
			{ fetch: mockFetch, quiet: true, pageSize: 1 },
		);
		expect(captured[0].url).not.toContain('param=');
		expect(captured[0].url).toContain('/item/');

		captured.length = 0;
		await handleApiCheckWithEnvelope(
			'https://example.com/api/login',
			0,
			['POST'],
			['SQL Injection'],
			'{"username":"{PAYLOAD}","role":"user"}',
			false,
			undefined,
			false,
			false,
			false,
			false,
			false,
			false,
			undefined,
			{ enableParameterPollution: true },
			{ fetch: mockFetch, quiet: true, pageSize: 1 },
		);
		expect(captured[0].body).toBeDefined();
		const parsed = JSON.parse(captured[0].body!);
		expect(parsed.username).not.toMatch(/^param=/);
		expect(parsed.role).toBe('user');
	});

	it('combines enableParameterPollution and enableInspectionLimitPadding as junk=...&param=...&param=...', async () => {
		const captured: string[] = [];
		const mockFetch: typeof fetch = async (input) => {
			captured.push(String(input));
			return new Response('ok', { status: 200 });
		};

		await handleApiCheckWithEnvelope(
			'https://example.com/',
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
			{ enableParameterPollution: true, enableInspectionLimitPadding: true, paddingSize: '8kb' },
			{ fetch: mockFetch, quiet: true, pageSize: 1 },
		);

		expect(captured).toHaveLength(1);
		const parsed = new URL(captured[0]);
		expect(parsed.searchParams.get('junk')).toHaveLength(8192);
		expect(parsed.searchParams.getAll('param')).toHaveLength(2);
		expect(parsed.searchParams.has('test')).toBe(false);
	});

	it('preserves Buffer Padding Evasion without HPP on POST with payloadTemplate and URL with {PAYLOAD}', async () => {
		const captured: Array<{ url: string; body?: string }> = [];
		const mockFetch: typeof fetch = async (input, init) => {
			captured.push({
				url: String(input),
				body: typeof init?.body === 'string' ? init.body : undefined,
			});
			return new Response('ok', { status: 200 });
		};

		await handleApiCheckWithEnvelope(
			'https://example.com/item/{PAYLOAD}',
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
			{ enableInspectionLimitPadding: true, paddingSize: '8kb' },
			{ fetch: mockFetch, quiet: true, pageSize: 1 },
		);
		expect(captured[0].url).toContain('junk%3D');
		expect(decodeURIComponent(captured[0].url)).toContain('junk=');
		expect(captured[0].url.length).toBeGreaterThan(8192);

		captured.length = 0;
		await handleApiCheckWithEnvelope(
			'https://example.com/api/login',
			0,
			['POST'],
			['SQL Injection'],
			'{"username":"{PAYLOAD}","role":"user"}',
			false,
			undefined,
			false,
			false,
			false,
			false,
			false,
			false,
			undefined,
			{ enableInspectionLimitPadding: true, paddingSize: '8kb' },
			{ fetch: mockFetch, quiet: true, pageSize: 1 },
		);
		expect(captured[0].body).toBeDefined();
		const parsedBody = JSON.parse(captured[0].body!);
		expect(parsedBody.username).toContain('junk=');
		expect(parsedBody.username.length).toBeGreaterThan(8192);
		expect(parsedBody.role).toBe('user');
	});

	it('preserves raw HPP parameters on bypass probes (UA, IP header, Host:port)', async () => {
		const captured: Array<{ url: string; ua: string | null; xff: string | null }> = [];
		const mockFetch: typeof fetch = async (input, init) => {
			const headers = new Headers(init?.headers);
			captured.push({
				url: String(input),
				ua: headers.get('user-agent'),
				xff: headers.get('x-forwarded-for'),
			});
			return new Response('Forbidden', { status: 403 });
		};

		await handleApiCheckWithEnvelope(
			'https://example.com/',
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
			{ enableParameterPollution: true },
			{
				fetch: mockFetch,
				quiet: true,
				pageSize: 1,
				spoofUserAgents: [{ name: 'TestBot', userAgent: 'TestBot/1.0' }],
				spoofIpHeaders: [{ name: 'XFF', headerName: 'X-Forwarded-For', headerValue: '127.0.0.1' }],
				testHostPortBypass: true,
			},
		);

		expect(captured.length).toBeGreaterThanOrEqual(4);
		for (const req of captured) {
			const parsed = new URL(req.url);
			expect(parsed.searchParams.getAll('param')).toHaveLength(2);
			expect(parsed.searchParams.has('test')).toBe(false);
		}
	});

	it('does not corrupt param=...&param=... syntax when detectedWAF is AWS WAF', async () => {
		const captured: string[] = [];
		const mockFetch: typeof fetch = async (input) => {
			captured.push(String(input));
			return new Response('ok', { status: 200 });
		};

		await handleApiCheckWithEnvelope(
			'https://example.com/',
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
			'AWS WAF',
			{ enableParameterPollution: true },
			{ fetch: mockFetch, quiet: true, pageSize: 1 },
		);

		expect(captured).toHaveLength(1);
		const parsed = new URL(captured[0]);
		expect(parsed.searchParams.getAll('param')).toHaveLength(2);
	});

	it('still blocks SSRF targets when HPP is enabled', async () => {
		const env = await handleApiCheckWithEnvelope(
			'http://127.0.0.1/admin',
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
			{ enableParameterPollution: true },
			{ quiet: true, pageSize: 1 },
		);

		expect(env.results[0].status).toBe('BLOCKED');
		expect(env.results[0].error).toBe('ssrf_blocked');
	});
});

describe('WAF Bypass Payloads (useAdvancedPayloads) category expansion', () => {
	it('maps every ADVANCED_CATEGORY_MAP and WAF_EVASION_CATEGORY_MAP target to a real ADVANCED_PAYLOADS key', () => {
		for (const targets of Object.values(ADVANCED_CATEGORY_MAP)) {
			for (const target of targets) {
				expect(ADVANCED_PAYLOADS[target], `missing ADVANCED_PAYLOADS["${target}"]`).toBeDefined();
			}
		}
		for (const target of Object.values(WAF_EVASION_CATEGORY_MAP)) {
			expect(ADVANCED_PAYLOADS[target], `missing ADVANCED_PAYLOADS["${target}"]`).toBeDefined();
		}
		expect(getWafEvasionCategory('Cloudflare')).toBe('Cloudflare Evasion');
		expect(getWafEvasionCategory('AWS WAF')).toBe('AWS WAF Evasion');
		expect(getWafEvasionCategory('Google Cloud Armor')).toBe('Google Cloud Armor Evasion');
		expect(getWafEvasionCategory('Azure Front Door')).toBe('Azure Front Door Evasion');
		expect(getWafEvasionCategory('Incapsula')).toBe('Imperva Evasion');
		expect(getWafEvasionCategory('Akamai')).toBe('Akamai Evasion');
		expect(getWafEvasionCategory('UnknownWAF')).toBeUndefined();
	});

	it('expands selected categories with mapped advanced categories and deduplicates shared mappings', async () => {
		const mockFetch: typeof fetch = async () => new Response('ok', { status: 200 });

		const cases: Array<{ categories: string[]; expectedAdvanced: string }> = [
			{ categories: ['SQL Injection'], expectedAdvanced: 'SQL Injection - Advanced Bypass' },
			{ categories: ['XSS'], expectedAdvanced: 'XSS - Modern Bypasses' },
			{
				categories: ['Prototype Pollution (JSON Body)', 'Prototype Pollution (URL/Param)'],
				expectedAdvanced: 'Prototype Pollution - Advanced Bypasses',
			},
			{
				categories: ['CRLF Injection', 'HTTP Request Smuggling', 'Web Cache Poisoning'],
				expectedAdvanced: 'HTTP Header Injection - Advanced',
			},
		];

		for (const c of cases) {
			const off = await handleApiCheckWithEnvelope(
				'https://example.com/',
				0,
				['GET'],
				c.categories,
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
				{ fetch: mockFetch, quiet: true, pageSize: 200 },
			);
			const on = await handleApiCheckWithEnvelope(
				'https://example.com/',
				0,
				['GET'],
				c.categories,
				undefined,
				false,
				undefined,
				false,
				false,
				false,
				true,
				false,
				false,
				undefined,
				undefined,
				{ fetch: mockFetch, quiet: true, pageSize: 200 },
			);
			const advancedHits = on.results.filter((r) => r.category === c.expectedAdvanced);
			expect(on.total).toBe(off.total + ADVANCED_PAYLOADS[c.expectedAdvanced].payloads.length);
			expect(advancedHits).toHaveLength(ADVANCED_PAYLOADS[c.expectedAdvanced].payloads.length);
		}
	});

	it('adds the detected WAF evasion category and reproduces findings cleanly with onlyTests (retest)', async () => {
		const mockFetch: typeof fetch = async () => new Response('ok', { status: 200 });

		const scan = await handleApiCheckWithEnvelope(
			'https://example.com/',
			0,
			['GET'],
			['SQL Injection'],
			undefined,
			false,
			undefined,
			false,
			false,
			false,
			true,
			false,
			false,
			'Cloudflare',
			undefined,
			{ fetch: mockFetch, quiet: true, pageSize: 200 },
		);

		const cfFinding = scan.results.find((r) => r.category === 'Cloudflare Evasion');
		expect(cfFinding).toBeDefined();

		const key = scanTestKey(cfFinding!.category, cfFinding!.method, cfFinding!.bypassTechnique, cfFinding!.payload);
		const retest = await handleApiCheckWithEnvelope(
			'https://example.com/',
			0,
			['GET'],
			['SQL Injection'],
			undefined,
			false,
			undefined,
			false,
			false,
			false,
			true,
			false,
			false,
			'Cloudflare',
			undefined,
			{ fetch: mockFetch, quiet: true, pageSize: 200, onlyTests: new Set([key]) },
		);

		expect(retest.results).toHaveLength(1);
		expect(retest.results[0].category).toBe('Cloudflare Evasion');
		expect(retest.results[0].payload).toBe(cfFinding!.payload);
	});

	it('ignores Object.prototype keys in categories when useAdvancedPayloads is enabled', async () => {
		const mockFetch: typeof fetch = async () => new Response('ok', { status: 200 });

		const off = await handleApiCheckWithEnvelope(
			'https://example.com/',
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
			{ fetch: mockFetch, quiet: true, pageSize: 200 },
		);
		const on = await handleApiCheckWithEnvelope(
			'https://example.com/',
			0,
			['GET'],
			['SQL Injection', 'constructor', 'toString'],
			undefined,
			false,
			undefined,
			false,
			false,
			false,
			true,
			false,
			false,
			undefined,
			undefined,
			{ fetch: mockFetch, quiet: true, pageSize: 200 },
		);

		expect(on.total).toBe(off.total + ADVANCED_PAYLOADS['SQL Injection - Advanced Bypass'].payloads.length);
	});
});
