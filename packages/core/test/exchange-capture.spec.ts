import { describe, it, expect, vi } from 'vitest';
import {
	sendRequest,
	handleApiCheckWithEnvelope,
	MAX_EXCHANGE_BODY_CHARS,
	MAX_EXCHANGE_HEADERS,
	MAX_EXCHANGE_HEADER_VALUE_CHARS,
} from '../src/check';
import { DEEPLY_NESTED_JSON_REDACTED, isSensitiveFieldName, redactJsonBody } from '../src/utils/payload-utils';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import vm from 'node:vm';
import { buildCurlCommand } from '../src/utils/curl';

function readHeader(options: any, name: string): string | undefined {
	const h = options?.headers;
	if (!h) return undefined;
	if (typeof h.get === 'function') return h.get(name) ?? undefined;
	const foundKey = Object.keys(h).find((k) => k.toLowerCase() === name.toLowerCase());
	return foundKey ? h[foundKey] : undefined;
}

describe('HTTP exchange capture', () => {
	it('attaches exchange on primary result and bypass hits when includeExchange is true', async () => {
		const mockFetch = vi.fn().mockImplementation(async (_url: string, options: any) => {
			const ua = readHeader(options, 'User-Agent');
			const xff = readHeader(options, 'X-Forwarded-For');
			const host = readHeader(options, 'Host');
			if (ua && /Googlebot/i.test(ua)) {
				return { status: 200, statusText: 'OK', headers: new Headers({ 'X-Bypass': 'ua' }), text: async () => 'ua-ok' };
			}
			if (xff === '127.0.0.1') {
				return { status: 200, statusText: 'OK', headers: new Headers({ 'X-Bypass': 'ip' }), text: async () => 'ip-ok' };
			}
			if (host === 'example.com:443') {
				return { status: 200, statusText: 'OK', headers: new Headers({ 'X-Bypass': 'host' }), text: async () => 'host-ok' };
			}
			return { status: 403, statusText: 'Forbidden', headers: new Headers({ 'X-Blocked': '1' }), text: async () => 'waf-blocked' };
		});

		const env = await handleApiCheckWithEnvelope(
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
				spoofUserAgents: true,
				spoofIpHeaders: true,
				testHostPortBypass: true,
				includeExchange: true,
			},
		);

		expect(env.results).toHaveLength(1);
		const item = env.results[0];
		expect(item.status).toBe(403);
		expect(item.exchange?.request.method).toBe('GET');
		expect(item.exchange?.response.status).toBe(403);
		expect(item.exchange?.response.body).toBe('waf-blocked');

		expect(item.userAgentBypass?.hits[0].exchange?.response.status).toBe(200);
		expect(item.userAgentBypass?.hits[0].exchange?.response.body).toBe('ua-ok');
		expect(item.userAgentBypass?.hits[0].exchange?.request.headers['User-Agent']).toMatch(/Googlebot/i);

		expect(item.ipHeaderBypass?.hits[0].exchange?.response.status).toBe(200);
		expect(item.ipHeaderBypass?.hits[0].exchange?.response.body).toBe('ip-ok');
		expect(item.ipHeaderBypass?.hits[0].exchange?.request.headers['X-Forwarded-For']).toBe('127.0.0.1');

		expect(item.hostPortBypass?.hits[0].exchange?.response.status).toBe(200);
		expect(item.hostPortBypass?.hits[0].exchange?.response.body).toBe('host-ok');
		expect(item.hostPortBypass?.hits[0].exchange?.request.headers['Host']).toBe('example.com:443');
	});

	it('omits exchange by default when includeExchange is false or omitted', async () => {
		const mockFetch = vi.fn().mockResolvedValue({
			status: 403,
			statusText: 'Forbidden',
			headers: new Headers(),
			text: async () => 'blocked',
		});

		const env = await handleApiCheckWithEnvelope(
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
			{ fetch: mockFetch as any, quiet: true, pageSize: 1 },
		);

		expect(env.results).toHaveLength(1);
		expect('exchange' in env.results[0]).toBe(false);
	});

	it('redacts sensitive headers and URL secrets in both request and response snapshots', async () => {
		const mockFetch = vi.fn().mockResolvedValue({
			status: 200,
			statusText: 'OK',
			headers: new Headers({
				'Set-Cookie': 'sid=demo; HttpOnly',
				'X-Auth-Token': 'resp-demo-auth',
				'Content-Type': 'text/plain',
			}),
			text: async () => 'ok',
		});

		const res = await sendRequest(
			'https://user:demopass@example.com/api?token=demo123&api_key=demo456',
			'GET',
			undefined,
			{
				Authorization: 'Bearer demo-bearer',
				'Proxy-Authorization': 'Basic demo-proxy',
				Cookie: 'session=demo',
				'X-API-Key': 'demo-api-key',
				'api-key': 'demo-api-key-2',
				'X-Auth-Token': 'demo-auth',
				'X-Access-Token': 'demo-access',
				'X-CSRF-Token': 'demo-csrf',
				'X-Safe': 'visible',
			},
			undefined,
			false,
			false,
			undefined,
			undefined,
			{ fetch: mockFetch as any, quiet: true, captureExchange: true },
		);

		const req = res.exchange!.request;
		const resp = res.exchange!.response;
		expect(req.url).toContain('%5BREDACTED%5D');
		expect(req.url).not.toContain('demopass');
		expect(req.url).not.toContain('demo123');
		expect(req.url).not.toContain('demo456');

		for (const key of [
			'Authorization',
			'Proxy-Authorization',
			'Cookie',
			'X-API-Key',
			'api-key',
			'X-Auth-Token',
			'X-Access-Token',
			'X-CSRF-Token',
		]) {
			expect(req.headers[key]).toBe('[REDACTED]');
		}
		expect(req.headers['X-Safe']).toBe('visible');

		expect(resp.headers['set-cookie']).toBe('[REDACTED]');
		expect(resp.headers['x-auth-token']).toBe('[REDACTED]');
		expect(resp.headers['content-type']).toBe('text/plain');
	});

	it('truncates oversized bodies and caps header count and value length', async () => {
		const bigBody = 'A'.repeat(MAX_EXCHANGE_BODY_CHARS + 500);
		const manyHeaders = new Headers();
		for (let i = 0; i < MAX_EXCHANGE_HEADERS + 15; i++) {
			manyHeaders.set(`x-h-${i}`, i === 0 ? 'V'.repeat(MAX_EXCHANGE_HEADER_VALUE_CHARS + 100) : `val-${i}`);
		}

		const mockFetch = vi.fn().mockResolvedValue({
			status: 200,
			statusText: 'OK',
			headers: manyHeaders,
			text: async () => bigBody,
		});

		const res = await sendRequest(
			'https://example.com/api',
			'POST',
			'B'.repeat(MAX_EXCHANGE_BODY_CHARS + 200),
			undefined,
			'{"data":"{PAYLOAD}"}',
			false,
			false,
			undefined,
			undefined,
			{ fetch: mockFetch as any, quiet: true, captureExchange: true },
		);

		expect(res.exchange!.request.body?.length).toBe(MAX_EXCHANGE_BODY_CHARS);
		expect(res.exchange!.request.bodyTruncated).toBe(true);
		expect(res.exchange!.request.headersTruncated).toBeUndefined();
		expect(res.exchange!.response.body.length).toBe(MAX_EXCHANGE_BODY_CHARS);
		expect(res.exchange!.response.bodyTruncated).toBe(true);
		expect(res.exchange!.response.headersTruncated).toBe(true);
		expect(Object.keys(res.exchange!.response.headers)).toHaveLength(MAX_EXCHANGE_HEADERS);
		expect(res.exchange!.response.headers['x-h-0'].length).toBe(MAX_EXCHANGE_HEADER_VALUE_CHARS + 1);
	});

	it('redacts pattern-matched headers, Location URL secrets, JSON bodies, and scrubs echoed secrets before truncation', async () => {
		const secretHeaderVal = 'demo-vault-secret-9999';
		const respSamplePwd = 'aaaa-2222';
		const reqSamplePwd = 'bbbb-3333';
		const padding = 'Z'.repeat(MAX_EXCHANGE_BODY_CHARS - 20);
		const longEchoHeader = 'prefix-' + 'Y'.repeat(MAX_EXCHANGE_HEADER_VALUE_CHARS - 10) + secretHeaderVal + '-tail';
		const mockFetch = vi.fn().mockResolvedValue({
			status: 200,
			statusText: 'OK',
			headers: new Headers({
				'Content-Type': 'application/json',
				Location: 'https://example.com/callback?access_token=demo-loc-tok&ok=1',
				'X-Echo': longEchoHeader,
			}),
			text: async () =>
				JSON.stringify({
					password: respSamplePwd,
					nested: { apiKey: 'demo-resp-key' },
					echo: padding + secretHeaderVal,
					ok: 'visible',
				}),
		});

		const res = await sendRequest(
			'https://example.com/api',
			'POST',
			'demo-req-payload',
			{
				'X-Vault-Token': secretHeaderVal,
				'CF-Access-Client-Secret': 'demo-cf-sec-1234',
				'X-Session-Id': 'demo-sess-5678',
				'X-Safe': 'keep-me',
			},
			`{"password":"${reqSamplePwd}","nested":{"token":"demo-req-tok"},"q":"{PAYLOAD}"}`,
			false,
			false,
			undefined,
			undefined,
			{ fetch: mockFetch as any, quiet: true, captureExchange: true },
		);

		const req = res.exchange!.request;
		const resp = res.exchange!.response;

		expect(req.headers['X-Vault-Token']).toBe('[REDACTED]');
		expect(req.headers['CF-Access-Client-Secret']).toBe('[REDACTED]');
		expect(req.headers['X-Session-Id']).toBe('[REDACTED]');
		expect(req.headers['X-Safe']).toBe('keep-me');
		expect(req.body).not.toContain(reqSamplePwd);
		expect(req.body).not.toContain('demo-req-tok');
		expect(req.body).toContain('demo-req-payload');

		expect(resp.headers['location']).toBe('https://example.com/callback?access_token=%5BREDACTED%5D&ok=1');
		expect(resp.headers['x-echo']).not.toContain(secretHeaderVal);
		expect(resp.headersTruncated).toBe(true);
		expect(resp.body).not.toContain(respSamplePwd);
		expect(resp.body).not.toContain('demo-resp-key');
		expect(resp.body).not.toContain(secretHeaderVal);
		expect(resp.bodyTruncated).toBe(true);
	});

	it('returns exchange without calling fetch on ssrf_blocked and invalid_origin_ip', async () => {
		const mockFetch = vi.fn();

		const ssrf = await sendRequest(
			'http://127.0.0.1:8080/internal',
			'GET',
			undefined,
			undefined,
			undefined,
			false,
			false,
			undefined,
			undefined,
			{ fetch: mockFetch as any, quiet: true, captureExchange: true },
		);
		expect(mockFetch).not.toHaveBeenCalled();
		expect(ssrf.status).toBe('BLOCKED');
		expect(ssrf.exchange?.response.error).toBe('ssrf_blocked');

		const badOrigin = await sendRequest(
			'https://example.com/api',
			'GET',
			undefined,
			undefined,
			undefined,
			false,
			false,
			undefined,
			undefined,
			{ fetch: mockFetch as any, quiet: true, originIpOverride: '127.0.0.1', captureExchange: true },
		);
		expect(mockFetch).not.toHaveBeenCalled();
		expect(badOrigin.status).toBe('BLOCKED');
		expect(badOrigin.exchange?.response.error).toBe('invalid_origin_ip');
		expect(badOrigin.exchange?.request.originIpOverride).toBeUndefined();
	});

	it('captures redacted finalUrl after an in-scope redirect', async () => {
		const mockFetch = vi
			.fn()
			.mockResolvedValueOnce({
				status: 302,
				headers: new Headers({ Location: 'https://www.example.com/landing?token=demo999' }),
				body: null,
			})
			.mockResolvedValueOnce({
				status: 200,
				statusText: 'OK',
				headers: new Headers(),
				text: async () => 'landed',
			});

		const res = await sendRequest(
			'https://example.com/start',
			'GET',
			undefined,
			undefined,
			undefined,
			true,
			false,
			undefined,
			undefined,
			{ fetch: mockFetch as any, quiet: true, captureExchange: true },
		);

		expect(res.exchange?.request.url).toBe('https://example.com/start');
		expect(res.exchange?.response.finalUrl).toBe('https://www.example.com/landing?token=%5BREDACTED%5D');
		expect(res.exchange?.response.status).toBe(200);
	});

	it('isolates exchange capture faults so response status, bodyText, and error are unchanged', async () => {
		const throwingHeaders = {
			get: () => 'text/plain',
			forEach: () => {
				throw new Error('header enumeration failed');
			},
		};
		const mockFetch = vi.fn().mockResolvedValue({
			status: 200,
			statusText: 'OK',
			headers: throwingHeaders,
			text: async () => 'actual-body',
		});

		const res = await sendRequest(
			'https://example.com/api',
			'GET',
			undefined,
			undefined,
			undefined,
			false,
			false,
			undefined,
			undefined,
			{ fetch: mockFetch as any, quiet: true, captureExchange: true },
		);

		expect(res.status).toBe(200);
		expect(res.bodyText).toBe('actual-body');
		expect(res.error).toBeNull();
		expect(res.exchange).toBeUndefined();
	});

	it.each([5000, 100000])(
		'matches handleApiCheckWithEnvelope with and without includeExchange on %i nested arrays (open and UA bypass)',
		async (depth) => {
			const deepBody = '['.repeat(depth) + ']'.repeat(depth);

			// Scenario 1: Open target (200)
			const runOpen = async (includeExchange: boolean) => {
				const mockFetch = vi.fn().mockResolvedValue({
					status: 200,
					statusText: 'OK',
					headers: new Headers({ 'Content-Type': 'application/json' }),
					text: async () => deepBody,
				});
				return handleApiCheckWithEnvelope(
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
					{ fetch: mockFetch as any, quiet: true, pageSize: 1, includeExchange },
				);
			};

			const openWithout = await runOpen(false);
			const openWith = await runOpen(true);
			expect(openWith.results).toHaveLength(1);
			expect(openWith.results[0].status).toBe(openWithout.results[0].status);
			expect(openWith.results[0].verdict).toBe(openWithout.results[0].verdict);
			expect(openWith.results[0].error).toBe(openWithout.results[0].error);
			expect(openWith.results[0].is_redirect).toBe(openWithout.results[0].is_redirect);
			expect(openWith.results[0].exchange?.response.body).toBe(DEEPLY_NESTED_JSON_REDACTED);

			// Scenario 2: UA bypass (403 -> 200)
			const runUaBypass = async (includeExchange: boolean) => {
				const mockFetch = vi.fn().mockImplementation(async (_url: string, options: any) => {
					const ua = readHeader(options, 'User-Agent');
					if (ua && /Googlebot/i.test(ua)) {
						return {
							status: 200,
							statusText: 'OK',
							headers: new Headers({ 'Content-Type': 'application/json' }),
							text: async () => deepBody,
						};
					}
					return {
						status: 403,
						statusText: 'Forbidden',
						headers: new Headers({ 'Content-Type': 'application/json' }),
						text: async () => deepBody,
					};
				});
				return handleApiCheckWithEnvelope(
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
					{ fetch: mockFetch as any, quiet: true, pageSize: 1, spoofUserAgents: true, includeExchange },
				);
			};

			const uaWithout = await runUaBypass(false);
			const uaWith = await runUaBypass(true);
			expect(uaWith.results).toHaveLength(1);
			expect(uaWith.results[0].status).toBe(uaWithout.results[0].status);
			expect(uaWith.results[0].verdict).toBe(uaWithout.results[0].verdict);
			expect(uaWith.results[0].error).toBe(uaWithout.results[0].error);
			expect(uaWith.results[0].userAgentBypass?.bypassed).toBe(uaWithout.results[0].userAgentBypass?.bypassed);
			expect(uaWith.results[0].userAgentBypass?.hits.map((h) => ({ status: h.status, verdict: h.verdict }))).toEqual(
				uaWithout.results[0].userAgentBypass?.hits.map((h) => ({ status: h.status, verdict: h.verdict })),
			);
			expect(uaWith.results[0].exchange?.response.body).toBe(DEEPLY_NESTED_JSON_REDACTED);
			expect(uaWith.results[0].userAgentBypass?.hits[0].exchange?.response.body).toBe(DEEPLY_NESTED_JSON_REDACTED);
		},
	);

	it('preserves substituted payload in curl and exchange for ?keyword={PAYLOAD}, ?key={PAYLOAD}, and JSON body while redacting real secrets', async () => {
		const payload = 'probe-token-value-1';
		const secretHeaders = {
			'X-Auth-Key': 'demo-auth-k',
			'Private-Token': 'demo-priv-t',
			'X-Vault-Token': 'demo-vault-t',
			'X-Amz-Security-Token': 'demo-amz-t',
			'CF-Access-Client-Secret': 'demo-cf-s',
			'X-Goog-Api-Key': 'demo-goog-k',
			'X-Session-Id': 'demo-sess-i',
			'X-Author': 'bob',
		};
		const mockFetch = vi.fn().mockResolvedValue({
			status: 200,
			statusText: 'OK',
			headers: new Headers({ 'Content-Type': 'text/plain' }),
			text: async () => `reflected ${payload}`,
		});

		const kwRes = await sendRequest(
			'https://example.com/search?keyword={PAYLOAD}&token=demo-url-tok',
			'GET',
			payload,
			secretHeaders,
			undefined,
			false,
			false,
			undefined,
			undefined,
			{ fetch: mockFetch as any, quiet: true, captureExchange: true },
		);
		const kwCurl = buildCurlCommand(kwRes.exchange!);
		expect(kwRes.exchange!.request.url).toContain(`keyword=${payload}`);
		expect(kwRes.exchange!.request.url).toContain('token=%5BREDACTED%5D');
		expect(kwRes.exchange!.response.body).toContain(payload);
		expect(kwCurl).toContain(`keyword=${payload}`);
		expect(kwCurl).not.toContain('demo-url-tok');
		expect(kwRes.exchange!.request.headers['X-Author']).toBe('bob');
		for (const k of [
			'X-Auth-Key',
			'Private-Token',
			'X-Vault-Token',
			'X-Amz-Security-Token',
			'CF-Access-Client-Secret',
			'X-Goog-Api-Key',
			'X-Session-Id',
		]) {
			expect(kwRes.exchange!.request.headers[k]).toBe('[REDACTED]');
		}

		const keyRes = await sendRequest(
			'https://example.com/search?key={PAYLOAD}&api_key=demo-real-api-k',
			'GET',
			payload,
			secretHeaders,
			undefined,
			false,
			false,
			undefined,
			undefined,
			{ fetch: mockFetch as any, quiet: true, captureExchange: true },
		);
		const keyCurl = buildCurlCommand(keyRes.exchange!);
		expect(keyRes.exchange!.request.url).toContain(`key=${payload}`);
		expect(keyRes.exchange!.request.url).toContain('api_key=%5BREDACTED%5D');
		expect(keyCurl).toContain(`key=${payload}`);
		expect(keyCurl).not.toContain('demo-real-api-k');

		const jsonRes = await sendRequest(
			'https://example.com/login',
			'POST',
			payload,
			secretHeaders,
			'{"password":"{PAYLOAD}","api_key":"demo-json-api-k","author":"bob"}',
			false,
			false,
			undefined,
			undefined,
			{ fetch: mockFetch as any, quiet: true, captureExchange: true },
		);
		const jsonBody = JSON.parse(jsonRes.exchange!.request.body!);
		const jsonCurl = buildCurlCommand(jsonRes.exchange!);
		expect(jsonBody.password).toBe(payload);
		expect(jsonBody.api_key).toBe('[REDACTED]');
		expect(jsonBody.author).toBe('bob');
		expect(jsonCurl).toContain(payload);
		expect(jsonCurl).not.toContain('demo-json-api-k');
	});

	it('populates cacheHit on primary result and bypass hits even when includeExchange is false', async () => {
		const mockFetch = vi.fn().mockImplementation(async (_url: string, options: any) => {
			const ua = readHeader(options, 'User-Agent');
			const xff = readHeader(options, 'X-Forwarded-For');
			const host = readHeader(options, 'Host');
			if (ua && /Googlebot/i.test(ua)) {
				return {
					status: 200,
					statusText: 'OK',
					headers: new Headers({ 'cf-cache-status': 'HIT', age: '500' }),
					text: async () => 'ua-cached',
				};
			}
			if (xff === '127.0.0.1') {
				return {
					status: 200,
					statusText: 'OK',
					headers: new Headers({ 'x-cache': 'Hit from cloudfront' }),
					text: async () => 'ip-cached',
				};
			}
			if (host === 'example.com:443') {
				return {
					status: 200,
					statusText: 'OK',
					headers: new Headers({ 'cdn-cache-status': 'HIT', age: '12' }),
					text: async () => 'host-cached',
				};
			}
			return {
				status: 403,
				statusText: 'Forbidden',
				headers: new Headers({ 'cf-cache-status': 'HIT', age: '100' }),
				text: async () => 'blocked-cached',
			};
		});

		const env = await handleApiCheckWithEnvelope(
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
				spoofUserAgents: true,
				spoofIpHeaders: true,
				testHostPortBypass: true,
				includeExchange: false,
			},
		);

		expect(env.results).toHaveLength(1);
		const item = env.results[0];
		expect('exchange' in item).toBe(false);
		expect(item.cacheHit).toEqual({ hit: true, indicator: 'cf-cache-status: HIT', ageSeconds: 100 });
		expect(item.userAgentBypass?.hits[0].cacheHit).toEqual({
			hit: true,
			indicator: 'cf-cache-status: HIT',
			ageSeconds: 500,
		});
		expect(item.ipHeaderBypass?.hits[0].cacheHit).toEqual({
			hit: true,
			indicator: 'x-cache: Hit from cloudfront',
		});
		expect(item.hostPortBypass?.hits[0].cacheHit).toEqual({
			hit: true,
			indicator: 'cdn-cache-status: HIT',
			ageSeconds: 12,
		});
		expect(item.severity).toBe('critical');
		expect(item.severityScore).toBe(9.5);
	});

	it('redacts concatenated secret names in core and inspector while keeping benign names and payload values', () => {
		const sensitiveNames = ['accesskey', 'AccessKey', 'authkey', 'AUTHKEY', 'privatekey', 'PrivateKey', 'oauth', 'OAuth', 'authcode', 'AuthCode'];
		const benignNames = ['keyword', 'author', 'authority', 'keyboard', 'coauthor', 'coauthors'];

		for (const name of sensitiveNames) {
			expect(isSensitiveFieldName(name)).toBe(true);
		}
		for (const name of benignNames) {
			expect(isSensitiveFieldName(name)).toBe(false);
		}

		const body = JSON.stringify({
			accesskey: 'ak-secret-1',
			authkey: 'authk-secret-2',
			privatekey: 'pk-secret-3',
			oauth: 'oauth-secret-4',
			authcode: 'ac-secret-5',
			keyword: 'safe-kw',
			author: 'safe-author',
			authority: 'safe-authority',
			keyboard: 'safe-kb',
		});
		const redacted = redactJsonBody(body, { preserveValue: 'ak-secret-1' });
		const parsed = JSON.parse(redacted);
		expect(parsed.accesskey).toBe('ak-secret-1');
		expect(parsed.authkey).toBe('[REDACTED]');
		expect(parsed.privatekey).toBe('[REDACTED]');
		expect(parsed.oauth).toBe('[REDACTED]');
		expect(parsed.authcode).toBe('[REDACTED]');
		expect(parsed.keyword).toBe('safe-kw');
		expect(parsed.author).toBe('safe-author');
		expect(parsed.authority).toBe('safe-authority');
		expect(parsed.keyboard).toBe('safe-kb');

		// Verify inspector.js parity
		const inspectorSrc = readFileSync(resolve(__dirname, '../../worker/src/static/inspector.js'), 'utf8');
		const sandbox: any = { URL, URLSearchParams };
		vm.runInNewContext(inspectorSrc, sandbox);
		const inspectorSensitive = sandbox.isInspectorSensitiveFieldName || sandbox.inspectorIsSensitiveFieldName;
		if (typeof inspectorSensitive === 'function') {
			for (const name of sensitiveNames) {
				expect(inspectorSensitive(name)).toBe(true);
			}
			for (const name of benignNames) {
				expect(inspectorSensitive(name)).toBe(false);
			}
		} else {
			expect(inspectorSrc).toContain('accesskey|authkey|privatekey|oauth(?!or)|authcode');
		}
	});
});
