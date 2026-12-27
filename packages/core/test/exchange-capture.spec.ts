import { describe, it, expect, vi } from 'vitest';
import {
	sendRequest,
	handleApiCheckWithEnvelope,
	MAX_EXCHANGE_BODY_CHARS,
	MAX_EXCHANGE_HEADERS,
	MAX_EXCHANGE_HEADER_VALUE_CHARS,
} from '../src/check';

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
});
