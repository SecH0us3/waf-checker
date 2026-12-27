import { describe, it, expect } from 'vitest';
import * as fc from 'fast-check';
import {
	shellQuote,
	buildCurlCommand,
	formatRawHttpRequest,
	formatRawHttpResponse,
} from '../src/utils/curl';

describe('shellQuote', () => {
	it('wraps plain strings in single quotes and escapes single quotes safely', () => {
		expect(shellQuote('hello world')).toBe("'hello world'");
		expect(shellQuote("it's a test")).toBe("'it'\\''s a test'");
		expect(shellQuote("$(whoami)`id`;ls|cat")).toBe("'$(whoami)`id`;ls|cat'");
	});

	it('uses ANSI-C quoting for strings containing control characters', () => {
		expect(shellQuote('line1\nline2')).toBe("$'line1\\nline2'");
		expect(shellQuote('a\r\nb\tc\0d')).toBe("$'a\\r\\nb\\tc\\x00d'");
		expect(shellQuote("x'y\\z\x7f")).toBe("$'x\\'y\\\\z\\x7f'");
	});

	it('never emits raw control characters for any arbitrary string (property-based)', () => {
		fc.assert(
			fc.property(fc.string(), (input) => {
				const quoted = shellQuote(input);
				expect(quoted).not.toMatch(/[\x00-\x1f\x7f]/);
				expect(quoted.startsWith("'") || quoted.startsWith("$'")).toBe(true);
				expect(quoted.endsWith("'")).toBe(true);
			}),
			{ numRuns: 300 },
		);
	});
});

describe('buildCurlCommand', () => {
	it('builds GET command without -X GET', () => {
		const cmd = buildCurlCommand({
			request: {
				method: 'GET',
				url: 'https://example.com/api?test=1',
				headers: {},
			},
		});
		expect(cmd).toBe("curl -i 'https://example.com/api?test=1'");
	});

	it('builds POST JSON and form-urlencoded commands with --data-raw', () => {
		const jsonCmd = buildCurlCommand({
			request: {
				method: 'POST',
				url: 'https://example.com/api',
				headers: { 'Content-Type': 'application/json', 'X-Test': '1' },
				body: '{"test":"union select"}',
			},
		});
		expect(jsonCmd).toBe(
			`curl -i -X POST -H 'Content-Type: application/json' -H 'X-Test: 1' --data-raw '{"test":"union select"}' 'https://example.com/api'`,
		);

		const formCmd = buildCurlCommand({
			request: {
				method: 'PUT',
				url: 'https://example.com/items',
				headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
				body: 'test=abc',
			},
		});
		expect(formCmd).toBe(
			`curl -i -X PUT -H 'Content-Type: application/x-www-form-urlencoded' --data-raw 'test=abc' 'https://example.com/items'`,
		);
	});

	it('handles DELETE, followRedirect, bypass headers, and strips default port when Host is explicit', () => {
		const uaCmd = buildCurlCommand(
			{
				request: {
					method: 'DELETE',
					url: 'https://example.com/api/1',
					headers: { 'User-Agent': 'Googlebot/2.1 (+http://www.google.com/bot.html)' },
				},
			},
			{ followRedirect: true },
		);
		expect(uaCmd).toContain('curl -i -L -X DELETE');
		expect(uaCmd).toContain(`-H 'User-Agent: Googlebot/2.1 (+http://www.google.com/bot.html)'`);

		const ipCmd = buildCurlCommand({
			request: {
				method: 'GET',
				url: 'https://example.com/api',
				headers: { 'X-Forwarded-For': '127.0.0.1' },
			},
		});
		expect(ipCmd).toContain(`-H 'X-Forwarded-For: 127.0.0.1'`);

		const hostCmd = buildCurlCommand({
			request: {
				method: 'GET',
				url: 'https://example.com:443/api',
				headers: { Host: 'example.com:443' },
			},
		});
		expect(hostCmd).toBe(`curl -i -H 'Host: example.com:443' 'https://example.com/api'`);

		const httpHostCmd = buildCurlCommand({
			request: {
				method: 'GET',
				url: 'http://example.com:80/api/..%2fetc/passwd',
				headers: { Host: 'example.com:80' },
			},
		});
		expect(httpHostCmd).toBe(`curl -i --path-as-is -H 'Host: example.com:80' 'http://example.com/api/..%2fetc/passwd'`);
	});

	it('adds --resolve for IPv4 and IPv6 originIpOverride', () => {
		const v4 = buildCurlCommand({
			request: {
				method: 'GET',
				url: 'https://example.com/api',
				headers: {},
				originIpOverride: '93.184.216.34',
			},
		});
		expect(v4).toContain(`--resolve 'example.com:443:93.184.216.34'`);

		const v6 = buildCurlCommand({
			request: {
				method: 'GET',
				url: 'http://example.com:8080/api',
				headers: {},
				originIpOverride: '2001:db8::1',
			},
		});
		expect(v6).toContain(`--resolve 'example.com:8080:[2001:db8::1]'`);
	});

	it('adds --path-as-is for traversal and encoded slash paths', () => {
		for (const path of ['/../../etc/passwd', '/%2fevil.com', '/%5cevil.com', '/a\\b']) {
			const cmd = buildCurlCommand({
				request: { method: 'GET', url: `https://example.com${path}`, headers: {} },
			});
			expect(cmd).toContain('--path-as-is');
		}
		const clean = buildCurlCommand({
			request: { method: 'GET', url: 'https://example.com/normal?next=%2fevil.com', headers: {} },
		});
		expect(clean).not.toContain('--path-as-is');
	});

	it('quotes hostile methods and prevents option injection on leading-dash URLs', () => {
		const cmd = buildCurlCommand({
			request: {
				method: 'GET`id`;rm -rf /',
				url: '--output=/tmp/pwn',
				headers: {},
			},
		});
		expect(cmd).toContain(`-X 'GET\`id\`;rm -rf /'`);
		expect(cmd).toContain(`-- '--output=/tmp/pwn'`);
	});

	it('never contains raw CR/LF/NUL or unquoted shell metacharacters across hostile payloads', () => {
		const hostileSamples = [
			"'; id #",
			'"><img src=x onerror=alert(1)>',
			'`id`',
			'$(whoami)',
			'ok\nrm -rf /',
			'ok\r\nX-Injected: evil',
			'null\0byte',
			'a | cat /etc/passwd',
			'a && id',
			'привет мир 🚀',
		];
		for (const sample of hostileSamples) {
			const cmd = buildCurlCommand({
				request: {
					method: 'POST',
					url: `https://example.com/api?p=${sample}`,
					headers: { 'X-Payload': sample, 'User-Agent': sample },
					body: sample,
				},
			});
			expect(cmd).not.toMatch(/[\x00-\x1f\x7f]/);
			expect(cmd).toContain('--data-raw ');
		}

		fc.assert(
			fc.property(fc.string(), fc.string(), fc.string(), fc.string(), (method, urlSuffix, hdrVal, body) => {
				const cmd = buildCurlCommand({
					request: {
						method,
						url: `https://example.com/${urlSuffix}`,
						headers: { 'X-Test': hdrVal },
						body,
					},
				});
				expect(cmd).not.toMatch(/[\x00-\x1f\x7f]/);
			}),
			{ numRuns: 200 },
		);
	});
});

describe('formatRawHttpRequest / formatRawHttpResponse', () => {
	it('formats raw HTTP request and response with truncation markers', () => {
		const reqText = formatRawHttpRequest({
			method: 'POST',
			url: 'https://example.com/api/..%2fadmin?x=1',
			headers: { 'Content-Type': 'application/json' },
			body: '{"a":1}',
			bodyTruncated: true,
		});
		expect(reqText).toContain('POST /api/..%2fadmin?x=1 HTTP/1.1');
		expect(reqText).toContain('Host: example.com');
		expect(reqText).toContain('Content-Type: application/json');
		expect(reqText).toContain('[... request body truncated ...]');

		const respText = formatRawHttpResponse({
			status: 200,
			statusText: 'OK',
			headers: { 'Content-Type': 'text/plain' },
			body: 'hello',
			bodyTruncated: true,
		});
		expect(respText).toContain('HTTP/1.1 200 OK');
		expect(respText).toContain('Content-Type: text/plain');
		expect(respText).toContain('hello');
		expect(respText).toContain('[... response body truncated ...]');
	});

	it('handles missing response and error statuses cleanly', () => {
		expect(formatRawHttpResponse(null)).toBe('Response body/headers were not captured for this result.');
		expect(formatRawHttpResponse({ status: 'ERR', headers: {}, body: '', error: 'timeout' })).toBe(
			'HTTP/1.1 ERR (timeout)\n\n(no response body — timeout)',
		);
		expect(formatRawHttpResponse({ status: 204, headers: {}, body: '' })).toBe('HTTP/1.1 204\n\n(empty body)');
	});
});
