import { describe, it, expect, vi } from 'vitest';
import {
	processCustomHeaders,
	substitutePayload,
	randomUppercase,
	seededRandom,
	redactUrl,
	redactHeaders,
	redactJsonBody,
	redactFormBody,
	extractSecretValues,
	scrubSecretValues,
	isSensitiveFieldName,
	MAX_JSON_REDACT_DEPTH,
	DEEPLY_NESTED_JSON_REDACTED,
} from '../src/utils/payload-utils';

describe('payload-utils', () => {
	describe('processCustomHeaders', () => {
		it('should return empty object for empty or null input', () => {
			expect(processCustomHeaders('')).toEqual({});
			expect(processCustomHeaders('   ')).toEqual({});
			// @ts-ignore
			expect(processCustomHeaders(null)).toEqual({});
		});

		it('should parse single header correctly', () => {
			expect(processCustomHeaders('Content-Type: application/json')).toEqual({
				'Content-Type': 'application/json',
			});
		});

		it('should parse multiple headers with different line endings', () => {
			const input = 'X-Header-1: value1\r\nX-Header-2: value2\nX-Header-3: value3';
			expect(processCustomHeaders(input)).toEqual({
				'X-Header-1': 'value1',
				'X-Header-2': 'value2',
				'X-Header-3': 'value3',
			});
		});

		it('should trim whitespace from names and values', () => {
			expect(processCustomHeaders('  X-Header  :   value   ')).toEqual({
				'X-Header': 'value',
			});
		});

		it('should replace {PAYLOAD} placeholder', () => {
			const input = 'X-Payload: {PAYLOAD}';
			const payload = 'alert(1)';
			expect(processCustomHeaders(input, payload)).toEqual({
				'X-Payload': 'alert(1)',
			});
		});

		it('should replace multiple {PAYLOAD} placeholders in the same value', () => {
			const input = 'X-Double: {PAYLOAD} and {PAYLOAD}';
			const payload = 'test';
			expect(processCustomHeaders(input, payload)).toEqual({
				'X-Double': 'test and test',
			});
		});

		it('should ignore lines without a colon', () => {
			expect(processCustomHeaders('InvalidHeaderLine')).toEqual({});
			expect(processCustomHeaders('Valid: Header\nInvalidLine\nAnother: Valid')).toEqual({
				'Valid': 'Header',
				'Another': 'Valid',
			});
		});

		it('should ignore lines starting with a colon', () => {
			expect(processCustomHeaders(':Value')).toEqual({});
		});
	});

	describe('substitutePayload', () => {
		it('should substitute payload in a string', () => {
			expect(substitutePayload('Hello {PAYLOAD}', 'World')).toBe('Hello World');
		});

		it('should substitute multiple payloads in a string', () => {
			expect(substitutePayload('{PAYLOAD} {PAYLOAD}', 'X')).toBe('X X');
		});

		it('should substitute payload in an array', () => {
			const input = ['{PAYLOAD}', 'normal', '{PAYLOAD}2'];
			expect(substitutePayload(input, 'test')).toEqual(['test', 'normal', 'test2']);
		});

		it('should substitute payload in a nested object', () => {
			const input = {
				key1: '{PAYLOAD}',
				key2: {
					nested: 'prefix-{PAYLOAD}',
				},
				key3: 123,
			};
			const expected = {
				key1: 'val',
				key2: {
					nested: 'prefix-val',
				},
				key3: 123,
			};
			expect(substitutePayload(input, 'val')).toEqual(expected);
		});

		it('should return original value for non-string/object/array', () => {
			expect(substitutePayload(123, 'test')).toBe(123);
			expect(substitutePayload(true, 'test')).toBe(true);
			expect(substitutePayload(null, 'test')).toBe(null);
		});

		it('should prevent prototype pollution', () => {
			const obj = JSON.parse('{"__proto__": {"polluted": "yes"}, "constructor": {"prototype": {"polluted": "yes"}}, "normal": "{PAYLOAD}"}');
			const result = substitutePayload(obj, 'test');

			expect(result.normal).toBe('test');
			expect(Object.prototype.hasOwnProperty.call(result, '__proto__')).toBe(false);
			expect(Object.prototype.hasOwnProperty.call(result, 'constructor')).toBe(false);
			expect(Object.prototype.hasOwnProperty.call(result, 'prototype')).toBe(false);
			// @ts-ignore
			expect({}.polluted).toBeUndefined();
		});
	});

	describe('seededRandom', () => {
		it('returns the same sequence for the same seed', () => {
			const a = seededRandom("' OR 1=1--");
			const b = seededRandom("' OR 1=1--");
			const seqA = Array.from({ length: 20 }, () => a());
			const seqB = Array.from({ length: 20 }, () => b());
			expect(seqA).toEqual(seqB);
		});

		it('returns values in [0, 1) that differ across seeds', () => {
			const seqA = Array.from({ length: 20 }, seededRandom('union select'));
			const seqB = Array.from({ length: 20 }, seededRandom('<script>'));
			for (const v of [...seqA, ...seqB]) {
				expect(v).toBeGreaterThanOrEqual(0);
				expect(v).toBeLessThan(1);
			}
			expect(seqA).not.toEqual(seqB);
		});

		it('makes randomUppercase reproducible while still mixing case', () => {
			const payload = '<script>alert(document.cookie)</script>';
			const first = randomUppercase(payload, seededRandom(payload));
			expect(randomUppercase(payload, seededRandom(payload))).toBe(first);
			expect(first).not.toBe(payload);
			expect(first.toLowerCase()).toBe(payload.toLowerCase());
		});
	});

	describe('randomUppercase', () => {
		it('should toggle case for alphabetic characters when Math.random > 0.5', () => {
			const spy = vi.spyOn(Math, 'random');
			// First call > 0.5, second call <= 0.5
			spy.mockReturnValueOnce(0.6).mockReturnValueOnce(0.4);

			// 'a' (index 0) matches [a-zA-Z] and random > 0.5 -> should uppercase
			// 'b' (index 1) matches [a-zA-Z] and random <= 0.5 -> should stay same
			expect(randomUppercase('ab')).toBe('Ab');

			spy.mockRestore();
		});

		it('should handle already uppercased characters', () => {
			const spy = vi.spyOn(Math, 'random').mockReturnValue(0.6);
			// 'A' matches [a-zA-Z] and random > 0.5. Toggles to 'a'.
			expect(randomUppercase('A')).toBe('a');
			spy.mockRestore();
		});

		it('should ignore non-alphabetic characters', () => {
			const spy = vi.spyOn(Math, 'random').mockReturnValue(0.6);
			expect(randomUppercase('123!@#')).toBe('123!@#');
			spy.mockRestore();
		});
	});

	describe('redactUrl', () => {
		it('should redact sensitive query parameters and fragment params', () => {
			expect(redactUrl('http://example.com/?token=abc&normal=123')).toBe('http://example.com/?token=%5BREDACTED%5D&normal=123');
			expect(redactUrl('http://example.com/?key=123')).toBe('http://example.com/?key=%5BREDACTED%5D');
			expect(redactUrl('https://example.com/?password=demo-pass&session=demo-sess&sid=demo-sid&ok=1')).toBe(
				'https://example.com/?password=%5BREDACTED%5D&session=%5BREDACTED%5D&sid=%5BREDACTED%5D&ok=1',
			);
			expect(redactUrl('https://example.com/cb#access_token=demo-tok&state=ok')).toBe(
				'https://example.com/cb#access_token=%5BREDACTED%5D&state=ok',
			);
		});
		it('should redact relative and protocol-relative URLs', () => {
			expect(redactUrl('/callback?access_token=demo-tok&ok=1')).toBe('/callback?access_token=%5BREDACTED%5D&ok=1');
			expect(redactUrl('//other.example/cb?session=demo-sess')).toBe('//other.example/cb?session=%5BREDACTED%5D');
			expect(redactUrl('/normal/path')).toBe('/normal/path');
		});
		it('should redact basic auth password', () => {
			expect(redactUrl('http://user:pass123@example.com/')).toBe('http://user:%5BREDACTED%5D@example.com/');
		});
		it('should handle URLs without sensitive params', () => {
			expect(redactUrl('http://example.com/?id=1')).toBe('http://example.com/?id=1');
		});
		it('should return invalid URLs unchanged', () => {
			expect(redactUrl('not-a-url')).toBe('not-a-url');
		});
	});

	describe('redactHeaders', () => {
		it('should redact exact and pattern-matched sensitive headers while keeping non-sensitive headers', () => {
			const headers = {
				'Authorization': 'Bearer demo-token-1',
				'proxy-authorization': 'Basic demo-creds',
				'Cookie': 'session=demo',
				'Set-Cookie': 'sid=demo; HttpOnly',
				'X-API-Key': 'demo-api-key',
				'api-key': 'demo-key-2',
				'X-Auth-Token': 'demo-auth',
				'x-access-token': 'demo-access',
				'X-CSRF-Token': 'demo-csrf',
				'X-Auth-Key': 'demo-auth-key',
				'Private-Token': 'demo-private-tok',
				'X-Vault-Token': 'demo-vault-tok',
				'X-Amz-Security-Token': 'demo-amz-tok',
				'CF-Access-Client-Secret': 'demo-cf-secret',
				'X-Goog-Api-Key': 'demo-goog-key',
				'X-Session-Id': 'demo-session-id',
				'X-Custom': 'val',
				'X-Bypass': 'ua',
				'Content-Type': 'application/json',
			};
			const redacted = redactHeaders(headers);
			for (const key of [
				'Authorization',
				'proxy-authorization',
				'Cookie',
				'Set-Cookie',
				'X-API-Key',
				'api-key',
				'X-Auth-Token',
				'x-access-token',
				'X-CSRF-Token',
				'X-Auth-Key',
				'Private-Token',
				'X-Vault-Token',
				'X-Amz-Security-Token',
				'CF-Access-Client-Secret',
				'X-Goog-Api-Key',
				'X-Session-Id',
			]) {
				expect(redacted[key]).toBe('[REDACTED]');
			}
			expect(redacted['X-Custom']).toBe('val');
			expect(redacted['X-Bypass']).toBe('ua');
			expect(redacted['Content-Type']).toBe('application/json');
		});
		it('should redact URL-bearing headers (Location, Content-Location, Referer, Refresh, Link)', () => {
			const headers = {
				Location: 'https://example.com/cb?access_token=demo-tok&ok=1',
				'Content-Location': '/items?session=demo-sess',
				Referer: 'https://example.com/login#token=demo-hash',
				Refresh: '5; url="https://example.com/next?api_key=demo-key"',
				Link: '<https://example.com/next?secret=demo-sec>; rel="next"',
			};
			const redacted = redactHeaders(headers);
			expect(redacted['Location']).toBe('https://example.com/cb?access_token=%5BREDACTED%5D&ok=1');
			expect(redacted['Content-Location']).toBe('/items?session=%5BREDACTED%5D');
			expect(redacted['Referer']).toBe('https://example.com/login#token=%5BREDACTED%5D');
			expect(redacted['Refresh']).toBe('5; url="https://example.com/next?api_key=%5BREDACTED%5D"');
			expect(redacted['Link']).toBe('<https://example.com/next?secret=%5BREDACTED%5D>; rel="next"');
		});
		it('should not mutate original headers', () => {
			const headers = { 'Cookie': 'abc' };
			redactHeaders(headers);
			expect(headers['Cookie']).toBe('abc');
		});
	});

	describe('redactJsonBody / redactFormBody / secret scrubbing', () => {
		it('redacts sensitive keys recursively in JSON bodies and leaves non-JSON untouched', () => {
			const samplePwd = 'aaaa-1111';
			const input = JSON.stringify({
				user: 'alice',
				password: samplePwd,
				nested: { apiKey: 'demo-api-val', safe: true },
				list: [{ sessionId: 'demo-sess-val', credential: 'demo-cred-val' }],
			});
			const out = JSON.parse(redactJsonBody(input));
			expect(out.user).toBe('alice');
			expect(out.password).toBe('[REDACTED]');
			expect(out.nested).toEqual({ apiKey: '[REDACTED]', safe: true });
			expect(out.list).toEqual([{ sessionId: '[REDACTED]', credential: '[REDACTED]' }]);
			expect(redactJsonBody('plain text body')).toBe('plain text body');
			expect(redactJsonBody('{invalid json')).toBe('{invalid json');
		});

		it('redacts sensitive keys in form-urlencoded bodies', () => {
			expect(redactFormBody('user=alice&password=demo-pass-1&token=demo-tok-1')).toBe(
				'user=alice&password=%5BREDACTED%5D&token=%5BREDACTED%5D',
			);
			expect(redactFormBody('user=alice&q=hello')).toBe('user=alice&q=hello');
		});

		it('extracts and scrubs raw and URL-encoded secret values', () => {
			const secrets = extractSecretValues(
				{ Authorization: 'Bearer demo-bearer-99', 'Private-Token': 'demo/priv+tok', Cookie: 'sid=demo-cookie-88; theme=dark' },
				'https://user:demo-url-pass@example.com/?session=demo-sess-77',
			);
			const text = 'echo demo-bearer-99 and demo%2Fpriv%2Btok and demo-cookie-88 and demo-url-pass and demo-sess-77';
			const scrubbed = scrubSecretValues(text, secrets);
			expect(scrubbed).not.toContain('demo-bearer-99');
			expect(scrubbed).not.toContain('demo%2Fpriv%2Btok');
			expect(scrubbed).not.toContain('demo-cookie-88');
			expect(scrubbed).not.toContain('demo-url-pass');
			expect(scrubbed).not.toContain('demo-sess-77');
			expect(scrubbed).toContain('[REDACTED]');
		});

		it('handles deeply nested JSON iteratively without stack overflow (5000 and 100000 levels)', () => {
			const nested5000 = '['.repeat(5000) + ']'.repeat(5000);
			const nested100000 = '['.repeat(100000) + ']'.repeat(100000);
			expect(redactJsonBody(nested5000)).toBe(DEEPLY_NESTED_JSON_REDACTED);
			expect(redactJsonBody(nested100000)).toBe(DEEPLY_NESTED_JSON_REDACTED);

			const atLimit = '['.repeat(MAX_JSON_REDACT_DEPTH) + ']'.repeat(MAX_JSON_REDACT_DEPTH);
			const overLimit = '['.repeat(MAX_JSON_REDACT_DEPTH + 1) + ']'.repeat(MAX_JSON_REDACT_DEPTH + 1);
			expect(redactJsonBody(atLimit)).toBe(atLimit);
			expect(redactJsonBody(overLimit)).toBe(DEEPLY_NESTED_JSON_REDACTED);

			// Brackets inside a JSON string literal must not trip the depth guard
			const stringBrackets = JSON.stringify({ data: '['.repeat(200) + ']'.repeat(200), token: 'demo-tok-1' });
			const redactedStringBrackets = JSON.parse(redactJsonBody(stringBrackets));
			expect(redactedStringBrackets.token).toBe('[REDACTED]');
			expect(redactedStringBrackets.data).toHaveLength(400);
		});

		it('matches key and auth on word boundaries without redacting keyword or author', () => {
			const shouldRedact = [
				'key',
				'api_key',
				'apikey',
				'apiKey',
				'accessKey',
				'x-api-key',
				'x-auth-key',
				'X-Goog-Api-Key',
				'auth',
				'authorization',
				'Proxy-Authorization',
				'x-auth-token',
				'authHeader',
				'Private-Token',
				'X-Vault-Token',
				'X-Amz-Security-Token',
				'CF-Access-Client-Secret',
				'X-Session-Id',
			];
			const shouldKeep = ['keyword', 'keywords', 'search_keyword', 'author', 'author_id', 'authorName', 'X-Author', 'X-Bypass'];

			for (const name of shouldRedact) {
				expect(isSensitiveFieldName(name)).toBe(true);
			}
			for (const name of shouldKeep) {
				expect(isSensitiveFieldName(name)).toBe(false);
			}

			expect(redactUrl('https://example.com/search?keyword=test&author=bob&api_key=demo-k1&apikey=demo-k2')).toBe(
				'https://example.com/search?keyword=test&author=bob&api_key=%5BREDACTED%5D&apikey=%5BREDACTED%5D',
			);
			const headers = redactHeaders({
				'X-Author': 'bob',
				'X-Keyword': 'test',
				'x-auth-key': 'demo-ak',
				'X-Goog-Api-Key': 'demo-gk',
				'Private-Token': 'demo-pt',
				'X-Vault-Token': 'demo-vt',
				'X-Amz-Security-Token': 'demo-at',
				'CF-Access-Client-Secret': 'demo-cf',
				'X-Session-Id': 'demo-si',
			});
			expect(headers['X-Author']).toBe('bob');
			expect(headers['X-Keyword']).toBe('test');
			for (const k of [
				'x-auth-key',
				'X-Goog-Api-Key',
				'Private-Token',
				'X-Vault-Token',
				'X-Amz-Security-Token',
				'CF-Access-Client-Secret',
				'X-Session-Id',
			]) {
				expect(headers[k]).toBe('[REDACTED]');
			}
		});

		it('preserves values equal to preserveValue in URL, JSON, form body, and extractSecretValues while redacting sibling secrets', () => {
			const payload = "' OR 1=1--";
			const opts = { preserveValue: payload };

			const urlOut = redactUrl(
				`https://example.com/search?keyword=${encodeURIComponent(payload)}&key=${encodeURIComponent(payload)}&token=demo-real-tok`,
				opts,
			);
			const parsedUrl = new URL(urlOut);
			expect(parsedUrl.searchParams.get('keyword')).toBe(payload);
			expect(parsedUrl.searchParams.get('key')).toBe(payload);
			expect(parsedUrl.searchParams.get('token')).toBe('[REDACTED]');

			const dupUrl = new URL(redactUrl(`https://example.com/?key=demo-real-key&key=${encodeURIComponent(payload)}`, opts));
			expect(dupUrl.searchParams.getAll('key')).toEqual(['[REDACTED]', payload]);

			const jsonIn = JSON.stringify({
				password: payload,
				api_key: 'demo-real-api-key',
				keyword: payload,
				author: 'alice',
			});
			const jsonOut = JSON.parse(redactJsonBody(jsonIn, opts));
			expect(jsonOut.password).toBe(payload);
			expect(jsonOut.api_key).toBe('[REDACTED]');
			expect(jsonOut.keyword).toBe(payload);
			expect(jsonOut.author).toBe('alice');

			const formIn = new URLSearchParams([
				['key', 'demo-real-form-key'],
				['key', payload],
				['password', payload],
				['token', 'demo-real-form-tok'],
			]).toString();
			const formOut = new URLSearchParams(redactFormBody(formIn, opts));
			expect(formOut.getAll('key')).toEqual(['[REDACTED]', payload]);
			expect(formOut.get('password')).toBe(payload);
			expect(formOut.get('token')).toBe('[REDACTED]');

			const secrets = extractSecretValues(
				{ 'X-Auth-Key': payload, 'X-Vault-Token': 'demo-vault-real' },
				`https://example.com/?key=${encodeURIComponent(payload)}&token=demo-tok-real`,
				opts,
			);
			expect(secrets).not.toContain(payload);
			expect(secrets).toContain('demo-vault-real');
			expect(secrets).toContain('demo-tok-real');
		});
	});
});
