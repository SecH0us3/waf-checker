import { describe, it, expect } from 'vitest';
import * as http2 from 'node:http2';
import * as https from 'node:https';
import * as net from 'node:net';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
	fetchWithHttp2,
	fetchWithHttp10,
	createHttpVersionFetch,
	HttpVersionSkipError,
} from '../src/http-version-transport';
import { getFetch } from '../src/index';

function generateSelfSignedCert(): { key: Buffer; cert: Buffer } {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'waf-checker-h2-'));
	try {
		const keyPath = path.join(dir, 'key.pem');
		const certPath = path.join(dir, 'cert.pem');
		execFileSync(
			'openssl',
			[
				'req',
				'-x509',
				'-newkey',
				'rsa:2048',
				'-nodes',
				'-keyout',
				keyPath,
				'-out',
				certPath,
				'-days',
				'1',
				'-subj',
				'/CN=127.0.0.1',
			],
			{ stdio: 'ignore' },
		);
		return {
			key: fs.readFileSync(keyPath),
			cert: fs.readFileSync(certPath),
		};
	} finally {
		fs.rmSync(dir, { recursive: true, force: true });
	}
}

describe('CLI wire-level HTTP version transport', () => {
	it('fetchWithHttp2 negotiates real HTTP/2 (2.0) and reproduces HTTP/1.1 403 -> HTTP/2 200', async () => {
		const { key, cert } = generateSelfSignedCert();
		let seenVersion: string | undefined;
		let seenAuthority: string | undefined;
		const server = http2.createSecureServer({ key, cert, allowHTTP1: true }, (req, res) => {
			seenVersion = req.httpVersion;
			seenAuthority = String(req.headers[':authority'] || '');
			const status = req.httpVersion === '2.0' ? 200 : 403;
			res.writeHead(status, { 'content-type': 'text/plain' });
			res.end(status === 200 ? 'h2-bypass-ok' : 'h1-blocked');
		});

		await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
		const addr = server.address();
		const port = typeof addr === 'object' && addr ? addr.port : 0;

		try {
			const res = await fetchWithHttp2(
				`https://127.0.0.1:${port}/api/check?test=1`,
				{ method: 'GET', headers: { 'X-Probe': '1' } },
				{ insecure: true },
			);
			expect(res.status).toBe(200);
			expect(await res.text()).toBe('h2-bypass-ok');
			expect(seenVersion).toBe('2.0');
			expect(seenAuthority).toBe(`127.0.0.1:${port}`);
		} finally {
			await new Promise<void>((resolve) => server.close(() => resolve()));
		}
	});

	it('fetchWithHttp10 sends real HTTP/1.0 on the wire and reproduces HTTP/1.1 403 -> HTTP/1.0 200', async () => {
		let receivedRequestLine = '';
		const server = net.createServer((socket) => {
			let data = '';
			socket.on('data', (chunk) => {
				data += chunk.toString('latin1');
				if (data.includes('\r\n\r\n')) {
					receivedRequestLine = data.split('\r\n')[0];
					const isHttp10 = receivedRequestLine.endsWith('HTTP/1.0');
					const body = isHttp10 ? 'h10-bypass-ok' : 'h11-blocked';
					const status = isHttp10 ? '200 OK' : '403 Forbidden';
					socket.end(
						`HTTP/1.0 ${status}\r\nContent-Type: text/plain\r\nContent-Length: ${body.length}\r\n\r\n${body}`,
					);
				}
			});
		});

		await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
		const addr = server.address();
		const port = typeof addr === 'object' && addr ? addr.port : 0;

		try {
			const res = await fetchWithHttp10(`http://127.0.0.1:${port}/api/check?test=1`, {
				method: 'GET',
				headers: { 'X-Test': 'yes' },
			});
			expect(res.status).toBe(200);
			expect(await res.text()).toBe('h10-bypass-ok');
			expect(receivedRequestLine).toBe('GET /api/check?test=1 HTTP/1.0');
		} finally {
			await new Promise<void>((resolve) => server.close(() => resolve()));
		}
	});

	it('rejects CR/LF/NUL injection in headers for HTTP/1.0 and HTTP/2', async () => {
		await expect(
			fetchWithHttp10('http://127.0.0.1:1/', {
				headers: { 'X-Evil': 'a\r\nInjected: true' },
			}),
		).rejects.toThrow(/CR, LF, NUL/);

		await expect(
			fetchWithHttp2('https://127.0.0.1:1/', {
				headers: { 'X-Evil': 'a\nInjected: true' },
			}),
		).rejects.toThrow(/CR, LF, NUL/);
	});

	it('enforces response body size limit', async () => {
		const server = net.createServer((socket) => {
			socket.on('data', () => {
				const big = 'A'.repeat(2048);
				socket.end(`HTTP/1.0 200 OK\r\nContent-Length: ${big.length}\r\n\r\n${big}`);
			});
		});

		await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
		const addr = server.address();
		const port = typeof addr === 'object' && addr ? addr.port : 0;

		try {
			await expect(
				fetchWithHttp10(`http://127.0.0.1:${port}/big`, undefined, { maxBodyBytes: 512 }),
			).rejects.toThrow(/maximum allowed size/);
		} finally {
			await new Promise<void>((resolve) => server.close(() => resolve()));
		}
	});

	it('enforces timeout and AbortSignal cleanly', async () => {
		const sockets: net.Socket[] = [];
		const server = net.createServer((socket) => {
			sockets.push(socket);
			// Intentionally never respond.
		});

		await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
		const addr = server.address();
		const port = typeof addr === 'object' && addr ? addr.port : 0;

		try {
			await expect(
				fetchWithHttp10(`http://127.0.0.1:${port}/hang`, undefined, { timeoutMs: 80 }),
			).rejects.toThrow(/timed out/);

			const ac = new AbortController();
			setTimeout(() => ac.abort(new Error('cancelled-by-test')), 50);
			await expect(
				fetchWithHttp10(`http://127.0.0.1:${port}/abort`, { signal: ac.signal }, { timeoutMs: 5000 }),
			).rejects.toThrow(/cancelled-by-test/);
		} finally {
			for (const s of sockets) s.destroy();
			await new Promise<void>((resolve) => server.close(() => resolve()));
		}
	});

	it('rejects non-https URLs in fetchWithHttp2', async () => {
		await expect(fetchWithHttp2('http://127.0.0.1:80/', undefined)).rejects.toThrow(/only supports https/);
	});

	it('getFetch forces HTTP/1.1 (allowH2: false) against an HTTP/2-capable server', async () => {
		const { key, cert } = generateSelfSignedCert();
		let seenVersion: string | undefined;
		const server = http2.createSecureServer({ key, cert, allowHTTP1: true }, (req, res) => {
			seenVersion = req.httpVersion;
			res.writeHead(403, { 'content-type': 'text/plain' });
			res.end('blocked');
		});

		await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
		const addr = server.address();
		const port = typeof addr === 'object' && addr ? addr.port : 0;

		try {
			const customFetch = getFetch({ explicitHost: true, insecure: true });
			const res = await customFetch(`https://127.0.0.1:${port}/test`);
			expect(res.status).toBe(403);
			expect(seenVersion).toBe('1.1');
		} finally {
			await new Promise<void>((resolve) => server.close(() => resolve()));
		}
	});

	it('fetchWithHttp2 maps explicit Host header to :authority and skips connection-specific headers', async () => {
		const { key, cert } = generateSelfSignedCert();
		let seenAuthority: string | undefined;
		const server = http2.createSecureServer({ key, cert, allowHTTP1: true }, (req, res) => {
			seenAuthority = String(req.headers[':authority'] || '');
			res.writeHead(403, { 'content-type': 'text/plain' });
			res.end('blocked');
		});

		await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
		const addr = server.address();
		const port = typeof addr === 'object' && addr ? addr.port : 0;

		try {
			const res = await fetchWithHttp2(
				`https://127.0.0.1:${port}/api`,
				{ headers: { Host: 'spoofed.example.com' } },
				{ insecure: true },
			);
			expect(res.status).toBe(403);
			expect(seenAuthority).toBe('spoofed.example.com');

			for (const [k, v] of [
				['Transfer-Encoding', 'chunked'],
				['Connection', 'keep-alive'],
				['Keep-Alive', 'timeout=5'],
				['Upgrade', 'h2c'],
			]) {
				await expect(
					fetchWithHttp2(`https://127.0.0.1:${port}/api`, { headers: { [k]: v } }, { insecure: true }),
				).rejects.toThrow(HttpVersionSkipError);
			}
		} finally {
			await new Promise<void>((resolve) => server.close(() => resolve()));
		}
	});

	it('createHttpVersionFetch caches origins that reject HTTP/2 via ALPN', async () => {
		const { key, cert } = generateSelfSignedCert();
		let connections = 0;
		const server = https.createServer({ key, cert }, (_req, res) => {
			res.writeHead(403);
			res.end('blocked');
		});
		server.on('connection', () => {
			connections++;
		});

		await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
		const addr = server.address();
		const port = typeof addr === 'object' && addr ? addr.port : 0;

		try {
			const hvFetch = createHttpVersionFetch({ insecure: true });
			await expect(hvFetch('HTTP/2', `https://127.0.0.1:${port}/a`)).rejects.toMatchObject({
				isExpectedHttpVersionSkip: true,
				reason: 'alpn_unsupported',
			});
			const connectionsAfterFirst = connections;
			expect(connectionsAfterFirst).toBe(1);

			await expect(hvFetch('HTTP/2', `https://127.0.0.1:${port}/b`)).rejects.toMatchObject({
				isExpectedHttpVersionSkip: true,
				reason: 'alpn_cached',
			});
			expect(connections).toBe(connectionsAfterFirst);
		} finally {
			await new Promise<void>((resolve) => server.close(() => resolve()));
		}
	});

	it('fetchWithHttp2 destroys client socket immediately on timeout', async () => {
		let serverSocketClosed = false;
		const sockets: net.Socket[] = [];
		const server = net.createServer((socket) => {
			sockets.push(socket);
			socket.resume();
			socket.once('close', () => {
				serverSocketClosed = true;
			});
		});

		await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
		const addr = server.address();
		const port = typeof addr === 'object' && addr ? addr.port : 0;

		try {
			await expect(
				fetchWithHttp2(`https://127.0.0.1:${port}/hang`, undefined, { insecure: true, timeoutMs: 100 }),
			).rejects.toThrow(/timed out/);
			// Check that the server observed FIN/end or close after client destroyed the socket.
			const closedPromise = new Promise<boolean>((resolve) => {
				if (serverSocketClosed) return resolve(true);
				const timer = setTimeout(() => resolve(serverSocketClosed), 500);
				for (const s of sockets) {
					s.once('end', () => {
						clearTimeout(timer);
						resolve(true);
					});
					s.once('close', () => {
						clearTimeout(timer);
						resolve(true);
					});
				}
			});
			expect(await closedPromise).toBe(true);
		} finally {
			for (const s of sockets) s.destroy();
			await new Promise<void>((resolve) => server.close(() => resolve()));
		}
	});

	it('fetchWithHttp10 rejects non-Latin-1 CRLF lookalikes (U+010D/U+010A) and invalid HTTP methods', async () => {
		await expect(
			fetchWithHttp10('http://127.0.0.1:1/', {
				headers: { 'X-Evil': 'a\u010d\u010aInjected: yes' },
			}),
		).rejects.toThrow(/non-Latin-1/);

		await expect(
			fetchWithHttp10('http://127.0.0.1:1/', { method: 'BAD METHOD' }),
		).rejects.toThrow(/Invalid HTTP method token/);
	});

	it('fetchWithHttp10 finishes immediately once Content-Length bytes arrive even if socket stays open', async () => {
		const sockets: net.Socket[] = [];
		const server = net.createServer((socket) => {
			sockets.push(socket);
			socket.on('data', () => {
				const body = 'hello-keepopen';
				socket.write(`HTTP/1.0 200 OK\r\nContent-Length: ${body.length}\r\n\r\n${body}`);
				// Intentionally keep socket open.
			});
		});

		await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
		const addr = server.address();
		const port = typeof addr === 'object' && addr ? addr.port : 0;

		try {
			const start = Date.now();
			const res = await fetchWithHttp10(`http://127.0.0.1:${port}/fast`, undefined, { timeoutMs: 2000 });
			expect(res.status).toBe(200);
			expect(await res.text()).toBe('hello-keepopen');
			expect(Date.now() - start).toBeLessThan(1000);
		} finally {
			for (const s of sockets) s.destroy();
			await new Promise<void>((resolve) => server.close(() => resolve()));
		}
	});

	it('sends matching default User-Agent: node across getFetch, fetchWithHttp2, and fetchWithHttp10', async () => {
		const { key, cert } = generateSelfSignedCert();
		const seenUas: Array<{ proto: string; ua: string | undefined }> = [];
		const h2Server = http2.createSecureServer({ key, cert, allowHTTP1: true }, (req, res) => {
			seenUas.push({ proto: req.httpVersion, ua: req.headers['user-agent'] });
			res.writeHead(200);
			res.end('ok');
		});
		const h10Server = net.createServer((socket) => {
			let data = '';
			socket.on('data', (chunk) => {
				data += chunk.toString('latin1');
				if (data.includes('\r\n\r\n')) {
					const uaLine = data.split('\r\n').find((l) => l.toLowerCase().startsWith('user-agent:'));
					seenUas.push({ proto: '1.0', ua: uaLine ? uaLine.split(':').slice(1).join(':').trim() : undefined });
					socket.end('HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok');
				}
			});
		});

		await Promise.all([
			new Promise<void>((resolve) => h2Server.listen(0, '127.0.0.1', () => resolve())),
			new Promise<void>((resolve) => h10Server.listen(0, '127.0.0.1', () => resolve())),
		]);
		const h2Port = (h2Server.address() as net.AddressInfo).port;
		const h10Port = (h10Server.address() as net.AddressInfo).port;

		try {
			const baselineFetch = getFetch({ explicitHost: true, insecure: true });
			await baselineFetch(`https://127.0.0.1:${h2Port}/base`);
			await fetchWithHttp2(`https://127.0.0.1:${h2Port}/h2`, undefined, { insecure: true });
			await fetchWithHttp10(`http://127.0.0.1:${h10Port}/h10`);

			expect(seenUas).toEqual([
				{ proto: '1.1', ua: 'node' },
				{ proto: '2.0', ua: 'node' },
				{ proto: '1.0', ua: 'node' },
			]);
		} finally {
			await Promise.all([
				new Promise<void>((resolve) => h2Server.close(() => resolve())),
				new Promise<void>((resolve) => h10Server.close(() => resolve())),
			]);
		}
	});

	it('does not cache HTTP/2 GOAWAY errors as ALPN-unsupported', async () => {
		const { key, cert } = generateSelfSignedCert();
		let attempt = 0;
		const server = http2.createSecureServer({ key, cert, allowHTTP1: true });
		server.on('sessionError', () => {});
		server.on('stream', (stream, _headers) => {
			stream.on('error', () => {});
			attempt++;
			if (attempt === 1) {
				stream.session?.goaway(http2.constants.NGHTTP2_INTERNAL_ERROR);
				stream.session?.destroy();
				return;
			}
			stream.respond({ ':status': 200 });
			stream.end('second-probe-ok');
		});

		await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
		const port = (server.address() as net.AddressInfo).port;

		try {
			const hvFetch = createHttpVersionFetch({ insecure: true });
			await expect(hvFetch('HTTP/2', `https://127.0.0.1:${port}/first`)).rejects.toThrow();
			const res = await hvFetch('HTTP/2', `https://127.0.0.1:${port}/second`);
			expect(res.status).toBe(200);
			expect(await res.text()).toBe('second-probe-ok');
			expect(attempt).toBe(2);
		} finally {
			await new Promise<void>((resolve) => server.close(() => resolve()));
		}
	});
});
