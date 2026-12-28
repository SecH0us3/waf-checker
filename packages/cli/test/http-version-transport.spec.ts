import { describe, it, expect } from 'vitest';
import * as http2 from 'node:http2';
import * as net from 'node:net';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fetchWithHttp2, fetchWithHttp10 } from '../src/http-version-transport';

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
		).rejects.toThrow(/CR, LF, or NUL/);

		await expect(
			fetchWithHttp2('https://127.0.0.1:1/', {
				headers: { 'X-Evil': 'a\nInjected: true' },
			}),
		).rejects.toThrow(/CR, LF, or NUL/);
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
});
