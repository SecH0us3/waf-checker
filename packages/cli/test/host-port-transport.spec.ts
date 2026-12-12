import { describe, it, expect } from 'vitest';
import * as http from 'node:http';
import * as https from 'node:https';
import * as tls from 'node:tls';
import * as zlib from 'node:zlib';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { execFileSync } from 'node:child_process';
import { getFetch } from '../src/index';

describe('CLI wire-level Host:port transport', () => {
	it('sends explicit Host: example.com:443 and default User-Agent, and decompresses gzip responses', async () => {
		let receivedHost: string | undefined;
		let receivedUa: string | undefined;
		let receivedPath: string | undefined;
		let receivedMethod: string | undefined;
		let receivedBody = '';

		const server = http.createServer((req, res) => {
			receivedHost = req.headers.host;
			receivedUa = req.headers['user-agent'];
			receivedPath = req.url;
			receivedMethod = req.method;
			req.on('data', (chunk) => {
				receivedBody += chunk.toString();
			});
			req.on('end', () => {
				const gz = zlib.gzipSync(Buffer.from('ok-gzip'));
				res.writeHead(200, {
					'content-type': 'text/plain',
					'content-encoding': 'gzip',
					'x-seen-host': String(req.headers.host || ''),
				});
				res.end(gz);
			});
		});

		await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
		const addr = server.address();
		const port = typeof addr === 'object' && addr ? addr.port : 0;

		try {
			const customFetch = getFetch({ explicitHost: true });
			const res = await customFetch(`http://127.0.0.1:${port}/api/test?a=1`, {
				method: 'POST',
				headers: { Host: 'example.com:443', 'X-Custom': 'val' },
				body: 'test=payload',
			});

			expect(res.status).toBe(200);
			expect(await res.text()).toBe('ok-gzip');
			expect(receivedHost).toBe('example.com:443');
			expect(receivedUa).toBe('node');
			expect(receivedPath).toBe('/api/test?a=1');
			expect(receivedMethod).toBe('POST');
			expect(receivedBody).toBe('test=payload');
			expect(res.headers.get('x-seen-host')).toBe('example.com:443');
			expect(res.headers.get('content-encoding')).toBeNull();
		} finally {
			await new Promise<void>((resolve) => server.close(() => resolve()));
		}
	});

	it('sends explicit Host and default User-Agent over --proxy and decompresses gzip response', async () => {
		let receivedHost: string | undefined;
		let receivedUa: string | undefined;
		let receivedUrl: string | undefined;

		const proxyServer = http.createServer((req, res) => {
			receivedHost = req.headers.host;
			receivedUa = req.headers['user-agent'];
			receivedUrl = req.url;
			const gz = zlib.gzipSync(Buffer.from('proxy-ok'));
			res.writeHead(200, {
				'content-type': 'text/plain',
				'content-encoding': 'gzip',
			});
			res.end(gz);
		});

		await new Promise<void>((resolve) => proxyServer.listen(0, '127.0.0.1', () => resolve()));
		const addr = proxyServer.address();
		const port = typeof addr === 'object' && addr ? addr.port : 0;

		try {
			const proxyFetch = getFetch({ proxy: `http://127.0.0.1:${port}` });
			const res = await proxyFetch('http://example.com/api/test', {
				headers: { Host: 'example.com:80' },
			});

			expect(res.status).toBe(200);
			expect(await res.text()).toBe('proxy-ok');
			expect(receivedHost).toBe('example.com:80');
			expect(receivedUa).toBe('node');
			expect(receivedUrl).toBe('http://example.com/api/test');
			expect(res.headers.get('content-encoding')).toBeNull();
		} finally {
			await new Promise<void>((resolve) => proxyServer.close(() => resolve()));
		}
	});

	it('sends explicit Host: example.com:443 and TLS SNI over HTTPS with --origin-ip and --insecure', async () => {
		const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'waf-checker-tls-'));
		const keyPath = path.join(tmpDir, 'key.pem');
		const certPath = path.join(tmpDir, 'cert.pem');
		execFileSync('openssl', [
			'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
			'-keyout', keyPath, '-out', certPath,
			'-days', '1', '-subj', '/CN=example.com',
		], { stdio: 'ignore' });

		let receivedHost: string | undefined;
		let receivedSni: string | undefined;

		const httpsServer = https.createServer(
			{
				key: fs.readFileSync(keyPath),
				cert: fs.readFileSync(certPath),
			},
			(req, res) => {
				receivedHost = req.headers.host;
				receivedSni = (req.socket as tls.TLSSocket).servername || undefined;
				res.writeHead(200, { 'content-type': 'text/plain' });
				res.end('https-ok');
			},
		);

		await new Promise<void>((resolve) => httpsServer.listen(0, '127.0.0.1', () => resolve()));
		const addr = httpsServer.address();
		const port = typeof addr === 'object' && addr ? addr.port : 0;

		try {
			const httpsFetch = getFetch({
				originIp: '127.0.0.1',
				targetHost: 'example.com',
				insecure: true,
				explicitHost: true,
			});
			const res = await httpsFetch(`https://example.com:${port}/api`, {
				headers: { Host: 'example.com:443' },
			});

			expect(res.status).toBe(200);
			expect(await res.text()).toBe('https-ok');
			expect(receivedHost).toBe('example.com:443');
			expect(receivedSni).toBe('example.com');
		} finally {
			await new Promise<void>((resolve) => httpsServer.close(() => resolve()));
			fs.rmSync(tmpDir, { recursive: true, force: true });
		}
	});
});
