import { describe, it, expect } from 'vitest';
import * as http from 'node:http';
import * as zlib from 'node:zlib';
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
});
