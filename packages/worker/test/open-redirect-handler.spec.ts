import { describe, it, expect, vi, afterEach } from 'vitest';
import { handleOpenRedirect } from '../src/handlers/open-redirect';
import worker from '../src/api';

describe('handleOpenRedirect handler', () => {
	afterEach(() => {
		vi.restoreAllMocks();
	});

	it('reports a /%2fevil.com redirect to //evil.com', async () => {
		const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input: any) => {
			const u = typeof input === 'string' ? input : input.url;
			if (u === 'https://target.com/%2fevil.com') return new Response(null, { status: 302, headers: { Location: '//evil.com' } });
			return new Response('', { status: 404 });
		});
		const response = await handleOpenRedirect(new Request('https://w.example/api/open-redirect?url=https://target.com/'));
		expect(response.status).toBe(200);
		const data = (await response.json()) as any;
		expect(data.vulnerable).toBe(true);
		expect(data.findings[0].url).toBe('https://target.com/%2fevil.com');
		expect(fetchSpy.mock.calls.every(([u]) => new URL(typeof u === 'string' ? u : (u as Request).url).hostname === 'target.com')).toBe(true);
	});

	it('rejects a missing url, restricted targets and bad canaries', async () => {
		expect((await handleOpenRedirect(new Request('https://w.example/api/open-redirect'))).status).toBe(400);
		expect((await handleOpenRedirect(new Request('https://w.example/api/open-redirect?url=http://127.0.0.1/'))).status).toBe(400);
		expect((await handleOpenRedirect(new Request('https://w.example/api/open-redirect?url=https://target.com&canary=http://x'))).status).toBe(400);
	});

	it('is routed and SSRF-checked by the worker', async () => {
		const env: any = { ASSETS: { fetch: async () => new Response('asset') } };
		const blocked = await worker.fetch(new Request('https://w.example/api/open-redirect?url=http://10.0.0.1/'), env);
		expect(blocked.status).toBe(400);
		const self = await worker.fetch(new Request('https://w.example/api/open-redirect?url=https://secmy.app/'), env);
		expect(self.status).toBe(422);
	});
});
