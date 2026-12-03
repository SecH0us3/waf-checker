import { describe, it, expect, vi } from 'vitest';
import {
	detectOpenRedirect,
	buildOpenRedirectProbeUrls,
	parseRefreshUrl,
	resolveRedirectTarget,
	isCanaryHost,
	isValidCanaryHost,
} from '../src/open-redirect';

function redirect(location: string, status = 301) {
	return new Response(null, { status, headers: { Location: location } });
}

describe('open redirect helpers', () => {
	it('builds the /%2fevil.com probe at the origin root', () => {
		const urls = buildOpenRedirectProbeUrls('https://example.com/').map((p) => p.url);
		expect(urls).toContain('https://example.com/%2fevil.com');
		expect(urls.every((u) => u.startsWith('https://example.com/'))).toBe(true);
	});

	it('also probes under the target path and drops the query', () => {
		const urls = buildOpenRedirectProbeUrls('https://example.com/app/?q=1').map((p) => p.url);
		expect(urls).toContain('https://example.com/%2fevil.com');
		expect(urls).toContain('https://example.com/app/%2fevil.com');
		expect(urls.some((u) => u.includes('?'))).toBe(false);
	});

	it('keeps the encoded slash in the URL sent by fetch', () => {
		expect(new URL('https://example.com/%2fevil.com').pathname).toBe('/%2fevil.com');
	});

	it('resolves Location values like a browser', () => {
		const base = 'https://example.com/%2fevil.com';
		expect(new URL(resolveRedirectTarget('//evil.com', base)!).hostname).toBe('evil.com');
		expect(new URL(resolveRedirectTarget('/\\evil.com', base)!).hostname).toBe('evil.com');
		expect(new URL(resolveRedirectTarget('https://evil.com/x', base)!).hostname).toBe('evil.com');
		expect(new URL(resolveRedirectTarget('/%2fevil.com/', base)!).hostname).toBe('example.com');
		expect(new URL(resolveRedirectTarget('/evil.com', base)!).hostname).toBe('example.com');
	});

	it('matches the canary and its subdomains only', () => {
		expect(isCanaryHost('evil.com', 'evil.com')).toBe(true);
		expect(isCanaryHost('a.evil.com', 'evil.com')).toBe(true);
		expect(isCanaryHost('evil.com.example.com', 'evil.com')).toBe(false);
		expect(isCanaryHost('notevil.com', 'evil.com')).toBe(false);
	});

	it('validates canary hosts', () => {
		expect(isValidCanaryHost('evil.com')).toBe(true);
		expect(isValidCanaryHost('https://evil.com')).toBe(false);
		expect(isValidCanaryHost('1.2.3.4')).toBe(false);
		expect(isValidCanaryHost('evil.com/x')).toBe(false);
	});

	it('parses Refresh headers', () => {
		expect(parseRefreshUrl('0; url=//evil.com')).toBe('//evil.com');
		expect(parseRefreshUrl("0;URL='https://evil.com/'")).toBe('https://evil.com/');
		expect(parseRefreshUrl('5')).toBeNull();
		expect(parseRefreshUrl(null)).toBeNull();
		expect(parseRefreshUrl('url=//evil.com')).toBe('//evil.com');
		expect(parseRefreshUrl('0, "https://evil.com"')).toBe('https://evil.com');
		expect(parseRefreshUrl('0;')).toBeNull();
	});

	it('parses long Refresh values in linear time', () => {
		const start = Date.now();
		parseRefreshUrl('0;' + '\t'.repeat(100000) + 'x');
		parseRefreshUrl('\t'.repeat(100000));
		expect(Date.now() - start).toBeLessThan(200);
	});
});

describe('detectOpenRedirect', () => {
	it('flags /%2fevil.com redirecting to //evil.com', async () => {
		const mockFetch = vi.fn(async (url: string) => {
			if (url === 'https://example.com/%2fevil.com') return redirect('//evil.com');
			return new Response('not found', { status: 404 });
		});
		const report = await detectOpenRedirect('https://example.com/', { fetch: mockFetch as any, quiet: true });
		expect(report.vulnerable).toBe(true);
		const finding = report.findings.find((f) => f.technique === 'encoded-slash')!;
		expect(finding.url).toBe('https://example.com/%2fevil.com');
		expect(finding.location).toBe('//evil.com');
		expect(finding.redirectTarget).toBe('https://evil.com/');
		expect(finding.via).toBe('location');
		// The off-site hop is never requested.
		expect(mockFetch.mock.calls.some(([u]) => new URL(u).hostname === 'evil.com')).toBe(false);
	});

	it('follows same-site hops (trailing-slash canonicalization) before the off-site redirect', async () => {
		const mockFetch = vi.fn(async (url: string) => {
			if (url === 'https://example.com/%2fevil.com') return redirect('https://example.com/%2fevil.com/');
			if (url === 'https://example.com/%2fevil.com/') return redirect('/\\evil.com/');
			return new Response('', { status: 404 });
		});
		const report = await detectOpenRedirect('https://example.com', { fetch: mockFetch as any, quiet: true, techniques: ['encoded-slash'] });
		expect(report.vulnerable).toBe(true);
		expect(report.findings[0].redirectChain).toEqual(['https://example.com/%2fevil.com']);
	});

	it('flags a Refresh header pointing off-site', async () => {
		const mockFetch = vi.fn(async () => new Response('', { status: 200, headers: { Refresh: '0; url=//evil.com' } }));
		const report = await detectOpenRedirect('https://example.com', { fetch: mockFetch as any, quiet: true, techniques: ['encoded-slash'] });
		expect(report.vulnerable).toBe(true);
		expect(report.findings[0].via).toBe('refresh');
	});

	it('does not flag same-host redirects', async () => {
		const mockFetch = vi.fn(async (url: string) => {
			const u = new URL(url);
			if (u.pathname.endsWith('/')) return new Response('', { status: 404 });
			return redirect(u.pathname + '/');
		});
		const report = await detectOpenRedirect('https://example.com', { fetch: mockFetch as any, quiet: true });
		expect(report.vulnerable).toBe(false);
		expect(report.probes.length).toBeGreaterThan(0);
	});

	it('does not request redirects into private networks', async () => {
		const mockFetch = vi.fn(async (url: string) => {
			if (url.startsWith('https://example.com/')) return redirect('http://127.0.0.1/');
			return new Response('', { status: 200 });
		});
		const report = await detectOpenRedirect('https://example.com', { fetch: mockFetch as any, quiet: true });
		expect(report.vulnerable).toBe(false);
		expect(mockFetch.mock.calls.every(([u]) => String(u).startsWith('https://example.com/'))).toBe(true);
	});

	it('uses a custom canary host', async () => {
		const mockFetch = vi.fn(async (url: string) =>
			url === 'https://example.com/%2fcanary.test' ? redirect('//canary.test') : new Response('', { status: 404 }),
		);
		const report = await detectOpenRedirect('https://example.com', { fetch: mockFetch as any, quiet: true, canaryHost: 'canary.test' });
		expect(report.canaryHost).toBe('canary.test');
		expect(report.vulnerable).toBe(true);
	});

	it('rejects bad targets and canaries', async () => {
		await expect(detectOpenRedirect('http://127.0.0.1/')).rejects.toThrow();
		await expect(detectOpenRedirect('https://example.com', { canaryHost: 'http://x' })).rejects.toThrow();
		await expect(detectOpenRedirect('https://example.com', { canaryHost: 'sub.example.com' })).rejects.toThrow();
	});

	it('reports network errors per probe', async () => {
		const mockFetch = vi.fn(async () => {
			throw new Error('boom');
		});
		const report = await detectOpenRedirect('https://example.com', { fetch: mockFetch as any, quiet: true, techniques: ['encoded-slash'] });
		expect(report.vulnerable).toBe(false);
		expect(report.probes[0].status).toBe('ERR');
	});
});
