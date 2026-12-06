import { describe, it, expect } from 'vitest';
import {
	discoverOrigins,
	normalizeCtNames,
	spfAddresses,
	ipInCidr,
	knownCdnEdge,
	classifyProbe,
	DiscoveryDeps,
	ProbeResponse,
} from '../src/origin-discovery';

const page = (title: string, extra = '') =>
	`<!doctype html><html><head><title>${title}</title></head><body><h1>${title}</h1><p>Welcome</p>${extra}</body></html>`;
const resp = (status: number, body: string, headers: Record<string, string> = {}): ProbeResponse => ({
	status,
	body,
	headers: new Headers({ 'content-type': 'text/html', ...headers }),
	scheme: 'https',
});

describe('helpers', () => {
	it('normalizes CT names to subdomains of the target', () => {
		const names = ['*.example.com', 'dev.example.com\nstaging.example.com', 'EXAMPLE.com', 'evil.com', 'xexample.com', 'mail.example.com.'];
		expect(normalizeCtNames(names, 'example.com')).toEqual(['dev.example.com', 'mail.example.com', 'staging.example.com']);
	});

	it('takes single-host ip4/ip6 entries from SPF only', () => {
		const txt = ['v=spf1 ip4:93.184.216.34 ip4:5.6.0.0/16 ip4:9.9.9.9/32 ip6:2001:db8::1 include:_spf.google.com ~all', 'google-site-verification=abc'];
		expect(spfAddresses(txt)).toEqual(['93.184.216.34', '9.9.9.9', '2001:db8::1']);
	});

	it('matches IPv4 and IPv6 CIDRs', () => {
		expect(ipInCidr('104.16.5.5', '104.16.0.0/13')).toBe(true);
		expect(ipInCidr('104.24.0.1', '104.16.0.0/13')).toBe(false);
		expect(ipInCidr('2606:4700::6810:1', '2606:4700::/32')).toBe(true);
		expect(ipInCidr('2a00:1450::1', '2606:4700::/32')).toBe(false);
		expect(knownCdnEdge('172.67.1.1')).toBe('Cloudflare');
		expect(knownCdnEdge('93.184.216.34')).toBeUndefined();
	});
});

describe('classifyProbe', () => {
	const reference = resp(200, page('Example Shop'));

	it('reports the same page as the origin', async () => {
		expect((await classifyProbe(resp(200, page('Example Shop')), reference)).verdict).toBe('origin');
	});

	it('accepts the same <title> even when the body differs', async () => {
		const differentBody = page('Example Shop', '<div>' + 'x'.repeat(5000) + '</div><script></script><section></section>');
		expect((await classifyProbe(resp(200, differentBody), reference)).verdict).toBe('origin');
	});

	it('reports another vhost / default page as responds', async () => {
		expect((await classifyProbe(resp(200, page('Welcome to nginx!')), reference)).verdict).toBe('responds');
		expect((await classifyProbe(resp(403, page('Example Shop')), reference)).verdict).toBe('responds');
	});

	it('reports CDN/WAF fingerprints as edge', async () => {
		const edge = resp(200, page('Example Shop'), { server: 'cloudflare', 'cf-ray': '8a1b2c3d4e5f-AMS' });
		expect((await classifyProbe(edge, reference)).verdict).toBe('edge');
	});

	it('does not call two unrelated redirects the same site', async () => {
		const redirect = (location?: string, status = 301) => resp(status, '', location ? { location } : {});
		const ref = redirect('https://www.example.com/');
		expect((await classifyProbe(redirect('https://www.example.com'), ref)).verdict).toBe('origin');
		expect((await classifyProbe(redirect('https://default.host/'), ref)).verdict).toBe('responds');
		expect((await classifyProbe(redirect(undefined), ref)).verdict).toBe('responds');
		expect((await classifyProbe(redirect('https://www.example.com/', 302), ref)).verdict).toBe('responds');
		expect((await classifyProbe(resp(200, page('Example Shop')), ref)).verdict).toBe('responds');
	});

	it('confirms nothing against an error or block page through the WAF', async () => {
		const blocked = resp(403, page('Just a moment'));
		const res = await classifyProbe(resp(403, page('Just a moment')), blocked);
		expect(res.verdict).toBe('responds');
		expect(res.reason).toMatch(/cannot be compared/);
	});

	it('reports no answer as unreachable', async () => {
		expect((await classifyProbe(null, reference)).verdict).toBe('unreachable');
	});
});

describe('discoverOrigins', () => {
	const dns: Record<string, string[]> = {
		'example.com': ['104.16.1.1'],
		'dev.example.com': ['93.184.216.34'],
		'mail.example.com': ['93.184.216.34'],
		'staging.example.com': ['151.101.1.1'],
		'cdn.example.com': ['104.16.5.5'],
		'internal.example.com': ['10.0.0.5'],
		'origin.example.com': ['45.33.32.156'],
	};
	const probes: Record<string, ProbeResponse | null> = {
		'': resp(200, page('Example Shop')),
		'93.184.216.34': resp(200, page('Example Shop')),
		'151.101.1.1': resp(200, page('Welcome to nginx!')),
		'45.33.32.156': null,
		'9.9.9.9': resp(404, 'not found'),
	};
	const deps = (over: Partial<DiscoveryDeps> = {}): DiscoveryDeps => ({
		ctNames: async () => ['*.example.com', 'dev.example.com', 'staging.example.com', 'cdn.example.com', 'internal.example.com'],
		resolveIps: async (h) => dns[h] ?? [],
		resolveMx: async () => ['mail.example.com.'],
		resolveTxt: async () => ['v=spf1 ip4:9.9.9.9 ~all'],
		fetchHome: async (_d, ip) => probes[ip ?? ''] ?? null,
		...over,
	});

	it('finds the origin, skips the front door, CDN edges and private IPs', async () => {
		const report = await discoverOrigins('Example.com', deps());
		expect(report.domain).toBe('example.com');
		expect(report.frontIps).toEqual(['104.16.1.1']);
		expect(report.referenceStatus).toBe(200);

		const byIp = Object.fromEntries(report.candidates.map((c) => [c.ip, c]));
		expect(byIp['93.184.216.34'].verdict).toBe('origin');
		expect(byIp['93.184.216.34'].sources).toEqual(['ct:dev.example.com', 'mx:mail.example.com']);
		expect(byIp['151.101.1.1'].verdict).toBe('responds');
		expect(byIp['45.33.32.156'].verdict).toBe('unreachable');
		expect(byIp['9.9.9.9'].sources).toEqual(['spf']);
		expect(report.candidates[0].ip).toBe('93.184.216.34');

		const skipped = Object.fromEntries(report.skipped.map((s) => [s.ip, s.reason]));
		expect(skipped['104.16.5.5']).toMatch(/Cloudflare/);
		expect(skipped['10.0.0.5']).toMatch(/not a public IP/);
		expect(report.warnings).toEqual([]);
	});

	it('warns when the reference page is a block and when DNS itself fails', async () => {
		const blocked = await discoverOrigins('example.com', deps({ fetchHome: async (_d, ip) => (ip ? probes[ip] ?? null : resp(403, page('Just a moment'))) }));
		expect(blocked.warnings.join(' ')).toMatch(/answered HTTP 403.*cannot be confirmed/);
		expect(blocked.candidates.find((c) => c.ip === '93.184.216.34')?.verdict).toBe('responds');

		const outage = await discoverOrigins(
			'example.com',
			deps({
				resolveIps: async (h) => {
					if (h === 'example.com') throw new Error('DNS lookup answered HTTP 503');
					return dns[h] ?? [];
				},
			}),
		);
		expect(outage.warnings.join(' ')).toMatch(/DNS lookup of example\.com failed: DNS lookup answered HTTP 503/);
	});

	it('keeps going without CT and records the failure', async () => {
		const report = await discoverOrigins(
			'example.com',
			deps({
				ctNames: async () => {
					throw new Error('timeout');
				},
			}),
		);
		expect(report.warnings.join(' ')).toMatch(/Certificate Transparency lookup failed: timeout/);
		// origin.example.com comes from the common-name list, mail from MX.
		expect(report.candidates.map((c) => c.ip)).toContain('93.184.216.34');
		expect(report.candidates.map((c) => c.ip)).toContain('45.33.32.156');
	});

	it('skips CT with useCt:false and honours maxProbes', async () => {
		let ctCalled = false;
		const report = await discoverOrigins(
			'example.com',
			deps({
				ctNames: async () => {
					ctCalled = true;
					return [];
				},
			}),
			{ useCt: false, maxProbes: 1 },
		);
		expect(ctCalled).toBe(false);
		expect(report.candidates).toHaveLength(1);
		// "origin." host names are probed first.
		expect(report.candidates[0].ip).toBe('45.33.32.156');
		expect(report.notProbed).toBeGreaterThan(0);
	});

	it('caps the host names it resolves, keeping MX, common names and interesting CT names first', async () => {
		const resolved: string[] = [];
		const report = await discoverOrigins(
			'example.com',
			deps({
				ctNames: async () => ['zzz.example.com', 'aaa.example.com', 'dev.eu.example.com', 'bbb.example.com'],
				resolveIps: async (h) => {
					resolved.push(h);
					return dns[h] ?? [];
				},
			}),
			{ maxHosts: 29 },
		);
		// 1 front-door lookup + 29 hosts: the 26 distinct MX/common names, then 3 of the 4 CT
		// names ("dev.eu" ranks ahead of the rest, which are alphabetical, so "zzz" is dropped).
		expect(resolved).toHaveLength(30);
		expect(resolved).toContain('dev.eu.example.com');
		expect(resolved).toContain('bbb.example.com');
		expect(resolved).not.toContain('zzz.example.com');
		expect(report.warnings.join(' ')).toMatch(/Only the first 29 of 30 candidate host names/);
	});
});
