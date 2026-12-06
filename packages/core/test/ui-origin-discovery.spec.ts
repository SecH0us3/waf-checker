import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const source = readFileSync(fileURLToPath(new URL('../../worker/src/static/origin-discovery.js', import.meta.url)), 'utf8');
const ui: any = vm.createContext({});
vm.runInContext(source, ui);

const esc = (s: string) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');

const report = {
	domain: 'example.com',
	frontIps: ['104.16.1.1'],
	referenceStatus: 200,
	candidates: [
		{ ip: '93.184.216.34', sources: ['ct:dev.example.com', 'mx:mail.example.com', 'spf', 'name:x'], verdict: 'origin', reason: 'same page as through the WAF' },
		{ ip: '2001:db8::7', sources: ['ct:a.example.com'], verdict: 'responds', reason: 'HTTP 200, content differs' },
		{ ip: '151.101.1.1', sources: ['ct:b.example.com'], verdict: 'edge', reason: 'answers with Fastly fingerprints' },
		{ ip: '45.33.32.156', sources: ['name:origin.example.com'], verdict: 'unreachable', reason: 'no HTTP answer' },
	],
	skipped: [{ ip: '104.16.5.5', sources: [], reason: 'Cloudflare edge range' }],
	notProbed: 4,
	warnings: ['Certificate Transparency lookup failed: <img src=x onerror=alert(1)>'],
	limits: { maxProbes: 15, maxHosts: 60, concurrency: 4 },
};

describe('Web UI origin-discovery.js', () => {
	const html: string = ui.renderOriginDiscovery(report, esc);

	it('flags an origin and offers to use origin and responding IPs only', () => {
		expect(html).toContain('IP(s) serve the site directly');
		expect(html).toContain('>ORIGIN<');
		expect(html).toContain(`onclick="useOriginIp('93.184.216.34')"`);
		expect(html).toContain(`onclick="useOriginIp('2001:db8::7')"`);
		expect(html).not.toContain(`useOriginIp('151.101.1.1')`);
		expect((html.match(/Use this IP/g) || []).length).toBe(2);
	});

	it('summarizes what it left out, naming the worker limit', () => {
		expect(html).toContain('1 candidate(s) did not answer');
		expect(html).toContain('4 more candidate(s) not probed (limit 15; the CLI has no limit)');
		expect(html).toContain('1 IP(s) skipped');
		expect(html).toContain('+1');
		expect(html).not.toContain('45.33.32.156');
	});

	it('escapes everything that came from the network', () => {
		expect(html).not.toContain('<img');
		expect(html).toContain('&lt;img src=x onerror=alert(1)&gt;');
	});

	it('only lets literal IPs into an inline handler', () => {
		for (const bad of [`1.2.3.4');alert(1)//`, 'evil.example.com', '1.2.3', '']) expect(ui.originIpIsLiteral(bad)).toBe(false);
		for (const good of ['1.2.3.4', '2001:db8::7', '::1']) expect(ui.originIpIsLiteral(good)).toBe(true);
		const hostile = ui.renderOriginDiscovery({ ...report, candidates: [{ ip: `1.2.3.4');alert(1)//`, sources: [], verdict: 'origin', reason: '' }] }, esc);
		expect(hostile).not.toContain('useOriginIp(');
	});

	it('reports a clean result', () => {
		const clean = ui.renderOriginDiscovery({ domain: 'a.com', frontIps: [], candidates: [], skipped: [], notProbed: 0, warnings: [] }, esc);
		expect(clean).toContain('No candidate IPs outside the WAF/CDN were found.');
		expect(clean).toContain('does not resolve');
		const other = ui.renderOriginDiscovery({ ...report, candidates: [report.candidates[2]] }, esc);
		expect(other).toContain('No candidate served the same page');
	});
});
