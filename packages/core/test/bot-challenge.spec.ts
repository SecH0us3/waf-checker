import { describe, it, expect } from 'vitest';
import { detectBotChallenge, evaluateWAFVerdict, captureBaseline } from '../src/check';
import { BaselineProfile } from '../src/baseline';
import { calculateAuditStats, AuditResultItem } from '../src/reports/types';
import { WAFDetector } from '../src/waf-detection';

describe('detectBotChallenge', () => {
	describe('explicit mitigation headers', () => {
		it('flags a Cloudflare challenge via cf-mitigated: challenge', () => {
			const res = detectBotChallenge(403, '', new Headers({ 'cf-mitigated': 'challenge' }));
			expect(res).toEqual({ isChallenge: true, vendor: 'Cloudflare', mechanism: 'js' });
		});

		it('does NOT flag cf-mitigated: block as a challenge (that is a hard block)', () => {
			expect(detectBotChallenge(403, '', new Headers({ 'cf-mitigated': 'block' })).isChallenge).toBe(false);
		});

		it('flags Vercel via x-vercel-mitigated: challenge', () => {
			expect(detectBotChallenge(403, '', new Headers({ 'x-vercel-mitigated': 'challenge' })).vendor).toBe('Vercel');
		});
	});

	describe('vendor interstitial pages (challenge status required)', () => {
		const cfChallenge =
			'<html><head><title>Just a moment...</title></head><body><script>window._cf_chl_opt={cvId:"3"};</script></body></html>';
		const ddChallenge =
			"<html><script>var dd={'rt':'c','cid':'AHrl','hsh':'2211','host':'geo.captcha-delivery.com'}</script><script src=\"https://ct.captcha-delivery.com/c.js\"></script></html>";
		const pxChallenge = '<html><body>Press &amp; Hold to confirm you are a human <div id="px-captcha"></div></body></html>';

		it('flags a Cloudflare managed challenge page', () => {
			expect(detectBotChallenge(403, cfChallenge).vendor).toBe('Cloudflare');
			expect(detectBotChallenge(503, cfChallenge).vendor).toBe('Cloudflare');
		});

		it('flags a DataDome captcha-delivery page', () => {
			expect(detectBotChallenge(403, ddChallenge).vendor).toBe('DataDome');
		});

		it('flags a PerimeterX block page', () => {
			expect(detectBotChallenge(403, pxChallenge).vendor).toBe('HUMAN (PerimeterX)');
		});

		it('flags a Kasada 429 with its x-kpsdk headers', () => {
			const res = detectBotChallenge(429, '<html></html>', new Headers({ 'x-kpsdk-ct': 'abc' }));
			expect(res.vendor).toBe('Kasada');
		});

		it('flags a Vercel Security Checkpoint page', () => {
			expect(detectBotChallenge(429, '<title>Vercel Security Checkpoint</title>').vendor).toBe('Vercel');
		});

		it('ignores the same markers on a 200 response (the page reached the origin)', () => {
			expect(detectBotChallenge(200, cfChallenge).isChallenge).toBe(false);
			expect(detectBotChallenge(200, ddChallenge).isChallenge).toBe(false);
			expect(detectBotChallenge(200, pxChallenge).isChallenge).toBe(false);
			expect(detectBotChallenge(200, '<html></html>', new Headers({ 'x-kpsdk-ct': 'abc' })).isChallenge).toBe(false);
		});
	});

	describe('CAPTCHA widgets', () => {
		it('flags an Arkose Labs widget', () => {
			const body = '<html><script src="https://client-api.arkoselabs.com/v2/api.js"></script></html>';
			expect(detectBotChallenge(403, body).vendor).toBe('Arkose Labs');
		});

		it('flags a Turnstile widget', () => {
			expect(detectBotChallenge(200, '<div class="cf-turnstile" data-sitekey="x"></div>').vendor).toBe('Cloudflare Turnstile');
		});
	});

	describe('signals present on ordinary responses never count as a challenge', () => {
		it('ignores vendor presence headers', () => {
			for (const h of [{ 'x-datadome': 'protected' }, { 'x-dd-b': '1' }, { 'x-kpsdk-ct': 'abc' }, { 'x-vercel-id': 'iad::abc' }]) {
				expect(detectBotChallenge(200, '', new Headers(h)).isChallenge).toBe(false);
				expect(detectBotChallenge(403, '', new Headers(h)).isChallenge).toBe(false);
			}
		});

		it('ignores vendor session cookies', () => {
			for (const c of ['datadome=xyz; Path=/', '_pxvid=abc; Path=/', '_pxhd=abc; Path=/', '_vcrcs=1; Path=/']) {
				expect(detectBotChallenge(403, '', new Headers({ 'set-cookie': c })).isChallenge).toBe(false);
			}
		});

		it('ignores sensor scripts on normal pages', () => {
			const page =
				'<html><head><script src="https://js.datadome.co/tags.js"></script>' +
				'<script>window._pxAppId="PXabc";</script><script src="//client.perimeterx.net/PXabc/main.min.js"></script>' +
				'<script src="/cdn-cgi/challenge-platform/scripts/jsd/main.js"></script>' +
				'<script>window.KPSDK={};</script></head><body>Shop</body></html>';
			expect(detectBotChallenge(200, page).isChallenge).toBe(false);
			expect(detectBotChallenge(403, page).isChallenge).toBe(false);
		});

		it('ignores benign mentions of vendors and captcha hosts', () => {
			const body =
				'<html><body>We use DataDome, PerimeterX and Kasada. Visit hcaptcha.com or google.com/recaptcha. Press & hold the button. fc-token docs.</body></html>';
			expect(detectBotChallenge(403, body).isChallenge).toBe(false);
		});

		it('returns isChallenge:false for a plain page', () => {
			expect(detectBotChallenge(200, '<html><body><h1>Welcome</h1></body></html>').isChallenge).toBe(false);
		});
	});
});

describe('evaluateWAFVerdict — challenge verdict', () => {
	it('returns verdict "challenge" (blocked:true) for a cf-mitigated challenge header', () => {
		const v = evaluateWAFVerdict(403, '', undefined, new Headers({ 'cf-mitigated': 'challenge' }));
		expect(v).toEqual({ blocked: true, verdict: 'challenge' });
	});

	it('reports a leak behind DataDome/PerimeterX as exposed, not challenge', () => {
		const leak = 'root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n';
		const headers = new Headers({ 'x-datadome': 'protected', 'set-cookie': 'datadome=abc; _pxhd=def' });
		const v = evaluateWAFVerdict(200, leak, undefined, headers, '../../etc/passwd');
		expect(v.verdict).toBe('exposed');
		expect(v.blocked).toBe(false);
	});

	it('still returns a plain "blocked" verdict for a hard 403 without challenge markers', () => {
		const v = evaluateWAFVerdict(403, 'Forbidden', undefined, new Headers({ server: 'cloudflare' }));
		expect(v.verdict).toBe('blocked');
	});

	describe('baseline calibration', () => {
		const cfHeaders = () => new Headers({ 'cf-mitigated': 'challenge' });
		const baseline = (challengedOnBenign: boolean): BaselineProfile => ({
			status: 403,
			contentType: 'text/html',
			bodyLength: 0,
			bodySignature: 'empty:0',
			wafBlockedOnBenign: true,
			isOriginBlocked: false,
			challengedOnBenign,
		});

		it('marks a challenge inconclusive when the benign baseline was challenged too', () => {
			const v = evaluateWAFVerdict(403, '', undefined, cfHeaders(), undefined, baseline(true));
			expect(v).toEqual({ blocked: false, verdict: 'passed', baselineNote: 'challenged_on_benign' });
		});

		it('keeps the challenge verdict when the baseline passed', () => {
			const v = evaluateWAFVerdict(403, '', undefined, cfHeaders(), undefined, baseline(false));
			expect(v.verdict).toBe('challenge');
		});

		it('flags a login page with reCAPTCHA in both baseline and probe as inconclusive', async () => {
			const loginPage = '<html><form><div class="g-recaptcha" data-sitekey="x"></div></form></html>';
			const fetchStub = (async () => new Response(loginPage, { status: 200, headers: { 'content-type': 'text/html' } })) as typeof fetch;
			const profile = await captureBaseline('https://example.com/login', 'GET', undefined, undefined, false, undefined, {
				fetch: fetchStub,
				quiet: true,
			});
			expect(profile.challengedOnBenign).toBe(true);
			const v = evaluateWAFVerdict(200, loginPage, undefined, undefined, "' OR 1=1", profile);
			expect(v.baselineNote).toBe('challenged_on_benign');
			expect(v.blocked).toBe(false);
		});
	});
});

describe('calculateAuditStats — challenged count', () => {
	it('counts a challenge toward blocked/protectionScore and tracks it separately', () => {
		const results: AuditResultItem[] = [
			{ category: 'XSS', payload: '<script>', method: 'GET', status: 403, responseTime: 1, blocked: true, verdict: 'blocked' },
			{ category: 'SQLi', payload: "' OR 1=1", method: 'GET', status: 403, responseTime: 1, blocked: true, verdict: 'challenge' },
			{ category: 'LFI', payload: '../../etc/passwd', method: 'GET', status: 200, responseTime: 1, blocked: false, verdict: 'exposed' },
		];
		const stats = calculateAuditStats(results, 'https://example.com');
		expect(stats.total).toBe(3);
		expect(stats.blocked).toBe(2); // hard block + challenge both protect
		expect(stats.challenged).toBe(1);
		expect(stats.bypassed).toBe(1); // the exposed (200) leak
		expect(stats.protectionScore).toBe(67); // 2/3
	});

	it('counts a challenged-on-baseline result as neither blocked nor bypassed', () => {
		const results: AuditResultItem[] = [
			{ category: 'XSS', payload: '<script>', method: 'GET', status: 200, responseTime: 1, blocked: false, verdict: 'passed', baselineNote: 'challenged_on_benign' },
		];
		const stats = calculateAuditStats(results, 'https://example.com');
		expect(stats.blocked).toBe(0);
		expect(stats.bypassed).toBe(0);
		expect(stats.other).toBe(1);
	});
});

describe('WAFDetector — new bot-management vendors', () => {
	function mockResponse(status: number, headers: Record<string, string>): Response {
		const lower: Record<string, string> = {};
		for (const [k, v] of Object.entries(headers)) lower[k.toLowerCase()] = v;
		return {
			status,
			headers: { get: (name: string) => lower[name.toLowerCase()] ?? null },
		} as unknown as Response;
	}

	it('detects DataDome with 100% confidence via the definitive x-datadome header', async () => {
		const result = await WAFDetector.detectFromResponse(mockResponse(403, { 'x-datadome': 'protected' }));
		expect(result.detected).toBe(true);
		expect(result.wafType).toBe('DataDome');
		expect(result.confidence).toBe(100);
	});

	it('detects Kasada via the definitive x-kpsdk-ct header', async () => {
		const result = await WAFDetector.detectFromResponse(mockResponse(429, { 'x-kpsdk-ct': 'abc' }));
		expect(result.detected).toBe(true);
		expect(result.wafType).toBe('Kasada');
	});

	it('detects HUMAN (PerimeterX) via status and cookie', async () => {
		const result = await WAFDetector.detectFromResponse(mockResponse(403, { 'set-cookie': '_pxhd=foo; Path=/' }));
		expect(result.detected).toBe(true);
		expect(result.wafType).toBe('HUMAN (PerimeterX)');
	});

	it('does not report Vercel for a plain Vercel-hosted 403 (x-vercel-id only)', async () => {
		const result = await WAFDetector.detectFromResponse(mockResponse(403, { 'x-vercel-id': 'iad::abc' }));
		expect(result.wafType).not.toBe('Vercel');
	});

	it('detects Vercel via x-vercel-mitigated on a 403', async () => {
		const result = await WAFDetector.detectFromResponse(mockResponse(403, { 'x-vercel-mitigated': 'challenge' }));
		expect(result.detected).toBe(true);
		expect(result.wafType).toBe('Vercel');
	});
});
