import { SELF } from 'cloudflare:test';
import { describe, it, expect } from 'vitest';

describe('WAF Checker API', () => {
	it('serves index page at /', async () => {
		const response = await SELF.fetch('https://example.com/');
		expect(response.status).toBe(200);
		const text = await response.text();
		expect(text).toContain('WAF Checker');
	});

	it('returns 400 for /api/check without url param', async () => {
		const response = await SELF.fetch('https://example.com/api/check');
		expect(response.status).toBe(400);
	});

	it('returns 400 for /api/waf-detect without url param', async () => {
		const response = await SELF.fetch('https://example.com/api/waf-detect');
		expect(response.status).toBe(400);
		const data = await response.json();
		expect(data.error).toBe('Missing url parameter');
	});

	it('returns 400 for /api/reverse-engineer without url param or SSRF restricted target', async () => {
		const responseNoUrl = await SELF.fetch('https://example.com/api/reverse-engineer');
		expect(responseNoUrl.status).toBe(400);

		const responseSsrf = await SELF.fetch('https://example.com/api/reverse-engineer?url=http://127.0.0.1:8080');
		expect(responseSsrf.status).toBe(400);
		const data = await responseSsrf.json();
		expect(data.error).toBe('Invalid URL or restricted IP');
	});

	it('returns 400 for /api/http-manipulation without url param', async () => {
		const response = await SELF.fetch('https://example.com/api/http-manipulation');
		expect(response.status).toBe(400);
		const data = await response.json();
		expect(data.error).toBe('Missing url parameter');
	});

	it('returns 404 for unknown routes', async () => {
		const response = await SELF.fetch('https://example.com/unknown');
		expect(response.status).toBe(404);
	});

	it('returns 400 for SSRF restricted target in /api/check', async () => {
		const response = await SELF.fetch('https://example.com/api/check?url=http://169.254.169.254/latest');
		expect(response.status).toBe(400);
		const data = await response.json();
		expect(data.error).toBe('Invalid URL or restricted IP');
	});

	it('returns 400 for SSRF restricted target in /api/waf-detect', async () => {
		const response = await SELF.fetch('https://example.com/api/waf-detect?url=http://127.0.0.1:8080');
		expect(response.status).toBe(400);
		const data = await response.json();
		expect(data.error).toBe('Invalid URL or restricted IP');
	});

	it('handles /api/check with query params and POST body', async () => {
		const response = await SELF.fetch('https://example.com/api/check?url=https://example.com&methods=GET&categories=User-Agent', {
			method: 'POST',
			headers: { 'content-type': 'application/json' },
			body: JSON.stringify({
				customHeaders: 'X-Test: 1',
				detectedWAF: 'Cloudflare'
			})
		});
		expect(response.status).toBe(200);
		const data = await response.json();
		expect(Array.isArray(data)).toBe(true);
	});

	it('no longer serves the removed server-side batch API', async () => {
		for (const path of ['/api/batch/start', '/api/batch/status', '/api/batch/stop']) {
			const response = await SELF.fetch(`https://example.com${path}`, {
				method: 'POST',
				headers: { 'content-type': 'application/json' },
				body: JSON.stringify({ urls: ['https://example.com'] }),
			});
			expect(response.status).toBe(404);
		}
	});

	it('returns 405 for /api/virtual-patch with GET request', async () => {
		const response = await SELF.fetch('https://example.com/api/virtual-patch');
		expect(response.status).toBe(405);
	});

	it('returns 400 for /api/virtual-patch without results array', async () => {
		const response = await SELF.fetch('https://example.com/api/virtual-patch', {
			method: 'POST',
			headers: { 'content-type': 'application/json' },
			body: JSON.stringify({}),
		});
		expect(response.status).toBe(400);
	});

	it('handles /api/virtual-patch and returns generated patches', async () => {
		const response = await SELF.fetch('https://example.com/api/virtual-patch', {
			method: 'POST',
			headers: { 'content-type': 'application/json' },
			body: JSON.stringify({
				results: [
					{
						category: 'SQL Injection',
						method: 'GET',
						payload: "' UNION SELECT 1",
						status: 200,
						responseTime: 40,
					},
				],
				options: {
					vendor: 'cloudflare',
					targetUrl: 'https://example.com/api',
				},
			}),
		});
		expect(response.status).toBe(200);
		const data: any = await response.json();
		expect(data.totalBypasses).toBe(1);
		expect(data.bundles.cloudflare).toBeDefined();
		expect(data.bundles.cloudflare.ruleCount).toBeGreaterThan(0);
	});

	it('returns 400 for /api/virtual-patch with SSRF restricted targetUrl', async () => {
		const response = await SELF.fetch('https://example.com/api/virtual-patch', {
			method: 'POST',
			headers: { 'content-type': 'application/json' },
			body: JSON.stringify({
				results: [{ category: 'SQLi', method: 'GET', payload: 'test', status: 200, responseTime: 10 }],
				options: {
					targetUrl: 'http://169.254.169.254/latest',
				},
			}),
		});
		expect(response.status).toBe(400);
		const data = await response.json();
		expect(data.error).toBe('Invalid URL or restricted IP');
	});

	it('serves inspector.js and main.js and renderReport shows effective bypass status and safe escaping', async () => {
		const [inspRes, mainRes] = await Promise.all([
			SELF.fetch('https://example.com/inspector.js'),
			SELF.fetch('https://example.com/main.js'),
		]);
		expect(inspRes.status).toBe(200);
		expect(mainRes.status).toBe(200);
		const inspCode = await inspRes.text();
		const code = await mainRes.text();

		const sandbox = {
			window: {} as any,
			document: {
				querySelectorAll: () => [],
				getElementById: () => null,
				addEventListener: () => {},
				createElement: () => ({ set textContent(v: string) { (this as any)._v = v; }, get innerHTML() { return (this as any)._v; } }),
			} as any,
			setTimeout: (fn: Function) => fn(),
		};
		const fn = new Function('window', 'document', 'setTimeout', inspCode + '\n' + code + '\nreturn { renderReport, escapeHtml };');
		const { renderReport, escapeHtml } = fn(sandbox.window, sandbox.document, sandbox.setTimeout);

		// escapeHtml must escape all 5 HTML/attribute characters
		const xssPayload = '"><img src=x onerror=alert(1)>';
		expect(escapeHtml(xssPayload)).toBe('&quot;&gt;&lt;img src=x onerror=alert(1)&gt;');
		expect(escapeHtml("a'b&c")).toBe('a&#39;b&amp;c');

		const html = renderReport([
			{ category: 'SQL Injection', method: 'GET', payload: 'union select', status: 200, responseTime: 120 },
			{ category: 'Sensitive Files', method: 'GET', payload: '/.git/config', status: 404, responseTime: 95 },
			{
				category: 'XSS',
				method: 'GET',
				payload: xssPayload,
				status: 403,
				responseTime: 50,
				userAgentBypass: {
					bypassed: true,
					tested: 1,
					hits: [{ name: 'Googlebot', userAgent: 'Googlebot/2.1', status: 200, verdict: 'exposed' }],
				},
			},
			{
				category: 'XSS',
				method: 'GET',
				payload: '<script>alert(1)</script>',
				status: 403,
				responseTime: 50,
				ipHeaderBypass: {
					bypassed: true,
					tested: 4,
					hits: [{ name: 'XFF-Loopback', headerName: 'X-Forwarded-For', headerValue: '127.0.0.1', status: 200, verdict: 'passed' }],
				},
			},
			{
				category: 'XSS',
				method: 'GET',
				payload: '<svg onload=alert(1)>',
				status: 403,
				responseTime: 55,
				ipHeaderBypass: {
					bypassed: true,
					tested: 2,
					hits: [{ header: 'X-Real-IP', value: '10.0.0.1', status: 200, verdict: 'passed' }],
				},
			},
			{
				category: 'Path Traversal',
				method: 'GET',
				payload: '../../etc/passwd',
				status: 403,
				responseTime: 40,
				hostPortBypass: {
					bypassed: true,
					tested: 1,
					hits: [{ host: 'example.com:443', status: 200, verdict: 'passed' }],
				},
			},
			{
				category: 'SQL Injection',
				method: 'GET',
				payload: "' OR 1=1--",
				status: 403,
				responseTime: 35,
				httpVersionBypass: {
					bypassed: true,
					tested: 2,
					hits: [{ version: 'HTTP/2', status: 200, verdict: 'passed' }],
				},
			},
			{
				category: 'Command Injection',
				method: 'GET',
				payload: ';id',
				status: 403,
				responseTime: 45,
				baselineNote: 'origin_blocked',
			},
		], false);
		expect(html).toContain('120ms');
		expect(html).toContain('95ms');
		expect(html).toContain('btn-outline-danger');
		expect(html).toContain('btn-outline-warning');
		expect(html).toContain('showVirtualPatchModal(\'misses\')');
		expect(html).toContain('Trusted IP Header Allow-List Bypass Detected');
		expect(html).toContain('IP bypass via X-Forwarded-For: 127.0.0.1');
		expect(html).toContain('IP bypass via X-Real-IP: 10.0.0.1');
		expect(html).toContain('Host:Port Rule Bypass Detected');
		expect(html).toContain('Host:port bypass via example.com:443');
		expect(html).toContain('HTTP Version Bypass Detected');
		expect(html).toContain('⚡ HTTP/2 bypass');
		expect(html).toContain('Origin Baseline Returns 403/406');
		expect(html).toContain('Origin 403');
		expect(html).not.toContain('<img src=x onerror=alert(1)>');

		// Bypassed rows show effective status (200) in red, never payload-green, with baseline metadata and Inspect button (no role='button' on <tr>)
		expect(html).toContain(`data-result-index='2' data-status='200' data-baseline-status='403'`);
		expect(html).toContain(`data-sort-value='200'>200<div class='bypass-orig-status'`);
		expect(html).toContain('was 403');
		const uaRowMatch = /<tr data-result-index='2'[\s\S]*?<\/tr>/.exec(html);
		expect(uaRowMatch).not.toBeNull();
		expect(uaRowMatch![0]).toContain('status-red');
		expect(uaRowMatch![0]).not.toContain('status-green');
		expect(uaRowMatch![0]).not.toContain('payload-green');
		expect(uaRowMatch![0]).not.toContain(`role='button'`);
		expect(uaRowMatch![0]).toContain('inspect-row-btn');
		expect(uaRowMatch![0]).toContain('data-inspect-index="2"');

		// Cache HIT badge is shown in normal mode with escaped indicator, and hidden in falsePositiveMode
		const hostileCacheIndicator = 'cf-cache-status: HIT" onmouseover="alert(1)';
		const cacheHtml = renderReport(
			[
				{
					category: 'SQL Injection',
					method: 'GET',
					payload: 'union select',
					status: 200,
					responseTime: 15,
					severity: 'medium',
					severityScore: 5.5,
					cacheHit: { hit: true, indicator: hostileCacheIndicator, ageSeconds: 321 },
				},
			],
			false,
		);
		expect(cacheHtml).toContain('📦 Cache HIT');
		expect(cacheHtml).toContain('cache-hit-badge');
		expect(cacheHtml).toContain('age 321s');
		expect(cacheHtml).toContain('severity lowered.');
		expect(cacheHtml).toContain('&quot; onmouseover=&quot;alert(1)');
		expect(cacheHtml).not.toContain('onmouseover="alert(1)"');

		// Tooltip must NOT claim "severity lowered" when severity was not actually lowered
		const nonLoweredCases: any[] = [
			{
				category: 'SQL Injection',
				method: 'GET',
				payload: 'blocked-cached',
				status: 403,
				blocked: true,
				verdict: 'blocked',
				responseTime: 10,
				cacheHit: { hit: true, indicator: 'cf-cache-status: HIT', ageSeconds: 60 },
			},
			{
				category: 'Open Redirect',
				method: 'GET',
				payload: '/%2fevil.com',
				status: 302,
				verdict: 'passed',
				responseTime: 10,
				severity: 'medium',
				severityScore: 6,
				openRedirect: { location: '//evil.com', target: 'evil.com', via: 'location' },
				cacheHit: { hit: true, indicator: 'cf-cache-status: HIT', ageSeconds: 60 },
			},
			{
				category: 'SQL Injection',
				method: 'GET',
				payload: 'mixed-bypass',
				status: 403,
				blocked: true,
				verdict: 'blocked',
				responseTime: 10,
				severity: 'critical',
				severityScore: 9.5,
				userAgentBypass: {
					bypassed: true,
					tested: 1,
					hits: [
						{
							name: 'Googlebot',
							userAgent: 'Googlebot/2.1',
							status: 200,
							verdict: 'exposed',
							cacheHit: { hit: true, indicator: 'cf-cache-status: HIT', ageSeconds: 60 },
						},
					],
				},
				ipHeaderBypass: {
					bypassed: true,
					tested: 1,
					hits: [
						{
							name: 'XFF',
							headerName: 'X-Forwarded-For',
							headerValue: '127.0.0.1',
							status: 200,
							verdict: 'exposed',
						},
					],
				},
			},
		];
		for (const item of nonLoweredCases) {
			const nonLoweredHtml = renderReport([item], false);
			expect(nonLoweredHtml).toContain('📦 Cache HIT');
			expect(nonLoweredHtml).not.toContain('severity lowered');
		}

		// All-cached allow-list bypass stays critical (9.5), so tooltip must NOT say "severity lowered"
		const cachedBypassHtml = renderReport(
			[
				{
					category: 'SQL Injection',
					method: 'GET',
					payload: 'all-cached-bypass',
					status: 403,
					blocked: true,
					verdict: 'blocked',
					responseTime: 10,
					severity: 'critical',
					severityScore: 9.5,
					userAgentBypass: {
						bypassed: true,
						tested: 1,
						hits: [
							{
								name: 'Googlebot',
								userAgent: 'Googlebot/2.1',
								status: 200,
								verdict: 'exposed',
								cacheHit: { hit: true, indicator: 'cf-cache-status: HIT', ageSeconds: 60 },
							},
						],
					},
				},
			],
			false,
		);
		expect(cachedBypassHtml).toContain('📦 Cache HIT');
		expect(cachedBypassHtml).not.toContain('severity lowered');

		const fpCacheHtml = renderReport(
			[
				{
					category: 'SQL Injection',
					method: 'GET',
					payload: 'union select',
					status: 200,
					responseTime: 15,
					cacheHit: { hit: true, indicator: 'cf-cache-status: HIT', ageSeconds: 321 },
				},
			],
			true,
		);
		expect(fpCacheHtml).not.toContain('📦 Cache HIT');
	});

	it('exportAsJSON strips exchange snapshots without mutating session.results', async () => {
		const [inspRes, mainRes] = await Promise.all([
			SELF.fetch('https://example.com/inspector.js'),
			SELF.fetch('https://example.com/main.js'),
		]);
		const inspCode = await inspRes.text();
		const mainCode = await mainRes.text();

		let downloadedJson = '';
		const docMock = {
			getElementById: () => null,
			querySelectorAll: () => [],
			addEventListener: () => {},
			createElement: () => ({ click: () => {}, set href(_v: string) {}, set download(_v: string) {} }),
			body: { appendChild: () => {}, removeChild: () => {} },
			readyState: 'loading',
		};
		const fn = new Function(
			'window',
			'document',
			'setTimeout',
			'Blob',
			'URL',
			inspCode + '\n' + mainCode + '\ndownloadFile = (content) => { globalThis.__capturedExport = content; };\nreturn exportAsJSON;',
		);
		const capturedHolder: any = {};
		const blobMock = class {
			constructor(parts: any[]) {
				downloadedJson = parts.join('');
			}
		};
		const urlMock = { createObjectURL: () => 'blob:x', revokeObjectURL: () => {} };
		const exportAsJSON = fn(capturedHolder, docMock, (f: Function) => f(), blobMock, urlMock);

		const session: any = {
			url: 'https://example.com',
			startTime: '2026-01-01T00:00:00Z',
			endTime: '2026-01-01T00:00:01Z',
			settings: { falsePositiveTest: false },
			results: [
				{
					category: 'SQL Injection',
					method: 'GET',
					payload: 'union select',
					status: 403,
					responseTime: 10,
					exchange: {
						request: { method: 'GET', url: 'https://example.com', headers: { 'X-Custom': 'secret' } },
						response: { status: 403, headers: {}, body: 'secret-body' },
					},
					userAgentBypass: {
						bypassed: true,
						tested: 1,
						hits: [
							{
								name: 'Googlebot',
								userAgent: 'Googlebot/2.1',
								status: 200,
								verdict: 'passed',
								exchange: {
									request: { method: 'GET', url: 'https://example.com', headers: { 'User-Agent': 'Googlebot/2.1' } },
									response: { status: 200, headers: {}, body: 'bypass-secret' },
								},
							},
						],
					},
				},
			],
		};

		exportAsJSON(session, false);
		const parsed = JSON.parse(downloadedJson || (globalThis as any).__capturedExport);
		expect(parsed.results[0].exchange).toBeUndefined();
		expect(parsed.results[0].userAgentBypass.hits[0].exchange).toBeUndefined();
		// Original session in memory must keep exchange intact for the inspector
		expect(session.results[0].exchange).toBeDefined();
		expect(session.results[0].userAgentBypass.hits[0].exchange).toBeDefined();
		delete (globalThis as any).__capturedExport;
	});

	it('openRequestInspector renders safely via textContent without ever writing innerHTML and switches variants', async () => {
		const [inspRes, mainRes] = await Promise.all([
			SELF.fetch('https://example.com/inspector.js'),
			SELF.fetch('https://example.com/main.js'),
		]);
		const inspCode = await inspRes.text();
		const mainCode = await mainRes.text();

		let innerHtmlWrites = 0;
		const makeEl = (id = '') => {
			const classes = new Set<string>();
			const el: any = {
				id,
				checked: true,
				onchange: null,
				get className() { return Array.from(classes).join(' '); },
				set className(v: string) {
					classes.clear();
					for (const c of String(v || '').split(/\s+/)) {
						if (c) classes.add(c);
					}
				},
				classList: {
					add: (c: string) => classes.add(c),
					remove: (c: string) => classes.delete(c),
					contains: (c: string) => classes.has(c),
					toggle: (c: string, force?: boolean) => {
						const next = force !== undefined ? Boolean(force) : !classes.has(c);
						if (next) classes.add(c);
						else classes.delete(c);
						return next;
					},
				},
				style: {},
				attributes: {} as Record<string, string>,
				children: [] as any[],
				listeners: {} as Record<string, Function[]>,
				_text: '',
				get textContent() { return this._text; },
				set textContent(v: string) { this._text = String(v); },
				get innerHTML() { return ''; },
				set innerHTML(_v: string) { innerHtmlWrites++; },
				get firstChild() { return this.children[0] || null; },
				appendChild(child: any) { this.children.push(child); return child; },
				removeChild(child: any) { this.children = this.children.filter((c: any) => c !== child); return child; },
				setAttribute(k: string, v: string) { this.attributes[k] = String(v); },
				getAttribute(k: string) { return this.attributes[k]; },
				addEventListener(ev: string, fn: Function) {
					this.listeners[ev] = this.listeners[ev] || [];
					this.listeners[ev].push(fn);
				},
			};
			return el;
		};

		const ids = [
			'requestInspectorModal',
			'requestInspectorTitle',
			'inspectorStatusBadge',
			'inspectorMeta',
			'inspectorVariantWrap',
			'inspectorVariants',
			'inspectorCacheNotice',
			'inspectorForceHttp11',
			'inspectorCopyCurlBtn',
			'inspectorCurlPre',
			'inspectorRedactedNote',
			'inspectorTruncatedNote',
			'inspectorCloudflareNotice',
			'inspectorCopyReqBtn',
			'inspectorReqNote',
			'inspectorRequestPre',
			'inspectorCopyRespBtn',
			'inspectorFinalUrlNote',
			'inspectorResponsePre',
		];
		const elMap = new Map<string, any>(ids.map((id) => [id, makeEl(id)]));
		elMap.get('inspectorCacheNotice').classList.add('d-none');
		elMap.get('inspectorCloudflareNotice').classList.add('d-none');
		const storage = new Map<string, string>();
		const localStorageMock = {
			getItem: (k: string) => (storage.has(k) ? storage.get(k)! : null),
			setItem: (k: string, v: string) => { storage.set(k, String(v)); },
			removeItem: (k: string) => { storage.delete(k); },
		};
		let shown = false;
		const bootstrapMock = {
			Modal: {
				getOrCreateInstance: () => ({ show: () => { shown = true; } }),
			},
		};
		const docMock = {
			getElementById: (id: string) => elMap.get(id) || null,
			querySelectorAll: () => [],
			addEventListener: () => {},
			createElement: (tag: string) => makeEl(tag),
			readyState: 'loading',
		};
		const fn = new Function(
			'window',
			'document',
			'bootstrap',
			'localStorage',
			'setTimeout',
			inspCode + '\n' + mainCode + '\nreturn openRequestInspector;',
		);
		const openRequestInspector = fn({}, docMock, bootstrapMock, localStorageMock, (f: Function) => f());

		const xssBody = '<script>alert(1)</script><img src=x onerror=alert(2)>';
		openRequestInspector(
			{
				category: 'XSS',
				method: 'GET',
				payload: xssBody,
				status: 403,
				verdict: 'blocked',
				responseTime: 30,
				wafType: 'Cloudflare',
				exchange: {
					request: { method: 'GET', url: 'https://example.com/q?test=1', headers: { Authorization: '[REDACTED]' } },
					response: { status: 403, statusText: 'Forbidden', headers: { 'X-Resp': 'blocked', 'cf-ray': '111-FRA' }, body: 'blocked-body' },
				},
				userAgentBypass: {
					bypassed: true,
					tested: 1,
					hits: [
						{
							name: 'Googlebot',
							userAgent: 'Googlebot/2.1',
							status: 200,
							verdict: 'exposed',
							cacheHit: { hit: true, indicator: 'cf-cache-status: HIT', ageSeconds: 600 },
							exchange: {
								request: {
									method: 'GET',
									url: 'https://example.com/q?test=1',
									headers: { 'User-Agent': 'Googlebot/2.1', Authorization: '[REDACTED]' },
									bodyTruncated: true,
									headersTruncated: true,
								},
								response: {
									status: 200,
									statusText: 'OK',
									headers: { 'X-Echo': xssBody, 'cf-cache-status': 'HIT', age: '600', 'cf-ray': '222-FRA' },
									body: xssBody,
								},
							},
						},
					],
				},
			},
			{ targetUrl: 'https://example.com/q', followRedirect: false },
		);

		expect(shown).toBe(true);
		expect(innerHtmlWrites).toBe(0);
		expect(elMap.get('inspectorStatusBadge').textContent).toBe('403 → 200 (BYPASS)');
		expect(elMap.get('inspectorCurlPre').textContent).toContain('curl --http1.1 -i -g');
		expect(elMap.get('inspectorCurlPre').textContent).toContain(`-H 'User-Agent: Googlebot/2.1'`);
		expect(elMap.get('inspectorResponsePre').textContent).toContain(xssBody);
		expect(elMap.get('inspectorRedactedNote').style.display).toBe('');
		expect(elMap.get('inspectorTruncatedNote').style.display).toBe('');
		expect(elMap.get('inspectorTruncatedNote').textContent).toContain('headers and body were truncated');
		expect(elMap.get('inspectorCacheNotice').classList.contains('d-none')).toBe(false);
		expect(elMap.get('inspectorCacheNotice').textContent).toContain('cf-cache-status: HIT, age 600s');
		expect(elMap.get('inspectorCloudflareNotice').classList.contains('d-none')).toBe(false);
		expect(elMap.get('inspectorCloudflareNotice').textContent).toContain('when hosted on Cloudflare Workers');
		expect(elMap.get('inspectorCloudflareNotice').textContent).toContain('The command uses --http1.1 to match the scanner');

		// Toggle Force --http1.1 off: curl command and CF note update immediately and persist to safeStorage
		const forceCheckbox = elMap.get('inspectorForceHttp11');
		expect(forceCheckbox.checked).toBe(true);
		forceCheckbox.checked = false;
		forceCheckbox.onchange();
		expect(storage.get('wafchecker_curlForceHttp11')).toBe('0');
		expect(elMap.get('inspectorCurlPre').textContent).toContain('curl -i -g');
		expect(elMap.get('inspectorCurlPre').textContent).not.toContain('--http1.1');
		expect(elMap.get('inspectorCloudflareNotice').textContent).toContain('--http1.1 is disabled');

		// Switch to initial blocked (403) variant (not cached)
		const variantButtons = elMap.get('inspectorVariants').children;
		expect(variantButtons).toHaveLength(2);
		expect(variantButtons[0].textContent).toBe('UA bypass: Googlebot (200)');
		expect(variantButtons[1].textContent).toBe('Initial blocked (403)');
		variantButtons[1].listeners.click[0]();
		expect(elMap.get('inspectorCurlPre').textContent).not.toContain('Googlebot/2.1');
		expect(elMap.get('inspectorResponsePre').textContent).toContain('blocked-body');
		expect(elMap.get('inspectorTruncatedNote').style.display).toBe('none');
		expect(elMap.get('inspectorCacheNotice').classList.contains('d-none')).toBe(true);

		// Non-Cloudflare, uncached target hides both notices and respects saved forceHttp11='0'
		openRequestInspector(
			{
				category: 'SQL Injection',
				method: 'GET',
				payload: 'test',
				status: 200,
				verdict: 'exposed',
				responseTime: 20,
				wafType: 'AWS WAF',
				exchange: {
					request: { method: 'GET', url: 'https://noncf.example.com/', headers: {} },
					response: { status: 200, statusText: 'OK', headers: { Server: 'nginx' }, body: 'ok' },
				},
			},
			{ targetUrl: 'https://noncf.example.com/', followRedirect: false },
		);
		expect(forceCheckbox.checked).toBe(false);
		expect(elMap.get('inspectorCurlPre').textContent).toContain('curl -i -g');
		expect(elMap.get('inspectorCurlPre').textContent).not.toContain('--http1.1');
		expect(elMap.get('inspectorCacheNotice').classList.contains('d-none')).toBe(true);
		expect(elMap.get('inspectorCloudflareNotice').classList.contains('d-none')).toBe(true);
		expect(innerHtmlWrites).toBe(0);

		// Response carrying Worker-injected cf-ray + server: cloudflare headers must NOT trigger CF notice when wafType is not Cloudflare
		openRequestInspector(
			{
				category: 'SQL Injection',
				method: 'GET',
				payload: 'test',
				status: 200,
				verdict: 'exposed',
				responseTime: 20,
				wafType: 'Unknown',
				exchange: {
					request: { method: 'GET', url: 'https://worker-proxied.example.com/', headers: {} },
					response: {
						status: 200,
						statusText: 'OK',
						headers: { Server: 'cloudflare', 'CF-Ray': 'abc123-FRA' },
						body: 'ok',
					},
				},
			},
			{ targetUrl: 'https://worker-proxied.example.com/', followRedirect: false },
		);
		expect(elMap.get('inspectorCloudflareNotice').classList.contains('d-none')).toBe(true);
		expect(elMap.get('inspectorCloudflareNotice').textContent).toBe('');
		expect(innerHtmlWrites).toBe(0);
	});

	it('handles /api/virtual-patch with includeMisses: true for 404 status vectors', async () => {
		const response = await SELF.fetch('https://example.com/api/virtual-patch', {
			method: 'POST',
			headers: { 'content-type': 'application/json' },
			body: JSON.stringify({
				results: [
					{ category: 'Sensitive Files', method: 'GET', payload: '/.git/config', status: 404, responseTime: 30 },
				],
				options: {
					vendor: 'cloudflare',
					includeMisses: true,
				},
			}),
		});
		expect(response.status).toBe(200);
		const data: any = await response.json();
		expect(data.totalBypasses).toBe(1);
		expect(data.bundles.cloudflare.ruleCount).toBeGreaterThan(0);
		expect(data.bundles.cloudflare.native).toContain('.git');
	});

	it('returns 422 with SELF_SCAN_REFUSED when targeting secmy.org, secmy.app, or subdomains', async () => {
		const resApex = await SELF.fetch('https://example.com/api/check?url=https://secmy.org/');
		expect(resApex.status).toBe(422);
		const dataApex: any = await resApex.json();
		expect(dataApex.code).toBe('SELF_SCAN_REFUSED');

		const resSub = await SELF.fetch('https://example.com/api/check?url=https://waf-checker.secmy.org/api');
		expect(resSub.status).toBe(422);
		const dataSub: any = await resSub.json();
		expect(dataSub.code).toBe('SELF_SCAN_REFUSED');

		const resApp = await SELF.fetch('https://example.com/api/check?url=https://waf.secmy.app/');
		expect(resApp.status).toBe(422);
		const dataApp: any = await resApp.json();
		expect(dataApp.code).toBe('SELF_SCAN_REFUSED');
	});

	it('does NOT refuse URLs merely containing secmy in path or unrelated domain', async () => {
		// pageSize=1: only the self-scan decision is under test, not a full scan page.
		const res = await SELF.fetch('https://example.com/api/check?url=https://example.com/secmy-test&pageSize=1');
		// Should not be 422
		expect(res.status).not.toBe(422);

		const resIo = await SELF.fetch('https://example.com/api/check?url=https://secmyapp.io/&pageSize=1');
		expect(resIo.status).not.toBe(422);
	});

	it('returns a pagination envelope for /api/check when ?envelope=1 is provided', async () => {
		const response = await SELF.fetch('https://example.com/api/check?url=https://example.com&categories=User-Agent&envelope=1&pageSize=5');
		expect(response.status).toBe(200);
		const data: any = await response.json();
		expect(data).toHaveProperty('results');
		expect(data).toHaveProperty('page', 0);
		expect(data).toHaveProperty('pageSize', 5);
		expect(data).toHaveProperty('total');
		expect(data).toHaveProperty('hasMore');
		expect(Array.isArray(data.results)).toBe(true);
		expect(data.results.length).toBeLessThanOrEqual(5);

		if (data.results.length > 0) {
			expect(data.results[0]).toHaveProperty('blocked');
			expect(data.results[0]).toHaveProperty('verdict');
		}
	});

	it.each([
		{ endpoint: 'check', url: 'https://example.com/api/check?url=https://example.com&categories=User-Agent&envelope=1&pageSize=5' },
		{ endpoint: 'audit', url: 'https://example.com/api/audit?url=https://example.com&categories=SQL Injection&pageSize=5&detectedWAF=' },
	])('normalizes invalid page values to 0 on /api/$endpoint', async ({ url }) => {
		for (const invalidPage of ['-1', 'invalid']) {
			const res = await SELF.fetch(`${url}&page=${invalidPage}`);
			expect(res.status).toBe(200);
			const data: any = await res.json();
			expect(data.page).toBe(0);
			expect(data.pageSize).toBe(5);
			expect(data.results.length).toBeGreaterThan(0);
		}
	});

	it.each([
		{ endpoint: 'check', url: 'https://example.com/api/check?url=https://example.com&categories=User-Agent&envelope=1&pageSize=5&page=9999' },
		{ endpoint: 'audit', url: 'https://example.com/api/audit?url=https://example.com&categories=SQL Injection&pageSize=5&page=9999&detectedWAF=' },
	])('returns hasMore false and empty results when page is beyond total items on /api/$endpoint', async ({ url }) => {
		const res = await SELF.fetch(url);
		expect(res.status).toBe(200);
		const data: any = await res.json();
		expect(data.page).toBe(9999);
		expect(data.results).toEqual([]);
		expect(data.hasMore).toBe(false);
	});

	it('exposes confidencePercent and confidenceThreshold on /api/waf-detect', async () => {
		const response = await SELF.fetch('https://example.com/api/waf-detect?url=https://example.com');
		expect(response.status).toBe(200);
		const data: any = await response.json();
		expect(data).toHaveProperty('detection');
		expect(data.detection).toHaveProperty('confidence');
		expect(data.detection).toHaveProperty('confidencePercent');
		expect(data.detection).toHaveProperty('confidenceThreshold', 40);
		expect(data.detection.confidencePercent).toBeGreaterThanOrEqual(0);
		expect(data.detection.confidencePercent).toBeLessThanOrEqual(100);
	});

	it('handles /api/audit single-step audit endpoint and returns detection, results, and patches', async () => {
		const response = await SELF.fetch('https://example.com/api/audit?url=https://example.com&categories=SQL Injection');
		expect(response.status).toBe(200);
		const data: any = await response.json();
		expect(data).toHaveProperty('detection');
		expect(data).toHaveProperty('results');
		expect(data).toHaveProperty('patches');
		expect(Array.isArray(data.results)).toBe(true);
		expect(data.patches).toHaveProperty('bundles');
	});

	it('pages /api/audit and continues with the detected WAF instead of re-detecting', async () => {
		const base = 'https://example.com/api/audit?url=https://example.com&categories=SQL Injection&pageSize=5';
		const first: any = await (await SELF.fetch(base)).json();
		expect(first.page).toBe(0);
		expect(first.pageSize).toBe(5);
		expect(first.results).toHaveLength(5);
		expect(first.total).toBeGreaterThan(5);
		expect(first.hasMore).toBe(true);
		expect(first.detection).not.toBeNull();
		expect(typeof first.detectedWAF).toBe('string');

		const next: any = await (
			await SELF.fetch(`${base}&page=1&detectedWAF=${encodeURIComponent(first.detectedWAF)}`)
		).json();
		expect(next.page).toBe(1);
		expect(next.detection).toBeNull();
		expect(next.detectedWAF).toBe(first.detectedWAF);
		expect(next.total).toBe(first.total);
		expect(next.results.length).toBeGreaterThan(0);
	});

	it('reads page, pageSize and detectedWAF from a POST /api/audit body', async () => {
		const res = await SELF.fetch('https://example.com/api/audit', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ url: 'https://example.com', categories: ['SQL Injection'], page: 1, pageSize: 5, detectedWAF: '' }),
		});
		expect(res.status).toBe(200);
		const data: any = await res.json();
		expect(data.page).toBe(1);
		expect(data.pageSize).toBe(5);
		expect(data.detection).toBeNull();
		expect(data.results.length).toBeGreaterThan(0);
	});

	it('gives query parameters precedence over POST body for page and pageSize in /api/audit', async () => {
		const res = await SELF.fetch('https://example.com/api/audit?page=2&pageSize=3', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ url: 'https://example.com', categories: ['SQL Injection'], page: 1, pageSize: 5, detectedWAF: '' }),
		});
		expect(res.status).toBe(200);
		const data: any = await res.json();
		expect(data.page).toBe(2);
		expect(data.pageSize).toBe(3);
	});

	it('accepts testHostPortBypass=1 on /api/check', async () => {
		const res = await SELF.fetch(
			'https://example.com/api/check?url=https://example.com&categories=SQL%20Injection&pageSize=1&testHostPortBypass=1&spoofUserAgent=0&spoofIpHeaders=0&calibrateBaseline=0',
		);
		expect(res.status).toBe(200);
		const data: any = await res.json();
		expect(Array.isArray(data)).toBe(true);
		expect(data).toHaveLength(1);
	});

	it('returns exchange only when includeExchange=1 is set on /api/check', async () => {
		const withoutRes = await SELF.fetch(
			'https://example.com/api/check?url=https://example.com&categories=SQL%20Injection&pageSize=1&spoofUserAgent=0&spoofIpHeaders=0&calibrateBaseline=0',
		);
		expect(withoutRes.status).toBe(200);
		const withoutData: any = await withoutRes.json();
		expect(withoutData).toHaveLength(1);
		expect('exchange' in withoutData[0]).toBe(false);

		const withRes = await SELF.fetch(
			'https://example.com/api/check?url=https://example.com&categories=SQL%20Injection&pageSize=1&spoofUserAgent=0&spoofIpHeaders=0&calibrateBaseline=0&includeExchange=1',
		);
		expect(withRes.status).toBe(200);
		const withData: any = await withRes.json();
		expect(withData).toHaveLength(1);
		expect(withData[0].exchange).toBeDefined();
		expect(withData[0].exchange.request.method).toBe('GET');
		expect(withData[0].exchange.response).toBeDefined();
	});

	it('serves help-docs.js and wires it with #helpDetailModal in index.html', async () => {
		const [helpRes, indexRes] = await Promise.all([
			SELF.fetch('https://example.com/help-docs.js'),
			SELF.fetch('https://example.com/'),
		]);
		expect(helpRes.status).toBe(200);
		expect(indexRes.status).toBe(200);
		const helpCode = await helpRes.text();
		const html = await indexRes.text();

		expect(helpCode).toContain('SETTING_HELP_DOCS');
		expect(helpCode).toContain('CATEGORY_HELP_DOCS');
		expect(helpCode).toContain('getHelpDoc');

		const helpScriptIdx = html.indexOf('<script src="help-docs.js"></script>');
		const mainScriptIdx = html.indexOf('<script src="main.js"></script>');
		expect(helpScriptIdx).toBeGreaterThan(-1);
		expect(mainScriptIdx).toBeGreaterThan(helpScriptIdx);

		for (const id of [
			'helpDetailModal',
			'helpDetailTitle',
			'helpDetailBadge',
			'helpDetailSummary',
			'helpDetailHow',
			'helpDetailExamplesWrap',
			'helpDetailExamples',
			'helpDetailNoteWrap',
			'helpDetailNote',
		]) {
			expect(html).toContain(`id="${id}"`);
		}
	});

	it('attaches contextual help buttons idempotently and opens #helpDetailModal safely via textContent', async () => {
		const [helpRes, inspRes, mainRes] = await Promise.all([
			SELF.fetch('https://example.com/help-docs.js'),
			SELF.fetch('https://example.com/inspector.js'),
			SELF.fetch('https://example.com/main.js'),
		]);
		const helpCode = await helpRes.text();
		const inspCode = await inspRes.text();
		const mainCode = await mainRes.text();

		let innerHtmlWrites = 0;
		const makeEl = (tagOrId = '') => {
			const el: any = {
				tagName: String(tagOrId).toUpperCase(),
				id: tagOrId,
				className: '',
				type: '',
				value: '',
				checked: false,
				style: {} as Record<string, string>,
				attributes: {} as Record<string, string>,
				children: [] as any[],
				listeners: {} as Record<string, Function[]>,
				parentElement: null as any,
				focusCount: 0,
				isConnected: true,
				_text: '',
				get textContent() { return this._text; },
				set textContent(v: string) { this._text = String(v); },
				get innerHTML() { return ''; },
				set innerHTML(_v: string) { innerHtmlWrites++; },
				get firstChild() { return this.children[0] || null; },
				focus() { this.focusCount++; },
				addEventListener(event: string, handler: Function) {
					this.listeners[event] = this.listeners[event] || [];
					this.listeners[event].push(handler);
				},
				appendChild(child: any) {
					child.parentElement = this;
					this.children.push(child);
					return child;
				},
				removeChild(child: any) {
					this.children = this.children.filter((c: any) => c !== child);
					return child;
				},
				setAttribute(k: string, v: string) { this.attributes[k] = String(v); },
				getAttribute(k: string) { return this.attributes[k]; },
				querySelector(selector: string) {
					if (selector === '.help-tip-btn') {
						return this.children.find((c: any) => c.className === 'help-tip-btn') || null;
					}
					return null;
				},
				closest(selector: string) {
					if (selector === '.form-check') {
						let cur: any = this;
						while (cur) {
							if (cur.className === 'form-check') return cur;
							cur = cur.parentElement;
						}
						return null;
					}
					if (selector === 'button.help-tip-btn') {
						return this.tagName === 'BUTTON' && this.className === 'help-tip-btn' ? this : null;
					}
					return null;
				},
			};
			return el;
		};

		const settingRow = makeEl('div');
		settingRow.className = 'form-check';
		const settingCheckbox = makeEl('followRedirect');
		settingCheckbox.type = 'checkbox';
		const settingLabel = makeEl('label');
		settingRow.appendChild(settingCheckbox);
		settingRow.appendChild(settingLabel);

		const catRow = makeEl('div');
		catRow.className = 'form-check';
		const catCheckbox = makeEl('cat_1');
		catCheckbox.type = 'checkbox';
		catCheckbox.value = 'XSS';
		const catLabel = makeEl('label');
		catRow.appendChild(catCheckbox);
		catRow.appendChild(catLabel);

		const redirectCatRow = makeEl('div');
		redirectCatRow.className = 'form-check';
		const redirectCatCheckbox = makeEl('cat_7');
		redirectCatCheckbox.type = 'checkbox';
		redirectCatCheckbox.value = 'Open Redirect';
		const redirectCatLabel = makeEl('label');
		redirectCatRow.appendChild(redirectCatCheckbox);
		redirectCatRow.appendChild(redirectCatLabel);

		const modalIds = [
			'helpDetailModal',
			'helpDetailTitle',
			'helpDetailBadge',
			'helpDetailSummary',
			'helpDetailHow',
			'helpDetailExamplesWrap',
			'helpDetailExamples',
			'helpDetailNoteWrap',
			'helpDetailNote',
		];
		const elMap = new Map<string, any>(modalIds.map((id) => [id, makeEl(id)]));
		elMap.set('followRedirect', settingCheckbox);

		let modalShownCount = 0;
		const bootstrapMock = {
			Modal: {
				getOrCreateInstance: () => ({ show: () => { modalShownCount++; } }),
			},
		};
		const docMock = {
			getElementById: (id: string) => elMap.get(id) || null,
			querySelectorAll: (sel: string) => (sel === '#categoryCheckboxes input[type=checkbox]' ? [catCheckbox, redirectCatCheckbox] : []),
			addEventListener: () => {},
			createElement: (tag: string) => makeEl(tag),
			readyState: 'loading',
		};

		const fn = new Function(
			'window',
			'document',
			'bootstrap',
			'setTimeout',
			helpCode + '\n' + inspCode + '\n' + mainCode + '\nreturn { attachHelpButtons, openHelpModal, handleHelpTipClick };',
		);
		const { attachHelpButtons, openHelpModal, handleHelpTipClick } = fn({}, docMock, bootstrapMock, (f: Function) => f());

		// Calling attachHelpButtons twice must be idempotent and place buttons as siblings of <label>
		attachHelpButtons();
		attachHelpButtons();
		for (const row of [settingRow, catRow, redirectCatRow]) {
			const tipButtons = row.children.filter((c: any) => c.className === 'help-tip-btn');
			expect(tipButtons).toHaveLength(1);
			expect(tipButtons[0].getAttribute('type')).toBe('button');
			expect(tipButtons[0].textContent).toBe('?');
			expect(tipButtons[0].getAttribute('aria-label')).toContain('Details about ');
		}
		expect(catLabel.children).toHaveLength(0);

		const xssTipBtn = catRow.querySelector('.help-tip-btn');
		let prevented = false;
		let stopped = false;
		const handled = handleHelpTipClick({
			target: xssTipBtn,
			preventDefault: () => { prevented = true; },
			stopPropagation: () => { stopped = true; },
		});
		expect(handled).toBe(true);
		expect(prevented).toBe(true);
		expect(stopped).toBe(true);
		expect(catCheckbox.checked).toBe(false);
		expect(modalShownCount).toBe(1);
		expect(innerHtmlWrites).toBe(0);
		expect(elMap.get('helpDetailTitle').textContent).toBe('XSS');
		expect(elMap.get('helpDetailBadge').textContent).toBe('Attack Category \u00B7 Query / Body');
		expect(elMap.get('helpDetailExamplesWrap').style.display).toBe('');
		expect(elMap.get('helpDetailExamples').children.some((c: any) => c.textContent.includes("<script>alert('xss')</script>"))).toBe(true);
		expect(elMap.get('helpDetailNoteWrap').style.display).toBe('');

		// Closing the modal via hidden.bs.modal restores focus to the triggering button once
		const modalEl = elMap.get('helpDetailModal');
		expect(modalEl.listeners['hidden.bs.modal']).toHaveLength(1);
		expect(xssTipBtn.focusCount).toBe(0);
		modalEl.listeners['hidden.bs.modal'][0]();
		expect(xssTipBtn.focusCount).toBe(1);
		modalEl.listeners['hidden.bs.modal'][0]();
		expect(xssTipBtn.focusCount).toBe(1);

		// Open Redirect includes path payloads in badge
		expect(openHelpModal('category', 'Open Redirect')).toBe(true);
		expect(elMap.get('helpDetailBadge').textContent).toBe('Attack Category \u00B7 Query / Body + Path');
		expect(elMap.get('helpDetailExamples').children.length).toBeGreaterThanOrEqual(1);

		// Setting lookup renders section badge
		expect(openHelpModal('setting', 'followRedirect')).toBe(true);
		expect(elMap.get('helpDetailTitle').textContent).toBe('Follow 3xx redirects');
		expect(elMap.get('helpDetailBadge').textContent).toBe('Testing Options');
		expect(innerHtmlWrites).toBe(0);

		// Unknown key returns false cleanly
		expect(openHelpModal('category', '__proto__')).toBe(false);
	});
});
