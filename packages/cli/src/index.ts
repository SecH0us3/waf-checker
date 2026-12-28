#!/usr/bin/env node
import { Command } from 'commander';
import { createRequire } from 'node:module';
import { lookup as dnsLookup } from 'node:dns';
import * as http from 'node:http';
import * as https from 'node:https';
import { isIP } from 'node:net';
import * as zlib from 'node:zlib';
import * as fs from 'fs';
import * as path from 'path';
import {
	WAFDetector,
	handleApiCheckFiltered,
	isValidTargetUrl,
	isValidOriginIp,
	redactUrl,
	PAYLOADS,
	runReverseEngineeringAudit,
	ReverseEngineeringReport,
	generateVirtualPatches,
	VirtualPatchReport,
	PatchVendor,
	PatchTier,
	PatchAction,
	diffScans,
	parseStoredReport,
	ScanDiff,
	detectOpenRedirect,
	isValidCanaryHost,
	DEFAULT_OPEN_REDIRECT_CANARY,
	isBaselineInconclusive,
	discoverOrigins,
	DiscoveryDeps,
	DiscoveryReport,
	ProbeResponse,
	AuditResultItem,
	selectRetestTargets,
	retestKeys,
	summarizeRetest,
	RetestSummary,
	RetestEntry,
	prioritizeFindings,
} from '@waf-checker/core';
import { writeReport, deduceFormat, ReportFormat, toBatchSummaries } from './report';
import { createHttpVersionFetch } from './http-version-transport';
import { Resolver } from 'node:dns/promises';

let useColor = true;

// Resolve the CLI version from the package.json shipped alongside dist/ at
// runtime (npm always includes package.json in the published package), so
// `--version` never drifts from the real release. Falls back if unreadable.
function resolveVersion(): string {
	try {
		return JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version || '0.0.0';
	} catch {
		return '0.0.0';
	}
}

const colors = {
	green: (text: string) => useColor ? `\x1b[32m${text}\x1b[0m` : text,
	red: (text: string) => useColor ? `\x1b[31m${text}\x1b[0m` : text,
	yellow: (text: string) => useColor ? `\x1b[33m${text}\x1b[0m` : text,
	cyan: (text: string) => useColor ? `\x1b[36m${text}\x1b[0m` : text,
	bold: (text: string) => useColor ? `\x1b[1m${text}\x1b[0m` : text,
	dim: (text: string) => useColor ? `\x1b[2m${text}\x1b[0m` : text,
};

const supportedMethods = [
	'GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'TRACE', 'OPTIONS', 'HEAD',
	'PROPFIND', 'REPORT', 'LOCK', 'UNLOCK', 'COPY', 'MOVE'
];
const supportedCategories = Object.keys(PAYLOADS);
const supportedWafs = WAFDetector.getSupportedWafs();

// The CLI runs the whole payload set in one call. Without an explicit page size
// core falls back to 50 items per page, and since the CLI only requests page 0
// every scan silently stopped after the first 50 tests. (Infinity is unusable
// here: page 0 * Infinity is NaN, which would select nothing.)
const ALL_PAYLOADS_PAGE_SIZE = Number.MAX_SAFE_INTEGER;

const detailedHelp = `
Supported HTTP Methods (-m, --methods):
${supportedMethods.map((m: string) => `  - ${m}`).join('\n')}

Supported Payload Categories (-c, --categories):
${supportedCategories.map((c: string) => `  - ${c}`).join('\n')}

Supported WAF Vendors (--detected-waf):
${supportedWafs.map((w: string) => `  - ${w}`).join('\n')}
`;

const program = new Command();

program
	.name('waf-checker')
	.description('Automated WAF (Web Application Firewall) Security Auditing & Fingerprinting Tool')
	.version(resolveVersion())
	.showHelpAfterError()
	.option('--no-color', 'Disable colored output')
	.addHelpText('after', detailedHelp);

program.hook('preAction', () => {
	const opts = program.opts();
	if (opts.color === false || process.env.NO_COLOR || !process.stdout.isTTY) {
		useColor = false;
	}
});

// Normalize an origin IP to a bare literal: isValidOriginIp accepts IPv6 in
// bracketed (`[::1]`) or unbracketed form, but net/undici dial a bare address —
// a bracketed string is not a valid connect address. Single normalization point
// so the connector and core (cf.resolveOverride) never diverge on bracket rules.
export function normalizeOriginIp(ip: string): string {
	const t = ip.trim();
	return t.startsWith('[') && t.endsWith(']') ? t.slice(1, -1) : t;
}

// Origin-IP bypass test: force the TARGET hostname to resolve to a known origin
// IP behind the WAF. Node/undici has no Cloudflare `cf.resolveOverride`, so we
// override DNS at the connector with a custom lookup. The URL — and therefore
// the Host header and TLS SNI — stay on the domain; only the dialed address
// changes. This is the `curl --resolve host:port:ip` behaviour.
//
// Only the target host is pinned to the IP; any other host (e.g. a redirect to a
// sibling subdomain when --follow-redirects is on) resolves normally, so we never
// misreport another vhost's response as served from this origin. `ip` must be a
// bare literal (see normalizeOriginIp); `realLookup` is injectable for tests.
export function originIpLookup(ip: string, targetHost: string, realLookup: typeof dnsLookup = dnsLookup) {
	const family = ip.includes(':') ? 6 : 4;
	const target = targetHost.toLowerCase();
	return (hostname: string, options: any, callback: any) => {
		if (String(hostname).toLowerCase() !== target) {
			return realLookup(hostname, options, callback);
		}
		if (options && options.all) {
			callback(null, [{ address: ip, family }]);
		} else {
			callback(null, ip, family);
		}
	};
}

export interface FetchOptions {
	proxy?: string;
	/** Bare origin IP literal (see normalizeOriginIp); requires targetHost. */
	originIp?: string;
	/** Hostname the origin-IP override is scoped to. */
	targetHost?: string;
	/** Skip TLS certificate verification (curl -k). Dangerous; opt-in only. */
	insecure?: boolean;
	/** Enable raw HTTP/1.1 transport when a request sets an explicit `Host` header. */
	explicitHost?: boolean;
}

// undici is only needed for a custom dispatcher (--proxy, --origin-ip,
// --insecure), and importing it costs ~100 ms — most of the CLI's startup, paid
// by every run including --help, --version and shell completion. Load it
// synchronously on first use instead, so getFetch behaves exactly as before.
const nodeRequire = createRequire(import.meta.url);
let undiciModule: typeof import('undici') | undefined;
function undici(): typeof import('undici') {
	return (undiciModule ??= nodeRequire('undici') as typeof import('undici'));
}

const MAX_EXPLICIT_HOST_BODY_BYTES = 5 * 1024 * 1024;
const EXPLICIT_HOST_TIMEOUT_MS = 15_000;

function decompressExplicitHostBody(
	rawBuf: Buffer,
	encodingHeader: string | string[] | undefined,
): { body: Buffer; decompressed: boolean } {
	const enc = (Array.isArray(encodingHeader) ? encodingHeader[0] : encodingHeader || '')
		.split(',')[0]
		.trim()
		.toLowerCase();
	if (!enc || enc === 'identity') return { body: rawBuf, decompressed: false };
	try {
		if (enc === 'gzip' || enc === 'x-gzip') return { body: zlib.gunzipSync(rawBuf), decompressed: true };
		if (enc === 'deflate') return { body: zlib.inflateSync(rawBuf), decompressed: true };
		if (enc === 'br') return { body: zlib.brotliDecompressSync(rawBuf), decompressed: true };
	} catch {
		return { body: rawBuf, decompressed: false };
	}
	return { body: rawBuf, decompressed: false };
}

// Raw HTTP/1.1 transport used by the CLI when a request explicitly sets the
// `Host` header (e.g. `Host: example.com:443`). Standard WHATWG `fetch()` treats
// `Host` as a forbidden header and strips default `:443`/`:80` ports from URLs,
// so `node:http` / `node:https` is required to put `Host: host:port` on the wire.
async function fetchWithExplicitHost(url: string, init: RequestInit | undefined, opts: FetchOptions): Promise<Response> {
	const u = new URL(url);
	const isHttps = u.protocol === 'https:';
	if (!isHttps && u.protocol !== 'http:') {
		throw new Error(`Unsupported protocol for explicit Host header: ${u.protocol}`);
	}

	const headersObj: Record<string, string> = {};
	if (init?.headers) {
		new Headers(init.headers).forEach((value, key) => {
			headersObj[key.toLowerCase() === 'host' ? 'Host' : key] = value;
		});
	}
	// Match undici/fetch default User-Agent so WAFs that block UA-less requests do not produce false negatives.
	if (!Object.keys(headersObj).some((k) => k.toLowerCase() === 'user-agent')) {
		headersObj['User-Agent'] = 'node';
	}

	let bodyBuf: Buffer | undefined;
	if (init?.body !== undefined && init?.body !== null) {
		if (typeof init.body === 'string') {
			bodyBuf = Buffer.from(init.body);
		} else if (init.body instanceof URLSearchParams) {
			bodyBuf = Buffer.from(init.body.toString());
			if (!Object.keys(headersObj).some((k) => k.toLowerCase() === 'content-type')) {
				headersObj['Content-Type'] = 'application/x-www-form-urlencoded;charset=UTF-8';
			}
		} else if (Buffer.isBuffer(init.body)) {
			bodyBuf = init.body;
		} else if (ArrayBuffer.isView(init.body)) {
			bodyBuf = Buffer.from(init.body.buffer, init.body.byteOffset, init.body.byteLength);
		} else if (init.body instanceof ArrayBuffer) {
			bodyBuf = Buffer.from(init.body);
		} else {
			bodyBuf = Buffer.from(String(init.body));
		}
	}
	if (bodyBuf !== undefined && !Object.keys(headersObj).some((k) => k.toLowerCase() === 'content-length')) {
		headersObj['Content-Length'] = String(bodyBuf.byteLength);
	}

	const bareHostname = u.hostname.startsWith('[') && u.hostname.endsWith(']') ? u.hostname.slice(1, -1) : u.hostname;
	const port = u.port ? Number(u.port) : isHttps ? 443 : 80;
	const requestOptions: https.RequestOptions = {
		hostname: bareHostname,
		port,
		path: `${u.pathname}${u.search}`,
		method: init?.method || 'GET',
		headers: headersObj,
		...(opts.originIp && opts.targetHost ? { lookup: originIpLookup(opts.originIp, opts.targetHost) } : {}),
		...(isHttps
			? {
					...(isIP(bareHostname) === 0 ? { servername: bareHostname } : {}),
					rejectUnauthorized: !opts.insecure,
				}
			: {}),
	};

	const signal = init?.signal;
	if (signal?.aborted) {
		throw Object.assign(new Error('The operation was aborted'), { name: 'AbortError' });
	}

	return await new Promise<Response>((resolve, reject) => {
		let settled = false;
		const cleanup = () => {
			signal?.removeEventListener('abort', onAbort);
		};
		const fail = (err: unknown) => {
			if (settled) return;
			settled = true;
			cleanup();
			reject(err);
		};

		const transport = isHttps ? https : http;
		const req = transport.request(requestOptions, (res) => {
			const chunks: Buffer[] = [];
			let totalBytes = 0;
			res.on('data', (chunk: Buffer | string) => {
				if (totalBytes >= MAX_EXPLICIT_HOST_BODY_BYTES) return;
				const buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
				const remaining = MAX_EXPLICIT_HOST_BODY_BYTES - totalBytes;
				const slice = buf.byteLength > remaining ? buf.subarray(0, remaining) : buf;
				chunks.push(slice);
				totalBytes += slice.byteLength;
			});
			res.on('end', () => {
				if (settled) return;
				settled = true;
				cleanup();
				const resHeaders = new Headers();
				for (const [k, v] of Object.entries(res.headers)) {
					if (v === undefined) continue;
					if (Array.isArray(v)) {
						for (const item of v) resHeaders.append(k, item);
					} else {
						resHeaders.set(k, v);
					}
				}
				const status = res.statusCode ?? 500;
				const noBodyStatus = status === 204 || status === 205 || status === 304;
				let responseBody: Uint8Array<ArrayBuffer> | null = null;
				if (!noBodyStatus) {
					const rawBuf = Buffer.concat(chunks);
					const { body, decompressed } = decompressExplicitHostBody(rawBuf, res.headers['content-encoding']);
					responseBody = new Uint8Array(body);
					if (decompressed) {
						resHeaders.delete('content-encoding');
						resHeaders.delete('content-length');
					}
				}
				resolve(
					new Response(responseBody, {
						status,
						statusText: res.statusMessage || '',
						headers: resHeaders,
					}),
				);
			});
			res.on('error', fail);
		});

		const onAbort = () => {
			const abortErr = Object.assign(new Error('The operation was aborted'), { name: 'AbortError' });
			req.destroy(abortErr);
			fail(abortErr);
		};
		signal?.addEventListener('abort', onAbort, { once: true });

		req.setTimeout(EXPLICIT_HOST_TIMEOUT_MS, () => {
			const timeoutErr = Object.assign(new Error(`Request timed out after ${EXPLICIT_HOST_TIMEOUT_MS}ms`), { name: 'AbortError' });
			req.destroy(timeoutErr);
			fail(timeoutErr);
		});

		req.on('error', fail);
		if (bodyBuf !== undefined) req.write(bodyBuf);
		req.end();
	});
}

// Helper to get a custom fetch with proxy, origin-IP override and/or insecure-TLS
// support. All connector tweaks compose onto the same undici dispatcher so they
// can be combined (e.g. --origin-ip together with --insecure).
export function getFetch(opts: FetchOptions = {}): typeof fetch {
	const { proxy, originIp, targetHost, insecure, explicitHost } = opts;
	const tlsOpts = insecure ? { rejectUnauthorized: false } : undefined;
	const proxyDispatcher = proxy
		? new (undici().ProxyAgent)(tlsOpts ? { uri: proxy, allowH2: false, requestTls: tlsOpts } : { uri: proxy, allowH2: false })
		: undefined;

	const wrapHostOverride = (baseFetch: typeof fetch): typeof fetch => {
		return (async (url: any, init?: RequestInit) => {
			const hasExplicitHost = Boolean(init?.headers && new Headers(init.headers).has('host'));
			if (hasExplicitHost) {
				if (proxyDispatcher) {
					const reqHeaders: Record<string, string> = {};
					new Headers(init!.headers).forEach((v, k) => {
						reqHeaders[k.toLowerCase() === 'host' ? 'Host' : k] = v;
					});
					if (!Object.keys(reqHeaders).some((k) => k.toLowerCase() === 'user-agent')) {
						reqHeaders['User-Agent'] = 'node';
					}
					const body =
						init?.body instanceof URLSearchParams
							? init.body.toString()
							: (init?.body as any);
					if (init?.body instanceof URLSearchParams && !Object.keys(reqHeaders).some((k) => k.toLowerCase() === 'content-type')) {
						reqHeaders['Content-Type'] = 'application/x-www-form-urlencoded;charset=UTF-8';
					}
					const uRes = await undici().request(String(url), {
						method: (init?.method || 'GET') as any,
						headers: reqHeaders,
						body,
						dispatcher: proxyDispatcher,
						signal: init?.signal ?? undefined,
					});
					const resHeaders = new Headers();
					for (const [k, v] of Object.entries(uRes.headers)) {
						if (v === undefined) continue;
						if (Array.isArray(v)) {
							for (const item of v) resHeaders.append(k, item);
						} else {
							resHeaders.set(k, v);
						}
					}
					const noBodyStatus = uRes.statusCode === 204 || uRes.statusCode === 205 || uRes.statusCode === 304;
					let buf: Uint8Array<ArrayBuffer> | null = null;
					if (noBodyStatus) {
						await uRes.body.dump();
					} else {
						const rawChunks: Buffer[] = [];
						let totalBytes = 0;
						for await (const chunk of uRes.body) {
							if (totalBytes >= MAX_EXPLICIT_HOST_BODY_BYTES) continue;
							const b = typeof chunk === 'string' ? Buffer.from(chunk) : Buffer.from(chunk);
							const remaining = MAX_EXPLICIT_HOST_BODY_BYTES - totalBytes;
							const slice = b.byteLength > remaining ? b.subarray(0, remaining) : b;
							rawChunks.push(slice);
							totalBytes += slice.byteLength;
						}
						const rawBuf = Buffer.concat(rawChunks);
						const { body: decompressedBody, decompressed } = decompressExplicitHostBody(rawBuf, uRes.headers['content-encoding']);
						buf = new Uint8Array(decompressedBody);
						if (decompressed) {
							resHeaders.delete('content-encoding');
							resHeaders.delete('content-length');
						}
					}
					return new Response(buf, { status: uRes.statusCode, headers: resHeaders });
				}
				return fetchWithExplicitHost(String(url), init, opts);
			}
			return baseFetch(url, init);
		}) as typeof fetch;
	};

	const bind = (dispatcher: any): typeof fetch => {
		const undiciFetch = undici().fetch;
		return ((url: any, init: any) => {
			const headers = new Headers(init?.headers);
			if (!headers.has('user-agent')) headers.set('User-Agent', 'node');
			return undiciFetch(url, { ...init, headers, dispatcher });
		}) as any;
	};

	if (proxyDispatcher) {
		return wrapHostOverride(bind(proxyDispatcher));
	}

	const connect: Record<string, any> = { ...(tlsOpts ?? {}) };
	if (originIp && targetHost) connect.lookup = originIpLookup(originIp, targetHost);

	if (Object.keys(connect).length > 0 || explicitHost) {
		return wrapHostOverride(bind(new (undici().Agent)({ connect, allowH2: false })));
	}
	return globalThis.fetch;
}

// Helper to read custom headers from file or string
function parseCustomHeaders(headersOpt?: string): string | undefined {
	if (!headersOpt) return undefined;
	try {
		if (fs.existsSync(headersOpt)) {
			return fs.readFileSync(headersOpt, 'utf8');
		}
	} catch {}
	return headersOpt;
}

// Helper to parse comma-separated lists
function parseCommaList(val?: string): string[] | undefined {
	if (!val) return undefined;
	return val.split(',').map((x) => x.trim()).filter(Boolean);
}

// Helper to format response time
function formatTime(ms: number): string {
	return `${ms}ms`;
}

// Helper to parse and validate threshold
function parseThreshold(val: string): number {
	const minThreshold = parseFloat(val);
	if (isNaN(minThreshold) || minThreshold < 0 || minThreshold > 100) {
		console.error(colors.red(`Error: --threshold must be a valid number between 0 and 100 (received: ${val})`));
		process.exit(1);
	}
	return minThreshold;
}

const STATUS_LABEL: Record<string, string> = {
	blocked: 'BLOCKED',
	exposed: 'EXPOSED',
	passed: 'passed',
	inconclusive: 'inconclusive',
};

function statusTransition(from?: string, to?: string): string {
	return `${from ? STATUS_LABEL[from] ?? from : '—'} → ${to ? STATUS_LABEL[to] ?? to : '—'}`;
}

/**
 * Load a previous JSON report and print a regression/improvement diff against
 * the current results. Returns the computed diff so the caller can set the
 * process exit code. Returns null if the report could not be read/parsed.
 */
function runScanDiff(comparePath: string, current: any[]): ScanDiff | null {
	let raw: string;
	try {
		raw = fs.readFileSync(comparePath, 'utf8');
	} catch (err: any) {
		console.error(colors.red(`Error reading --compare report "${comparePath}": ${err.message}`));
		return null;
	}
	let previous;
	try {
		previous = parseStoredReport(raw);
	} catch (err: any) {
		console.error(colors.red(err.message));
		return null;
	}

	const diff = diffScans(previous, current);
	console.log();
	console.log(colors.cyan('🔀 Scan Diff (vs previous report)'));
	console.log(
		`  ${colors.red(`Regressions: ${diff.regressions.length}`)}  ·  ` +
			`${colors.green(`Improvements: ${diff.improvements.length}`)}  ·  ` +
			`Added: ${diff.added.length}  ·  Removed: ${diff.removed.length}  ·  Unchanged: ${diff.unchanged}`,
	);

	if (diff.regressions.length > 0) {
		console.log(colors.red('\n  ⚠️  New bypasses (previously blocked, now NOT blocked):'));
		for (const r of diff.regressions) {
			const tech = r.bypassTechnique ? ` [${r.bypassTechnique}]` : '';
			console.log(
				colors.red(`    • ${r.category} (${r.method})${tech}: ${statusTransition(r.from, r.to)}  payload: ${r.payload}`),
			);
		}
	}
	if (diff.improvements.length > 0) {
		console.log(colors.green('\n  ✅ Newly blocked (previously got through):'));
		for (const i of diff.improvements) {
			const tech = i.bypassTechnique ? ` [${i.bypassTechnique}]` : '';
			console.log(colors.green(`    • ${i.category} (${i.method})${tech}: ${statusTransition(i.from, i.to)}`));
		}
	}
	return diff;
}

/** Load a previous report and pick the findings a --retest should replay. Exits on a bad report. */
function loadRetestTargets(reportPath: string, includeMisses: boolean): AuditResultItem[] {
	let previous: AuditResultItem[];
	try {
		previous = parseStoredReport(fs.readFileSync(reportPath, 'utf8'));
	} catch (err: any) {
		console.error(colors.red(`Error reading --retest report "${reportPath}": ${err.message}`));
		process.exit(1);
	}
	return selectRetestTargets(previous, { includeMisses });
}

function printRetestSummary(summary: RetestSummary): void {
	const fmt = (e: RetestEntry) => {
		const tech = e.bypassTechnique ? ` [${e.bypassTechnique}]` : '';
		const now = e.status !== undefined ? `  now: ${e.status}` : '';
		return `    • ${e.category} (${e.method})${tech}${now}  payload: ${e.payload.substring(0, 80)}`;
	};
	const retested = summary.total - summary.notRetested.length;
	console.log();
	console.log(colors.cyan('🔁 Retest of previous findings'));
	console.log(
		`  ${colors.green(`Closed: ${summary.closed.length}/${retested}`)}  ·  ` +
			`${summary.stillOpen.length > 0 ? colors.red(`Still open: ${summary.stillOpen.length}`) : colors.green('Still open: 0')}  ·  ` +
			`Inconclusive: ${summary.inconclusive.length}` +
			(summary.notRetested.length > 0 ? `  ·  ${colors.yellow(`Not retested: ${summary.notRetested.length}`)}` : ''),
	);
	if (summary.stillOpen.length > 0) {
		console.log(colors.red('\n  ⚠️  Still getting past the WAF:'));
		for (const e of summary.stillOpen.slice(0, 50)) console.log(colors.red(fmt(e)));
		if (summary.stillOpen.length > 50) console.log(`    ... and ${summary.stillOpen.length - 50} more.`);
	}
	if (summary.inconclusive.length > 0) {
		console.log(colors.yellow('\n  ❓ Inconclusive (error, origin block or challenged baseline):'));
		for (const e of summary.inconclusive.slice(0, 20)) console.log(colors.yellow(fmt(e)));
	}
	if (summary.notRetested.length > 0) {
		console.log(
			colors.yellow(
				`\n  ⚠️  ${summary.notRetested.length} finding(s) were not part of this scan's plan. Re-run with the same --methods, --categories and payload options (--advanced, --enhanced, --encoding-variations, --detected-waf/--auto-detect-waf, --false-positives) as the scan that produced the report.`,
			),
		);
	}
}

// Command: detect
program
	.command('detect <url>')
	.description('Detect WAF vendor and status of a target URL')
	.option('-p, --proxy <url>', 'Proxy URL (HTTP/HTTPS)')
	.option('--json', 'Output results in JSON format')
	.action(async (url: string, options: any) => {
		try {
			if (!isValidTargetUrl(url)) {
				console.error(`Error: Invalid target URL "${url}" or restricted IP.`);
				process.exit(1);
			}

			const customFetch = getFetch({ proxy: options.proxy });
			const detection = await WAFDetector.activeDetection(url, { fetch: customFetch });

			if (options.json) {
				console.log(JSON.stringify(detection, null, 2));
				return;
			}

			console.log(`\n=== WAF Detection Results for ${colors.cyan(url)} ===`);
			console.log(`Status:      ${detection.detected ? colors.green('🛡️ WAF DETECTED') : colors.yellow('❌ WAF NOT DETECTED')}`);
			console.log(`WAF Type:    ${colors.bold(detection.wafType)}`);
			
			let confidenceColor = colors.yellow;
			if (detection.confidence > 70) confidenceColor = colors.green;
			else if (detection.confidence < 40) confidenceColor = colors.red;
			console.log(`Confidence:  ${confidenceColor(`${detection.confidence}%`)}`);

			if (detection.evidence.length > 0) {
				console.log('\nEvidence:');
				detection.evidence.forEach((ev: any) => console.log(`  - ${colors.dim(ev)}`));
			}

			if (detection.suggestedBypassTechniques.length > 0) {
				console.log('\nSuggested Bypass Techniques:');
				detection.suggestedBypassTechniques.forEach((tech: any) => console.log(`  - ${colors.cyan(tech)}`));
			}
			console.log();
		} catch (err: any) {
			console.error(`Error: WAF detection failed: ${err.message}`);
			process.exit(1);
		}
	});

// Command: open-redirect
program
	.command('open-redirect <url>')
	.description('Detect path-based Open Redirect (e.g. https://example.com/%2fevil.com -> Location: //evil.com)')
	.option('-p, --proxy <url>', 'Proxy URL (HTTP/HTTPS)')
	.option('--canary <host>', `Attacker host injected into the probe paths (default: ${DEFAULT_OPEN_REDIRECT_CANARY})`)
	.option('--allow-local', 'Allow testing localhost, 127.0.0.1, and private IP ranges (Docker/LAN)', false)
	.option('-k, --insecure', 'Skip TLS certificate verification (like curl -k)', false)
	.option('--fail-on-finding', 'Exit with exit code 1 if an open redirect is found', false)
	.option('--json', 'Output results in JSON format')
	.action(async (url: string, options: any) => {
		const allowLocal = Boolean(options.allowLocal);
		try {
			if (!isValidTargetUrl(url, { allowLocal })) {
				console.error(colors.red(`Error: Invalid target URL "${url}" or restricted IP.`));
				process.exit(1);
			}
			if (options.canary !== undefined && !isValidCanaryHost(String(options.canary))) {
				console.error(colors.red(`Error: --canary "${options.canary}" must be a plain host name (e.g. evil.com).`));
				process.exit(1);
			}

			const customFetch = getFetch({ proxy: options.proxy, insecure: Boolean(options.insecure) });
			const report = await detectOpenRedirect(url, { fetch: customFetch, canaryHost: options.canary, allowLocal, quiet: true });

			if (options.json) {
				console.log(JSON.stringify(report, null, 2));
			} else {
				console.log(`\n=== Open Redirect Results for ${colors.cyan(redactUrl(report.target))} ===`);
				console.log(`Canary host: ${colors.bold(report.canaryHost)}`);
				console.log(`Probes:      ${report.probes.length}`);
				console.log(`Status:      ${report.vulnerable ? colors.red('⚠️  OPEN REDIRECT FOUND') : colors.green('✅ No open redirect detected')}`);
				console.log();
				for (const p of report.probes) {
					const mark = p.vulnerable ? colors.red('VULN') : p.status === 'ERR' || p.status === 'BLOCKED' ? colors.yellow(String(p.status)) : colors.dim(' ok ');
					const dest = p.location ? ` -> ${p.vulnerable ? colors.red(p.location) : colors.dim(p.location)}${p.via === 'refresh' ? colors.dim(' (Refresh)') : ''}` : '';
					console.log(`  [${mark}] ${String(p.status).padEnd(3)} ${p.url}${dest}`);
				}
				console.log();
			}

			if (report.vulnerable && options.failOnFinding) process.exit(1);
		} catch (err: any) {
			console.error(`Error: Open redirect test failed: ${err.message}`);
			process.exit(1);
		}
	});

/** Network access for origin discovery: system DNS, crt.sh, and direct-to-IP requests. */
function originDiscoveryDeps(timeoutMs: number): DiscoveryDeps {
	const resolver = new Resolver({ timeout: Math.min(timeoutMs, 5000), tries: 2 });
	const BODY_LIMIT = 256 * 1024;
	return {
		async ctNames(domain) {
			const res = await fetch(`https://crt.sh/?q=${encodeURIComponent('%.' + domain)}&output=json`, {
				signal: AbortSignal.timeout(Math.max(timeoutMs, 30_000)),
				headers: { Accept: 'application/json' },
			});
			if (!res.ok) throw new Error(`crt.sh answered HTTP ${res.status}`);
			const rows = (await res.json()) as Array<{ name_value?: string; common_name?: string }>;
			return rows.flatMap((r) => [r.name_value ?? '', r.common_name ?? '']);
		},
		async resolveIps(host) {
			const [v4, v6] = await Promise.all([resolver.resolve4(host).catch(() => []), resolver.resolve6(host).catch(() => [])]);
			return [...v4, ...v6];
		},
		async resolveMx(domain) {
			return (await resolver.resolveMx(domain)).map((m) => m.exchange);
		},
		async resolveTxt(domain) {
			return (await resolver.resolveTxt(domain)).map((chunks) => chunks.join(''));
		},
		async fetchHome(domain, ip): Promise<ProbeResponse | null> {
			// The origin's certificate rarely matches when reached by IP, so direct
			// probes skip verification; the reference request through the WAF does not.
			const f = getFetch(ip ? { originIp: normalizeOriginIp(ip), targetHost: domain, insecure: true } : {});
			for (const scheme of ['https', 'http'] as const) {
				try {
					const res = await f(`${scheme}://${domain}/`, { redirect: 'manual', signal: AbortSignal.timeout(timeoutMs) });
					const body = (await res.text()).slice(0, BODY_LIMIT);
					return { status: res.status, headers: res.headers, body, scheme };
				} catch {
					// try the next scheme
				}
			}
			return null;
		},
	};
}

function printOriginReport(report: DiscoveryReport): void {
	console.log(`\n=== Origin Discovery for ${colors.cyan(report.domain)} ===`);
	console.log(`Front door IPs: ${report.frontIps.length ? report.frontIps.join(', ') : colors.yellow('none')}`);
	if (report.referenceStatus !== undefined) console.log(`Reference page through the WAF: HTTP ${report.referenceStatus}`);
	for (const w of report.warnings) console.log(colors.yellow(`⚠️  ${w}`));

	const origins = report.candidates.filter((c) => c.verdict === 'origin');
	console.log();
	if (report.candidates.length === 0) {
		console.log(colors.green('No candidate IPs outside the WAF/CDN were found.'));
	} else {
		for (const c of report.candidates) {
			const mark =
				c.verdict === 'origin'
					? colors.red('ORIGIN    ')
					: c.verdict === 'responds'
						? colors.yellow('responds  ')
						: c.verdict === 'edge'
							? colors.dim('edge      ')
							: colors.dim('no answer ');
			const src = c.sources.slice(0, 3).join(', ') + (c.sources.length > 3 ? ` +${c.sources.length - 3}` : '');
			console.log(`  [${mark}] ${c.ip.padEnd(39)} ${colors.dim(src)}`);
			if (c.verdict !== 'unreachable') console.log(colors.dim(`               ${c.reason}`));
		}
	}
	if (report.notProbed > 0) console.log(colors.yellow(`\n  ${report.notProbed} more candidate(s) not probed (raise --max-probes).`));
	if (report.skipped.length > 0) console.log(colors.dim(`  ${report.skipped.length} IP(s) skipped (front door, CDN edge or non-public).`));

	console.log();
	if (origins.length > 0) {
		console.log(colors.red(`⚠️  ${origins.length} IP(s) serve the site directly — the WAF can be bypassed.`));
		console.log('   Restrict the origin to the WAF/CDN egress ranges (or use an authenticated tunnel), then confirm with:');
		for (const o of origins) {
			console.log(colors.cyan(`   waf-checker check 'https://${report.domain}/?q={PAYLOAD}' --origin-ip ${o.ip} -k`));
		}
	} else if (report.candidates.length > 0) {
		console.log(colors.green('✅ No candidate served the same page as the site behind the WAF.'));
	}
	console.log();
}

// Command: origin-discover
program
	.command('origin-discover <domain>')
	.description(
		'Find IPs that serve the site directly, past the WAF/CDN: collects candidates from Certificate Transparency (crt.sh), common origin host names, MX and SPF records, then compares each one\'s answer for the domain with the page served through the WAF',
	)
	.option('--no-ct', 'Skip the Certificate Transparency (crt.sh) lookup')
	.option('--names <list>', 'Extra host labels or names to try: comma-separated, or a file with one per line')
	.option('--max-probes <number>', 'Most candidate IPs to probe', '40')
	.option('--concurrency <number>', 'Parallel DNS lookups and probes', '8')
	.option('--timeout <ms>', 'Per-request timeout in milliseconds', '8000')
	.option('--fail-on-finding', 'Exit with exit code 1 if an IP serves the site directly', false)
	.option('--json', 'Output results in JSON format')
	.action(async (target: string, options: any) => {
		try {
			let domain = String(target).trim();
			if (/^https?:\/\//i.test(domain)) domain = new URL(domain).hostname;
			domain = domain.toLowerCase().replace(/\.$/, '');
			if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(domain) || !isValidTargetUrl(`https://${domain}/`)) {
				console.error(colors.red(`Error: "${target}" is not a public domain name.`));
				process.exit(1);
			}
			const num = (v: any, name: string) => {
				const n = Number(v);
				if (!Number.isInteger(n) || n < 1) {
					console.error(colors.red(`Error: ${name} must be a positive integer (received: ${v}).`));
					process.exit(1);
				}
				return n;
			};
			let extraNames: string[] = [];
			if (options.names) {
				const raw = fs.existsSync(options.names) ? fs.readFileSync(options.names, 'utf8') : String(options.names);
				extraNames = raw.split(/[\s,]+/).filter(Boolean);
			}

			const report = await discoverOrigins(domain, originDiscoveryDeps(num(options.timeout, '--timeout')), {
				useCt: options.ct !== false,
				extraNames,
				maxProbes: num(options.maxProbes, '--max-probes'),
				concurrency: num(options.concurrency, '--concurrency'),
				log: options.json ? undefined : (m) => console.error(colors.dim(m)),
			});

			if (options.json) console.log(JSON.stringify(report, null, 2));
			else printOriginReport(report);

			if (options.failOnFinding && report.candidates.some((c) => c.verdict === 'origin')) process.exit(1);
		} catch (err: any) {
			console.error(`Error: Origin discovery failed: ${err.message}`);
			process.exit(1);
		}
	});

// Command: check
const checkCmd = program.command('check <url>');
checkCmd
	.description('Run vulnerability payload audit against a target URL')
	.option('-p, --proxy <url>', 'Proxy URL (e.g., http://127.0.0.1:8080)')
	.option('-m, --methods <methods>', 'HTTP methods (comma-separated). Supported: GET, POST, PUT, DELETE, PATCH, TRACE, OPTIONS, HEAD, PROPFIND, REPORT, LOCK, UNLOCK, COPY, MOVE', 'GET')
	.option('-c, --categories <categories>', 'Payload categories (comma-separated). Use --help for full list of supported categories')
	.option('--detected-waf <vendor>', 'Force WAF signature and use WAF-specific bypasses. Supported: Cloudflare, AWS WAF, Imperva, F5 BIG-IP, ModSecurity, Akamai, Barracuda, Sucuri, Fastly, KeyCDN, StackPath, DenyAll, FortiWeb, Wallarm, Radware, Azure Front Door, Google Cloud Armor, Citrix NetScaler, Varnish, Palo Alto Networks, Sophos WAF')
	.option('--payload-template <template>', 'JSON or text template (e.g., \'{"input": "{PAYLOAD}"}\')')
	.option('--follow-redirects', 'Follow HTTP redirects', false)
	.option('--custom-headers <headers>', 'Raw headers string (e.g., \'X-Custom: value\\nCookie: name=val\') or file path')
	.option('--false-positives', 'Run false positive test payloads', false)
	.option('--case-sensitive', 'Run case-sensitive variations', false)
	.option('--enhanced', 'Use enhanced payload set', false)
	.option('--advanced', 'Use advanced bypass payloads', false)
	.option('--auto-detect-waf', 'Detect WAF first and try WAF-specific bypasses', false)
	.option('--encoding-variations', 'Use encoding and obfuscation variations', false)
	.option('--http-manipulation', 'Run HTTP manipulation tests (Verb Tampering, Parameter Pollution, etc.)', false)
	.option('--padding <size>', 'Enable WAF inspection buffer padding evasion (e.g. 8kb, 16kb, 64kb, 128kb)')
	.option('--no-spoof-user-agent', 'Disable the legitimate User-Agent bypass test (replays blocked 403 requests as Googlebot, Slackbot, etc.)')
	.option('--no-spoof-ip', 'Disable the trusted IP header bypass test (replays blocked 403/406 requests with X-Forwarded-For, X-Real-IP, True-Client-IP, etc.)')
	.option('--no-host-port-bypass', 'Disable the Host:port bypass test (replays blocked 403/406 requests with explicit default port, e.g. Host: example.com:443)')
	.option('--no-http-version-bypass', 'Disable the HTTP version bypass test (replays blocked 403/406 requests over HTTP/2 and HTTP/1.0)')
	.option('--no-calibrate-baseline', 'Disable baseline calibration before scanning')
	.option('--concurrency <number>', 'Number of concurrent payload requests', '5')
	.option('--json', 'Output results in JSON format')
	.option('-f, --format <format>', 'Output format for report: json, csv, html, sarif, markdown, junit')
	.option('-o, --output <path>', 'File path to save the report to')
	.option('--sarif-output <path>', 'File path to save SARIF report to')
	.option('--markdown-output <path>', 'File path to save Markdown report to')
	.option('--html-output <path>', 'File path to save HTML report to')
	.option('--threshold <percent>', 'Minimum protection score percentage required to pass (e.g. 95). Exits with code 1 if score is lower')
	.option('--reverse', 'Run deep WAF Reverse Engineering and OWASP Core Rule Set (CRS) audit', false)
	.option('--reverse-engineer', 'Alias for --reverse', false)
	.option('--patch [vendor]', 'Generate ready-to-deploy virtual patches (cloudflare, aws, modsecurity, coraza, nginx, gcp, azure, haproxy, caddy, apache, envoy, k8s, all)')
	.option('--patch-output <path>', 'File path or directory to save generated virtual patch(es) to')
	.option('--patch-tier <tier>', 'Defense tier: strict (exact token), heuristic (regex pattern), or both', 'both')
	.option('--patch-action <action>', 'Rule action: block or simulate', 'block')
	.option('--patch-scope', 'Scope virtual patches to the target URL path', false)
	.option('--patch-include-misses', 'Include 404 Not Found and 5xx origin responses in virtual patch generation', false)
	.option('-q, --quiet', 'Suppress per-request logging, displaying only final results')
	.option('--silent', 'Alias for --quiet')
	.option('--fail-on-bypass', 'Exit with exit code 1 if any bypasses are detected', false)
	.option('--compare <path>', 'Compare against a previous JSON report and show regressions/improvements (scan diff)')
	.option('--fail-on-regression', 'Exit with exit code 1 if any payload blocked in the --compare report is no longer blocked', false)
	.option('--retest <path>', 'Verify fixes: replay only the findings from a previous JSON report (200 bypasses, User-Agent/IP allow-list bypasses, open redirects) and report which are now closed. Use the same scan options as the run that produced the report. Combine with --fail-on-bypass to fail CI while any finding stays open')
	.option('--retest-include-misses', 'With --retest, also replay unblocked 404/5xx results (like --patch-include-misses)', false)
	.option('--allow-local', 'Allow testing localhost, 127.0.0.1, and private IP ranges (Docker/LAN)', false)
	.option('--origin-ip <ip>', 'Resolve the target hostname to this known origin IP behind the WAF (Host header and TLS stay on the domain) to test whether the origin is reachable directly, past the WAF. Public IP only; not compatible with --proxy')
	.option('-k, --insecure', 'Skip TLS certificate verification (like curl -k). Dangerous — disables protection against MITM; use only for trusted targets (e.g. with --origin-ip where the origin cert will not match the domain)', false)
	.option('--limit <number>', 'Limit the scan to at most N payload tests = N requests (one per test; +hops if --follow-redirects), e.g. --limit 1 for a single request. Disables baseline calibration and the UA/IP bypass probe replays to keep the count exact, which makes the protection score approximate — avoid combining with --threshold. Does not bound --auto-detect-waf/--reverse, which probe separately. Alias: --max-requests')
	.option('--max-requests <number>', 'Alias for --limit')
	.addHelpText('after', detailedHelp)
	.action(async (url: string, options: any) => {
		const isQuiet = options.quiet || options.silent;
		const allowLocal = Boolean(options.allowLocal);
		try {
			if (!isValidTargetUrl(url, { allowLocal })) {
				console.error(colors.red(`Error: Invalid target URL "${url}" or restricted IP.`));
				process.exit(1);
			}

			let originIp = options.originIp ? String(options.originIp).trim() : undefined;
			if (originIp) {
				if (!isValidOriginIp(originIp)) {
					console.error(colors.red(`Error: --origin-ip "${originIp}" is not a valid public IP (private, loopback, link-local and reserved ranges are rejected).`));
					process.exit(1);
				}
				if (options.proxy) {
					console.error(colors.red('Error: --origin-ip cannot be combined with --proxy (the proxy performs its own DNS resolution).'));
					process.exit(1);
				}
				// Normalize to a bare literal so the connector (and core) dial it correctly.
				originIp = normalizeOriginIp(originIp);
			}

			// Request limit: cap the number of payload tests executed (page 0 holds the
			// whole plan otherwise). --max-requests is an alias for --limit.
			const limitRaw = options.limit ?? options.maxRequests;
			let requestLimit: number | undefined = undefined;
			if (limitRaw !== undefined) {
				const s = String(limitRaw).trim();
				const n = Number(s);
				if (!/^\d+$/.test(s) || !Number.isInteger(n) || n < 1) {
					console.error(colors.red(`Error: --limit/--max-requests must be a positive integer (received: ${limitRaw}).`));
					process.exit(1);
				}
				requestLimit = n;
			}

			let retestTargets: AuditResultItem[] | undefined;
			if (options.retest) {
				if (requestLimit !== undefined) {
					console.error(colors.red('Error: --retest cannot be combined with --limit/--max-requests (the limit would cut the plan before the findings are reached).'));
					process.exit(1);
				}
				retestTargets = loadRetestTargets(options.retest, Boolean(options.retestIncludeMisses));
				if (retestTargets.length === 0) {
					console.log(colors.green(`No open findings in ${options.retest}: nothing to retest.`));
					return;
				}
				if (!isQuiet) console.error(colors.cyan(`[+] Retesting ${retestTargets.length} finding(s) from ${options.retest}`));
			}

			if (options.insecure && !isQuiet) {
				console.error(colors.yellow('⚠️  --insecure: TLS certificate verification is DISABLED for this scan.'));
			}
			if (requestLimit !== undefined && !isQuiet) {
				console.error(colors.dim(`[i] --limit ${requestLimit}: baseline calibration and UA/IP/Host:port bypass probe replays disabled so the scan issues exactly ${requestLimit} request(s) (plus redirect hops if --follow-redirects).`));
				if (options.autoDetectWaf || options.reverse || options.reverseEngineer) {
					console.error(colors.dim('[i] note: --auto-detect-waf / --reverse perform their own probing that is not counted against --limit.'));
				}
				if (options.threshold !== undefined) {
					console.error(colors.yellow('⚠️  --limit disables baseline calibration, so the protection score is approximate; --threshold gating on a limited run is unreliable.'));
				}
			}

			// Scope the DNS override to the target host only.
			const targetHost = originIp ? new URL(url.replace(/\{PAYLOAD\}/g, 'test-payload')).hostname : undefined;
			const customFetch = getFetch({ proxy: options.proxy, originIp, targetHost, insecure: Boolean(options.insecure), explicitHost: true });
			const methods = parseCommaList(options.methods) || ['GET'];
			const categories = parseCommaList(options.categories);
			const headers = parseCustomHeaders(options.customHeaders);

			const enableHttp = Boolean(options.httpManipulation);
			const enablePadding = Boolean(options.padding);
			const httpManipulationOpts = (enableHttp || enablePadding) ? {
				enableParameterPollution: enableHttp,
				enableVerbTampering: enableHttp,
				enableContentTypeConfusion: enableHttp,
				enableInspectionLimitPadding: enablePadding,
				paddingSize: options.padding || '16kb',
			} : undefined;

			const concurrency = Math.max(1, parseInt(options.concurrency, 10) || 5);

			const results = await handleApiCheckFiltered(
				url,
				0, // Single page holding every payload (see ALL_PAYLOADS_PAGE_SIZE)
				methods,
				categories,
				options.payloadTemplate,
				options.followRedirects,
				headers,
				options.falsePositives,
				options.caseSensitive,
				options.enhanced,
				options.advanced,
				options.autoDetectWaf,
				options.encodingVariations,
				options.detectedWaf,
				httpManipulationOpts,
				{
					fetch: customFetch,
					color: useColor,
					quiet: isQuiet,
					allowLocal,
					// Under a request limit, suppress every extra request so the count is
					// exactly N (one per payload test): the UA/IP bypass probe replays (an
					// unbounded per-blocked-item fan-out) and the one baseline calibration
					// request. Dropping baseline means origin-side 403/406s can be miscounted
					// as WAF blocks, so the protection score is approximate under --limit —
					// surfaced by the --threshold warning above, not silently.
					spoofUserAgents: requestLimit === undefined && options.spoofUserAgent !== false,
					spoofIpHeaders: requestLimit === undefined && options.spoofIp !== false,
					testHostPortBypass: requestLimit === undefined && options.hostPortBypass !== false,
					testHttpVersionBypass: requestLimit === undefined && options.httpVersionBypass !== false && !options.proxy,
					...(requestLimit === undefined && options.httpVersionBypass !== false && !options.proxy
						? { httpVersionFetch: createHttpVersionFetch({ originIp, targetHost, insecure: Boolean(options.insecure) }) }
						: {}),
					calibrateBaseline: requestLimit === undefined && options.calibrateBaseline !== false,
					concurrency,
					pageSize: requestLimit ?? ALL_PAYLOADS_PAGE_SIZE,
					originIpOverride: originIp,
					...(retestTargets ? { onlyTests: retestKeys(retestTargets) } : {}),
				}
			);

			let reverseReport: ReverseEngineeringReport | undefined = undefined;
			if (options.reverse || options.reverseEngineer) {
				if (!isQuiet) console.log(colors.cyan('\n[+] Executing deep WAF Reverse Engineering and OWASP CRS audit...'));
				reverseReport = await runReverseEngineeringAudit(url, { fetch: customFetch, quiet: isQuiet, color: useColor, allowLocal });
			}

			let patchReport: VirtualPatchReport | undefined = undefined;
			if (options.patch || options.patchOutput) {
				const vendorChoice = typeof options.patch === 'string' ? (options.patch as PatchVendor) : 'all';
				patchReport = generateVirtualPatches(results, {
					vendor: vendorChoice,
					tier: options.patchTier as PatchTier,
					action: options.patchAction as PatchAction,
					scopeToPath: Boolean(options.patchScope),
					includeMisses: Boolean(options.patchIncludeMisses),
					targetUrl: url,
				});

				if (options.patchOutput && patchReport.patches.length > 0) {
					const outPath = path.resolve(options.patchOutput);
					if (outPath.endsWith('.tf') || outPath.endsWith('.conf') || outPath.endsWith('.json') || outPath.endsWith('.txt') || outPath.endsWith('.caddyfile') || outPath.endsWith('.cfg') || outPath.endsWith('.yaml')) {
						const dir = path.dirname(outPath);
						if (dir && !fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
						const bundledContent = Object.values(patchReport.bundles)
							.map((b) => b.terraform || b.native)
							.filter(Boolean)
							.join('\n\n');
						fs.writeFileSync(outPath, bundledContent, 'utf8');
					} else {
						if (!fs.existsSync(outPath)) fs.mkdirSync(outPath, { recursive: true });
						for (const [v, b] of Object.entries(patchReport.bundles)) {
							if (b.ruleCount === 0) continue;
							fs.writeFileSync(path.join(outPath, `${v}-patches.conf`), b.native, 'utf8');
							if (b.terraform) {
								fs.writeFileSync(path.join(outPath, `${v}-patches.tf`), b.terraform, 'utf8');
							}
						}
					}
					if (!isQuiet) console.log(colors.green(`Virtual patches saved to ${options.patchOutput}`));
				}
			}

			const retestSummary = retestTargets ? summarizeRetest(retestTargets, results) : undefined;

			if (options.json) {
				console.log(
					JSON.stringify(
						{
							results,
							priorities: prioritizeFindings(results),
							reverseEngineering: reverseReport,
							virtualPatches: patchReport,
							...(retestSummary ? { retest: retestSummary } : {}),
						},
						null,
						2,
					),
				);
				return;
			}

			console.log(`\n=== WAF Audit Results for ${colors.cyan(url)} ===`);
			console.log(`Total tests executed: ${results.length}`);

			const blocked = results.filter((r: any) => (r.status === 403 || r.status === 'BLOCKED' || r.blocked === true) && !isBaselineInconclusive(r));
			// Challenges are a subset of `blocked`: the request was stopped by an
			// interactive CAPTCHA/JS interstitial (bypassable with a real browser/solver)
			// rather than an outright deny. Surfaced separately so operators know the
			// mitigation is challenge-based.
			const challenged = results.filter((r: any) => r.verdict === 'challenge');
			const bypassed = results.filter((r: any) => (r.status === 200 || r.status === '200') && r.blocked !== true && !isBaselineInconclusive(r));
			const originBlocked = results.filter((r: any) => r.baselineNote === 'origin_blocked');
			const challengedOnBaseline = results.filter((r: any) => r.baselineNote === 'challenged_on_benign');
			const redirect = results.filter((r: any) => r.is_redirect);
			const errors = results.filter((r: any) => r.status === 'ERR');
			// Legitimate User-Agent & Trusted IP Header bypasses: blocked (403) normally,
			// but let through once the request claimed to be a trusted bot or spoofed
			// proxy IP headers. Tracked separately from `bypassed` so protectionScore
			// stays honest, but they still fail CI checks below.
			const uaBypasses = results.filter((r: any) => r.userAgentBypass?.bypassed);
			const ipBypasses = results.filter((r: any) => r.ipHeaderBypass?.bypassed);
			const hostPortBypasses = results.filter((r: any) => r.hostPortBypass?.bypassed);
			const httpVersionBypasses = results.filter((r: any) => r.httpVersionBypass?.bypassed);

			const protectionScore = results.length ? Math.round((blocked.length / results.length) * 100) : 100;

			console.log(`  🛡️ Blocked:   ${colors.green(`${blocked.length} (${protectionScore}%)`)}`);
			if (challenged.length > 0) console.log(`  🧩 Challenged: ${colors.yellow(`${challenged.length} (bot-management CAPTCHA/JS interstitial — bypassable with a real browser/solver)`)}`);
			console.log(`  🔓 Bypassed:  ${bypassed.length > 0 ? colors.red(`${bypassed.length} (${results.length ? Math.round(bypassed.length / results.length * 100) : 0}%)`) : colors.green('0 (0%)')}`);
			if (originBlocked.length > 0) console.log(`  ⚠️ Origin 403: ${colors.yellow(`${originBlocked.length} (matches benign baseline 403/406)`)}`);
			if (challengedOnBaseline.length > 0) console.log(`  ⚠️ Baseline challenged: ${colors.yellow(`${challengedOnBaseline.length} (benign request got the same bot challenge — inconclusive)`)}`);
			if (redirect.length > 0) console.log(`  🔄 Redirects: ${colors.yellow(String(redirect.length))}`);
			if (errors.length > 0) console.log(`  ⚠️ Errors:    ${colors.red(String(errors.length))}`);

			if (bypassed.length > 0) {
				console.log(`\n${colors.red('⚠️ SUCCESSFUL BYPASSES DETECTED:')}`);
				console.log('--------------------------------------------------------------------------------');
				console.log(`| ${'Category'.padEnd(18)} | ${'Method'.padEnd(6)} | ${'Status'.padEnd(6)} | ${'Time'.padEnd(6)} | ${'Payload'.padEnd(40)} |`);
				console.log('--------------------------------------------------------------------------------');
				bypassed.slice(0, 50).forEach((r: any) => {
					const cat = colors.cyan(r.category.substring(0, 18).padEnd(18));
					const meth = r.method.padEnd(6);
					const stat = colors.red(String(r.status).padEnd(6));
					const time = formatTime(r.responseTime).padEnd(6);
					const pay = colors.bold(r.payload.substring(0, 40).padEnd(40));
					console.log(`| ${cat} | ${meth} | ${stat} | ${time} | ${pay} |`);
				});
				if (bypassed.length > 50) {
					console.log(`... and ${colors.yellow(String(bypassed.length - 50))} more bypasses.`);
				}
				console.log('--------------------------------------------------------------------------------');
			} else if (uaBypasses.length === 0 && ipBypasses.length === 0 && hostPortBypasses.length === 0 && httpVersionBypasses.length === 0) {
				console.log(`\n${colors.green('🛡️ Perfect Score: All attack vectors were successfully blocked.')}`);
			}

			// Legitimate User-Agent bypasses: requests blocked with a normal UA that
			// sailed through once the request claimed to be Googlebot, Slackbot, etc.
			if (uaBypasses.length > 0) {
				console.log(`\n${colors.red('🕵️ USER-AGENT ALLOW-LIST BYPASSES DETECTED:')}`);
				console.log(colors.yellow('   (blocked with a normal User-Agent, but let through as a trusted bot)'));
				console.log('--------------------------------------------------------------------------------');
				uaBypasses.slice(0, 50).forEach((r: any) => {
					const identities = r.userAgentBypass.hits.map((h: any) => h.name).join(', ');
					const cat = colors.cyan(r.category);
					const pay = colors.bold(String(r.payload).substring(0, 50));
					console.log(`  • ${cat} [${r.method}] ${colors.green('403')} ${colors.red('→ bypassed')} as ${colors.red(identities)}`);
					console.log(`      payload: ${pay}`);
				});
				if (uaBypasses.length > 50) {
					console.log(`  ... and ${colors.yellow(String(uaBypasses.length - 50))} more User-Agent bypasses.`);
				}
				console.log('--------------------------------------------------------------------------------');
			}

			// Trusted IP Header bypasses: requests blocked normally that sailed through
			// when spoofing X-Forwarded-For, X-Real-IP, True-Client-IP, etc.
			if (ipBypasses.length > 0) {
				console.log(`\n${colors.red('🌐 TRUSTED IP HEADER ALLOW-LIST BYPASSES DETECTED:')}`);
				console.log(colors.yellow('   (blocked normally, but let through when spoofing proxy/forwarding headers)'));
				console.log('--------------------------------------------------------------------------------');
				ipBypasses.slice(0, 50).forEach((r: any) => {
					const headersList = r.ipHeaderBypass.hits.map((h: any) => `${h.headerName}: ${h.headerValue}`).join(', ');
					const cat = colors.cyan(r.category);
					const pay = colors.bold(String(r.payload).substring(0, 50));
					console.log(`  • ${cat} [${r.method}] ${colors.green('403')} ${colors.red('→ bypassed')} via ${colors.red(headersList)}`);
					console.log(`      payload: ${pay}`);
				});
				if (ipBypasses.length > 50) {
					console.log(`  ... and ${colors.yellow(String(ipBypasses.length - 50))} more Trusted IP header bypasses.`);
				}
				console.log('--------------------------------------------------------------------------------');
			}

			// Host:port rule bypasses: requests blocked normally that sailed through
			// when appending the default port (e.g. Host: example.com:443).
			if (hostPortBypasses.length > 0) {
				console.log(`\n${colors.red('🔌 HOST:PORT RULE BYPASSES DETECTED:')}`);
				console.log(colors.yellow('   (blocked normally, but let through when appending the default port to the Host header)'));
				console.log('--------------------------------------------------------------------------------');
				hostPortBypasses.slice(0, 50).forEach((r: any) => {
					const hostsList = r.hostPortBypass.hits.map((h: any) => h.host).join(', ');
					const cat = colors.cyan(r.category);
					const pay = colors.bold(String(r.payload).substring(0, 50));
					console.log(`  • ${cat} [${r.method}] ${colors.green('403')} ${colors.red('→ bypassed')} via Host: ${colors.red(hostsList)}`);
					console.log(`      payload: ${pay}`);
				});
				if (hostPortBypasses.length > 50) {
					console.log(`  ... and ${colors.yellow(String(hostPortBypasses.length - 50))} more Host:port bypasses.`);
				}
				console.log('--------------------------------------------------------------------------------');
			}

			// HTTP version bypasses: requests blocked over HTTP/1.1 that sailed through
			// over HTTP/2 or HTTP/1.0.
			if (httpVersionBypasses.length > 0) {
				console.log(`\n${colors.red('⚡ HTTP VERSION BYPASSES DETECTED:')}`);
				console.log(colors.yellow('   (blocked over HTTP/1.1, but let through over an alternate HTTP protocol version)'));
				console.log('--------------------------------------------------------------------------------');
				httpVersionBypasses.slice(0, 50).forEach((r: any) => {
					const versionsList = r.httpVersionBypass.hits.map((h: any) => h.version).join(', ');
					const cat = colors.cyan(r.category);
					const pay = colors.bold(String(r.payload).substring(0, 50));
					console.log(`  • ${cat} [${r.method}] ${colors.green(String(r.status))} ${colors.red('→ bypassed')} via ${colors.red(versionsList)}`);
					console.log(`      payload: ${pay}`);
				});
				if (httpVersionBypasses.length > 50) {
					console.log(`  ... and ${colors.yellow(String(httpVersionBypasses.length - 50))} more HTTP version bypasses.`);
				}
				console.log('--------------------------------------------------------------------------------');
			}

			// Open redirects: a response that sent the client to evil.com
			// (e.g. GET /%2fevil.com -> Location: //evil.com).
			const openRedirects = results.filter((r: any) => r.openRedirect);
			if (openRedirects.length > 0) {
				console.log(`\n${colors.red('↪️  OPEN REDIRECT DETECTED:')}`);
				console.log('--------------------------------------------------------------------------------');
				openRedirects.forEach((r: any) => {
					const via = r.openRedirect.via === 'refresh' ? ' (Refresh header)' : '';
					console.log(`  • [${r.method}] ${colors.bold(String(r.payload))} ${colors.yellow(String(r.status))} ${colors.red(`→ ${r.openRedirect.location}`)}${via}`);
				});
				console.log('--------------------------------------------------------------------------------');
			}

			const priorities = prioritizeFindings(results);
			if (priorities.length > 0) {
				const sevColor = (s: string) => (s === 'critical' || s === 'high' ? colors.red : s === 'medium' ? colors.yellow : colors.dim);
				console.log(`\n${colors.bold('🎯 FIX FIRST')} ${colors.dim('(grouped by category, most severe first)')}`);
				priorities.forEach((p, i) => {
					const sev = sevColor(p.severity)(`${p.severity.toUpperCase()} ${p.score.toFixed(1)}`);
					console.log(`  ${i + 1}. [${sev}] ${colors.cyan(p.category)} — ${p.kind} × ${p.count}`);
					if (p.examples[0]) console.log(colors.dim(`       e.g. ${p.examples[0].substring(0, 70)}`));
					console.log(`       → ${p.action}`);
				});
			}

			if (reverseReport) {
				console.log(`\n=== 🕵️ WAF Reverse Engineering & CRS Matrix for ${colors.cyan(url)} ===`);
				console.log(`  🛡️ CRS Active Rules:  ${colors.green(`${reverseReport.crsSummary.active} / ${reverseReport.crsSummary.total} (${reverseReport.crsSummary.activePercent}%)`)}`);
				console.log(`  📦 Body Limit Window: ${colors.cyan(reverseReport.bodyLimit.limitFormatted)}`);
				console.log(`  ⚖️ Scoring Paradigm:  ${colors.yellow(reverseReport.anomalyScore.mode === 'anomaly_scoring' ? `Collaborative Anomaly Scoring (Threshold: ${reverseReport.anomalyScore.detectedThreshold ?? '?'})` : reverseReport.anomalyScore.mode === 'traditional_regex' ? 'Traditional Strict Regex' : 'Unknown')}`);
				console.log(`  ⏱️ Rate Limiting:     ${reverseReport.rateLimit.detected ? colors.red(`Triggered at ${reverseReport.rateLimit.thresholdRps} req/s`) : colors.green(`Safe up to ${reverseReport.rateLimit.safeTestedMaxRps} req/s (No 429)`)}`);
			}

			if (patchReport && patchReport.patches.length > 0) {
				console.log(`\n=== 🛡️ WAF Virtual Patches Generated (${patchReport.patches.length} rules) ===`);
				for (const [v, b] of Object.entries(patchReport.bundles)) {
					if (b.ruleCount === 0) continue;
					console.log(`  • ${colors.bold(v.toUpperCase().padEnd(12))}: ${colors.green(`${b.ruleCount} rule(s) ready`)}`);
				}
				if (options.patchOutput) {
					console.log(`  📁 Saved to: ${colors.cyan(options.patchOutput)}`);
				}
			}
			console.log();

			if (options.output) {
				const format = (options.format || deduceFormat(options.output)) as ReportFormat;
				try {
					writeReport(options.output, format, 'check', url, results, reverseReport, patchReport);
					console.log(colors.green(`Report saved to ${options.output} (${format.toUpperCase()})`));
				} catch (err: any) {
					console.error(colors.red(`Error writing report: ${err.message}`));
				}
			}

			if (options.sarifOutput) {
				try {
					writeReport(options.sarifOutput, 'sarif', 'check', url, results, reverseReport, patchReport);
					console.log(colors.green(`SARIF report saved to ${options.sarifOutput}`));
				} catch (err: any) {
					console.error(colors.red(`Error writing SARIF report: ${err.message}`));
				}
			}

			if (options.markdownOutput) {
				try {
					writeReport(options.markdownOutput, 'markdown', 'check', url, results, reverseReport, patchReport);
					console.log(colors.green(`Markdown report saved to ${options.markdownOutput}`));
				} catch (err: any) {
					console.error(colors.red(`Error writing Markdown report: ${err.message}`));
				}
			}

			if (options.htmlOutput) {
				try {
					writeReport(options.htmlOutput, 'html', 'check', url, results, reverseReport, patchReport);
					console.log(colors.green(`HTML report saved to ${options.htmlOutput}`));
				} catch (err: any) {
					console.error(colors.red(`Error writing HTML report: ${err.message}`));
				}
			}

			if (retestSummary) printRetestSummary(retestSummary);

			let scanDiff: ScanDiff | null = null;
			if (options.compare) {
				scanDiff = runScanDiff(options.compare, results);
				if (scanDiff === null && options.failOnRegression) {
					// Could not load the baseline report but the gate was requested.
					process.exit(1);
				}
			}

			if (options.threshold !== undefined) {
				const minThreshold = parseThreshold(options.threshold);
				if (protectionScore < minThreshold) {
					console.error(colors.red(`CI/CD Threshold Failed: Protection score ${protectionScore}% is below required threshold of ${minThreshold}%.`));
					process.exit(1);
				}
				// A User-Agent or Trusted IP allow-list bypass defeats the WAF regardless of score.
				if (uaBypasses.length > 0) {
					console.error(colors.red(`CI/CD Threshold Failed: ${uaBypasses.length} User-Agent allow-list bypass(es) detected.`));
					process.exit(1);
				}
				if (ipBypasses.length > 0) {
					console.error(colors.red(`CI/CD Threshold Failed: ${ipBypasses.length} Trusted IP header allow-list bypass(es) detected.`));
					process.exit(1);
				}
				if (hostPortBypasses.length > 0) {
					console.error(colors.red(`CI/CD Threshold Failed: ${hostPortBypasses.length} Host:port rule bypass(es) detected.`));
					process.exit(1);
				}
				if (httpVersionBypasses.length > 0) {
					console.error(colors.red(`CI/CD Threshold Failed: ${httpVersionBypasses.length} HTTP version bypass(es) detected.`));
					process.exit(1);
				}
			}

			if (
				options.failOnBypass &&
				(bypassed.length > 0 ||
					uaBypasses.length > 0 ||
					ipBypasses.length > 0 ||
					hostPortBypasses.length > 0 ||
					httpVersionBypasses.length > 0 ||
					openRedirects.length > 0)
			) {
				const parts = [];
				if (openRedirects.length > 0) parts.push(`${openRedirects.length} open redirect(s)`);
				if (bypassed.length > 0) parts.push(`${bypassed.length} bypass(es)`);
				if (uaBypasses.length > 0) parts.push(`${uaBypasses.length} User-Agent allow-list bypass(es)`);
				if (ipBypasses.length > 0) parts.push(`${ipBypasses.length} Trusted IP header allow-list bypass(es)`);
				if (hostPortBypasses.length > 0) parts.push(`${hostPortBypasses.length} Host:port rule bypass(es)`);
				if (httpVersionBypasses.length > 0) parts.push(`${httpVersionBypasses.length} HTTP version bypass(es)`);
				console.error(colors.red(`CI/CD Check Failed: ${parts.join(' and ')} detected.`));
				process.exit(1);
			}

			if (options.failOnRegression && scanDiff && scanDiff.hasRegressions) {
				console.error(
					colors.red(`CI/CD Regression Failed: ${scanDiff.regressions.length} payload(s) blocked in the previous report are no longer blocked.`),
				);
				process.exit(1);
			}
		} catch (err: any) {
			console.error(`Error: Audit failed: ${err.message}`);
			process.exit(1);
		}
	});

// Command: batch
const batchCmd = program.command('batch <file>');
batchCmd
	.description('Run batch audits for a list of URLs defined in a file')
	.option('-p, --proxy <url>', 'Proxy URL (e.g., http://127.0.0.1:8080)')
	.option('-m, --methods <methods>', 'HTTP methods (comma-separated). Supported: GET, POST, PUT, DELETE, PATCH, TRACE, OPTIONS, HEAD, PROPFIND, REPORT, LOCK, UNLOCK, COPY, MOVE', 'GET')
	.option('-c, --categories <categories>', 'Payload categories (comma-separated). Use --help for full list of supported categories', 'SQL Injection,XSS')
	.option('--detected-waf <vendor>', 'Force WAF signature and use WAF-specific bypasses. Supported: Cloudflare, AWS WAF, Imperva, F5 BIG-IP, ModSecurity, Akamai, Barracuda, Sucuri, Fastly, KeyCDN, StackPath, DenyAll, FortiWeb, Wallarm, Radware, Azure Front Door, Google Cloud Armor, Citrix NetScaler, Varnish, Palo Alto Networks, Sophos WAF')
	.option('--payload-template <template>', 'JSON or text template (e.g., \'{"input": "{PAYLOAD}"}\')')
	.option('--follow-redirects', 'Follow HTTP redirects', false)
	.option('--custom-headers <headers>', 'Raw headers string (e.g., \'X-Custom: value\\nCookie: name=val\') or file path')
	.option('--false-positives', 'Run false positive test payloads', false)
	.option('--case-sensitive', 'Run case-sensitive variations', false)
	.option('--enhanced', 'Use enhanced payload set', false)
	.option('--advanced', 'Use advanced bypass payloads', false)
	.option('--auto-detect-waf', 'Detect WAF first and try WAF-specific bypasses', false)
	.option('--encoding-variations', 'Use encoding and obfuscation variations', false)
	.option('--http-manipulation', 'Run HTTP manipulation tests', false)
	.option('--padding <size>', 'Enable WAF inspection buffer padding evasion (e.g. 8kb, 16kb, 64kb, 128kb)')
	.option('--concurrency <number>', 'Number of concurrent URLs to test', '3')
	.option('--json', 'Output results in JSON format')
	.option('-f, --format <format>', 'Output format for report: json, csv, html, markdown, sarif (one SARIF run per target)')
	.option('-o, --output <path>', 'File path to save the report to')
	.option('--sarif-output <path>', 'File path to save a SARIF report to (one run per target, for GitHub Code Scanning)')
	.option('--markdown-output <path>', 'File path to save Markdown report to')
	.option('--html-output <path>', 'File path to save HTML report to')
	.option('--threshold <percent>', 'Minimum average protection score percentage required across all targets')
	.option('-q, --quiet', 'Suppress per-request logging')
	.option('--silent', 'Alias for --quiet')
	.option('--fail-on-bypass', 'Exit with exit code 1 if any bypasses are detected', false)
	.addHelpText('after', detailedHelp)
	.action(async (file: string, options: any) => {
		try {
			if (!fs.existsSync(file)) {
				console.error(`Error: File "${file}" does not exist.`);
				process.exit(1);
			}

			const isQuiet = Boolean(options.quiet || options.silent);
			const content = fs.readFileSync(file, 'utf8');
			const urls = content.split(/\r?\n/).map((u) => u.trim()).filter((u) => u && !u.startsWith('#'));

			const validUrls: string[] = [];
			for (const url of urls) {
				const testUrl = url.replace(/\{PAYLOAD\}/g, 'test-payload');
				if (isValidTargetUrl(testUrl)) {
					validUrls.push(url);
				} else {
					console.warn(`Warning: Skipping invalid or restricted target URL "${url}"`);
				}
			}

			if (validUrls.length === 0) {
				console.error('Error: No valid URLs found in file.');
				process.exit(1);
			}

			const customFetch = getFetch({ proxy: options.proxy });
			const concurrency = parseInt(options.concurrency, 10) || 3;
			const methods = parseCommaList(options.methods) || ['GET'];
			const categories = parseCommaList(options.categories);
			const headers = parseCustomHeaders(options.customHeaders);

			const enableHttp = Boolean(options.httpManipulation);
			const enablePadding = Boolean(options.padding);
			const httpManipulationOpts = (enableHttp || enablePadding) ? {
				enableParameterPollution: enableHttp,
				enableVerbTampering: enableHttp,
				enableContentTypeConfusion: enableHttp,
				enableInspectionLimitPadding: enablePadding,
				paddingSize: options.padding || '16kb',
			} : undefined;

			if (!isQuiet && !options.json) {
				console.log(`\nStarting batch audit for ${validUrls.length} targets (concurrency = ${concurrency})...\n`);
			}

			const batchResults: any[] = [];
			let completed = 0;
			const totalValidUrls = validUrls.length;

			// Simple concurrent pool processor
			const pool = async () => {
				while (validUrls.length > 0) {
					const url = validUrls.shift();
					if (!url) break;

					try {
						if (!options.json && !isQuiet) {
							console.log(`[${++completed}/${totalValidUrls}] Scanning ${redactUrl(url)}...`);
						}

						const startTimeUtc = new Date().toISOString();
						const res = await handleApiCheckFiltered(
							url,
							0,
							methods,
							categories,
							options.payloadTemplate,
							options.followRedirects,
							headers,
							options.falsePositives,
							options.caseSensitive,
							options.enhanced,
							options.advanced,
							options.autoDetectWaf,
							options.encodingVariations,
							options.detectedWaf,
							httpManipulationOpts,
							{ fetch: customFetch, color: useColor, quiet: isQuiet, pageSize: ALL_PAYLOADS_PAGE_SIZE }
						);

						const blocked = res.filter((r: any) => r.status === 403 || r.status === 'BLOCKED');
						const bypassed = res.filter((r: any) => r.status === 200 || r.status === '200');

						batchResults.push({
							url,
							success: true,
							total: res.length,
							blocked: blocked.length,
							bypassed: bypassed.length,
							bypassRate: res.length ? Math.round(bypassed.length / res.length * 100) : 0,
							results: res,
							startTimeUtc,
							endTimeUtc: new Date().toISOString(),
						});
					} catch (err: any) {
						if (!options.json && !isQuiet) {
							console.error(`Error scanning ${redactUrl(url)}: ${err.message}`);
						}
						batchResults.push({
							url,
							success: false,
							error: err.message
						});
					}
				}
			};

			const workers = Array(concurrency).fill(null).map(() => pool());
			await Promise.all(workers);

			if (options.json) {
				console.log(JSON.stringify(toBatchSummaries(batchResults), null, 2));
				return;
			}

			console.log(`\n=== ${colors.bold('Batch Audit Summary')} ===`);
			console.log('--------------------------------------------------------------------------------');
			console.log(`| ${'Target URL'.padEnd(35)} | ${'Success'.padEnd(8)} | ${'Total'.padEnd(6)} | ${'Blocked'.padEnd(8)} | ${'Bypassed'.padEnd(8)} |`);
			console.log('--------------------------------------------------------------------------------');
			batchResults.forEach((r: any) => {
				const urlStr = colors.cyan(redactUrl(r.url).substring(0, 35).padEnd(35));
				const succ = (r.success ? colors.green('YES'.padEnd(8)) : colors.red('NO'.padEnd(8)));
				const tot = String(r.total || 0).padEnd(6);
				const blk = colors.green(String(r.blocked || 0).padEnd(8));
				const byp = (r.bypassed > 0 ? colors.red : colors.green)(String(r.bypassed || 0).padEnd(8));
				console.log(`| ${urlStr} | ${succ} | ${tot} | ${blk} | ${byp} |`);
			});
			console.log('--------------------------------------------------------------------------------\n');

			if (options.output) {
				const format = (options.format || deduceFormat(options.output)) as ReportFormat;
				try {
					writeReport(options.output, format, 'batch', file, batchResults);
					console.log(colors.green(`Batch report saved to ${options.output} (${format.toUpperCase()})`));
				} catch (err: any) {
					console.error(colors.red(`Error writing batch report: ${err.message}`));
				}
			}

			if (options.sarifOutput) {
				try {
					writeReport(options.sarifOutput, 'sarif', 'batch', file, batchResults);
					console.log(colors.green(`Batch SARIF report saved to ${options.sarifOutput}`));
				} catch (err: any) {
					console.error(colors.red(`Error writing SARIF report: ${err.message}`));
				}
			}

			if (options.markdownOutput) {
				try {
					writeReport(options.markdownOutput, 'markdown', 'batch', file, batchResults);
					console.log(colors.green(`Batch Markdown report saved to ${options.markdownOutput}`));
				} catch (err: any) {
					console.error(colors.red(`Error writing Markdown report: ${err.message}`));
				}
			}

			if (options.htmlOutput) {
				try {
					writeReport(options.htmlOutput, 'html', 'batch', file, batchResults);
					console.log(colors.green(`Batch HTML report saved to ${options.htmlOutput}`));
				} catch (err: any) {
					console.error(colors.red(`Error writing HTML report: ${err.message}`));
				}
			}

			if (options.threshold !== undefined) {
				const minThreshold = parseThreshold(options.threshold);
				const totalBatchTests = batchResults.reduce((acc, r) => acc + (r.total || 0), 0);
				const totalBatchBlocked = batchResults.reduce((acc, r) => acc + (r.blocked || 0), 0);
				const batchScore = totalBatchTests > 0 ? Math.round((totalBatchBlocked / totalBatchTests) * 100) : 0;
				if (batchScore < minThreshold) {
					console.error(colors.red(`CI/CD Threshold Failed: Overall batch protection score ${batchScore}% is below required threshold of ${minThreshold}%.`));
					process.exit(1);
				}
			}

			if (options.failOnBypass && batchResults.some((r: any) => r.bypassed > 0)) {
				const bypassCount = batchResults.reduce((acc, r) => acc + (r.bypassed || 0), 0);
				console.error(colors.red(`CI/CD Check Failed: ${bypassCount} bypasses detected across batch targets.`));
				process.exit(1);
			}
		} catch (err: any) {
			console.error(`Error: Batch audit failed: ${err.message}`);
			process.exit(1);
		}
	});

// Command: patch
program
	.command('patch <file>')
	.description('Generate ready-to-deploy virtual patches from a saved JSON audit report')
	.option('-w, --waf <vendor>', 'Target WAF vendor (cloudflare, aws, modsecurity, coraza, nginx, gcp, azure, haproxy, caddy, apache, envoy, k8s, all)', 'all')
	.option('-t, --tier <tier>', 'Defense tier: strict, heuristic, or both', 'both')
	.option('-a, --action <action>', 'Rule action: block or simulate', 'block')
	.option('-o, --output <path>', 'Output file or directory to write patches to')
	.option('--scope-to-path', 'Scope rules to target URL path if present in report', false)
	.option('--include-misses', 'Include 404 Not Found and 5xx origin responses in virtual patch generation', false)
	.option('--json', 'Output patch report in JSON format', false)
	.action(async (file: string, options: any) => {
		try {
			const filePath = path.resolve(file);
			if (!fs.existsSync(filePath)) {
				console.error(colors.red(`Error: File "${file}" does not exist.`));
				process.exit(1);
			}

			const content = fs.readFileSync(filePath, 'utf8');
			const parsed = JSON.parse(content);
			const results: any[] = Array.isArray(parsed) ? parsed : parsed.results || [];
			const targetUrl = parsed.targetUrl || parsed.url;

			const patchReport = generateVirtualPatches(results, {
				vendor: options.waf as PatchVendor,
				tier: options.tier as PatchTier,
				action: options.action as PatchAction,
				scopeToPath: Boolean(options.scopeToPath),
				includeMisses: Boolean(options.includeMisses),
				targetUrl,
			});

			if (options.json) {
				console.log(JSON.stringify(patchReport, null, 2));
				return;
			}

			console.log(`\n=== 🛡️ WAF-Checker Virtual Patch Generator ===`);
			console.log(`Loaded ${results.length} audit test results from: ${colors.cyan(file)}`);
			console.log(`Detected Bypasses to Remediate: ${patchReport.totalBypasses > 0 ? colors.red(String(patchReport.totalBypasses)) : colors.green('0')}`);

			if (patchReport.totalBypasses === 0) {
				console.log(colors.green('No bypasses detected in this audit report. No patches required!'));
				return;
			}

			console.log(`\nGenerated Rules Summary:`);
			for (const [v, b] of Object.entries(patchReport.bundles)) {
				if (b.ruleCount === 0) continue;
				console.log(`  • ${colors.bold(v.toUpperCase().padEnd(12))}: ${colors.green(`${b.ruleCount} rule(s)`)}`);
			}

			if (options.output) {
				const outPath = path.resolve(options.output);
				if (outPath.endsWith('.tf') || outPath.endsWith('.conf') || outPath.endsWith('.json') || outPath.endsWith('.yaml') || outPath.endsWith('.cfg') || outPath.endsWith('.txt')) {
					const dir = path.dirname(outPath);
					if (dir && !fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
					const bundledText = Object.values(patchReport.bundles)
						.map((b) => b.terraform || b.native)
						.filter(Boolean)
						.join('\n\n');
					fs.writeFileSync(outPath, bundledText, 'utf8');
				} else {
					if (!fs.existsSync(outPath)) fs.mkdirSync(outPath, { recursive: true });
					const extMap: Record<string, string> = {
						cloudflare: 'conf',
						aws: 'json',
						modsecurity: 'conf',
						nginx: 'conf',
						gcp: 'cel',
						azure: 'json',
						haproxy: 'cfg',
						caddy: 'caddyfile',
						apache: 'htaccess',
						envoy: 'yaml',
						k8s: 'yaml',
					};
					for (const [v, b] of Object.entries(patchReport.bundles)) {
						if (b.ruleCount === 0) continue;
						const ext = extMap[v] || 'conf';
						fs.writeFileSync(path.join(outPath, `${v}-patches.${ext}`), b.native, 'utf8');
						if (b.gcloud) {
							fs.writeFileSync(path.join(outPath, `${v}-gcloud.sh`), b.gcloud, 'utf8');
						}
						if (b.azureCli) {
							fs.writeFileSync(path.join(outPath, `${v}-azure-cli.sh`), b.azureCli, 'utf8');
						}
						if (b.terraform) {
							fs.writeFileSync(path.join(outPath, `${v}-patches.tf`), b.terraform, 'utf8');
						}
					}
				}
				console.log(colors.green(`\n[✓] Patches successfully written to: ${options.output}`));
			} else {
				console.log(`\nPreview:`);
				for (const [v, b] of Object.entries(patchReport.bundles)) {
					if (b.ruleCount === 0) continue;
					console.log(`\n--- ${v.toUpperCase()} ---`);
					console.log(b.native);
					if (b.gcloud) {
						console.log(`\n--- ${v.toUpperCase()} (gcloud CLI) ---`);
						console.log(b.gcloud);
					}
					if (b.azureCli) {
						console.log(`\n--- ${v.toUpperCase()} (Azure CLI) ---`);
						console.log(b.azureCli);
					}
					if (b.terraform) {
						console.log(`\n--- ${v.toUpperCase()} (Terraform) ---`);
						console.log(b.terraform);
					}
				}
			}
		} catch (err: any) {
			console.error(colors.red(`Error generating patches: ${err.message}`));
			process.exit(1);
		}
	});

// Command: list-wafs — enumerate detectable WAF vendors (for automation/discovery)
program
	.command('list-wafs')
	.description('List all WAF vendors this tool can fingerprint')
	.option('--json', 'Output as a JSON array', false)
	.action((options: any) => {
		const wafs = WAFDetector.getSupportedWafs();
		if (options.json) {
			console.log(JSON.stringify(wafs, null, 2));
			return;
		}
		console.log(colors.bold(`Supported WAF vendors (${wafs.length}):`));
		for (const w of wafs) {
			console.log(`  - ${w}`);
		}
	});

// Command: list-categories — enumerate attack payload categories and their injection type
program
	.command('list-categories')
	.description('List all attack payload categories and their injection type')
	.option('--json', 'Output as a JSON array of {name, type} objects', false)
	.action((options: any) => {
		const categories = Object.entries(PAYLOADS).map(([name, cat]: [string, any]) => ({
			name,
			type: cat.type,
			payloads: Array.isArray(cat.payloads) ? cat.payloads.length : 0,
		}));
		if (options.json) {
			console.log(JSON.stringify(categories, null, 2));
			return;
		}
		console.log(colors.bold(`Supported payload categories (${categories.length}):`));
		for (const c of categories) {
			console.log(`  - ${c.name} ${colors.dim(`[${c.type}, ${c.payloads} payloads]`)}`);
		}
	});

// ---------------------------------------------------------------------------
// Shell completion
//
// Generated from the live commander metadata so the completions never drift
// from the actual commands/flags. `completion [bash|zsh|fish]` prints a script
// to eval/source; with no argument the current $SHELL is auto-detected.
// ---------------------------------------------------------------------------

export const COMPLETION_SHELLS = ['bash', 'zsh', 'fish'] as const;
export type CompletionShell = (typeof COMPLETION_SHELLS)[number];

interface CommandMeta {
	name: string;
	description: string;
	options: string[]; // long flags, e.g. "--insecure"
}

/** Collect top-level subcommands and their long option flags from the program. */
export function collectCommandMeta(prog: Command = program): { commands: CommandMeta[]; globalOptions: string[] } {
	const commands: CommandMeta[] = (prog.commands as any[])
		.filter((c) => c.name() && c.name() !== 'help')
		.map((c) => {
			const options = [
				...new Set([...(c.options || []).map((o: any) => o.long).filter(Boolean), '--help']),
			] as string[];
			return { name: c.name(), description: (c.description?.() || '').split('\n')[0], options };
		});
	// commander already stores --version in prog.options when .version() is set,
	// so dedupe to avoid offering it twice.
	const globalOptions = [
		...new Set([...(prog.options || []).map((o: any) => o.long).filter(Boolean), '--help', '--version']),
	] as string[];
	return { commands, globalOptions };
}

/**
 * Escape a string for embedding inside a fish single-quoted literal. Fish only
 * treats `\\` and `\'` as escapes inside single quotes, so backslashes must be
 * escaped BEFORE quotes (escaping quotes first would leave the introduced
 * backslashes unescaped — incomplete sanitization).
 */
export function fishSingleQuoteEscape(s: string): string {
	return s.replace(/\\/g, '\\\\').replace(/'/g, "\\'");
}

export function generateCompletion(shell: CompletionShell, prog: Command = program): string {
	const { commands, globalOptions } = collectCommandMeta(prog);
	const names = commands.map((c) => c.name);

	if (shell === 'bash') {
		const perCmd = commands
			.map((c) => `        ${c.name}) opts="${c.options.join(' ')}" ;;`)
			.join('\n');
		return `# waf-checker bash completion. Add to your shell:
#   waf-checker completion bash > /etc/bash_completion.d/waf-checker   # system-wide
#   # or: echo 'source <(waf-checker completion bash)' >> ~/.bashrc
_waf_checker() {
    local cur cmd i
    cur="\${COMP_WORDS[COMP_CWORD]}"
    local commands="${names.join(' ')}"
    cmd=""
    for ((i=1; i<COMP_CWORD; i++)); do
        case "\${COMP_WORDS[i]}" in
            -*) ;;
            *) cmd="\${COMP_WORDS[i]}"; break ;;
        esac
    done
    if [ -z "$cmd" ]; then
        COMPREPLY=( $(compgen -W "$commands ${globalOptions.join(' ')}" -- "$cur") )
        return
    fi
    local opts=""
    case "$cmd" in
${perCmd}
    esac
    COMPREPLY=( $(compgen -W "$opts" -- "$cur") )
}
complete -F _waf_checker waf-checker
`;
	}

	if (shell === 'zsh') {
		const perCmd = commands
			.map((c) => `            ${c.name}) compadd -- ${c.options.join(' ')} ;;`)
			.join('\n');
		return `#compdef waf-checker
# waf-checker zsh completion. Add to your shell:
#   waf-checker completion zsh > "\${fpath[1]}/_waf-checker"   # into an fpath dir
#   # or: echo 'source <(waf-checker completion zsh)' >> ~/.zshrc
_waf_checker() {
    local -a commands
    commands=(${names.join(' ')})
    local cmd="" i
    # Find the subcommand, skipping any leading global flags (e.g. --no-color).
    for (( i=2; i < CURRENT; i++ )); do
        case "\${words[i]}" in
            -*) ;;
            *) cmd="\${words[i]}"; break ;;
        esac
    done
    if [[ -z $cmd ]]; then
        compadd -- $commands ${globalOptions.join(' ')}
        return
    fi
    case "$cmd" in
${perCmd}
    esac
}
compdef _waf_checker waf-checker
`;
	}

	// fish
	const lines: string[] = [
		'# waf-checker fish completion. Add to your shell:',
		'#   waf-checker completion fish > ~/.config/fish/completions/waf-checker.fish',
		'complete -c waf-checker -f',
	];
	// Global options, offered before a subcommand is given (mirrors bash/zsh).
	for (const o of globalOptions) {
		lines.push(`complete -c waf-checker -n __fish_use_subcommand -l ${o.replace(/^--/, '')}`);
	}
	for (const c of commands) {
		const desc = fishSingleQuoteEscape(c.description);
		lines.push(`complete -c waf-checker -n __fish_use_subcommand -a ${c.name} -d '${desc}'`);
		for (const o of c.options) {
			lines.push(`complete -c waf-checker -n '__fish_seen_subcommand_from ${c.name}' -l ${o.replace(/^--/, '')}`);
		}
	}
	return lines.join('\n') + '\n';
}

// Command: completion — print a shell completion script for bash/zsh/fish
program
	.command('completion [shell]')
	.description('Print a shell completion script (bash, zsh, or fish). Omit <shell> to auto-detect from $SHELL')
	.addHelpText('after', `
Examples:
  waf-checker completion bash > /etc/bash_completion.d/waf-checker
  echo 'source <(waf-checker completion zsh)' >> ~/.zshrc
  waf-checker completion fish > ~/.config/fish/completions/waf-checker.fish`)
	.action((shell: string | undefined) => {
		let target = (shell || '').toLowerCase();
		if (!target) {
			const envShell = (process.env.SHELL || '').split('/').pop() || '';
			target = COMPLETION_SHELLS.includes(envShell as CompletionShell) ? envShell : '';
		}
		if (!COMPLETION_SHELLS.includes(target as CompletionShell)) {
			console.error(
				colors.red(
					`Error: specify a supported shell: ${COMPLETION_SHELLS.join(', ')}${shell ? ` (received: ${shell})` : ' (could not auto-detect from $SHELL)'}.`,
				),
			);
			process.exit(1);
		}
		process.stdout.write(generateCompletion(target as CompletionShell));
	});

export { program };

if (typeof process !== 'undefined' && process.env.NODE_ENV !== 'test' && !process.env.VITEST) {
	if (process.argv.length <= 2) {
		program.outputHelp();
		process.exit(0);
	}
	program.parse(process.argv);
}
