import * as http2 from 'node:http2';
import * as net from 'node:net';
import * as tls from 'node:tls';
import * as zlib from 'node:zlib';
import type { HttpProtocolVersion } from '@waf-checker/core';

export const HTTP_VERSION_TIMEOUT_MS = 10_000;
export const MAX_HTTP_VERSION_BODY_BYTES = 2 * 1024 * 1024;

export interface HttpVersionTransportOptions {
	/** Bare origin IP literal to connect to instead of DNS (scoped to targetHost). */
	originIp?: string;
	/** Hostname the origin-IP override is scoped to. */
	targetHost?: string;
	/** Skip TLS certificate verification (curl -k). Dangerous; opt-in only. */
	insecure?: boolean;
	/** Override per-request timeout in milliseconds (defaults to 10,000 ms). */
	timeoutMs?: number;
	/** Override max response body size in bytes (defaults to 2 MB). */
	maxBodyBytes?: number;
}

/**
 * Thrown when an HTTP/2 probe is intentionally skipped or the origin does not
 * negotiate HTTP/2 via ALPN. `isExpectedHttpVersionSkip` lets `sendRequest`
 * suppress noisy stack-trace logging to stderr.
 */
export class HttpVersionSkipError extends Error {
	readonly isExpectedHttpVersionSkip = true;
	readonly reason: 'connection_header' | 'alpn_unsupported' | 'alpn_cached';
	constructor(message: string, reason: 'connection_header' | 'alpn_unsupported' | 'alpn_cached') {
		super(message);
		this.name = 'HttpVersionSkipError';
		this.reason = reason;
	}
}

const H2_CONNECTION_SPECIFIC_HEADERS = new Set([
	'connection',
	'keep-alive',
	'transfer-encoding',
	'upgrade',
	'proxy-connection',
	'http2-settings',
]);

// Reject CR, LF, NUL, and any code unit outside Latin-1 (U+0000..U+00FF), because
// Buffer.from(..., 'latin1') silently truncates U+010D/U+010A to \r/\n.
const INVALID_HEADER_OR_TARGET_RE = /[\r\n\0]|[^\x00-\xff]/;
// RFC 9110 Section 5.6.2 token for HTTP method names.
const HTTP_METHOD_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

function assertNoControlChars(label: string, value: string): void {
	if (INVALID_HEADER_OR_TARGET_RE.test(value)) {
		throw new Error(`Invalid ${label}: contains CR, LF, NUL, or non-Latin-1 character`);
	}
}

function assertValidMethod(method: string): void {
	if (!HTTP_METHOD_TOKEN_RE.test(method)) {
		throw new Error(`Invalid HTTP method token: "${method}"`);
	}
}

function forEachInitHeader(
	headers: RequestInit['headers'],
	cb: (value: string, key: string) => void,
): void {
	if (!headers) return;
	if (headers instanceof Headers) {
		headers.forEach((value, key) => cb(value, key));
	} else if (Array.isArray(headers)) {
		for (const [key, value] of headers) cb(String(value), String(key));
	} else {
		for (const [key, value] of Object.entries(headers)) cb(String(value), key);
	}
}

function normalizeBareHost(hostname: string): string {
	return hostname.startsWith('[') && hostname.endsWith(']') ? hostname.slice(1, -1) : hostname;
}

function resolveConnectHost(bareHostname: string, opts: HttpVersionTransportOptions): string {
	if (opts.originIp && opts.targetHost && bareHostname.toLowerCase() === opts.targetHost.toLowerCase()) {
		return opts.originIp;
	}
	return bareHostname;
}

function serializeBody(
	body: RequestInit['body'],
	headers: Record<string, string>,
	lowercaseKeys: boolean,
): Buffer | undefined {
	if (body === undefined || body === null) return undefined;
	if (typeof body === 'string') {
		return Buffer.from(body);
	}
	if (body instanceof URLSearchParams) {
		const hasCt = Object.keys(headers).some((k) => k.toLowerCase() === 'content-type');
		if (!hasCt) {
			headers[lowercaseKeys ? 'content-type' : 'Content-Type'] = 'application/x-www-form-urlencoded;charset=UTF-8';
		}
		return Buffer.from(body.toString());
	}
	if (Buffer.isBuffer(body)) {
		return body;
	}
	if (ArrayBuffer.isView(body)) {
		return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
	}
	if (body instanceof ArrayBuffer) {
		return Buffer.from(body);
	}
	return Buffer.from(String(body));
}

function decompressBody(
	rawBuf: Buffer,
	encodingHeader: string | string[] | undefined,
	maxOutputBytes: number,
): { body: Buffer; decompressed: boolean } {
	const enc = (Array.isArray(encodingHeader) ? encodingHeader[0] : encodingHeader || '')
		.split(',')[0]
		.trim()
		.toLowerCase();
	if (!enc || enc === 'identity') return { body: rawBuf, decompressed: false };
	const zOpts = { maxOutputLength: maxOutputBytes };
	try {
		if (enc === 'gzip' || enc === 'x-gzip') return { body: zlib.gunzipSync(rawBuf, zOpts), decompressed: true };
		if (enc === 'deflate') return { body: zlib.inflateSync(rawBuf, zOpts), decompressed: true };
		if (enc === 'br') return { body: zlib.brotliDecompressSync(rawBuf, zOpts), decompressed: true };
	} catch {
		return { body: rawBuf, decompressed: false };
	}
	return { body: rawBuf, decompressed: false };
}

function isNullBodyStatus(status: number): boolean {
	return status === 101 || status === 204 || status === 205 || status === 304;
}

function isAlpnUnsupportedError(err: unknown): boolean {
	if (!err || typeof err !== 'object') return false;
	if (err instanceof HttpVersionSkipError && err.reason === 'alpn_unsupported') return true;
	const code = (err as any).code;
	const causeCode = (err as any).cause?.code;
	const msg = String((err as any).message || '');
	const causeMsg = String((err as any).cause?.message || '');
	const combined = `${msg} ${causeMsg}`;
	// Exclude timeouts, aborts, and generic connection resets.
	if (code === 'ETIMEDOUT' || code === 'ECONNRESET' || code === 'ECONNREFUSED' || code === 'EHOSTUNREACH') return false;
	if (/timed out|aborted/i.test(msg)) return false;
	if (
		code === 'ERR_SSL_TLSV1_ALERT_NO_APPLICATION_PROTOCOL' ||
		causeCode === 'ERR_SSL_TLSV1_ALERT_NO_APPLICATION_PROTOCOL' ||
		code === 'ERR_HTTP2_ERROR' ||
		code === 'ERR_HTTP2_SESSION_ERROR'
	) {
		return true;
	}
	return /ALPN|no application protocol|does not support HTTP\/2|ERR_HTTP2_ERROR/i.test(combined);
}

function decodeChunkedBody(raw: Buffer, maxBytes: number): Buffer {
	const chunks: Buffer[] = [];
	let total = 0;
	let offset = 0;

	while (offset < raw.length) {
		const lineEnd = raw.indexOf('\r\n', offset);
		if (lineEnd === -1) break;
		const sizeLine = raw.subarray(offset, lineEnd).toString('latin1').trim();
		const semiIdx = sizeLine.indexOf(';');
		const sizeHex = (semiIdx >= 0 ? sizeLine.slice(0, semiIdx) : sizeLine).trim();
		const chunkSize = parseInt(sizeHex, 16);
		if (Number.isNaN(chunkSize) || chunkSize < 0) {
			throw new Error(`Invalid chunked transfer encoding size: "${sizeHex}"`);
		}
		offset = lineEnd + 2;
		if (chunkSize === 0) break;
		total += chunkSize;
		if (total > maxBytes) {
			throw new Error(`Response body exceeded maximum allowed size (${maxBytes} bytes)`);
		}
		if (offset + chunkSize > raw.length) {
			chunks.push(raw.subarray(offset));
			break;
		}
		chunks.push(raw.subarray(offset, offset + chunkSize));
		offset += chunkSize;
		if (raw[offset] === 0x0d && raw[offset + 1] === 0x0a) {
			offset += 2;
		}
	}
	return Buffer.concat(chunks);
}

interface ParsedHttp10Head {
	statusCode: number;
	statusText: string;
	headers: Headers;
	isChunked: boolean;
	contentLength: number | null;
	contentEncoding: string | undefined;
}

function parseHttp10Head(headerText: string): ParsedHttp10Head {
	const lines = headerText.split('\r\n');
	const statusLine = lines[0] || '';
	const match = /^HTTP\/\d+\.\d+\s+(\d{3})(?:\s+(.*))?$/.exec(statusLine);
	if (!match) {
		throw new Error(`Invalid HTTP/1.0 status line: "${statusLine}"`);
	}
	const statusCode = parseInt(match[1], 10);
	const statusText = (match[2] || '').trim();
	const headers = new Headers();
	let isChunked = false;
	let contentLength: number | null = null;
	let contentEncoding: string | undefined;

	for (let i = 1; i < lines.length; i++) {
		const line = lines[i];
		const colon = line.indexOf(':');
		if (colon <= 0) continue;
		const name = line.slice(0, colon).trim();
		const value = line.slice(colon + 1).trim();
		const lower = name.toLowerCase();
		if (lower === 'transfer-encoding' && value.toLowerCase().includes('chunked')) {
			isChunked = true;
		}
		if (lower === 'content-encoding') {
			contentEncoding = value;
		}
		if (lower === 'content-length' && /^\d+$/.test(value)) {
			const parsed = Number(value);
			if (Number.isSafeInteger(parsed) && parsed >= 0) {
				contentLength = parsed;
			}
		}
		headers.append(name, value);
	}

	return { statusCode, statusText, headers, isChunked, contentLength, contentEncoding };
}

/**
 * Sends a single HTTP/2 request over TLS using Node's built-in `node:http2`.
 * - Maps an explicit `Host` header to `:authority` (keeping TLS SNI from URL).
 * - Throws `HttpVersionSkipError` when connection-specific headers are present
 *   so we never silently strip them and report a false bypass.
 * - Destroys the session/socket immediately on timeout, abort, or error.
 */
export async function fetchWithHttp2(
	url: string,
	init: RequestInit | undefined,
	opts: HttpVersionTransportOptions = {},
): Promise<Response> {
	const u = new URL(url);
	if (u.protocol !== 'https:') {
		throw new Error(`HTTP/2 transport only supports https:// URLs (got ${u.protocol})`);
	}

	const method = (init?.method || 'GET').toUpperCase();
	const reqPath = `${u.pathname || '/'}${u.search}`;
	assertValidMethod(method);
	assertNoControlChars('HTTP/2 method', method);
	assertNoControlChars('HTTP/2 path', reqPath);

	let authority = u.host;
	const regularHeaders: Record<string, string> = {};
	if (init?.headers) {
		forEachInitHeader(init.headers, (value, key) => {
			const lower = key.toLowerCase();
			if (lower.startsWith(':')) return;
			if (H2_CONNECTION_SPECIFIC_HEADERS.has(lower)) {
				throw new HttpVersionSkipError(
					`Skipping HTTP/2 probe: header "${key}" is connection-specific and not valid in HTTP/2`,
					'connection_header',
				);
			}
			assertNoControlChars(`header name "${key}"`, key);
			assertNoControlChars(`header value for "${key}"`, value);
			if (lower === 'host') {
				authority = value;
				return;
			}
			regularHeaders[lower] = value;
		});
	}
	assertNoControlChars('HTTP/2 authority', authority);
	if (!('user-agent' in regularHeaders)) {
		regularHeaders['user-agent'] = 'node';
	}

	const bodyBuf = serializeBody(init?.body, regularHeaders, true);
	if (bodyBuf !== undefined && !('content-length' in regularHeaders)) {
		regularHeaders['content-length'] = String(bodyBuf.byteLength);
	}

	const bareHostname = normalizeBareHost(u.hostname);
	const connectHost = resolveConnectHost(bareHostname, opts);
	const port = u.port ? Number(u.port) : 443;
	const connectOrigin = `https://${connectHost.includes(':') ? `[${connectHost}]` : connectHost}:${port}`;
	const timeoutMs = opts.timeoutMs ?? HTTP_VERSION_TIMEOUT_MS;
	const maxBodyBytes = opts.maxBodyBytes ?? MAX_HTTP_VERSION_BODY_BYTES;
	const signal = init?.signal;

	if (signal?.aborted) {
		throw signal.reason instanceof Error ? signal.reason : new Error('Aborted');
	}

	return new Promise<Response>((resolve, reject) => {
		let settled = false;
		let client: http2.ClientHttp2Session | undefined;
		let rawSocket: (tls.TLSSocket | net.Socket) | undefined;
		let req: http2.ClientHttp2Stream | undefined;
		let timer: ReturnType<typeof setTimeout> | undefined;

		const cleanup = (immediate: boolean) => {
			if (timer) {
				clearTimeout(timer);
				timer = undefined;
			}
			if (signal) {
				signal.removeEventListener('abort', onAbort);
			}
			if (immediate) {
				try {
					req?.destroy();
				} catch {}
				try {
					client?.destroy();
				} catch {}
				try {
					rawSocket?.destroy();
				} catch {}
			} else {
				try {
					req?.close();
				} catch {}
				try {
					client?.close();
				} catch {}
			}
		};

		const fail = (err: Error) => {
			if (settled) return;
			settled = true;
			cleanup(true);
			reject(err);
		};

		const succeed = (response: Response) => {
			if (settled) return;
			settled = true;
			cleanup(false);
			resolve(response);
		};

		const onAbort = () => {
			fail(signal?.reason instanceof Error ? signal.reason : new Error('Aborted'));
		};

		timer = setTimeout(() => {
			fail(new Error(`HTTP/2 request timed out after ${timeoutMs}ms`));
		}, timeoutMs);

		if (signal) {
			signal.addEventListener('abort', onAbort, { once: true });
		}

		try {
			client = http2.connect(connectOrigin, {
				...(net.isIP(bareHostname) === 0 ? { servername: bareHostname } : {}),
				rejectUnauthorized: !opts.insecure,
			});
		} catch (err) {
			fail(err instanceof Error ? err : new Error(String(err)));
			return;
		}

		// Detect servers that do not negotiate HTTP/2 via ALPN immediately instead
		// of waiting for an ERR_HTTP2_ERROR stack trace.
		rawSocket = client.socket as tls.TLSSocket | undefined;
		if (rawSocket && typeof rawSocket.once === 'function') {
			rawSocket.once('secureConnect', () => {
				if (settled) return;
				if ((rawSocket as tls.TLSSocket).alpnProtocol !== 'h2') {
					fail(
						new HttpVersionSkipError(
							`Origin did not negotiate HTTP/2 via ALPN (got "${(rawSocket as tls.TLSSocket).alpnProtocol || 'none'}")`,
							'alpn_unsupported',
						),
					);
				}
			});
		}

		client.on('error', (err) => {
			fail(err instanceof Error ? err : new Error(String(err)));
		});

		const h2Headers: http2.OutgoingHttpHeaders = {
			':method': method,
			':path': reqPath,
			':scheme': 'https',
			':authority': authority,
			...regularHeaders,
		};

		try {
			req = client.request(h2Headers);
		} catch (err) {
			fail(err instanceof Error ? err : new Error(String(err)));
			return;
		}

		req.on('error', (err) => {
			fail(err instanceof Error ? err : new Error(String(err)));
		});

		let statusCode = 0;
		const respHeaders = new Headers();
		let contentEncoding: string | string[] | undefined;
		const chunks: Buffer[] = [];
		let totalBytes = 0;

		req.on('response', (headers) => {
			const rawStatus = headers[':status'];
			statusCode = typeof rawStatus === 'number' ? rawStatus : parseInt(String(rawStatus ?? '0'), 10);
			contentEncoding = headers['content-encoding'];
			for (const [k, v] of Object.entries(headers)) {
				if (k.startsWith(':') || v === undefined) continue;
				if (Array.isArray(v)) {
					for (const item of v) respHeaders.append(k, String(item));
				} else {
					respHeaders.append(k, String(v));
				}
			}
		});

		req.on('data', (chunk: Buffer) => {
			totalBytes += chunk.byteLength;
			if (totalBytes > maxBodyBytes) {
				fail(new Error(`HTTP/2 response body exceeded maximum allowed size (${maxBodyBytes} bytes)`));
				return;
			}
			chunks.push(chunk);
		});

		req.on('end', () => {
			if (settled) return;
			if (!statusCode || statusCode < 100 || statusCode > 599) {
				fail(new Error(`Invalid HTTP/2 response status: ${statusCode}`));
				return;
			}
			const rawBody = Buffer.concat(chunks);
			const { body: finalBody, decompressed } = decompressBody(rawBody, contentEncoding, maxBodyBytes);
			if (decompressed) {
				respHeaders.delete('content-encoding');
				respHeaders.delete('content-length');
			}
			const responseInit: ResponseInit = { status: statusCode, headers: respHeaders };
			succeed(
				isNullBodyStatus(statusCode) || method === 'HEAD'
					? new Response(null, responseInit)
					: new Response(new Uint8Array(finalBody), responseInit),
			);
		});

		if (bodyBuf !== undefined && bodyBuf.byteLength > 0) {
			req.end(bodyBuf);
		} else {
			req.end();
		}
	});
}

/**
 * Sends a single raw HTTP/1.0 request over `node:tls` (for https://) or
 * `node:net` (for http://). Strictly rejects CR/LF/NUL/non-Latin-1 characters
 * and invalid HTTP method tokens to prevent request splitting.
 */
export async function fetchWithHttp10(
	url: string,
	init: RequestInit | undefined,
	opts: HttpVersionTransportOptions = {},
): Promise<Response> {
	const u = new URL(url);
	const isHttps = u.protocol === 'https:';
	if (!isHttps && u.protocol !== 'http:') {
		throw new Error(`HTTP/1.0 transport only supports http:// and https:// URLs (got ${u.protocol})`);
	}

	const method = (init?.method || 'GET').toUpperCase();
	const reqPath = `${u.pathname || '/'}${u.search}`;
	assertValidMethod(method);
	assertNoControlChars('HTTP/1.0 method', method);
	assertNoControlChars('HTTP/1.0 path', reqPath);

	const headersObj: Record<string, string> = {};
	if (init?.headers) {
		forEachInitHeader(init.headers, (value, key) => {
			assertNoControlChars(`header name "${key}"`, key);
			assertNoControlChars(`header value for "${key}"`, value);
			const lower = key.toLowerCase();
			if (lower === 'connection' || lower === 'keep-alive' || lower === 'transfer-encoding') return;
			headersObj[lower === 'host' ? 'Host' : key] = value;
		});
	}

	const hostValue = headersObj['Host'] || u.host;
	assertNoControlChars('HTTP/1.0 Host header', hostValue);
	headersObj['Host'] = hostValue;
	if (!Object.keys(headersObj).some((k) => k.toLowerCase() === 'user-agent')) {
		headersObj['User-Agent'] = 'node';
	}
	headersObj['Connection'] = 'close';

	const bodyBuf = serializeBody(init?.body, headersObj, false);
	if (bodyBuf !== undefined && !Object.keys(headersObj).some((k) => k.toLowerCase() === 'content-length')) {
		headersObj['Content-Length'] = String(bodyBuf.byteLength);
	}

	const headLines: string[] = [`${method} ${reqPath} HTTP/1.0`];
	for (const [key, value] of Object.entries(headersObj)) {
		headLines.push(`${key}: ${value}`);
	}
	const headBuf = Buffer.from(`${headLines.join('\r\n')}\r\n\r\n`, 'latin1');
	const requestBuf = bodyBuf && bodyBuf.byteLength > 0 ? Buffer.concat([headBuf, bodyBuf]) : headBuf;

	const bareHostname = normalizeBareHost(u.hostname);
	const connectHost = resolveConnectHost(bareHostname, opts);
	const port = u.port ? Number(u.port) : isHttps ? 443 : 80;
	const timeoutMs = opts.timeoutMs ?? HTTP_VERSION_TIMEOUT_MS;
	const maxBodyBytes = opts.maxBodyBytes ?? MAX_HTTP_VERSION_BODY_BYTES;
	const maxTotalBytes = maxBodyBytes + 64 * 1024;
	const signal = init?.signal;

	if (signal?.aborted) {
		throw signal.reason instanceof Error ? signal.reason : new Error('Aborted');
	}

	return new Promise<Response>((resolve, reject) => {
		let settled = false;
		let socket: net.Socket | tls.TLSSocket | undefined;
		let timer: ReturnType<typeof setTimeout> | undefined;
		const chunks: Buffer[] = [];
		let totalBytes = 0;
		let headerEndIdx = -1;
		let parsedHead: ParsedHttp10Head | undefined;

		const cleanup = () => {
			if (timer) {
				clearTimeout(timer);
				timer = undefined;
			}
			if (signal) {
				signal.removeEventListener('abort', onAbort);
			}
			try {
				socket?.destroy();
			} catch {}
		};

		const fail = (err: Error) => {
			if (settled) return;
			settled = true;
			cleanup();
			reject(err);
		};

		const succeed = (response: Response) => {
			if (settled) return;
			settled = true;
			cleanup();
			resolve(response);
		};

		const finishFromBuffer = (raw: Buffer) => {
			if (settled) return;
			try {
				const sepIdx = headerEndIdx !== -1 ? headerEndIdx : raw.indexOf('\r\n\r\n');
				if (sepIdx === -1) {
					fail(new Error('Invalid HTTP/1.0 response: missing header terminator'));
					return;
				}
				const head = parsedHead ?? parseHttp10Head(raw.subarray(0, sepIdx).toString('latin1'));
				const bodyPart = raw.subarray(sepIdx + 4);

				let bodyBufOut: Buffer;
				if (head.isChunked) {
					bodyBufOut = decodeChunkedBody(bodyPart, maxBodyBytes);
					head.headers.delete('transfer-encoding');
					head.headers.delete('content-length');
				} else {
					const sliced =
						head.contentLength !== null && bodyPart.byteLength > head.contentLength
							? bodyPart.subarray(0, head.contentLength)
							: bodyPart;
					if (sliced.byteLength > maxBodyBytes) {
						fail(new Error(`HTTP/1.0 response body exceeded maximum allowed size (${maxBodyBytes} bytes)`));
						return;
					}
					bodyBufOut = sliced;
				}

				const { body: finalBody, decompressed } = decompressBody(bodyBufOut, head.contentEncoding, maxBodyBytes);
				if (decompressed) {
					head.headers.delete('content-encoding');
					head.headers.delete('content-length');
				}

				const responseInit: ResponseInit = {
					status: head.statusCode,
					statusText: head.statusText,
					headers: head.headers,
				};
				succeed(
					isNullBodyStatus(head.statusCode) || method === 'HEAD'
						? new Response(null, responseInit)
						: new Response(new Uint8Array(finalBody), responseInit),
				);
			} catch (err) {
				fail(err instanceof Error ? err : new Error(String(err)));
			}
		};

		const onAbort = () => {
			fail(signal?.reason instanceof Error ? signal.reason : new Error('Aborted'));
		};

		timer = setTimeout(() => {
			fail(new Error(`HTTP/1.0 request timed out after ${timeoutMs}ms`));
		}, timeoutMs);

		if (signal) {
			signal.addEventListener('abort', onAbort, { once: true });
		}

		try {
			if (isHttps) {
				socket = tls.connect({
					host: connectHost,
					port,
					ALPNProtocols: ['http/1.1'],
					...(net.isIP(bareHostname) === 0 ? { servername: bareHostname } : {}),
					rejectUnauthorized: !opts.insecure,
				});
			} else {
				socket = net.connect({ host: connectHost, port });
			}
		} catch (err) {
			fail(err instanceof Error ? err : new Error(String(err)));
			return;
		}

		const sendRequest = () => {
			try {
				socket?.write(requestBuf);
			} catch (err) {
				fail(err instanceof Error ? err : new Error(String(err)));
			}
		};

		if (isHttps) {
			(socket as tls.TLSSocket).once('secureConnect', sendRequest);
		} else {
			socket.once('connect', sendRequest);
		}

		socket.on('error', (err) => {
			fail(err instanceof Error ? err : new Error(String(err)));
		});

		socket.on('data', (chunk: Buffer) => {
			if (settled) return;
			totalBytes += chunk.byteLength;
			if (totalBytes > maxTotalBytes) {
				fail(new Error(`HTTP/1.0 response exceeded maximum allowed size (${maxBodyBytes} bytes)`));
				return;
			}
			chunks.push(chunk);

			// Parse headers once terminator arrives and finish early when Content-Length
			// is satisfied (even if the server ignores `Connection: close`).
			const raw = Buffer.concat(chunks);
			if (headerEndIdx === -1) {
				const idx = raw.indexOf('\r\n\r\n');
				if (idx === -1) return;
				headerEndIdx = idx;
				try {
					parsedHead = parseHttp10Head(raw.subarray(0, idx).toString('latin1'));
				} catch (err) {
					fail(err instanceof Error ? err : new Error(String(err)));
					return;
				}
			}
			if (
				parsedHead &&
				!parsedHead.isChunked &&
				parsedHead.contentLength !== null &&
				!isNullBodyStatus(parsedHead.statusCode) &&
				method !== 'HEAD'
			) {
				if (parsedHead.contentLength > maxBodyBytes) {
					fail(new Error(`HTTP/1.0 response body exceeded maximum allowed size (${maxBodyBytes} bytes)`));
					return;
				}
				const bodyReceived = raw.byteLength - (headerEndIdx + 4);
				if (bodyReceived >= parsedHead.contentLength) {
					finishFromBuffer(raw);
				}
			}
		});

		socket.on('end', () => {
			if (settled) return;
			finishFromBuffer(Buffer.concat(chunks));
		});
	});
}

/**
 * Creates a `httpVersionFetch` callback compatible with
 * `CheckExecutionOptions.httpVersionFetch`. Caches origins that reject HTTP/2
 * via ALPN so subsequent probes do not repeatedly open failing TLS connections.
 */
export function createHttpVersionFetch(opts: HttpVersionTransportOptions = {}) {
	const h2UnsupportedOrigins = new Set<string>();

	return async (version: HttpProtocolVersion, input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
		const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
		if (version === 'HTTP/2') {
			const u = new URL(url);
			const connectHost = resolveConnectHost(normalizeBareHost(u.hostname), opts);
			const originKey = `${u.origin}|${connectHost}`;
			if (h2UnsupportedOrigins.has(originKey)) {
				throw new HttpVersionSkipError(
					`Skipping HTTP/2 probe: ${u.origin} previously rejected HTTP/2 via ALPN`,
					'alpn_cached',
				);
			}
			try {
				return await fetchWithHttp2(url, init, opts);
			} catch (err) {
				if (isAlpnUnsupportedError(err)) {
					h2UnsupportedOrigins.add(originKey);
					if (err instanceof HttpVersionSkipError) throw err;
					throw new HttpVersionSkipError(
						`Origin ${u.origin} does not support HTTP/2 (${err instanceof Error ? err.message : String(err)})`,
						'alpn_unsupported',
					);
				}
				throw err;
			}
		}
		if (version === 'HTTP/1.0') return fetchWithHttp10(url, init, opts);
		return fetch(input, init);
	};
}
