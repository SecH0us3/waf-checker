/**
 * Helper function to substitute payload in JSON template
 */
export function substitutePayload(obj: any, payload: string): any {
	if (typeof obj === 'string') {
		return obj.replace(/\{PAYLOAD\}/g, payload);
	} else if (Array.isArray(obj)) {
		return obj.map((item) => substitutePayload(item, payload));
	} else if (obj && typeof obj === 'object') {
		const result: any = {};
		for (const [key, value] of Object.entries(obj)) {
			if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
			result[key] = substitutePayload(value, payload);
		}
		return result;
	}
	return obj;
}

/**
 * Helper function to parse and process custom headers
 */
export function processCustomHeaders(customHeadersStr: string, payload?: string): Record<string, string> {
	const headersObj: Record<string, string> = {};
	if (!customHeadersStr || !customHeadersStr.trim()) return headersObj;

	for (const line of customHeadersStr.split(/\r?\n/)) {
		const idx = line.indexOf(':');
		if (idx > 0) {
			const name = line.slice(0, idx).trim();
			let value = line.slice(idx + 1).trim();
			// Replace {PAYLOAD} placeholder with actual payload
			if (payload && value.includes('{PAYLOAD}')) {
				value = value.replace(/\{PAYLOAD\}/g, payload);
			}
			headersObj[name] = value;
		}
	}
	return headersObj;
}

/**
 * Deterministic pseudo-random generator seeded from a string (FNV-1a hash
 * feeding mulberry32). The same seed always yields the same sequence, which
 * lets a paged scan randomize a payload identically on every page.
 */
export function seededRandom(seed: string): () => number {
	let state = 0x811c9dc5;
	for (let i = 0; i < seed.length; i++) {
		state = Math.imul(state ^ seed.charCodeAt(i), 0x01000193);
	}
	return () => {
		state = (state + 0x6d2b79f5) | 0;
		let t = Math.imul(state ^ (state >>> 15), 1 | state);
		t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
		return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
	};
}

/**
 * Helper function to randomly uppercase characters in a string
 */
export function randomUppercase(str: string, random: () => number = Math.random): string {
	// Flip the case of each ASCII letter with probability 1/2. `random` is called
	// once per ASCII letter and for nothing else, in order, so a seeded generator
	// yields the same casing as before. Works on code units in a typed array
	// rather than matching a regex and appending per character.
	const n = str.length;
	const units = new Uint16Array(n);
	for (let i = 0; i < n; i++) {
		const code = str.charCodeAt(i);
		const isLetter = (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
		// Randomly uppercase 50% of alphabetic characters
		units[i] = isLetter && random() > 0.5 ? code ^ 0x20 : code;
	}
	let out = '';
	for (let i = 0; i < n; i += 4096) {
		out += String.fromCharCode.apply(null, units.subarray(i, i + 4096) as unknown as number[]);
	}
	return out;
}

const SENSITIVE_HEADER_NAMES = new Set([
	'authorization',
	'proxy-authorization',
	'cookie',
	'set-cookie',
	'x-api-key',
	'api-key',
	'x-auth-token',
	'x-access-token',
	'x-csrf-token',
]);

/**
 * Pattern matching sensitive header, query parameter, and JSON/form key names.
 * Strictly linear alternation with no nested quantifiers (safe against ReDoS).
 */
export const SENSITIVE_NAME_PATTERN =
	/(?:token|secret|key|auth|session|password|passwd|cookie|credential|csrf|xsrf|jwt|bearer|signature|(?:^|[-_])(?:pwd|pass|sid|sess)(?:$|[-_]))/i;

const URL_BEARING_HEADERS = new Set(['location', 'content-location', 'referer', 'referrer', 'refresh', 'link']);
const SKIP_REDACT_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const SET_COOKIE_ATTR_NAMES = new Set(['path', 'domain', 'expires', 'max-age', 'samesite', 'secure', 'httponly', 'partitioned', 'priority']);
const MIN_SECRET_SCRUB_LENGTH = 4;

/**
 * Returns true if a header/field name is considered sensitive (exact list or pattern).
 */
export function isSensitiveHeaderName(name: string): boolean {
	const lower = String(name ?? '').toLowerCase();
	return SENSITIVE_HEADER_NAMES.has(lower) || SENSITIVE_NAME_PATTERN.test(lower);
}

/**
 * Redacts sensitive URLs inside URL-bearing headers (Location, Content-Location,
 * Referer, Referrer, Refresh, Link).
 */
export function redactUrlHeaderValue(headerName: string, value: string): string {
	if (!value) return value;
	const lower = headerName.toLowerCase();
	if (lower === 'refresh') {
		return value
			.split(';')
			.map((segment) => {
				const trimmedStart = segment.trimStart();
				const leading = segment.slice(0, segment.length - trimmedStart.length);
				if (!trimmedStart.toLowerCase().startsWith('url=')) {
					return segment;
				}
				const rawTarget = trimmedStart.slice(4);
				const trimmedTarget = rawTarget.trim();
				const prefix = trimmedStart.slice(0, 4);
				let quote = '';
				let inner = trimmedTarget;
				if (
					inner.length >= 2 &&
					((inner.startsWith('"') && inner.endsWith('"')) || (inner.startsWith("'") && inner.endsWith("'")))
				) {
					quote = inner[0];
					inner = inner.slice(1, -1);
				}
				const redactedInner = redactUrl(inner);
				if (redactedInner === inner) return segment;
				return `${leading}${prefix}${quote}${redactedInner}${quote}`;
			})
			.join(';');
	}
	if (lower === 'link') {
		return value.replace(/<([^<>]+)>/g, (_m, inner: string) => `<${redactUrl(inner)}>`);
	}
	return redactUrl(value);
}

/**
 * Redacts sensitive headers (exact list + pattern match) and URL-bearing headers
 * from a headers object (case-insensitive) without mutating the input.
 */
export function redactHeaders(headers?: Record<string, string>): Record<string, string> {
	if (!headers) return {};
	const redacted: Record<string, string> = {};
	for (const [key, value] of Object.entries(headers)) {
		const lower = key.toLowerCase();
		if (isSensitiveHeaderName(key)) {
			redacted[key] = '[REDACTED]';
		} else if (URL_BEARING_HEADERS.has(lower)) {
			redacted[key] = redactUrlHeaderValue(key, value);
		} else {
			redacted[key] = value;
		}
	}
	return redacted;
}

/**
 * Redacts sensitive query parameters, fragment parameters, and Basic Auth
 * passwords from absolute, protocol-relative, and root-relative URLs.
 */
export function redactUrl(urlStr: string): string {
	if (!urlStr) return urlStr;
	try {
		// Handle potential {PAYLOAD} placeholders by temporarily replacing them
		const hasPayloadPlaceholder = urlStr.includes('{PAYLOAD}');
		const tempUrlStr = hasPayloadPlaceholder ? urlStr.replace(/\{PAYLOAD\}/g, 'TEMP_PAYLOAD') : urlStr;

		let url: URL;
		let isRelative = false;
		const isProtocolRelative = tempUrlStr.startsWith('//');
		try {
			url = new URL(tempUrlStr);
		} catch {
			if (!tempUrlStr.startsWith('/') && !tempUrlStr.includes('?') && !tempUrlStr.includes('#')) {
				return urlStr;
			}
			url = new URL(tempUrlStr, 'https://redaction.invalid');
			isRelative = true;
		}

		let changed = false;

		// Redact Basic Auth credentials
		if (url.password) {
			url.password = '[REDACTED]';
			changed = true;
		}

		const params = new URLSearchParams(url.search);
		const keysToRedact: string[] = [];
		params.forEach((_value, key) => {
			if (SENSITIVE_NAME_PATTERN.test(key)) {
				keysToRedact.push(key);
			}
		});
		if (keysToRedact.length > 0) {
			for (const key of new Set(keysToRedact)) {
				params.set(key, '[REDACTED]');
			}
			url.search = params.toString();
			changed = true;
		}

		if (url.hash && url.hash.includes('=')) {
			const rawHash = url.hash.slice(1);
			const hashParams = new URLSearchParams(rawHash);
			const hashKeysToRedact: string[] = [];
			hashParams.forEach((_value, key) => {
				if (SENSITIVE_NAME_PATTERN.test(key)) {
					hashKeysToRedact.push(key);
				}
			});
			if (hashKeysToRedact.length > 0) {
				for (const key of new Set(hashKeysToRedact)) {
					hashParams.set(key, '[REDACTED]');
				}
				url.hash = '#' + hashParams.toString();
				changed = true;
			}
		}

		if (isRelative && !changed) {
			return urlStr;
		}

		let result: string;
		if (isRelative) {
			result = isProtocolRelative
				? `//${url.host}${url.pathname}${url.search}${url.hash}`
				: `${url.pathname}${url.search}${url.hash}`;
		} else {
			result = url.toString();
		}

		if (hasPayloadPlaceholder) {
			result = result.replace(/TEMP_PAYLOAD/g, '{PAYLOAD}');
		}
		return result;
	} catch {
		return urlStr;
	}
}

/**
 * Redacts values of sensitive keys inside a JSON request/response body.
 * Returns the original string untouched when it is not valid JSON or has no sensitive keys.
 */
export function redactJsonBody(body: string): string {
	if (!body) return body;
	const trimmed = body.trimStart();
	if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) {
		return body;
	}
	let parsed: unknown;
	try {
		parsed = JSON.parse(body);
	} catch {
		return body;
	}
	let changed = false;
	const visit = (node: unknown): unknown => {
		if (Array.isArray(node)) {
			return node.map(visit);
		}
		if (node && typeof node === 'object') {
			const out: Record<string, unknown> = {};
			for (const [key, val] of Object.entries(node as Record<string, unknown>)) {
				if (SKIP_REDACT_KEYS.has(key)) continue;
				if (SENSITIVE_NAME_PATTERN.test(key)) {
					out[key] = '[REDACTED]';
					changed = true;
				} else {
					out[key] = visit(val);
				}
			}
			return out;
		}
		return node;
	};
	const redacted = visit(parsed);
	return changed ? JSON.stringify(redacted) : body;
}

/**
 * Redacts values of sensitive keys inside an application/x-www-form-urlencoded body.
 */
export function redactFormBody(body: string): string {
	if (!body) return body;
	const params = new URLSearchParams(body);
	const keysToRedact: string[] = [];
	params.forEach((_value, key) => {
		if (SENSITIVE_NAME_PATTERN.test(key)) {
			keysToRedact.push(key);
		}
	});
	if (keysToRedact.length === 0) return body;
	for (const key of new Set(keysToRedact)) {
		params.set(key, '[REDACTED]');
	}
	return params.toString();
}

/**
 * Extracts raw sensitive values from request headers and URL so they can be
 * scrubbed from captured exchange headers/bodies before truncation.
 */
export function extractSecretValues(headers?: Headers | Record<string, string>, urlStr?: string): string[] {
	const found = new Set<string>();
	const addCandidate = (raw: string | undefined) => {
		if (!raw) return;
		const trimmed = raw.trim();
		if (trimmed.length >= MIN_SECRET_SCRUB_LENGTH && trimmed !== '[REDACTED]') {
			found.add(trimmed);
		}
	};
	const collectHeader = (key: string, value: string) => {
		if (!isSensitiveHeaderName(key)) return;
		const val = String(value ?? '').trim();
		addCandidate(val);
		const lower = key.toLowerCase();
		if (lower === 'authorization' || lower === 'proxy-authorization') {
			const spaceIdx = val.indexOf(' ');
			if (spaceIdx > 0) {
				addCandidate(val.slice(spaceIdx + 1));
			}
		} else if (lower === 'cookie' || lower === 'set-cookie') {
			const parts = val.split(';');
			const limit = lower === 'set-cookie' ? 1 : parts.length;
			for (let i = 0; i < limit; i++) {
				const part = parts[i].trim();
				const eqIdx = part.indexOf('=');
				if (eqIdx > 0) {
					const attrName = part.slice(0, eqIdx).trim().toLowerCase();
					if (lower === 'cookie' || !SET_COOKIE_ATTR_NAMES.has(attrName)) {
						addCandidate(part.slice(eqIdx + 1));
					}
				}
			}
		}
	};

	if (headers) {
		if (typeof (headers as Headers).forEach === 'function') {
			(headers as Headers).forEach((value, key) => collectHeader(key, value));
		} else {
			for (const [key, value] of Object.entries(headers as Record<string, string>)) {
				collectHeader(key, value);
			}
		}
	}

	if (urlStr) {
		try {
			const tempUrlStr = urlStr.includes('{PAYLOAD}') ? urlStr.replace(/\{PAYLOAD\}/g, 'TEMP_PAYLOAD') : urlStr;
			let url: URL;
			try {
				url = new URL(tempUrlStr);
			} catch {
				url = new URL(tempUrlStr, 'https://redaction.invalid');
			}
			if (url.password) {
				addCandidate(url.password);
				try {
					const decodedPwd = decodeURIComponent(url.password);
					if (decodedPwd !== url.password) addCandidate(decodedPwd);
				} catch {}
			}
			url.searchParams.forEach((value, key) => {
				if (SENSITIVE_NAME_PATTERN.test(key)) addCandidate(value);
			});
			if (url.hash && url.hash.includes('=')) {
				const hashParams = new URLSearchParams(url.hash.slice(1));
				hashParams.forEach((value, key) => {
					if (SENSITIVE_NAME_PATTERN.test(key)) addCandidate(value);
				});
			}
		} catch {}
	}

	return Array.from(found).sort((a, b) => b.length - a.length);
}

/**
 * Replaces literal and URL-encoded occurrences of extracted secret values with '[REDACTED]'.
 */
export function scrubSecretValues(text: string, secrets: readonly string[]): string {
	if (!text || !secrets || secrets.length === 0) return text;
	let out = text;
	for (const secret of secrets) {
		if (!secret || secret.length < MIN_SECRET_SCRUB_LENGTH || secret === '[REDACTED]') continue;
		out = out.split(secret).join('[REDACTED]');
		const encoded = encodeURIComponent(secret);
		if (encoded !== secret) {
			out = out.split(encoded).join('[REDACTED]');
		}
	}
	return out;
}
