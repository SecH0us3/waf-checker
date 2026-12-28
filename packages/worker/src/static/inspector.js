/*
 * Request/response inspector & safe curl command helpers for the Web UI.
 *
 * Plain functions with no DOM access. They mirror packages/core/src/utils/curl.ts
 * and redaction rules in packages/core/src/utils/payload-utils.ts;
 * packages/core/test/ui-inspector-parity.spec.ts runs both implementations on the
 * same inputs so the two cannot drift apart.
 */

var INSPECTOR_SENSITIVE_HEADERS = new Set([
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

var INSPECTOR_MAX_JSON_REDACT_DEPTH = 64;
var INSPECTOR_DEEPLY_NESTED_JSON_REDACTED = '[REDACTED: deeply nested JSON]';

var INSPECTOR_SENSITIVE_NAME_PATTERN =
	/(?:token|secret|session|password|passwd|cookie|credential|csrf|xsrf|jwt|bearer|signature|apikey|accesskey|authkey|privatekey|oauth(?!or)|authcode|authorization|authenticate|(?:^|[-_])(?:key|auth|pwd|pass|sid|sess)(?:$|[-_]))/i;

var INSPECTOR_SENSITIVE_CAMEL_PATTERN = /(?:[a-z0-9](?:Key|Auth)(?:$|[^a-z])|^auth[A-Z])/;

var INSPECTOR_URL_BEARING_HEADERS = new Set(['location', 'content-location', 'referer', 'referrer', 'refresh', 'link']);
var INSPECTOR_SKIP_REDACT_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
var INSPECTOR_SET_COOKIE_ATTR_NAMES = new Set(['path', 'domain', 'expires', 'max-age', 'samesite', 'secure', 'httponly', 'partitioned', 'priority']);
var INSPECTOR_MIN_SECRET_SCRUB_LENGTH = 4;

var INSPECTOR_MAX_CACHE_INDICATOR_LEN = 128;
var INSPECTOR_CF_HIT_VALUES = new Set(['HIT', 'STALE', 'UPDATING']);
var INSPECTOR_CF_NON_HIT_VALUES = new Set(['MISS', 'DYNAMIC', 'BYPASS', 'EXPIRED', 'NONE', 'REVALIDATED']);
var INSPECTOR_CACHE_STATUS_HEADERS = [
	'x-cache',
	'x-cdn-cache-status',
	'x-varnish-cache',
	'x-proxy-cache',
	'x-fastly-cache',
	'x-sucuri-cache',
	'x-nginx-cache',
	'x-litespeed-cache',
	'x-drupal-cache',
	'x-cache-status',
	'cdn-cache-status',
	'cloudfront-cache-status',
	'akamai-cache-status',
];
var INSPECTOR_CACHE_HIT_SEGMENT_RE = /^(?:tcp_(?:mem_)?hit|hit|stale|updating)(?=$|[\s,;/])/i;
var INSPECTOR_CACHE_NON_HIT_SEGMENT_RE = /(?:^|[\s_,/-])(?:miss|bypass|pass|dynamic|expired|revalidated|refreshhit|tcp_refresh_hit)(?=$|[\s_,/-])|^hit[\s_-]+for[\s_-]+(?:pass|miss)\b/i;
var INSPECTOR_RFC9211_HIT_RE = /(?:^|;)\s*hit(?:\s*=\s*\?1)?(?=\s*(?:;|,|$))/i;
var INSPECTOR_RFC9211_NON_HIT_RE = /(?:^|;)\s*(?:hit\s*=\s*\?0(?=\s*(?:;|,|$))|fwd\s*=)/i;

function inspectorSanitizeCacheIndicator(headerName, rawValue) {
	var cleanVal = String(rawValue == null ? '' : rawValue)
		.replace(/[\x00-\x1f\x7f]+/g, ' ')
		.trim();
	var combined = headerName + ': ' + cleanVal;
	if (combined.length <= INSPECTOR_MAX_CACHE_INDICATOR_LEN) {
		return combined;
	}
	return combined.slice(0, INSPECTOR_MAX_CACHE_INDICATOR_LEN - 1) + '…';
}

function inspectorCreateHeaderLookup(headers) {
	if (typeof headers.get === 'function') {
		return function (name) {
			var v = headers.get(name);
			return v === null || v === undefined ? undefined : String(v);
		};
	}
	var map = Object.create(null);
	var keys = Object.keys(headers);
	for (var i = 0; i < keys.length; i++) {
		var key = keys[i];
		var val = headers[key];
		if (val !== null && val !== undefined) {
			map[key.toLowerCase()] = String(val);
		}
	}
	return function (name) {
		return map[name.toLowerCase()];
	};
}

function detectCacheHit(headers) {
	if (!headers || typeof headers !== 'object') {
		return undefined;
	}
	try {
		var get = inspectorCreateHeaderLookup(headers);

		var ageSeconds = undefined;
		var ageRaw = get('age');
		if (ageRaw !== undefined) {
			var ageTrimmed = ageRaw.trim();
			if (/^\d+$/.test(ageTrimmed)) {
				var parsed = parseInt(ageTrimmed, 10);
				if (Number.isSafeInteger(parsed) && parsed > 0) {
					ageSeconds = parsed;
				}
			}
		}

		var indicator = undefined;
		var explicitNonHit = false;

		var cfStatus = get('cf-cache-status');
		if (cfStatus !== undefined) {
			var val = cfStatus.trim().toUpperCase();
			if (INSPECTOR_CF_HIT_VALUES.has(val)) {
				indicator = inspectorSanitizeCacheIndicator('cf-cache-status', val);
			} else if (INSPECTOR_CF_NON_HIT_VALUES.has(val)) {
				explicitNonHit = true;
			}
		}

		if (!indicator) {
			for (var i = 0; i < INSPECTOR_CACHE_STATUS_HEADERS.length; i++) {
				var name = INSPECTOR_CACHE_STATUS_HEADERS[i];
				var raw = get(name);
				if (raw === undefined) continue;
				var segments = raw.split(',');
				var matchedHit = false;
				var matchedNonHit = false;
				for (var j = 0; j < segments.length; j++) {
					var normalized = segments[j].trim().replace(/^["']+|["']+$/g, '').trim();
					if (!normalized) continue;
					if (INSPECTOR_CACHE_NON_HIT_SEGMENT_RE.test(normalized)) {
						matchedNonHit = true;
						continue;
					}
					if (INSPECTOR_CACHE_HIT_SEGMENT_RE.test(normalized)) {
						matchedHit = true;
						break;
					}
				}
				if (matchedHit) {
					indicator = inspectorSanitizeCacheIndicator(name, raw);
					break;
				}
				if (matchedNonHit) {
					explicitNonHit = true;
				}
			}
		}

		if (!indicator) {
			var cacheStatus = get('cache-status');
			if (cacheStatus !== undefined) {
				if (INSPECTOR_RFC9211_HIT_RE.test(cacheStatus)) {
					indicator = inspectorSanitizeCacheIndicator('cache-status', cacheStatus);
				} else if (INSPECTOR_RFC9211_NON_HIT_RE.test(cacheStatus)) {
					explicitNonHit = true;
				}
			}
		}

		if (!indicator && !explicitNonHit) {
			var xCacheHits = get('x-cache-hits');
			if (xCacheHits !== undefined) {
				var hitSegments = xCacheHits.split(',');
				for (var k = 0; k < hitSegments.length; k++) {
					var hitTrimmed = hitSegments[k].trim();
					if (/^\d+$/.test(hitTrimmed) && parseInt(hitTrimmed, 10) > 0) {
						indicator = inspectorSanitizeCacheIndicator('x-cache-hits', xCacheHits);
						break;
					}
				}
			}
		}

		if (indicator) {
			return ageSeconds !== undefined ? { hit: true, indicator: indicator, ageSeconds: ageSeconds } : { hit: true, indicator: indicator };
		}
		if (!explicitNonHit && ageSeconds !== undefined) {
			return { hit: true, indicator: 'age: ' + ageSeconds, ageSeconds: ageSeconds };
		}
		return undefined;
	} catch (_e) {
		return undefined;
	}
}

function isCloudflareTarget(item, _variant) {
	return String((item && item.wafType) || '').toLowerCase().indexOf('cloudflare') !== -1;
}

function inspectorIsSensitiveFieldName(name) {
	var str = String(name == null ? '' : name);
	return INSPECTOR_SENSITIVE_NAME_PATTERN.test(str) || INSPECTOR_SENSITIVE_CAMEL_PATTERN.test(str);
}

function inspectorIsSensitiveHeaderName(name) {
	var str = String(name == null ? '' : name);
	var lower = str.toLowerCase();
	return INSPECTOR_SENSITIVE_HEADERS.has(lower) || inspectorIsSensitiveFieldName(str);
}

function inspectorExceedsJsonDepth(body, maxDepth) {
	var depth = 0;
	var inString = false;
	var escaped = false;
	for (var i = 0; i < body.length; i++) {
		var ch = body[i];
		if (inString) {
			if (escaped) {
				escaped = false;
			} else if (ch === '\\') {
				escaped = true;
			} else if (ch === '"') {
				inString = false;
			}
			continue;
		}
		if (ch === '"') {
			inString = true;
		} else if (ch === '{' || ch === '[') {
			depth++;
			if (depth > maxDepth) return true;
		} else if (ch === '}' || ch === ']') {
			if (depth > 0) depth--;
		}
	}
	return false;
}

function inspectorRedactUrlHeaderValue(headerName, value) {
	if (!value) return value;
	var lower = headerName.toLowerCase();
	if (lower === 'refresh') {
		return value
			.split(';')
			.map(function (segment) {
				var trimmedStart = segment.trimStart();
				var leading = segment.slice(0, segment.length - trimmedStart.length);
				if (!trimmedStart.toLowerCase().startsWith('url=')) {
					return segment;
				}
				var rawTarget = trimmedStart.slice(4);
				var trimmedTarget = rawTarget.trim();
				var prefix = trimmedStart.slice(0, 4);
				var quote = '';
				var inner = trimmedTarget;
				if (
					inner.length >= 2 &&
					((inner.startsWith('"') && inner.endsWith('"')) || (inner.startsWith("'") && inner.endsWith("'")))
				) {
					quote = inner[0];
					inner = inner.slice(1, -1);
				}
				var redactedInner = inspectorRedactUrl(inner);
				if (redactedInner === inner) return segment;
				return leading + prefix + quote + redactedInner + quote;
			})
			.join(';');
	}
	if (lower === 'link') {
		return value.replace(/<([^<>]+)>/g, function (_m, inner) {
			return '<' + inspectorRedactUrl(inner) + '>';
		});
	}
	return inspectorRedactUrl(value);
}

function inspectorRedactHeaders(headers) {
	if (!headers) return {};
	var redacted = {};
	var keys = Object.keys(headers);
	for (var i = 0; i < keys.length; i++) {
		var key = keys[i];
		var lower = key.toLowerCase();
		if (inspectorIsSensitiveHeaderName(key)) {
			redacted[key] = '[REDACTED]';
		} else if (INSPECTOR_URL_BEARING_HEADERS.has(lower)) {
			redacted[key] = inspectorRedactUrlHeaderValue(key, headers[key]);
		} else {
			redacted[key] = headers[key];
		}
	}
	return redacted;
}

function inspectorRedactUrl(urlStr, options) {
	if (!urlStr) return urlStr;
	var preserveValue = options && options.preserveValue ? options.preserveValue : undefined;
	try {
		var hasPayloadPlaceholder = urlStr.indexOf('{PAYLOAD}') !== -1;
		var tempUrlStr = hasPayloadPlaceholder ? urlStr.replace(/\{PAYLOAD\}/g, 'TEMP_PAYLOAD') : urlStr;
		var url;
		var isRelative = false;
		var isProtocolRelative = tempUrlStr.startsWith('//');
		try {
			url = new URL(tempUrlStr);
		} catch (_e0) {
			if (!tempUrlStr.startsWith('/') && tempUrlStr.indexOf('?') === -1 && tempUrlStr.indexOf('#') === -1) {
				return urlStr;
			}
			url = new URL(tempUrlStr, 'https://redaction.invalid');
			isRelative = true;
		}
		var changed = false;

		if (url.password) {
			url.password = '[REDACTED]';
			changed = true;
		}

		var params = new URLSearchParams(url.search);
		var nextParams = new URLSearchParams();
		var queryChanged = false;
		params.forEach(function (value, key) {
			if (inspectorIsSensitiveFieldName(key) && !(preserveValue && value === preserveValue)) {
				nextParams.append(key, '[REDACTED]');
				queryChanged = true;
			} else {
				nextParams.append(key, value);
			}
		});
		if (queryChanged) {
			url.search = nextParams.toString();
			changed = true;
		}

		if (url.hash && url.hash.indexOf('=') !== -1) {
			var hashParams = new URLSearchParams(url.hash.slice(1));
			var nextHashParams = new URLSearchParams();
			var hashChanged = false;
			hashParams.forEach(function (value, key) {
				if (inspectorIsSensitiveFieldName(key) && !(preserveValue && value === preserveValue)) {
					nextHashParams.append(key, '[REDACTED]');
					hashChanged = true;
				} else {
					nextHashParams.append(key, value);
				}
			});
			if (hashChanged) {
				url.hash = '#' + nextHashParams.toString();
				changed = true;
			}
		}

		if (isRelative && !changed) {
			return urlStr;
		}

		var result;
		if (isRelative) {
			result = isProtocolRelative
				? '//' + url.host + url.pathname + url.search + url.hash
				: url.pathname + url.search + url.hash;
		} else {
			result = url.toString();
		}

		if (hasPayloadPlaceholder) {
			result = result.replace(/TEMP_PAYLOAD/g, '{PAYLOAD}');
		}
		return result;
	} catch (_e) {
		return urlStr;
	}
}

function inspectorRedactJsonBody(body, options) {
	if (!body) return body;
	var trimmed = body.trimStart();
	if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) {
		return body;
	}
	if (inspectorExceedsJsonDepth(body, INSPECTOR_MAX_JSON_REDACT_DEPTH)) {
		return INSPECTOR_DEEPLY_NESTED_JSON_REDACTED;
	}
	var parsed;
	try {
		parsed = JSON.parse(body);
	} catch (err) {
		if (err instanceof RangeError) {
			return INSPECTOR_DEEPLY_NESTED_JSON_REDACTED;
		}
		return body;
	}
	if (parsed === null || typeof parsed !== 'object') {
		return body;
	}
	var preserveValue = options && options.preserveValue ? options.preserveValue : undefined;
	var changed = false;
	var root = Array.isArray(parsed) ? new Array(parsed.length) : {};
	var stack = [{ source: parsed, target: root, depth: 1 }];
	while (stack.length > 0) {
		var item = stack.pop();
		if (item.depth > INSPECTOR_MAX_JSON_REDACT_DEPTH) {
			return INSPECTOR_DEEPLY_NESTED_JSON_REDACTED;
		}
		if (Array.isArray(item.source)) {
			for (var i = 0; i < item.source.length; i++) {
				var arrVal = item.source[i];
				if (arrVal && typeof arrVal === 'object') {
					if (item.depth + 1 > INSPECTOR_MAX_JSON_REDACT_DEPTH) {
						return INSPECTOR_DEEPLY_NESTED_JSON_REDACTED;
					}
					var arrChild = Array.isArray(arrVal) ? new Array(arrVal.length) : {};
					item.target[i] = arrChild;
					stack.push({ source: arrVal, target: arrChild, depth: item.depth + 1 });
				} else {
					item.target[i] = arrVal;
				}
			}
		} else {
			var entries = Object.entries(item.source);
			for (var j = 0; j < entries.length; j++) {
				var key = entries[j][0];
				var val = entries[j][1];
				if (INSPECTOR_SKIP_REDACT_KEYS.has(key)) continue;
				if (inspectorIsSensitiveFieldName(key)) {
					if (preserveValue && typeof val === 'string' && val === preserveValue) {
						item.target[key] = val;
					} else {
						item.target[key] = '[REDACTED]';
						changed = true;
					}
				} else if (val && typeof val === 'object') {
					if (item.depth + 1 > INSPECTOR_MAX_JSON_REDACT_DEPTH) {
						return INSPECTOR_DEEPLY_NESTED_JSON_REDACTED;
					}
					var objChild = Array.isArray(val) ? new Array(val.length) : {};
					item.target[key] = objChild;
					stack.push({ source: val, target: objChild, depth: item.depth + 1 });
				} else {
					item.target[key] = val;
				}
			}
		}
	}
	return changed ? JSON.stringify(root) : body;
}

function inspectorRedactFormBody(body, options) {
	if (!body) return body;
	var preserveValue = options && options.preserveValue ? options.preserveValue : undefined;
	var params = new URLSearchParams(body);
	var nextParams = new URLSearchParams();
	var changed = false;
	params.forEach(function (value, key) {
		if (inspectorIsSensitiveFieldName(key) && !(preserveValue && value === preserveValue)) {
			nextParams.append(key, '[REDACTED]');
			changed = true;
		} else {
			nextParams.append(key, value);
		}
	});
	return changed ? nextParams.toString() : body;
}

function inspectorExtractSecretValues(headers, urlStr, options) {
	var preserveValue = options && options.preserveValue ? options.preserveValue : undefined;
	var preserveTrimmed = preserveValue ? preserveValue.trim() : undefined;
	var found = new Set();
	var addCandidate = function (raw) {
		if (!raw) return;
		var trimmed = String(raw).trim();
		if (preserveValue && (raw === preserveValue || trimmed === preserveTrimmed)) {
			return;
		}
		if (trimmed.length >= INSPECTOR_MIN_SECRET_SCRUB_LENGTH && trimmed !== '[REDACTED]') {
			found.add(trimmed);
		}
	};
	var collectHeader = function (key, value) {
		if (!inspectorIsSensitiveHeaderName(key)) return;
		var val = String(value == null ? '' : value).trim();
		addCandidate(val);
		var lower = key.toLowerCase();
		if (lower === 'authorization' || lower === 'proxy-authorization') {
			var spaceIdx = val.indexOf(' ');
			if (spaceIdx > 0) {
				addCandidate(val.slice(spaceIdx + 1));
			}
		} else if (lower === 'cookie' || lower === 'set-cookie') {
			var parts = val.split(';');
			var limit = lower === 'set-cookie' ? 1 : parts.length;
			for (var i = 0; i < limit; i++) {
				var part = parts[i].trim();
				var eqIdx = part.indexOf('=');
				if (eqIdx > 0) {
					var attrName = part.slice(0, eqIdx).trim().toLowerCase();
					if (lower === 'cookie' || !INSPECTOR_SET_COOKIE_ATTR_NAMES.has(attrName)) {
						addCandidate(part.slice(eqIdx + 1));
					}
				}
			}
		}
	};
	if (headers) {
		if (typeof headers.forEach === 'function') {
			headers.forEach(function (value, key) { collectHeader(key, value); });
		} else {
			var keys = Object.keys(headers);
			for (var j = 0; j < keys.length; j++) {
				collectHeader(keys[j], headers[keys[j]]);
			}
		}
	}
	if (urlStr) {
		try {
			var tempUrlStr = urlStr.indexOf('{PAYLOAD}') !== -1 ? urlStr.replace(/\{PAYLOAD\}/g, 'TEMP_PAYLOAD') : urlStr;
			var url;
			try {
				url = new URL(tempUrlStr);
			} catch (_e0) {
				url = new URL(tempUrlStr, 'https://redaction.invalid');
			}
			if (url.password) {
				addCandidate(url.password);
				try {
					var decodedPwd = decodeURIComponent(url.password);
					if (decodedPwd !== url.password) addCandidate(decodedPwd);
				} catch (_e1) {}
			}
			url.searchParams.forEach(function (value, key) {
				if (inspectorIsSensitiveFieldName(key) && !(preserveValue && value === preserveValue)) {
					addCandidate(value);
				}
			});
			if (url.hash && url.hash.indexOf('=') !== -1) {
				var hashParams = new URLSearchParams(url.hash.slice(1));
				hashParams.forEach(function (value, key) {
					if (inspectorIsSensitiveFieldName(key) && !(preserveValue && value === preserveValue)) {
						addCandidate(value);
					}
				});
			}
		} catch (_e2) {}
	}
	return Array.from(found).sort(function (a, b) { return b.length - a.length; });
}

function inspectorScrubSecretValues(text, secrets) {
	if (!text || !secrets || secrets.length === 0) return text;
	var out = text;
	for (var i = 0; i < secrets.length; i++) {
		var secret = secrets[i];
		if (!secret || secret.length < INSPECTOR_MIN_SECRET_SCRUB_LENGTH || secret === '[REDACTED]') continue;
		out = out.split(secret).join('[REDACTED]');
		var encoded = encodeURIComponent(secret);
		if (encoded !== secret) {
			out = out.split(encoded).join('[REDACTED]');
		}
	}
	return out;
}

function shellQuote(value) {
	var str = String(value == null ? '' : value);
	if (/[\x00-\x1f\x7f]/.test(str)) {
		var out = "$'";
		for (var i = 0; i < str.length; i++) {
			var ch = str[i];
			var code = str.charCodeAt(i);
			if (ch === '\\') out += '\\\\';
			else if (ch === "'") out += '\\x27';
			else if (ch === '\r') out += '\\r';
			else if (ch === '\n') out += '\\n';
			else if (ch === '\t') out += '\\t';
			else if (code < 0x20 || code === 0x7f) out += '\\x' + code.toString(16).padStart(2, '0');
			else out += ch;
		}
		return out + "'";
	}
	return "'" + str.replace(/'/g, "'\\''") + "'";
}

function inspectorExtractPathAndQuery(urlStr) {
	var schemeEnd = urlStr.indexOf('://');
	if (schemeEnd <= 0 || !/^[a-z][a-z0-9+.-]*$/i.test(urlStr.slice(0, schemeEnd))) {
		return urlStr;
	}
	var afterScheme = schemeEnd + 3;
	var pathStart = urlStr.length;
	var seps = ['/', '?', '#'];
	for (var i = 0; i < seps.length; i++) {
		var idx = urlStr.indexOf(seps[i], afterScheme);
		if (idx !== -1 && idx < pathStart) pathStart = idx;
	}
	var rest = urlStr.slice(pathStart);
	var hashIdx = rest.indexOf('#');
	return hashIdx >= 0 ? rest.slice(0, hashIdx) : rest;
}

function inspectorNeedsPathAsIs(urlStr) {
	var pathAndQuery = inspectorExtractPathAndQuery(urlStr);
	var qIdx = pathAndQuery.indexOf('?');
	var pathPart = qIdx >= 0 ? pathAndQuery.slice(0, qIdx) : pathAndQuery;
	return /(?:\.\.|%2f|%5c|\\)/i.test(pathPart);
}

function inspectorStripDefaultPortFromUrl(urlStr) {
	var lower = urlStr.toLowerCase();
	var schemeLen = 0;
	var defaultPort = '';
	if (lower.startsWith('https://')) {
		schemeLen = 8;
		defaultPort = '443';
	} else if (lower.startsWith('http://')) {
		schemeLen = 7;
		defaultPort = '80';
	} else {
		return urlStr;
	}
	var authEnd = urlStr.length;
	var seps = ['/', '?', '#'];
	for (var i = 0; i < seps.length; i++) {
		var idx = urlStr.indexOf(seps[i], schemeLen);
		if (idx !== -1 && idx < authEnd) authEnd = idx;
	}
	var scheme = urlStr.slice(0, schemeLen);
	var authority = urlStr.slice(schemeLen, authEnd);
	var rest = urlStr.slice(authEnd);
	var atIdx = authority.lastIndexOf('@');
	var userinfo = atIdx >= 0 ? authority.slice(0, atIdx + 1) : '';
	var hostPort = atIdx >= 0 ? authority.slice(atIdx + 1) : authority;
	var suffix = ':' + defaultPort;
	if (hostPort.endsWith(suffix)) {
		var hostOnly = hostPort.slice(0, -suffix.length);
		if (hostOnly && ((hostOnly.startsWith('[') && hostOnly.endsWith(']')) || hostOnly.indexOf(':') === -1)) {
			return scheme + userinfo + hostOnly + rest;
		}
	}
	return urlStr;
}

function buildCurlCommand(exchange, options) {
	var req = exchange.request;
	var method = String(req.method || 'GET').trim() || 'GET';
	var isHead = method === 'HEAD';
	var forceHttp11 = !(options && options.forceHttp11 === false);
	var httpVersionFlag =
		req.httpVersion === 'HTTP/2'
			? '--http2'
			: req.httpVersion === 'HTTP/1.0'
				? '--http1.0'
				: forceHttp11
					? '--http1.1'
					: null;
	var parts = httpVersionFlag
		? (isHead ? ['curl', httpVersionFlag, '-I', '-g'] : ['curl', httpVersionFlag, '-i', '-g'])
		: (isHead ? ['curl', '-I', '-g'] : ['curl', '-i', '-g']);

	if (options && options.followRedirect === true) {
		parts.push('-L');
	}

	var rawUrl = String(req.url == null ? '' : req.url);
	if (inspectorNeedsPathAsIs(rawUrl)) {
		parts.push('--path-as-is');
	}

	if (method !== 'GET' && !isHead) {
		if (/^[A-Za-z0-9_-]+$/.test(method)) {
			parts.push('-X', method);
		} else {
			parts.push('-X', shellQuote(method));
		}
	}

	var originIp = req.originIpOverride ? String(req.originIpOverride).trim() : '';
	if (originIp) {
		try {
			var u = new URL(rawUrl);
			if ((u.protocol === 'http:' || u.protocol === 'https:') && u.hostname) {
				var port = u.port || (u.protocol === 'https:' ? '443' : '80');
				var bareIp = originIp.startsWith('[') && originIp.endsWith(']') ? originIp.slice(1, -1) : originIp;
				var addr = bareIp.indexOf(':') !== -1 ? '[' + bareIp + ']' : bareIp;
				parts.push('--resolve', shellQuote(u.hostname + ':' + port + ':' + addr));
			}
		} catch (_e) {}
	}

	var hasExplicitHost = false;
	var headers = req.headers || {};
	var headerEntries = Object.entries(headers);
	for (var i = 0; i < headerEntries.length; i++) {
		var name = headerEntries[i][0];
		var value = headerEntries[i][1];
		if (!name || !name.trim()) continue;
		if (value === undefined || value === null || String(value) === '') continue;
		if (name.toLowerCase() === 'host') hasExplicitHost = true;
		parts.push('-H', shellQuote(name + ': ' + value));
	}

	if (req.body !== undefined && req.body !== '') {
		parts.push('--data-raw', shellQuote(String(req.body)));
	}

	var finalUrl = hasExplicitHost ? inspectorStripDefaultPortFromUrl(rawUrl) : rawUrl;
	if (finalUrl.startsWith('-')) {
		parts.push('--');
	}
	parts.push(shellQuote(finalUrl));

	return parts.join(' ');
}

function formatRawHttpRequest(request) {
	var method = String(request.method || 'GET');
	var rawUrl = String(request.url == null ? '' : request.url);
	var derivedHost = '';
	try {
		derivedHost = new URL(rawUrl).host;
	} catch (_e) {}
	var pathAndQuery = rawUrl ? inspectorExtractPathAndQuery(rawUrl) || '/' : '/';
	var httpVersion = request.httpVersion || 'HTTP/1.1';
	var lines = [method + ' ' + pathAndQuery + ' ' + httpVersion];

	var headers = request.headers || {};
	var headerKeys = Object.keys(headers);
	var hasHost = headerKeys.some(function (k) { return k.toLowerCase() === 'host'; });
	if (!hasHost && derivedHost) {
		lines.push('Host: ' + derivedHost);
	}
	for (var i = 0; i < headerKeys.length; i++) {
		var name = headerKeys[i];
		if (!name || !name.trim()) continue;
		lines.push(name + ': ' + headers[name]);
	}
	if (request.headersTruncated) {
		lines.push('[... request headers truncated ...]');
	}
	if (request.body !== undefined && request.body !== '') {
		lines.push('');
		lines.push(String(request.body));
		if (request.bodyTruncated) {
			lines.push('');
			lines.push('[... request body truncated ...]');
		}
	}
	return lines.join('\n');
}

function formatRawHttpResponse(response) {
	if (!response) {
		return 'Response body/headers were not captured for this result.';
	}
	var lines = [];
	if ((response.status === 'ERR' || response.status === 'BLOCKED') && response.error) {
		lines.push('HTTP/1.1 ' + response.status + ' (' + response.error + ')');
	} else {
		var statusText = response.statusText ? ' ' + response.statusText : '';
		lines.push('HTTP/1.1 ' + response.status + statusText);
	}
	var headers = response.headers || {};
	var headerKeys = Object.keys(headers);
	for (var i = 0; i < headerKeys.length; i++) {
		var name = headerKeys[i];
		if (!name || !name.trim()) continue;
		lines.push(name + ': ' + headers[name]);
	}
	if (response.headersTruncated) {
		lines.push('[... response headers truncated ...]');
	}
	lines.push('');
	if (response.body) {
		lines.push(String(response.body));
		if (response.bodyTruncated) {
			lines.push('');
			lines.push('[... response body truncated ...]');
		}
	} else if (response.error) {
		lines.push('(no response body — ' + response.error + ')');
	} else {
		lines.push('(empty body)');
	}
	return lines.join('\n');
}

function getBypassHits(r) {
	var hits = [];
	if (!r) return hits;

	if (r.userAgentBypass && r.userAgentBypass.bypassed) {
		var uaHits = r.userAgentBypass.hits || [];
		for (var i = 0; i < uaHits.length; i++) {
			var uh = uaHits[i];
			var uaCacheHit = uh.cacheHit || detectCacheHit(uh.exchange && uh.exchange.response && uh.exchange.response.headers);
			var uaEntry = {
				kind: 'ua',
				label: 'UA bypass: ' + (uh.name || 'Bot'),
				status: uh.status,
				verdict: uh.verdict,
				headerName: 'User-Agent',
				headerValue: uh.userAgent || '',
				exchange: uh.exchange,
				raw: uh,
			};
			if (uaCacheHit) uaEntry.cacheHit = uaCacheHit;
			hits.push(uaEntry);
		}
	}
	if (r.ipHeaderBypass && r.ipHeaderBypass.bypassed) {
		var ipHits = r.ipHeaderBypass.hits || [];
		for (var j = 0; j < ipHits.length; j++) {
			var ih = ipHits[j];
			var hName = ih.headerName != null ? ih.headerName : (ih.header != null ? ih.header : '');
			var hVal = ih.headerValue != null ? ih.headerValue : (ih.value != null ? ih.value : '');
			var ipCacheHit = ih.cacheHit || detectCacheHit(ih.exchange && ih.exchange.response && ih.exchange.response.headers);
			var ipEntry = {
				kind: 'ip',
				label: 'IP bypass: ' + hName + ': ' + hVal,
				status: ih.status,
				verdict: ih.verdict,
				headerName: hName,
				headerValue: hVal,
				exchange: ih.exchange,
				raw: ih,
			};
			if (ipCacheHit) ipEntry.cacheHit = ipCacheHit;
			hits.push(ipEntry);
		}
	}
	if (r.hostPortBypass && r.hostPortBypass.bypassed) {
		var hpHits = r.hostPortBypass.hits || [];
		for (var k = 0; k < hpHits.length; k++) {
			var hh = hpHits[k];
			var hpCacheHit = hh.cacheHit || detectCacheHit(hh.exchange && hh.exchange.response && hh.exchange.response.headers);
			var hpEntry = {
				kind: 'host-port',
				label: 'Host:port bypass: ' + (hh.host || ''),
				status: hh.status,
				verdict: hh.verdict,
				headerName: 'Host',
				headerValue: hh.host || '',
				exchange: hh.exchange,
				raw: hh,
			};
			if (hpCacheHit) hpEntry.cacheHit = hpCacheHit;
			hits.push(hpEntry);
		}
	}
	if (r.httpVersionBypass && r.httpVersionBypass.bypassed) {
		var hvHits = r.httpVersionBypass.hits || [];
		for (var m = 0; m < hvHits.length; m++) {
			var vh = hvHits[m];
			var hvCacheHit = vh.cacheHit || detectCacheHit(vh.exchange && vh.exchange.response && vh.exchange.response.headers);
			var hvEntry = {
				kind: 'http-version',
				label: 'HTTP version bypass: ' + (vh.version || ''),
				status: vh.status,
				verdict: vh.verdict,
				headerName: '',
				headerValue: '',
				httpVersion: vh.version,
				exchange: vh.exchange,
				raw: vh,
			};
			if (hvCacheHit) hvEntry.cacheHit = hvCacheHit;
			hits.push(hvEntry);
		}
	}
	return hits;
}

function inspectorSelectPrimaryBypassHit(hits) {
	if (hits.length === 0) return null;
	for (var i = 0; i < hits.length; i++) {
		if (hits[i].verdict === 'exposed') return hits[i];
	}
	for (var j = 0; j < hits.length; j++) {
		var n2 = parseInt(String(hits[j].status), 10);
		if (!isNaN(n2) && n2 >= 200 && n2 < 300) return hits[j];
	}
	for (var k = 0; k < hits.length; k++) {
		var n3 = parseInt(String(hits[k].status), 10);
		if (!isNaN(n3) && n3 >= 300 && n3 < 400) return hits[k];
	}
	return hits[0];
}

function getEffectiveDisplayStatus(r, falsePositiveMode) {
	if (falsePositiveMode) {
		var fpCacheHit = r.cacheHit || detectCacheHit(r.exchange && r.exchange.response && r.exchange.response.headers);
		var fpOut = {
			status: r.status,
			isRedirect: Boolean(r.is_redirect),
			bypassed: false,
			baselineStatus: r.status,
			primaryHit: null,
		};
		if (fpCacheHit) fpOut.cacheHit = fpCacheHit;
		return fpOut;
	}
	var hits = getBypassHits(r);
	var primaryHit = inspectorSelectPrimaryBypassHit(hits);
	if (!primaryHit) {
		var baseCacheHit = r.cacheHit || detectCacheHit(r.exchange && r.exchange.response && r.exchange.response.headers);
		var baseOut = {
			status: r.status,
			isRedirect: Boolean(r.is_redirect),
			bypassed: false,
			baselineStatus: r.status,
			primaryHit: null,
		};
		if (baseCacheHit) baseOut.cacheHit = baseCacheHit;
		return baseOut;
	}
	var effNum = parseInt(String(primaryHit.status), 10);
	var effOut = {
		status: primaryHit.status,
		isRedirect: !isNaN(effNum) && effNum >= 300 && effNum < 400,
		bypassed: true,
		baselineStatus: r.status,
		primaryHit: primaryHit,
	};
	if (primaryHit.cacheHit) effOut.cacheHit = primaryHit.cacheHit;
	return effOut;
}

function shouldShowResultRow(rowMeta, filterState) {
	var checkedSet = filterState.checkedStatuses instanceof Set
		? filterState.checkedStatuses
		: new Set(Array.from(filterState.checkedStatuses || [], function (s) { return String(s); }));
	var statusVisible = checkedSet.has(String(rowMeta.status));
	var isAnyBypass = rowMeta.isUaBypass || rowMeta.isIpBypass || rowMeta.isHostPortBypass || Boolean(rowMeta.isHttpVersionBypass);
	if (!isAnyBypass || !filterState.hasBypassFilterUI) {
		return statusVisible;
	}
	return Boolean(
		(rowMeta.isUaBypass && filterState.uaFilterOn) ||
		(rowMeta.isIpBypass && filterState.ipFilterOn) ||
		(rowMeta.isHostPortBypass && filterState.hostPortFilterOn) ||
		(rowMeta.isHttpVersionBypass && filterState.httpVersionFilterOn),
	);
}

function stripExchangeFromResult(r) {
	if (!r || typeof r !== 'object') return r;
	var copy = Object.assign({}, r);
	delete copy.exchange;
	var fields = ['userAgentBypass', 'ipHeaderBypass', 'hostPortBypass', 'httpVersionBypass'];
	for (var i = 0; i < fields.length; i++) {
		var field = fields[i];
		if (copy[field] && typeof copy[field] === 'object') {
			var info = Object.assign({}, copy[field]);
			if (Array.isArray(info.hits)) {
				info.hits = info.hits.map(function (h) {
					if (!h || typeof h !== 'object') return h;
					var hc = Object.assign({}, h);
					delete hc.exchange;
					return hc;
				});
			}
			copy[field] = info;
		}
	}
	return copy;
}

function stripExchangeFromResults(results) {
	return Array.isArray(results) ? results.map(stripExchangeFromResult) : [];
}

function buildFallbackExchange(item, options) {
	var rawTarget = ((options && options.targetUrl) || 'https://example.com').trim() || 'https://example.com';
	var method = String((item && item.method) || 'GET').toUpperCase() || 'GET';
	var payload = item && item.payload !== undefined && item.payload !== null ? String(item.payload) : '';
	var category = String((item && item.category) || '');
	var headers = {};
	var reqUrl = rawTarget;
	var body = undefined;

	var isPathPayload = payload.startsWith('/') && category.toLowerCase().indexOf('param') === -1;
	if (category === 'Sensitive Files' || (isPathPayload && method === 'GET' && rawTarget.indexOf('{PAYLOAD}') === -1)) {
		try {
			var u = new URL(rawTarget);
			reqUrl = u.protocol + '//' + u.host + '/' + payload.replace(/^\//, '');
		} catch (_e) {
			reqUrl = rawTarget.replace(/\/$/, '') + '/' + payload.replace(/^\//, '');
		}
	} else if (
		payload &&
		payload.indexOf(':') !== -1 &&
		(category === 'User-Agent' || category === 'IP Bypass' || category === 'JWT Attack (Header)')
	) {
		var lines = payload.split(/\r?\n/);
		for (var i = 0; i < lines.length; i++) {
			var line = lines[i];
			var idx = line.indexOf(':');
			if (idx > 0) {
				headers[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
			}
		}
	} else if (rawTarget.indexOf('{PAYLOAD}') !== -1) {
		reqUrl = rawTarget.replace(/\{PAYLOAD\}/g, encodeURIComponent(payload));
	} else if (method === 'POST' || method === 'PUT') {
		headers['Content-Type'] = 'application/x-www-form-urlencoded';
		body = new URLSearchParams({ test: payload }).toString();
	} else if (payload) {
		var sep = rawTarget.indexOf('?') !== -1 ? '&' : '?';
		reqUrl = rawTarget + sep + 'test=' + encodeURIComponent(payload);
	}

	var hit = options && options.hit;
	if (hit && hit.headerName) {
		var existingKeys = Object.keys(headers);
		var targetLower = hit.headerName.toLowerCase();
		for (var j = 0; j < existingKeys.length; j++) {
			if (existingKeys[j].toLowerCase() === targetLower) {
				delete headers[existingKeys[j]];
			}
		}
		headers[hit.headerName] = hit.headerValue == null ? '' : hit.headerValue;
	}

	var redactOptions = payload ? { preserveValue: payload } : undefined;
	var secretValues = inspectorExtractSecretValues(headers, reqUrl, redactOptions);
	var sanitizedBody = body;
	if (sanitizedBody !== undefined && sanitizedBody !== '') {
		sanitizedBody = inspectorRedactJsonBody(sanitizedBody, redactOptions);
		var hKeys = Object.keys(headers);
		for (var m = 0; m < hKeys.length; m++) {
			if (hKeys[m].toLowerCase() === 'content-type' && String(headers[hKeys[m]]).toLowerCase().indexOf('application/x-www-form-urlencoded') !== -1) {
				sanitizedBody = inspectorRedactFormBody(sanitizedBody, redactOptions);
				break;
			}
		}
		sanitizedBody = inspectorScrubSecretValues(sanitizedBody, secretValues);
	}

	var request = {
		method: method,
		url: inspectorRedactUrl(reqUrl, redactOptions),
		headers: inspectorRedactHeaders(headers),
	};
	if (options && options.hit && options.hit.httpVersion) {
		request.httpVersion = options.hit.httpVersion;
	}
	if (sanitizedBody !== undefined && sanitizedBody !== '') {
		request.body = sanitizedBody;
	}
	return { request: request, response: null };
}

function buildInspectorVariants(item, options) {
	var falsePositiveMode = Boolean(options && options.falsePositiveMode);
	var targetUrl = options && options.targetUrl;
	var variants = [];
	var hits = falsePositiveMode ? [] : getBypassHits(item);

	if (hits.length > 0) {
		var primaryHit = inspectorSelectPrimaryBypassHit(hits);
		var orderedHits = [];
		if (primaryHit) orderedHits.push(primaryHit);
		for (var i = 0; i < hits.length; i++) {
			if (hits[i] !== primaryHit) orderedHits.push(hits[i]);
		}
		for (var j = 0; j < orderedHits.length; j++) {
			var h = orderedHits[j];
			var hasExchange = Boolean(h.exchange && h.exchange.request);
			var variantExchange = hasExchange
				? (h.httpVersion && !h.exchange.request.httpVersion
					? Object.assign({}, h.exchange, { request: Object.assign({}, h.exchange.request, { httpVersion: h.httpVersion }) })
					: h.exchange)
				: buildFallbackExchange(item, { targetUrl: targetUrl, hit: h });
			var variant = {
				id: 'bypass-' + j,
				label: h.label,
				isBypass: true,
				status: h.status,
				verdict: h.verdict,
				exchange: variantExchange,
				captured: hasExchange,
			};
			if (h.cacheHit) variant.cacheHit = h.cacheHit;
			variants.push(variant);
		}
	}

	var hasBaseExchange = Boolean(item && item.exchange && item.exchange.request);
	var baseCacheHit = (item && item.cacheHit) || detectCacheHit(item && item.exchange && item.exchange.response && item.exchange.response.headers);
	var baseLabel = hits.length > 0 ? 'Initial blocked (' + item.status + ')' : 'Initial request (' + item.status + ')';
	var baseVariant = {
		id: 'baseline',
		label: baseLabel,
		isBypass: false,
		status: item.status,
		verdict: item.verdict,
		exchange: hasBaseExchange ? item.exchange : buildFallbackExchange(item, { targetUrl: targetUrl }),
		captured: hasBaseExchange,
	};
	if (baseCacheHit) baseVariant.cacheHit = baseCacheHit;
	variants.push(baseVariant);

	return variants;
}
