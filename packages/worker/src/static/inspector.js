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

var INSPECTOR_SENSITIVE_PARAMS = ['token', 'key', 'auth', 'api_key', 'apikey', 'secret'];

function inspectorRedactHeaders(headers) {
	if (!headers) return {};
	var redacted = {};
	var keys = Object.keys(headers);
	for (var i = 0; i < keys.length; i++) {
		var key = keys[i];
		if (INSPECTOR_SENSITIVE_HEADERS.has(key.toLowerCase())) {
			redacted[key] = '[REDACTED]';
		} else {
			redacted[key] = headers[key];
		}
	}
	return redacted;
}

function inspectorRedactUrl(urlStr) {
	if (!urlStr) return urlStr;
	try {
		var hasPayloadPlaceholder = urlStr.indexOf('{PAYLOAD}') !== -1;
		var tempUrlStr = hasPayloadPlaceholder ? urlStr.replace(/\{PAYLOAD\}/g, 'TEMP_PAYLOAD') : urlStr;
		var url = new URL(tempUrlStr);
		var changed = false;

		if (url.password) {
			url.password = '[REDACTED]';
			changed = true;
		}

		var params = new URLSearchParams(url.search);
		params.forEach(function (_value, key) {
			var lower = key.toLowerCase();
			for (var i = 0; i < INSPECTOR_SENSITIVE_PARAMS.length; i++) {
				if (lower.indexOf(INSPECTOR_SENSITIVE_PARAMS[i]) !== -1) {
					params.set(key, '[REDACTED]');
					changed = true;
					break;
				}
			}
		});

		if (changed) {
			url.search = params.toString();
		}

		var result = url.toString();
		if (hasPayloadPlaceholder) {
			result = result.replace(/TEMP_PAYLOAD/g, '{PAYLOAD}');
		}
		return result;
	} catch (_e) {
		return urlStr;
	}
}

function shellQuote(value) {
	var str = String(value == null ? '' : value);
	if (/[\x00-\x1f\x7f]/.test(str)) {
		var out = "$'";
		for (var i = 0; i < str.length; i++) {
			var ch = str[i];
			var code = str.charCodeAt(i);
			if (ch === '\\') out += '\\\\';
			else if (ch === "'") out += "\\'";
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
	var parts = ['curl', '-i'];

	if (options && options.followRedirect === true) {
		parts.push('-L');
	}

	var rawUrl = String(req.url == null ? '' : req.url);
	if (inspectorNeedsPathAsIs(rawUrl)) {
		parts.push('--path-as-is');
	}

	var method = String(req.method || 'GET').trim() || 'GET';
	if (method !== 'GET') {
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
	var lines = [method + ' ' + pathAndQuery + ' HTTP/1.1'];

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
			hits.push({
				kind: 'ua',
				label: 'UA bypass: ' + (uh.name || 'Bot'),
				status: uh.status,
				verdict: uh.verdict,
				headerName: 'User-Agent',
				headerValue: uh.userAgent || '',
				exchange: uh.exchange,
				raw: uh,
			});
		}
	}
	if (r.ipHeaderBypass && r.ipHeaderBypass.bypassed) {
		var ipHits = r.ipHeaderBypass.hits || [];
		for (var j = 0; j < ipHits.length; j++) {
			var ih = ipHits[j];
			var hName = ih.headerName != null ? ih.headerName : (ih.header != null ? ih.header : '');
			var hVal = ih.headerValue != null ? ih.headerValue : (ih.value != null ? ih.value : '');
			hits.push({
				kind: 'ip',
				label: 'IP bypass: ' + hName + ': ' + hVal,
				status: ih.status,
				verdict: ih.verdict,
				headerName: hName,
				headerValue: hVal,
				exchange: ih.exchange,
				raw: ih,
			});
		}
	}
	if (r.hostPortBypass && r.hostPortBypass.bypassed) {
		var hpHits = r.hostPortBypass.hits || [];
		for (var k = 0; k < hpHits.length; k++) {
			var hh = hpHits[k];
			hits.push({
				kind: 'host-port',
				label: 'Host:port bypass: ' + (hh.host || ''),
				status: hh.status,
				verdict: hh.verdict,
				headerName: 'Host',
				headerValue: hh.host || '',
				exchange: hh.exchange,
				raw: hh,
			});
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
		return {
			status: r.status,
			isRedirect: Boolean(r.is_redirect),
			bypassed: false,
			baselineStatus: r.status,
			primaryHit: null,
		};
	}
	var hits = getBypassHits(r);
	var primaryHit = inspectorSelectPrimaryBypassHit(hits);
	if (!primaryHit) {
		return {
			status: r.status,
			isRedirect: Boolean(r.is_redirect),
			bypassed: false,
			baselineStatus: r.status,
			primaryHit: null,
		};
	}
	var effNum = parseInt(String(primaryHit.status), 10);
	return {
		status: primaryHit.status,
		isRedirect: !isNaN(effNum) && effNum >= 300 && effNum < 400,
		bypassed: true,
		baselineStatus: r.status,
		primaryHit: primaryHit,
	};
}

function shouldShowResultRow(rowMeta, filterState) {
	var checkedSet = filterState.checkedStatuses instanceof Set
		? filterState.checkedStatuses
		: new Set(Array.from(filterState.checkedStatuses || [], function (s) { return String(s); }));
	var statusVisible = checkedSet.has(String(rowMeta.status));
	var isAnyBypass = rowMeta.isUaBypass || rowMeta.isIpBypass || rowMeta.isHostPortBypass;
	if (!isAnyBypass || !filterState.hasBypassFilterUI) {
		return statusVisible;
	}
	return Boolean(
		(rowMeta.isUaBypass && filterState.uaFilterOn) ||
		(rowMeta.isIpBypass && filterState.ipFilterOn) ||
		(rowMeta.isHostPortBypass && filterState.hostPortFilterOn),
	);
}

function stripExchangeFromResult(r) {
	if (!r || typeof r !== 'object') return r;
	var copy = Object.assign({}, r);
	delete copy.exchange;
	var fields = ['userAgentBypass', 'ipHeaderBypass', 'hostPortBypass'];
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

	var request = {
		method: method,
		url: inspectorRedactUrl(reqUrl),
		headers: inspectorRedactHeaders(headers),
	};
	if (body !== undefined && body !== '') {
		request.body = body;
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
			variants.push({
				id: 'bypass-' + j,
				label: h.label,
				isBypass: true,
				status: h.status,
				verdict: h.verdict,
				exchange: hasExchange ? h.exchange : buildFallbackExchange(item, { targetUrl: targetUrl, hit: h }),
				captured: hasExchange,
			});
		}
	}

	var hasBaseExchange = Boolean(item && item.exchange && item.exchange.request);
	var baseLabel = hits.length > 0 ? 'Initial blocked (' + item.status + ')' : 'Initial request (' + item.status + ')';
	variants.push({
		id: 'baseline',
		label: baseLabel,
		isBypass: false,
		status: item.status,
		verdict: item.verdict,
		exchange: hasBaseExchange ? item.exchange : buildFallbackExchange(item, { targetUrl: targetUrl }),
		captured: hasBaseExchange,
	});

	return variants;
}
