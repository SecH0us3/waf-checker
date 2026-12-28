const safeStorage = {
	getItem(key) {
		try {
			return localStorage.getItem(key);
		} catch {
			return null;
		}
	},
	setItem(key, value) {
		try {
			localStorage.setItem(key, value);
		} catch {}
	},
	removeItem(key) {
		try {
			localStorage.removeItem(key);
		} catch {}
	},
};

/** Mirrors the server's challengeUrlFor(): the challenge is origin-relative, so
 *  appending it to a target that has a path would instruct the wrong location. */
function challengeFileFor(target) {
	try {
		return new URL(target).origin + '/.well-known/secmy-check.txt';
	} catch {
		return '/.well-known/secmy-check.txt';
	}
}

// Finding severity (set by the core on each result, see scoreFinding).
const SEVERITY_STYLE = {
	critical: 'background:#6f42c1;color:#fff',
	high: 'background:#dc3545;color:#fff',
	medium: 'background:#fd7e14;color:#fff',
	low: 'background:#ffc107;color:#212529',
};
const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3 };

function isCacheSeverityLowered(r, eff) {
	if (!r || !r.severity) return false;
	if (eff && eff.bypassed) return false;
	if (
		(r.userAgentBypass && r.userAgentBypass.bypassed) ||
		(r.ipHeaderBypass && r.ipHeaderBypass.bypassed) ||
		(r.hostPortBypass && r.hostPortBypass.bypassed) ||
		(r.httpVersionBypass && r.httpVersionBypass.bypassed)
	) {
		return false;
	}
	if (r.openRedirect) return false;
	return Boolean(r.cacheHit && r.cacheHit.hit === true);
}

function severityBadge(severity, score) {
	if (!SEVERITY_STYLE[severity]) return '';
	const title = score !== undefined ? ` title="Severity score ${Number(score).toFixed(1)} / 10"` : '';
	return `<span class="badge ms-2" style="${SEVERITY_STYLE[severity]}"${title}>${severity.toUpperCase()}</span>`;
}

/** Findings grouped by category, most severe first (the core's prioritizeFindings also splits each category by finding kind). */
function fixFirstGroups(results, limit = 5) {
	const groups = new Map();
	for (const r of results) {
		if (!r.severity || r.severityScore === undefined) continue;
		const g = groups.get(r.category) || { category: r.category, severity: r.severity, score: r.severityScore, count: 0, example: r.payload };
		g.count++;
		if (r.severityScore > g.score) {
			g.score = r.severityScore;
			g.severity = r.severity;
			g.example = r.payload;
		}
		groups.set(r.category, g);
	}
	return [...groups.values()].sort((a, b) => b.score - a.score || b.count - a.count || a.category.localeCompare(b.category)).slice(0, limit);
}

function escapeHtml(str) {
	return String(str ?? '')
		.replace(/&/g, '&amp;')
		.replace(/</g, '&lt;')
		.replace(/>/g, '&gt;')
		.replace(/"/g, '&quot;')
		.replace(/'/g, '&#39;');
}

// If the user typed a bare domain (no scheme), default to https:// so the scan
// targets a real URL. Also satisfies <input type="url"> validation, which
// rejects a scheme-less value.
function normalizeUrl(raw) {
	const v = (raw || '').trim();
	if (!v) return v;
	if (/^[a-z][a-z0-9+.\-]*:\/\//i.test(v)) return v; // already has scheme://
	if (v.startsWith('//')) return 'https:' + v; // protocol-relative
	return 'https://' + v;
}

// Reads the URL input, prepends the protocol when missing, reflects the
// normalized value back into the field so the user sees it, and returns it.
function getNormalizedUrlInput() {
	const el = document.getElementById('url');
	if (!el) return '';
	const norm = normalizeUrl(el.value);
	if (norm !== el.value) el.value = norm;
	return norm;
}

// Mirrors the URL input into an overlay so the protocol ("https://") can be
// shown in green while the rest of the URL keeps the default text color.
function initUrlHighlight() {
	const el = document.getElementById('url');
	const field = el && el.closest('.url-field');
	const text = field && field.querySelector('.url-highlight-text');
	if (!text) return;

	const render = () => {
		const v = el.value;
		const m = v.match(/^[a-z][a-z0-9+.\-]*:\/\//i);
		text.textContent = '';
		if (m) {
			const proto = document.createElement('span');
			proto.className = 'url-protocol';
			proto.textContent = m[0];
			text.appendChild(proto);
		}
		text.appendChild(document.createTextNode(m ? v.slice(m[0].length) : v));
		syncScroll();
	};
	const syncScroll = () => {
		text.style.transform = `translateX(${-el.scrollLeft}px)`;
	};

	// Programmatic assignments (restore from storage, normalization on blur)
	// don't fire 'input', so hook the value setter too.
	const desc = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
	Object.defineProperty(el, 'value', {
		configurable: true,
		get() {
			return desc.get.call(this);
		},
		set(v) {
			desc.set.call(this, v);
			render();
		},
	});

	el.addEventListener('input', render);
	['scroll', 'keyup', 'keydown', 'click', 'select', 'focus', 'blur'].forEach((evt) =>
		el.addEventListener(evt, () => requestAnimationFrame(syncScroll)),
	);
	field.classList.add('has-highlight');
	render();
}

let currentAbortController = null;
function cancelCurrentScan() {
    if (currentAbortController) {
        currentAbortController.abort();
        currentAbortController = null;
        const cancelBtn = document.getElementById('cancelBtn');
        if (cancelBtn) cancelBtn.style.display = 'none';
    }
}

function getStatusClass(status, is_redirect, falsePositiveMode = false) {
	const codeNum = parseInt(status, 10);
	if (!isNaN(codeNum) && (is_redirect || codeNum === 405)) return 'status-redirect';

	if (falsePositiveMode) {
		// In false positive mode: 200 = good (green), 403 = bad (red)
		if (!isNaN(codeNum) && ((codeNum >= 200 && codeNum < 300) || (codeNum >= 500 && codeNum < 600))) return 'status-green';
		if (codeNum === 403) return 'status-red';
	} else {
		// Normal mode: 403 = good (green), 200 = bad (red)
		if (codeNum === 403) return 'status-green';
		if (!isNaN(codeNum) && ((codeNum >= 200 && codeNum < 300) || (codeNum >= 500 && codeNum < 600))) return 'status-red';
	}

	if (!isNaN(codeNum) && codeNum >= 400 && codeNum < 500) return 'status-orange';
	return 'status-gray';
}

function renderSummary(results, falsePositiveMode = false) {
	if (!results || !results.length) return '';
	const statusCounter = {};
	for (const r of results) {
		const eff = getEffectiveDisplayStatus(r, falsePositiveMode);
		const key = String(eff.status);
		statusCounter[key] = (statusCounter[key] || 0) + 1;
	}
	const totalRequests = results.length;
	// px-3 insets the legend + status bars to align with the banner text, while
	// the results table below stays full-width against the edges.
	let html = `<div class='mb-3 px-3'>`;
	// Compact inline mode legend sitting directly above the status bars.
	html += falsePositiveMode
		? `<div class='results-legend text-muted small mb-2 d-flex align-items-center flex-wrap gap-2'>
        <span class='fw-semibold'>🔍 False Positive Test</span>
        <span class='text-success'>● 200 = allowed</span>
        <span class='text-danger'>● 403 = blocked</span>
      </div>`
		: `<div class='results-legend text-muted small mb-2 d-flex align-items-center flex-wrap gap-2'>
        <span class='fw-semibold'>🛡️ Security Test</span>
        <span class='text-danger'>● 200 = bypass</span>
        <span class='text-success'>● 403 = blocked</span>
        <button type='button' class='btn btn-link btn-sm p-0 align-baseline text-decoration-none legend-info' data-bs-toggle='modal' data-bs-target='#securityTestModal' title='What do 200 / 403 mean?'>ⓘ</button>
      </div>`;
	html += `<div class='d-flex align-items-left mb-1'><div class='min-width-112'><label><input type='checkbox' id='statusSelectAll' checked class='checkbox-align'> <b>Total</b></label></div><div class='status-bar status-bar-total'>${totalRequests}</div></div>`;
	for (const code of Object.keys(statusCounter).sort()) {
		const percent = totalRequests ? (statusCounter[code] / totalRequests) * 100 : 0;
		const status_class = getStatusClass(code, parseInt(code, 10) >= 300 && parseInt(code, 10) < 400, falsePositiveMode);
		const safeCode = escapeHtml(code);
		html += `<div class='d-flex align-items-left mb-1'><div class='min-width-112'><label><input type='checkbox' class='status-filter-checkbox checkbox-align' data-status='${safeCode}' checked> <b>Status ${safeCode}</b></label></div><div class='status-bar ${status_class}' style='width:${percent.toFixed(2)}%;'>${statusCounter[code]}</div></div>`;
	}
	// Legitimate User-Agent, Trusted IP Header, and Host:port bypasses are also
	// surfaced as quick-filter bars in red alongside the effective status bars.
	if (!falsePositiveMode) {
		const uaBypassCount = results.filter((r) => r.userAgentBypass && r.userAgentBypass.bypassed).length;
		if (uaBypassCount > 0) {
			const percent = totalRequests ? (uaBypassCount / totalRequests) * 100 : 0;
			html += `<div class='d-flex align-items-left mb-1'><div class='min-width-112'><label><input type='checkbox' id='uaBypassFilter' class='ua-bypass-filter-checkbox checkbox-align' checked> <b title='Requests blocked with a normal User-Agent that reached the origin when spoofing a trusted bot'>🕵️ UA bypass</b></label></div><div class='status-bar status-bar-bypass' style='width:${percent.toFixed(2)}%;'>${uaBypassCount}</div></div>`;
		}
		const ipBypassCount = results.filter((r) => r.ipHeaderBypass && r.ipHeaderBypass.bypassed).length;
		if (ipBypassCount > 0) {
			const percent = totalRequests ? (ipBypassCount / totalRequests) * 100 : 0;
			html += `<div class='d-flex align-items-left mb-1'><div class='min-width-112'><label><input type='checkbox' id='ipBypassFilter' class='ip-bypass-filter-checkbox checkbox-align' checked> <b title='Requests blocked normally that reached the origin when spoofing trusted proxy IP headers'>🌐 IP bypass</b></label></div><div class='status-bar status-bar-bypass' style='width:${percent.toFixed(2)}%;'>${ipBypassCount}</div></div>`;
		}
		const hostPortBypassCount = results.filter((r) => r.hostPortBypass && r.hostPortBypass.bypassed).length;
		if (hostPortBypassCount > 0) {
			const percent = totalRequests ? (hostPortBypassCount / totalRequests) * 100 : 0;
			html += `<div class='d-flex align-items-left mb-1'><div class='min-width-112'><label><input type='checkbox' id='hostPortBypassFilter' class='host-port-bypass-filter-checkbox checkbox-align' checked> <b title='Requests blocked normally that reached the origin when appending the explicit default port to Host (e.g. example.com:443)'>🔌 Host:port bypass</b></label></div><div class='status-bar status-bar-bypass' style='width:${percent.toFixed(2)}%;'>${hostPortBypassCount}</div></div>`;
		}
		const httpVersionBypassCount = results.filter((r) => r.httpVersionBypass && r.httpVersionBypass.bypassed).length;
		if (httpVersionBypassCount > 0) {
			const percent = totalRequests ? (httpVersionBypassCount / totalRequests) * 100 : 0;
			html += `<div class='d-flex align-items-left mb-1'><div class='min-width-112'><label><input type='checkbox' id='httpVersionBypassFilter' class='http-version-bypass-filter-checkbox checkbox-align' checked> <b title='Requests blocked over HTTP/1.1 that reached the origin over an alternate HTTP protocol version (HTTP/2 or HTTP/1.0)'>⚡ HTTP version bypass</b></label></div><div class='status-bar status-bar-bypass' style='width:${percent.toFixed(2)}%;'>${httpVersionBypassCount}</div></div>`;
		}
	}
	html += `</div>`;
	return html;
}

function renderReport(results, falsePositiveMode = false) {
	if (!results || results.length === 0) return '';
	if (typeof window !== 'undefined') {
		window._lastRenderedResults = results;
		window._lastRenderedFalsePositive = falsePositiveMode;
	}
	let html = '';

	// The test-mode indicator + status legend are rendered as a compact inline
	// caption directly above the status bars (see renderSummary), instead of a
	// standalone coloured block, to keep the results header uncluttered.

	// Baseline origin-blocked warning: when benign baseline requests already return 403/406
	// with an identical body structure, "blocked" results may be origin auth/RBAC rather than WAF.
	if (!falsePositiveMode) {
		const originBlockedCount = results.filter((r) => r.baselineNote === 'origin_blocked').length;
		if (originBlockedCount > 0) {
			html += `<div class="alert alert-warning d-flex align-items-start gap-2 mb-3" role="alert">
      <span style="font-size:1.4rem;line-height:1;">⚠️</span>
      <div>
        <strong>Origin Baseline Returns 403/406 (${originBlockedCount} inconclusive)</strong>
        <div class="small mt-1">A benign baseline request returned the same 403/406 response structure as ${originBlockedCount} attack probe(s). The target endpoint likely requires authentication or blocks all unauthenticated traffic at the origin — these responses are not confirmed WAF blocks.</div>
      </div>
    </div>`;
		}
	}

	// Baseline challenged: the benign request already hit a bot-management challenge,
	// so challenged attack probes are inconclusive rather than protected.
	if (!falsePositiveMode) {
		const challengedBaselineCount = results.filter((r) => r.baselineNote === 'challenged_on_benign').length;
		if (challengedBaselineCount > 0) {
			html += `<div class="alert alert-warning d-flex align-items-start gap-2 mb-3" role="alert">
      <span style="font-size:1.4rem;line-height:1;">⚠️</span>
      <div>
        <strong>Baseline Request Was Challenged (${challengedBaselineCount} inconclusive)</strong>
        <div class="small mt-1">A benign baseline request already received a bot-management CAPTCHA/JS challenge, so ${challengedBaselineCount} challenged attack probe(s) say nothing about payload filtering. Scan from an allow-listed IP or with a session cookie that passes the challenge to test the WAF itself.</div>
      </div>
    </div>`;
		}
	}

	// Fix-first panel: the few categories to work on first, by severity.
	if (!falsePositiveMode) {
		const groups = fixFirstGroups(results);
		if (groups.length > 0) {
			const counts = { critical: 0, high: 0, medium: 0, low: 0 };
			for (const r of results) if (counts[r.severity] !== undefined) counts[r.severity]++;
			const countLine = Object.entries(counts)
				.filter(([, n]) => n > 0)
				.map(([sev, n]) => `${severityBadge(sev).replace(' ms-2', ' me-1')}${n}`)
				.join('<span class="mx-2"></span>');
			const rows = groups
				.map(
					(g, i) =>
						`<li class="mb-1">${i + 1}.${severityBadge(g.severity, g.score)} <strong>${escapeHtml(g.category)}</strong> — ${g.count} finding(s) <span class="text-muted small">e.g. <code>${escapeHtml(String(g.example).slice(0, 70))}</code></span></li>`,
				)
				.join('');
			html += `<div class="alert alert-light border mb-3" role="region" aria-label="Fix first">
      <div class="d-flex flex-wrap align-items-center gap-2 mb-2"><strong>🎯 Fix First</strong><span class="small">${countLine}</span></div>
      <ol class="list-unstyled small mb-0">${rows}</ol>
    </div>`;
		}
	}

	// Bot-management challenge notice: some probes were met with an interactive
	// CAPTCHA/JS interstitial rather than an outright deny. These count as protected
	// against automation, but the mitigation is challenge-based and bypassable with a
	// real browser or a CAPTCHA solver, so they warrant their own call-out.
	if (!falsePositiveMode) {
		const challengeResults = results.filter((r) => r.verdict === 'challenge');
		if (challengeResults.length > 0) {
			html += `<div class="alert alert-info d-flex align-items-start gap-2 mb-3" role="alert">
      <span style="font-size:1.4rem;line-height:1;">🧩</span>
      <div>
        <strong>Bot-Management Challenge (${challengeResults.length} challenged)</strong>
        <div class="small mt-1">${challengeResults.length} attack probe(s) were met with an interactive CAPTCHA/JS challenge instead of a hard block. Automated requests are stopped, but a real browser or a CAPTCHA solver may clear the challenge and reach the origin — do not treat these as a definitive block.</div>
      </div>
    </div>`;
		}
	}

	// Legitimate User-Agent allow-list bypass alert. Distinct from the virtual-patch
	// banner: a UA allow-list bypass isn't fixed by a payload regex rule, so it gets
	// its own call-to-action (stop trusting the User-Agent header).
	if (!falsePositiveMode) {
		const uaBypasses = results.filter((r) => r.userAgentBypass && r.userAgentBypass.bypassed);
		if (uaBypasses.length > 0) {
			const botSet = new Set();
			uaBypasses.forEach((r) => (r.userAgentBypass.hits || []).forEach((h) => botSet.add(h.name)));
			const bots = Array.from(botSet).slice(0, 6).map((n) => escapeHtml(n)).join(', ');
			const moreBots = botSet.size > 6 ? `, +${botSet.size - 6}` : '';
			html += `<div class="alert alert-danger d-flex align-items-start gap-2 mb-3" role="alert">
      <span style="font-size:1.4rem;line-height:1;">🕵️</span>
      <div>
        <strong>User-Agent Allow-List Bypass Detected (${uaBypasses.length})</strong>
        <div class="small mt-1">${uaBypasses.length} attack request(s) were blocked with a normal User-Agent, but reached the origin once the request claimed to be a trusted bot (${bots}${moreBots}). The WAF (or origin) is trusting a spoofable User-Agent header.</div>
        <div class="small mt-1"><b>Remediation:</b> never allow-list by User-Agent alone — verify legitimate crawlers by reverse-DNS / published IP ranges, and keep WAF rules applied to trusted bots.</div>
      </div>
    </div>`;
		}

		const ipBypasses = results.filter((r) => r.ipHeaderBypass && r.ipHeaderBypass.bypassed);
		if (ipBypasses.length > 0) {
			const hdrSet = new Set();
			ipBypasses.forEach((r) =>
				(r.ipHeaderBypass.hits || []).forEach((h) => {
					const hName = h.headerName ?? h.header ?? '';
					const hVal = h.headerValue ?? h.value ?? '';
					hdrSet.add(`${hName}: ${hVal}`);
				}),
			);
			const hdrs = Array.from(hdrSet).slice(0, 5).map((n) => escapeHtml(n)).join(', ');
			const moreHdrs = hdrSet.size > 5 ? `, +${hdrSet.size - 5}` : '';
			html += `<div class="alert alert-danger d-flex align-items-start gap-2 mb-3" role="alert">
      <span style="font-size:1.4rem;line-height:1;">🌐</span>
      <div>
        <strong>Trusted IP Header Allow-List Bypass Detected (${ipBypasses.length})</strong>
        <div class="small mt-1">${ipBypasses.length} attack request(s) were blocked normally, but reached the origin when spoofing proxy/forwarding headers (${hdrs}${moreHdrs}). The WAF or reverse proxy trusts client-supplied IP headers.</div>
        <div class="small mt-1"><b>Remediation:</b> strip or overwrite untrusted forwarding headers (<code>X-Forwarded-For</code>, <code>X-Real-IP</code>, <code>True-Client-IP</code>, etc.) at the edge and only trust proxy headers from verified upstream load-balancer IPs.</div>
      </div>
    </div>`;
		}

		const hostPortBypasses = results.filter((r) => r.hostPortBypass && r.hostPortBypass.bypassed);
		if (hostPortBypasses.length > 0) {
			const hostSet = new Set();
			hostPortBypasses.forEach((r) => (r.hostPortBypass.hits || []).forEach((h) => hostSet.add(h.host)));
			const hosts = Array.from(hostSet).slice(0, 5).map((n) => escapeHtml(n)).join(', ');
			const moreHosts = hostSet.size > 5 ? `, +${hostSet.size - 5}` : '';
			html += `<div class="alert alert-danger d-flex align-items-start gap-2 mb-3" role="alert">
      <span style="font-size:1.4rem;line-height:1;">🔌</span>
      <div>
        <strong>Host:Port Rule Bypass Detected (${hostPortBypasses.length})</strong>
        <div class="small mt-1">${hostPortBypasses.length} attack request(s) were blocked normally, but reached the origin when appending the default port to the <code>Host</code> header (${hosts}${moreHosts}). The WAF rule is matching the raw <code>Host</code> string strictly without normalizing default ports.</div>
        <div class="small mt-1"><b>Remediation:</b> normalize the <code>Host</code> header (strip <code>:80</code>/<code>:443</code> or match hostname without port) in WAF rules before evaluating conditions.</div>
      </div>
    </div>`;
		}

		const httpVersionBypasses = results.filter((r) => r.httpVersionBypass && r.httpVersionBypass.bypassed);
		if (httpVersionBypasses.length > 0) {
			const versionSet = new Set();
			httpVersionBypasses.forEach((r) => (r.httpVersionBypass.hits || []).forEach((h) => versionSet.add(h.version)));
			const versions = Array.from(versionSet).slice(0, 5).map((n) => escapeHtml(n)).join(', ');
			const moreVersions = versionSet.size > 5 ? `, +${versionSet.size - 5}` : '';
			html += `<div class="alert alert-danger d-flex align-items-start gap-2 mb-3" role="alert">
      <span style="font-size:1.4rem;line-height:1;">⚡</span>
      <div>
        <strong>HTTP Version Bypass Detected (${httpVersionBypasses.length})</strong>
        <div class="small mt-1">${httpVersionBypasses.length} attack request(s) were blocked over HTTP/1.1, but reached the origin over alternate HTTP protocol version(s) (${versions}${moreVersions}). WAF rules are not enforced consistently across protocol versions.</div>
        <div class="small mt-1"><b>Remediation:</b> ensure WAF inspection applies uniformly across <code>HTTP/1.0</code>, <code>HTTP/1.1</code>, and <code>HTTP/2</code> (or disable legacy <code>HTTP/1.0</code> if not required).</div>
      </div>
    </div>`;
		}
	}

	// Open redirect: the target sent the client to evil.com (e.g. /%2fevil.com -> //evil.com).
	if (!falsePositiveMode) {
		const openRedirects = results.filter((r) => r.openRedirect);
		if (openRedirects.length > 0) {
			const list = openRedirects
				.slice(0, 5)
				.map((r) => `<code>${escapeHtml(r.payload)}</code> → <code>${escapeHtml(r.openRedirect.location)}</code>`)
				.join(', ');
			const more = openRedirects.length > 5 ? `, +${openRedirects.length - 5}` : '';
			html += `<div class="alert alert-danger d-flex align-items-start gap-2 mb-3" role="alert">
      <span style="font-size:1.4rem;line-height:1;">↪️</span>
      <div>
        <strong>Open Redirect Detected (${openRedirects.length})</strong>
        <div class="small mt-1">The target redirects to an attacker-controlled host: ${list}${more}.</div>
        <div class="small mt-1"><b>Remediation:</b> never build redirect targets from the request path; reject or normalize paths starting with <code>//</code>, <code>/\\</code> or encoded slashes (<code>%2f</code>, <code>%5c</code>) before issuing redirects.</div>
      </div>
    </div>`;
		}
	}

	// Add WAF detection info if available
	if (results.length > 0 && results[0].wafDetected) {
		html += `<div class="alert alert-info py-2 px-3 mb-2">
			<strong>🛡️ WAF Detected:</strong> ${escapeHtml(String(results[0].wafType ?? ''))}
			<small class="text-muted"> (Auto-detection enabled)</small>
		</div>`;
	}

	html += renderSummary(results, falsePositiveMode);
	html += `<div class="card mb-3 mx-3 border-0 bg-subtle p-3 shadow-sm" style="border-radius: 8px;">
		<div class="d-flex align-items-center justify-content-between flex-wrap gap-2">
			<div class="d-flex align-items-center gap-2">
				<span style="font-size: 1.3rem;">⏰</span>
				<div>
					<div class="fw-semibold">Automated Daily WAF Monitoring</div>
					<small class="text-muted">Receive automatic alerts from <code>waf@secmy.app</code> when protection status or bypasses change.</small>
				</div>
			</div>
			<button type="button" class="btn btn-sm btn-outline-primary" onclick="showScheduleModal()">
				🔔 Set Up Daily Monitoring
			</button>
		</div>
	</div>`;
	html += `<div class="results-toolbar mb-2 px-3">
		<input id="resultsSearch" class="form-control form-control-sm results-search" placeholder="🔍 Filter by category, payload, method or status…" oninput="filterResultsTableByStatus()" autocomplete="off">
		<span id="resultsSearchCount" class="results-count"></span>
	</div>`;
	html += `<table cellpadding='5' class='w-100 results-table-modern' id='resultsTable'><thead><tr>` +
		`<th class="vp-sortable" onclick="sortResultsTable(0,'text')">Category<span class="sort-caret"></span></th>` +
		`<th class="vp-sortable text-center" onclick="sortResultsTable(1,'text')">Method<span class="sort-caret"></span></th>` +
		`<th class="vp-sortable text-center" onclick="sortResultsTable(2,'num')">Status<span class="sort-caret"></span></th>` +
		`<th class="vp-sortable text-center" onclick="sortResultsTable(3,'num')">Response Time<span class="sort-caret"></span></th>` +
		`<th>Payload</th>` +
		`</tr></thead><tbody>`;
	for (let idx = 0; idx < results.length; idx++) {
		const r = results[idx];
		const eff = getEffectiveDisplayStatus(r, falsePositiveMode);
		const status_class = getStatusClass(eff.status, eff.isRedirect, falsePositiveMode);
		let codeClass = '';
		if (falsePositiveMode) {
			codeClass = r.status == 200 || r.status == '200' ? ' payload-green' : '';
		} else if (!eff.bypassed) {
			codeClass =
				(r.status == 403 || r.status == '403' || r.blocked === true) && r.baselineNote !== 'origin_blocked' && r.baselineNote !== 'challenged_on_benign'
					? ' payload-green'
					: '';
		}
		const codeNum = parseInt(r.status, 10);
		const isBypass = (r.status == 200 || r.status == '200') && r.blocked !== true && !falsePositiveMode;
		const isMiss = !falsePositiveMode && !isBypass && (codeNum === 404 || (codeNum >= 500 && codeNum < 600));
		let patchBtn = '';
		if (isBypass) {
			patchBtn = `<button type="button" class="btn btn-sm btn-outline-danger py-0 px-1 ms-2" style="font-size:0.7rem;" onclick="showVirtualPatchModal('bypasses')" title="Remediate this bypass (200 OK)">🛡️ Patch</button>`;
		} else if (isMiss) {
			patchBtn = `<button type="button" class="btn btn-sm btn-outline-warning py-0 px-1 ms-2" style="font-size:0.7rem;" onclick="showVirtualPatchModal('misses')" title="Remediate this unprotected vector (WAF Miss: Status ${escapeHtml(String(r.status ?? ''))})">🛡️ Patch</button>`;
		}
		const responseTime = r.responseTime || 0;
		// Legitimate User-Agent bypass: blocked (403) with a normal UA, but let
		// through once the request claimed to be a trusted bot. Highlight loudly.
		let uaBadge = '';
		let uaAttr = '';
		if (r.userAgentBypass && r.userAgentBypass.bypassed) {
			const hits = r.userAgentBypass.hits || [];
			const names = hits.map((h) => h.name);
			const shown = names.slice(0, 3).map((n) => escapeHtml(n)).join(', ');
			const extra = names.length > 3 ? ` (+${names.length - 3})` : '';
			const originStatus = escapeHtml(String(hits.length ? hits[0].status : ''));
			const tested = escapeHtml(String(r.userAgentBypass.tested ?? ''));
			const title =
				`Blocked with a normal User-Agent (${escapeHtml(String(r.status ?? ''))}), but reached the origin (status ${originStatus}) ` +
				`when the request claimed to be a trusted bot: ${escapeHtml(names.join(', '))}. ` +
				`Probing stopped at the first bypass${tested ? ` after ${tested} identity/identities` : ''}.`;
			uaBadge = `<span class="badge bg-danger ms-2" title="${title}">🕵️ UA bypass via ${shown}${extra}</span>`;
			uaAttr = " data-ua-bypass='1'";
		}
		let ipBadge = '';
		let ipAttr = '';
		if (r.ipHeaderBypass && r.ipHeaderBypass.bypassed) {
			const hits = r.ipHeaderBypass.hits || [];
			const names = hits.map((h) => `${h.headerName ?? h.header ?? ''}: ${h.headerValue ?? h.value ?? ''}`);
			const shown = names.slice(0, 2).map((n) => escapeHtml(n)).join(', ');
			const extra = names.length > 2 ? ` (+${names.length - 2})` : '';
			const originStatus = escapeHtml(String(hits.length ? hits[0].status : ''));
			const tested = escapeHtml(String(r.ipHeaderBypass.tested ?? ''));
			const title =
				`Blocked normally, but reached the origin (status ${originStatus}) ` +
				`when spoofing trusted IP header(s): ${escapeHtml(names.join(', '))}. ` +
				`Probing stopped at the first bypass${tested ? ` after ${tested} header(s)` : ''}.`;
			ipBadge = `<span class="badge bg-danger ms-2" title="${title}">🌐 IP bypass via ${shown}${extra}</span>`;
			ipAttr = " data-ip-bypass='1'";
		}
		let hostPortBadge = '';
		let hostPortAttr = '';
		if (r.hostPortBypass && r.hostPortBypass.bypassed) {
			const hits = r.hostPortBypass.hits || [];
			const hosts = hits.map((h) => h.host);
			const shown = hosts.slice(0, 2).map((n) => escapeHtml(n)).join(', ');
			const extra = hosts.length > 2 ? ` (+${hosts.length - 2})` : '';
			const originStatus = escapeHtml(String(hits.length ? hits[0].status : ''));
			const title =
				`Blocked normally, but reached the origin (status ${originStatus}) ` +
				`when appending the default port to the Host header: ${escapeHtml(hosts.join(', '))}.`;
			hostPortBadge = `<span class="badge bg-danger ms-2" title="${title}">🔌 Host:port bypass via ${shown}${extra}</span>`;
			hostPortAttr = " data-host-port-bypass='1'";
		}
		let httpVersionBadge = '';
		let httpVersionAttr = '';
		if (r.httpVersionBypass && r.httpVersionBypass.bypassed) {
			const hits = r.httpVersionBypass.hits || [];
			const versions = hits.map((h) => h.version);
			const shown = versions.slice(0, 2).map((n) => escapeHtml(n)).join(', ');
			const extra = versions.length > 2 ? ` (+${versions.length - 2})` : '';
			const originStatus = escapeHtml(String(hits.length ? hits[0].status : ''));
			const title =
				`Blocked over HTTP/1.1, but reached the origin (status ${originStatus}) ` +
				`over alternate HTTP protocol version(s): ${escapeHtml(versions.join(', '))}.`;
			httpVersionBadge = `<span class="badge bg-danger ms-2" title="${title}">⚡ ${shown}${extra} bypass</span>`;
			httpVersionAttr = " data-http-version-bypass='1'";
		}
		let baselineBadge = '';
		if (r.baselineNote === 'origin_blocked') {
			baselineBadge = `<span class="badge bg-warning text-dark ms-2" title="Matches benign baseline 403/406 response — likely origin authentication/RBAC rather than WAF block">⚠️ Origin 403</span>`;
		} else if (r.baselineNote === 'challenged_on_benign') {
			baselineBadge = `<span class="badge bg-warning text-dark ms-2" title="The benign baseline request got the same bot-management challenge — the bot manager stops every scripted client, so this says nothing about payload filtering">⚠️ Challenged on baseline</span>`;
		} else if (r.baselineNote === 'custom_block_page') {
			baselineBadge = `<span class="badge bg-success ms-2" title="Soft-block detected: status ${escapeHtml(String(r.status ?? ''))} returned a WAF security block page">🛡️ Soft Block</span>`;
		}
		let redirectBadge = '';
		if (r.openRedirect && !falsePositiveMode) {
			redirectBadge = `<span class="badge bg-danger ms-2" title="Response redirects to ${escapeHtml(r.openRedirect.target)}">↪️ Open redirect → ${escapeHtml(r.openRedirect.location)}</span>`;
		}
		// Bot-management challenge: the request was stopped by an interactive
		// CAPTCHA/JS interstitial (bypassable with a real browser/solver) rather than
		// an outright deny. Surfaced as its own badge so it is not read as a hard block.
		let challengeBadge = '';
		if (r.verdict === 'challenge') {
			challengeBadge = `<span class="badge bg-info text-dark ms-2" title="Bot-management challenge (CAPTCHA/JS interstitial): the automated request was stopped, but the mitigation is challenge-based and bypassable with a real browser or a CAPTCHA solver.">🧩 Challenge</span>`;
		}
		let cacheBadge = '';
		if (!falsePositiveMode && eff.cacheHit && eff.cacheHit.hit) {
			const agePart = eff.cacheHit.ageSeconds ? `, age ${eff.cacheHit.ageSeconds}s` : '';
			const severityPart = isCacheSeverityLowered(r, eff) ? '; severity lowered.' : '.';
			const cacheTitle = `${eff.cacheHit.indicator}${agePart} — Served from CDN cache — request may not have reached the origin server${severityPart}`;
			cacheBadge = `<span class="badge ms-2 cache-hit-badge" title="${escapeHtml(cacheTitle)}">📦 Cache HIT</span>`;
		}
		const hasBypassOrRedirect = Boolean(uaBadge || ipBadge || hostPortBadge || httpVersionBadge || redirectBadge);
		const rowClass = hasBypassOrRedirect ? 'result-row-clickable ua-bypass-row' : 'result-row-clickable';
		const safeEffStatus = escapeHtml(String(eff.status ?? ''));
		const safeBaseStatus = escapeHtml(String(r.status ?? ''));
		const statusCellHtml = eff.bypassed
			? `${safeEffStatus}<div class='bypass-orig-status' title='Initially blocked with ${safeBaseStatus}, bypassed with ${safeEffStatus}'>was ${safeBaseStatus}</div>`
			: safeEffStatus;
		const inspectAriaLabel = `Inspect ${r.category ?? ''} ${r.method ?? ''} status ${eff.bypassed ? `${r.status} bypassed to ${eff.status}` : eff.status ?? ''}`;
		const inspectBtn = `<button type="button" class="btn btn-sm btn-outline-secondary py-0 px-1 ms-2 inspect-row-btn" data-inspect-index="${idx}" title="Inspect HTTP request, response and curl command" aria-label="${escapeHtml(inspectAriaLabel)}">🔍 Inspect</button>`;
		html +=
			`<tr data-result-index='${idx}' data-status='${safeEffStatus}' data-baseline-status='${safeBaseStatus}'${uaAttr}${ipAttr}${hostPortAttr}${httpVersionAttr} class='${rowClass}'>` +
			`<td data-label='Category'>${escapeHtml(String(r.category ?? ''))}</td>` +
			`<td class='text-center' data-label='Method'>${escapeHtml(String(r.method ?? ''))}</td>` +
			`<td class='${status_class} text-center' data-label='Status' data-sort-value='${safeEffStatus}'>${statusCellHtml}</td>` +
			`<td class='text-center' data-label='Response Time'>${escapeHtml(String(responseTime))}ms</td>` +
			`<td data-label='Payload'><code class='${codeClass}'>${escapeHtml(r.payload)}</code>${inspectBtn}${patchBtn}${uaBadge}${ipBadge}${hostPortBadge}${httpVersionBadge}${redirectBadge}${challengeBadge}${baselineBadge}${cacheBadge}${falsePositiveMode ? '' : severityBadge(r.severity, r.severityScore)}</td>` +
			`</tr>`;
	}
	html += `</tbody></table>`;
	setTimeout(() => {
		filterResultsTableByStatus();
		const all = document.querySelectorAll('.status-filter-checkbox');
		const checkedCount = Array.from(all).filter((cb) => cb.checked).length;
		const selectAll = document.getElementById('statusSelectAll');
		if (selectAll) {
			selectAll.checked = checkedCount === all.length;
		}
	}, 0);
	return html;
}

// --- PAYLOAD CATEGORIES LOGIC ---
// Ordered by popularity: most common & well-known attacks on top, niche & rare attacks at the bottom
const PAYLOAD_CATEGORIES = [
	// Top Most Common & Critical Web Attacks (OWASP Top 10)
	'SQL Injection',
	'XSS',
	'Command Injection',
	'Path Traversal',
	'SSRF',
	'Local File Inclusion',
	'Sensitive Files',
	'Open Redirect',

	// Modern Application & API Attacks
	'SSTI',
	'XXE',
	'NoSQL Injection',
	'GraphQL Injection',
	'JWT Attack (Header)',
	'JWT Attack (Param)',
	'Prototype Pollution (JSON Body)',
	'Prototype Pollution (URL/Param)',

	// Protocol, Header & Injection Attacks
	'LDAP Injection',
	'CRLF Injection',
	'HTTP Parameter Pollution',
	'User-Agent',
	'IP Bypass',

	// Advanced Infrastructure / Evasion / Smuggling Attacks (Rare & Niche)
	'HTTP Request Smuggling',
	'Web Cache Poisoning',
	'UTF8/Unicode Bypass',
	'WAF Inspection Limit Bypass (Padding)',
];

function renderCategoryCheckboxes() {
	const container = document.getElementById('categoryCheckboxes');
	if (!container) return;
	const existingCheckboxes = container.querySelectorAll ? container.querySelectorAll('input[type=checkbox]') : [];
	if (existingCheckboxes.length === PAYLOAD_CATEGORIES.length) {
		attachHelpButtons();
		return;
	}
	container.innerHTML = '';
	const defaultChecked = ['SQL Injection', 'XSS'];
	PAYLOAD_CATEGORIES.forEach((cat, idx) => {
		const id = 'cat_' + idx;
		const div = document.createElement('div');
		div.className = 'form-check';
		div.innerHTML = `<input class="form-check-input" type="checkbox" value="${cat}" id="${id}"${defaultChecked.includes(cat) ? ' checked' : ''}>
      <label class="form-check-label" for="${id}">${cat}</label>`;
		container.appendChild(div);
	});
	attachHelpButtons();
}

function highlightCategoryCheckboxesByResults(results, falsePositiveMode = false) {
	// False positive mode: highlight categories where 403 occurs (unexpected block)
	// Normal mode: highlight categories where effective status is 200 or a bypass succeeded
	const categoriesWithBadStatus = new Set();
	if (Array.isArray(results)) {
		results.forEach((r) => {
			if (falsePositiveMode) {
				if (r.status === 403 || r.status === '403') {
					categoriesWithBadStatus.add(r.category);
				}
			} else {
				const eff = getEffectiveDisplayStatus(r, falsePositiveMode);
				if (eff.status == 200 || eff.status == '200' || eff.bypassed === true) {
					categoriesWithBadStatus.add(r.category);
				}
			}
		});
	}
	// Iterate through checkboxes and highlight corresponding labels
	const categoryCheckboxes = document.querySelectorAll('#categoryCheckboxes input[type=checkbox]');
	categoryCheckboxes.forEach((cb) => {
		const label = cb.parentElement.querySelector('.form-check-label');
		if (!label) return;
		if (categoriesWithBadStatus.has(cb.value)) {
			label.classList.add('category-label-danger');
		} else {
			label.classList.remove('category-label-danger');
		}
	});
}

// --- Toggle payload template section within Additional Settings ---
function updatePayloadTemplateSection() {
	const methodPOST = document.getElementById('methodPOST');
	const methodPUT = document.getElementById('methodPUT');
	const section = document.getElementById('payloadTemplateSection');
	if (!section) return;
	if ((methodPOST && methodPOST.checked) || (methodPUT && methodPUT.checked)) {
		section.style.display = '';
	} else {
		section.style.display = 'none';
	}
}

// --- Toggle More Settings panel ---
function toggleMoreSettings() {
	const panel = document.getElementById('moreSettingsPanel');
	const button = document.getElementById('moreSettingsToggle');
	if (!panel || !button) return;

	const isVisible = panel.style.display !== 'none';
	if (isVisible) {
		// Start closing animation
		panel.style.maxHeight = panel.scrollHeight + 'px';
		panel.offsetHeight; // Force reflow
		panel.style.maxHeight = '0';
		panel.style.opacity = '0';
		panel.style.transform = 'translateY(-10px)';

		setTimeout(() => {
			panel.style.display = 'none';
		}, 300);

		button.innerHTML = '⚙️';
		safeStorage.setItem('wafchecker_moreSettingsExpanded', 'false');
	} else {
		// Start opening animation
		panel.style.display = '';
		panel.style.maxHeight = '0';
		panel.style.opacity = '0';
		panel.style.transform = 'translateY(-10px)';

		panel.offsetHeight; // Force reflow
		panel.style.maxHeight = panel.scrollHeight + 'px';
		panel.style.opacity = '1';
		panel.style.transform = 'translateY(0)';

		// Clean up after animation
		setTimeout(() => {
			panel.style.maxHeight = '';
		}, 300);

		button.innerHTML = '⚙️';
		safeStorage.setItem('wafchecker_moreSettingsExpanded', 'true');
	}
}

// Update description text based on false positive test mode
function updateDescriptionText() {
	const description = typeof document !== 'undefined' && document.querySelector ? document.querySelector('.description-waf-check') : null;
	if (description) {
		description.innerHTML = `This project helps you check how well your Web Application Firewall (WAF) protects your product against common web attacks. You can also run audits from the command line using: <code>node packages/cli/dist/index.js check &lt;url&gt;</code>`;
	}
}

function togglePaddingSizeSelect() {
	const enablePadding = document.getElementById('enablePadding');
	const wrapper = document.getElementById('paddingSizeWrapper');
	if (enablePadding && wrapper) {
		wrapper.style.display = enablePadding.checked ? 'block' : 'none';
	}
}

// Show/hide the secondary action buttons on mobile (they are collapsed behind
// the ⋯ toggle to keep the header compact). On desktop the row is always shown
// and the toggle is hidden via CSS, so this is a no-op there.
function toggleActionButtons() {
	const row = document.getElementById('actionButtonsRow');
	const btn = document.getElementById('moreActionsToggle');
	if (!row) return;
	const expanded = row.classList.toggle('expanded');
	if (btn) {
		btn.setAttribute('aria-expanded', expanded ? 'true' : 'false');
		btn.textContent = expanded ? '✕' : '⋯';
		btn.title = expanded ? 'Hide actions' : 'More actions';
	}
}

// Shimmering placeholder shown while a scan is in flight.
function showResultsSkeleton() {
	const el = document.getElementById('results');
	if (!el) return;
	let rows = '';
	for (let i = 0; i < 8; i++) {
		const w = 38 + Math.round(Math.random() * 42);
		rows += `<div class="skeleton-row"><span class="sk sk-pill"></span><span class="sk sk-line" style="width:${w}%"></span></div>`;
	}
	el.innerHTML = `<div class="results-skeleton" aria-hidden="true"><div class="sk sk-head"></div>${rows}</div>`;
}

/** Show or hide the virtual-patch banner for a result set (bypasses and unprotected misses). */
function updateVirtualPatchBanner(results, falsePositiveTest) {
	const bypasses = results.filter((r) => r.status === 200 || r.status === '200');
	const misses = results.filter((r) => {
		const s = parseInt(String(r.status), 10);
		return s === 404 || (s >= 500 && s < 600);
	});
	const vpBanner = document.getElementById('virtualPatchBanner');
	const vpCountBadge = document.getElementById('virtualPatchBypassCount');
	const vpTitle = document.getElementById('virtualPatchBannerTitle');
	const vpSubtitle = document.getElementById('virtualPatchBannerSubtitle');
	if (vpBanner && vpCountBadge) {
		if ((bypasses.length > 0 || misses.length > 0) && !falsePositiveTest) {
			if (bypasses.length > 0) {
				vpCountBadge.textContent = bypasses.length;
				if (vpTitle) {
					vpTitle.textContent = misses.length > 0
						? `WAF Bypass(es) & ${misses.length} Unprotected Miss(es) Detected!`
						: 'WAF Bypass(es) Detected!';
				}
				if (vpSubtitle) {
					vpSubtitle.textContent = 'Generate virtual patches to mitigate these bypasses.';
				}
			} else {
				vpCountBadge.textContent = misses.length;
				if (vpTitle) {
					vpTitle.textContent = 'Unprotected Attack Vectors (404/5xx) Detected!';
				}
				if (vpSubtitle) {
					vpSubtitle.textContent = 'These requests reached your origin — generate perimeter rules to block them.';
				}
			}
			vpBanner.style.display = 'flex';
		} else {
			vpBanner.style.display = 'none';
		}
	}
}

// Throttling of the results table re-render while a scan is still paging.
const PROGRESSIVE_RENDER_MIN_INTERVAL_MS = 250;
const PROGRESSIVE_RENDER_COST_FACTOR = 3;

async function fetchResults() {
	const btn = document.getElementById('checkBtn');
	if (!btn) return;

	const url = getNormalizedUrlInput();
	if (!url) {
		alert('Please enter a target URL first (e.g. https://example.com)');
		const urlInput = document.getElementById('url');
		if (urlInput) urlInput.focus();
		return;
	}

	// Collect selected methods — ONLY from .http-methods!
	const methodCheckboxes = document.querySelectorAll('.http-methods input[type=checkbox]');
	const selectedMethods = Array.from(methodCheckboxes)
		.filter((cb) => cb.checked)
		.map((cb) => cb.value);
	if (selectedMethods.length === 0) {
		alert('Please select at least one HTTP method (e.g. GET).');
		return;
	}

	// Collect selected categories
	const categoryCheckboxes = document.querySelectorAll('#categoryCheckboxes input[type=checkbox]');
	const selectedCategories = Array.from(categoryCheckboxes)
		.filter((cb) => cb.checked)
		.map((cb) => cb.value);
	if (selectedCategories.length === 0) {
		alert('Please select at least one attack category from the left panel.');
		return;
	}

	btn.disabled = true;
	btn.innerHTML = '<span class="spinner-border spinner-border-sm me-1" role="status" aria-hidden="true"></span> Scanning...';
	showResultsSkeleton();
	const cancelBtn = document.getElementById('cancelBtn');
	if (cancelBtn) cancelBtn.style.display = 'flex';

	// Create test session
	const sessionId = `session_${Date.now()}_${Math.random().toString(36).substring(2, 9)}`;
	const startTime = new Date().toISOString();

	// Follow redirect
	const followRedirect = document.getElementById('followRedirect')?.checked ? true : false;
	// False positive test
	const falsePositiveTest = document.getElementById('falsePositiveTest')?.checked ? true : false;
	// Case sensitive test
	const caseSensitiveTest = document.getElementById('caseSensitiveTest')?.checked ? true : false;
	// Enhanced payloads
	const enhancedPayloads = document.getElementById('enhancedPayloads')?.checked ? true : false;
	// Use advanced WAF bypass payloads
	const useAdvancedPayloads = document.getElementById('useAdvancedPayloadsCheckbox')?.checked ? true : false;
	// Auto detect WAF
	const autoDetectWAF = document.getElementById('autoDetectWAF')?.checked ? true : false;
	// Use encoding variations
	const useEncodingVariations = document.getElementById('useEncodingVariations')?.checked ? true : false;
	// HTTP Manipulation
	const httpManipulation = document.getElementById('httpManipulation')?.checked ? true : false;
	// Buffer Padding Evasion
	const enablePadding = document.getElementById('enablePadding')?.checked ? true : false;
	const paddingSize = document.getElementById('paddingSizeSelect')?.value || '16kb';
	// Legitimate User-Agent bypass test (on by default). Replays blocked (403)
	// requests as Googlebot/Slackbot/etc. to catch User-Agent allow-list bypasses.
	const spoofUserAgentEl = document.getElementById('spoofUserAgent');
	const spoofUserAgent = spoofUserAgentEl ? spoofUserAgentEl.checked : true;
	// Trusted IP Header bypass test (on by default). Replays blocked (403/406)
	// requests with X-Forwarded-For / X-Real-IP / True-Client-IP.
	const spoofIpHeadersEl = document.getElementById('spoofIpHeaders');
	const spoofIpHeaders = spoofIpHeadersEl ? spoofIpHeadersEl.checked : true;
	const testHostPortBypassEl = document.getElementById('testHostPortBypass');
	const testHostPortBypass = testHostPortBypassEl ? testHostPortBypassEl.checked : false;
	const testHttpVersionBypassEl = document.getElementById('testHttpVersionBypass');
	const testHttpVersionBypass = testHttpVersionBypassEl ? testHttpVersionBypassEl.checked : false;
	// Baseline Calibration (on by default). Captures benign baseline before scanning.
	const calibrateBaselineEl = document.getElementById('calibrateBaseline');
	const calibrateBaseline = calibrateBaselineEl ? calibrateBaselineEl.checked : true;

	// --- Save to localStorage ---
	safeStorage.setItem('wafchecker_url', url);
	safeStorage.setItem('wafchecker_methods', JSON.stringify(selectedMethods));
	safeStorage.setItem('wafchecker_categories', JSON.stringify(selectedCategories));
	safeStorage.setItem('wafchecker_followRedirect', followRedirect ? '1' : '0');
	safeStorage.setItem('wafchecker_falsePositiveTest', falsePositiveTest ? '1' : '0');
	safeStorage.setItem('wafchecker_caseSensitiveTest', caseSensitiveTest ? '1' : '0');
	safeStorage.setItem('wafchecker_enhancedPayloads', enhancedPayloads ? '1' : '0');
	safeStorage.setItem('wafchecker_useAdvancedPayloads', useAdvancedPayloads ? '1' : '0');
	safeStorage.setItem('wafchecker_autoDetectWAF', autoDetectWAF ? '1' : '0');
	safeStorage.setItem('wafchecker_useEncodingVariations', useEncodingVariations ? '1' : '0');
	safeStorage.setItem('wafchecker_httpManipulation', httpManipulation ? '1' : '0');
	safeStorage.setItem('wafchecker_enablePadding', enablePadding ? '1' : '0');
	safeStorage.setItem('wafchecker_paddingSize', paddingSize);
	safeStorage.setItem('wafchecker_spoofUserAgent', spoofUserAgent ? '1' : '0');
	safeStorage.setItem('wafchecker_spoofIpHeaders', spoofIpHeaders ? '1' : '0');
	safeStorage.setItem('wafchecker_testHostPortBypass', testHostPortBypass ? '1' : '0');
	safeStorage.setItem('wafchecker_testHttpVersionBypass', testHttpVersionBypass ? '1' : '0');
	safeStorage.setItem('wafchecker_calibrateBaseline', calibrateBaseline ? '1' : '0');

	// --- Get template and headers ---
	let payloadTemplate = '';
	const templateEl = document.getElementById('payloadTemplate');
	if (templateEl) {
		payloadTemplate = templateEl.value;
		safeStorage.setItem('wafchecker_payloadTemplate', payloadTemplate);
	}

	let customHeaders = '';
	const headersEl = document.getElementById('customHeaders');
	if (headersEl) {
		customHeaders = headersEl.value;
		safeStorage.setItem('wafchecker_customHeaders', customHeaders);
	}

	// Origin IP Override: connect to a known origin IP behind the WAF while still
	// addressing the target by hostname. Empty means no override.
	let originIp = '';
	const originIpEl = document.getElementById('originIp');
	if (originIpEl) {
		originIp = originIpEl.value.trim();
		safeStorage.setItem('wafchecker_originIp', originIp);
	}
	let page = 0;
	let allResults = [];
	// The request that produced this scan (minus paging), so a retest replays the same plan.
	let scanRequestSnapshot = null;
	let detectedWAFType = window.detectedWAF || null;
	let wafDetection = null;
	let cachedBaseline = null;
	// Set once the up-front detection has answered, whatever it found.
	let upfrontDetectionDone = false;
	// Earliest time (performance.now()) the next progressive render may run.
	let nextRenderAt = 0;

	// Auto-detect WAF first if enabled
	if (autoDetectWAF && !detectedWAFType) {
		try {
			const wafResponse = await fetch(`/api/waf-detect?url=${encodeURIComponent(url)}`);
			if (wafResponse.ok) {
				upfrontDetectionDone = true;
				const wafData = await wafResponse.json();
				if (wafData.detection && wafData.detection.detected) {
					detectedWAFType = wafData.detection.wafType;
					window.detectedWAF = detectedWAFType;
					wafDetection = wafData.detection;
					showWAFPanel(wafData);
				}
			}
		} catch (error) {
			console.warn('WAF detection failed, continuing with regular test:', error);
		}
	}

	try {
		currentAbortController = new AbortController();
		let requestErrorMsg = null;
		while (true) {
			const params = new URLSearchParams({
				url,
				methods: selectedMethods.join(','),
				categories: selectedCategories.join(','),
				page: String(page),
				// Small pages so results stream in: with UA probing a blocked item costs
				// up to 17 requests, and nothing renders until a page returns. The server
				// also clamps it to the Worker's per-request subrequest budget.
				pageSize: '15',
				followRedirect: followRedirect ? '1' : '0',
				falsePositiveTest: falsePositiveTest ? '1' : '0',
				caseSensitiveTest: caseSensitiveTest ? '1' : '0',
				enhancedPayloads: enhancedPayloads ? '1' : '0',
				useAdvancedPayloads: useAdvancedPayloads ? '1' : '0',
				// Detection already ran above. With a known type the server reuses it;
				// if detection answered and found nothing, asking the server to detect
				// again would only repeat the same probes against the target per page.
				autoDetectWAF: autoDetectWAF && (detectedWAFType || !upfrontDetectionDone) ? '1' : '0',
				useEncodingVariations: useEncodingVariations ? '1' : '0',
				httpManipulation: httpManipulation ? '1' : '0',
				enablePadding: enablePadding ? '1' : '0',
				paddingSize: paddingSize,
				spoofUserAgent: spoofUserAgent ? '1' : '0',
				spoofIpHeaders: spoofIpHeaders ? '1' : '0',
				testHostPortBypass: testHostPortBypass ? '1' : '0',
				testHttpVersionBypass: testHttpVersionBypass ? '1' : '0',
				includeExchange: '1',
				calibrateBaseline: calibrateBaseline ? '1' : '0',
				concurrency: spoofUserAgent || spoofIpHeaders || testHostPortBypass || testHttpVersionBypass ? '2' : '4',
				detectedWAF: detectedWAFType || '',
				...(originIp ? { originIp } : {}),
			});
			if (page === 0) {
				const snapshotParams = Object.fromEntries(params.entries());
				delete snapshotParams.page;
				scanRequestSnapshot = {
					params: snapshotParams,
					body: { payloadTemplate, customHeaders, detectedWAF: detectedWAFType, ...(originIp ? { originIp } : {}) },
				};
			}
			const resp = await fetch(`/api/check?${params.toString()}`, {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({
					payloadTemplate,
					customHeaders,
					detectedWAF: detectedWAFType,
					...(originIp ? { originIp } : {}),
					...(cachedBaseline ? { baseline: cachedBaseline } : {}),
				}),
				signal: currentAbortController.signal,
			});
			if (!resp.ok) {
				const errorText = await resp.text().catch(() => '');
				let parsedMsg = `Server error ${resp.status}`;
				try {
					const json = JSON.parse(errorText);
					if (json && json.error) parsedMsg = json.error;
				} catch {
					if (errorText && errorText.length < 200) parsedMsg = errorText;
				}
				requestErrorMsg = parsedMsg;
				break;
			}
			if (!cachedBaseline && resp.headers && typeof resp.headers.get === 'function') {
				const baselineHdr = resp.headers.get('x-waf-baseline');
				if (baselineHdr) {
					try {
						cachedBaseline = JSON.parse(baselineHdr);
					} catch { }
				}
			}
			const results = await resp.json();
			if (!results || !results.length) break;
			for (const r of results) allResults.push(r);
			btn.innerHTML = `<span class="spinner-border spinner-border-sm me-1" role="status" aria-hidden="true"></span> Scanning (${allResults.length} done)...`;
			// Each progressive render rebuilds the whole growing table, so rendering
			// after every page made the main thread's work quadratic in the result
			// count. Render at most every PROGRESSIVE_RENDER_MIN_INTERVAL_MS, and wait
			// at least PROGRESSIVE_RENDER_COST_FACTOR times what the last render cost
			// (style and layout included) before the next one. The final render after
			// the loop always shows every result.
			if (performance.now() >= nextRenderAt) {
				const renderStart = performance.now();
				nextRenderAt = Infinity; // until this render's cost is known
				document.getElementById('results').innerHTML = renderReport(allResults, falsePositiveTest);
				highlightCategoryCheckboxesByResults(allResults, falsePositiveTest);
				requestAnimationFrame(() =>
					setTimeout(() => {
						const now = performance.now();
						nextRenderAt = now + Math.max(PROGRESSIVE_RENDER_MIN_INTERVAL_MS, (now - renderStart) * PROGRESSIVE_RENDER_COST_FACTOR);
					}, 0),
				);
			}
			page++;
		}

		if (allResults.length === 0 && requestErrorMsg) {
			document.getElementById('results').innerHTML = `<div class="alert alert-danger mb-3"><strong>Check Failed:</strong> ${escapeHtml(requestErrorMsg)}</div>`;
			return;
		}

		if (allResults.length === 0) {
			document.getElementById('results').innerHTML = '<div class="alert alert-warning mb-3">No test results returned for the specified configuration.</div>';
			return;
		}

		const endTime = new Date().toISOString();

		// Create test session object
		currentTestSession = {
			id: sessionId,
			url,
			startTime,
			endTime,
			totalTests: allResults.length,
			results: allResults,
			wafDetection,
			settings: {
				methods: selectedMethods,
				categories: selectedCategories,
				followRedirect,
				falsePositiveTest,
				caseSensitiveTest,
				enhancedPayloads,
				useAdvancedPayloads,
				autoDetectWAF,
				useEncodingVariations,
				httpManipulation,
			},
		};

		window.latestScanResults = allResults;
		window.previousScanResults = null;
		// When the server detected the WAF (not the browser), its type is on the results:
		// pin it so a retest plans the same WAF-specific variations without re-detecting.
		const knownWaf = allResults.find((r) => r.wafType && r.wafType !== 'Unknown');
		if (scanRequestSnapshot && !scanRequestSnapshot.body.detectedWAF && knownWaf) {
			scanRequestSnapshot.body.detectedWAF = knownWaf.wafType;
			scanRequestSnapshot.params.detectedWAF = knownWaf.wafType;
		}
		window.lastScanRequest = scanRequestSnapshot;
		updateVirtualPatchBanner(allResults, falsePositiveTest);

		document.getElementById('results').innerHTML = renderReport(allResults, falsePositiveTest);
		document.getElementById('results').scrollIntoView({ behavior: 'smooth' });
		highlightCategoryCheckboxesByResults(allResults, falsePositiveTest);

		// Show export controls
		showExportControls();
		updateRetestButton();

		// Hide description text
		const descEl = document.querySelector('.description-waf-check');
		if (descEl) descEl.style.display = 'none';
	} catch (e) {
		if (e.name === 'AbortError') {
			document.getElementById('results').innerHTML = '<div class="alert alert-warning mb-3">Scan cancelled by user.</div>';
		} else {
			console.error('Scan error:', e);
			document.getElementById('results').innerHTML = `<div class="alert alert-danger mb-3"><strong>Scan Error:</strong> ${escapeHtml(e.message || String(e))}</div>`;
		}
	} finally {
		btn.disabled = false;
		btn.innerHTML = '<span class="btn-icon">▶</span> <span class="check-label">Check</span>';
		const cancelBtn = document.getElementById('cancelBtn');
		if (cancelBtn) cancelBtn.style.display = 'none';
		currentAbortController = null;
	}
}
if (typeof window !== 'undefined') {
	window.fetchResults = fetchResults;
}

// --- Retest: replay only the findings that got past the WAF ---

/** Show the Retest button in the export bar when the last scan has findings to replay. */
function updateRetestButton() {
	const btn = document.getElementById('retestBtn');
	if (!btn) return;
	const results = window.latestScanResults;
	const settings = currentTestSession && currentTestSession.settings;
	const count = results && window.lastScanRequest && !(settings && settings.falsePositiveTest) ? retestSelectTargets(results).length : 0;
	const label = document.getElementById('retestCount');
	if (label) label.textContent = String(count);
	btn.style.display = count > 0 ? '' : 'none';
}

function renderRetestSummary(summary, previousCount) {
	const retested = summary.total - summary.notRetested.length;
	const rows = (entries, cls) =>
		entries
			.slice(0, 10)
			.map(
				(e) =>
					`<li class="${cls}"><strong>${escapeHtml(e.category)}</strong> (${escapeHtml(e.method)})${e.status !== undefined ? ` — now ${escapeHtml(String(e.status))}` : ''} <code>${escapeHtml(String(e.payload).slice(0, 80))}</code></li>`,
			)
			.join('');
	const more = (entries) => (entries.length > 10 ? `<li class="text-muted">… and ${entries.length - 10} more (all are in the table below)</li>` : '');
	let html = `<div class="alert ${summary.stillOpen.length ? 'alert-warning' : 'alert-success'} mb-3" role="region" aria-label="Retest summary">
    <div class="d-flex flex-wrap align-items-center gap-3 mb-1">
      <strong>🔁 Retest of ${summary.total} finding(s)</strong>
      <span class="badge bg-success">Closed ${summary.closed.length}/${retested}</span>
      <span class="badge ${summary.stillOpen.length ? 'bg-danger' : 'bg-success'}">Still open ${summary.stillOpen.length}</span>
      ${summary.inconclusive.length ? `<span class="badge bg-secondary">Inconclusive ${summary.inconclusive.length}</span>` : ''}
      ${summary.notRetested.length ? `<span class="badge bg-warning text-dark">Not retested ${summary.notRetested.length}</span>` : ''}
    </div>
    <div class="small text-muted">Showing only the ${summary.total} retested findings, not the ${previousCount} results of the full scan. Exports now contain these retested results; run a new scan to see everything.</div>`;
	if (summary.stillOpen.length) html += `<div class="small mt-2"><strong>Still getting past the WAF:</strong><ul class="mb-1">${rows(summary.stillOpen, 'text-danger')}${more(summary.stillOpen)}</ul></div>`;
	if (summary.inconclusive.length) html += `<div class="small mt-2"><strong>Inconclusive (error, origin block or challenged baseline):</strong><ul class="mb-1">${rows(summary.inconclusive, '')}${more(summary.inconclusive)}</ul></div>`;
	if (summary.notRetested.length) html += `<div class="small mt-2 text-warning-emphasis">${summary.notRetested.length} finding(s) were not part of the replayed plan (the target or the WAF-specific variations changed since the scan).</div>`;
	return html + '</div>';
}

async function retestOpenFindings() {
	const snapshot = window.lastScanRequest;
	const previous = window.latestScanResults;
	const checkBtn = document.getElementById('checkBtn');
	const retestBtn = document.getElementById('retestBtn');
	if (!snapshot || !previous || !checkBtn || checkBtn.disabled) return;

	const targets = retestSelectTargets(previous);
	if (targets.length === 0) {
		updateRetestButton();
		return;
	}
	const falsePositiveTest = snapshot.params.falsePositiveTest === '1';
	if (targets.length > RETEST_MAX_FINDINGS) {
		const resultsEl = document.getElementById('results');
		if (resultsEl) {
			resultsEl.insertAdjacentHTML(
				'afterbegin',
				`<div class="alert alert-warning mb-3"><strong>Too many findings to retest at once:</strong> ${targets.length} (the limit is ${RETEST_MAX_FINDINGS}). Fix or patch the most severe ones first and run a new scan, or retest from the CLI (<code>--retest</code>).</div>`,
			);
		}
		return;
	}
	const keys = targets.map(retestTestKey);

	checkBtn.disabled = true;
	if (retestBtn) retestBtn.disabled = true;
	const cancelBtn = document.getElementById('cancelBtn');
	if (cancelBtn) cancelBtn.style.display = 'flex';
	const setProgress = (text) => {
		if (retestBtn) retestBtn.innerHTML = `<span class="spinner-border spinner-border-sm me-1" role="status" aria-hidden="true"></span> ${text}`;
	};
	setProgress('Retesting…');

	const retestResults = [];
	let failure = null;
	let cancelled = false;
	try {
		const controller = new AbortController();
		currentAbortController = controller;
		let page = 0;
		let baseline = null;
		for (;;) {
			// Cancel Scan clears currentAbortController, so check the local one.
			if (controller.signal.aborted) {
				cancelled = true;
				break;
			}
			// Most pages of a retest contain few or no matching tests (the plan is paged in full),
			// so ask for big pages; the server still clamps them to its per-request budget.
			const params = new URLSearchParams({ ...snapshot.params, includeExchange: '1', pageSize: String(RETEST_PAGE_SIZE), page: String(page), envelope: '1' });
			const resp = await fetch(`/api/check?${params.toString()}`, {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({ ...snapshot.body, onlyTests: keys, ...(baseline ? { baseline } : {}) }),
				signal: controller.signal,
			});
			if (!resp.ok) {
				const text = await resp.text().catch(() => '');
				failure = `Server error ${resp.status}`;
				try {
					const json = JSON.parse(text);
					if (json && json.error) failure = json.error;
				} catch {
					if (text && text.length < 200) failure = text;
				}
				break;
			}
			const envelope = await resp.json();
			if (!baseline && envelope.baseline) baseline = envelope.baseline;
			for (const r of envelope.results || []) retestResults.push(r);
			setProgress(`Retesting (${retestResults.length}/${targets.length})…`);
			if (!envelope.hasMore) break;
			page++;
		}
	} catch (e) {
		if (e.name === 'AbortError') cancelled = true;
		else failure = e.message || String(e);
	} finally {
		currentAbortController = null;
		checkBtn.disabled = false;
		if (retestBtn) {
			retestBtn.disabled = false;
			retestBtn.innerHTML = '🔁 Retest open findings (<span id="retestCount"></span>)';
		}
		if (cancelBtn) cancelBtn.style.display = 'none';
	}

	const resultsEl = document.getElementById('results');
	if (cancelled || failure) {
		const note = cancelled
			? '<div class="alert alert-warning mb-3">Retest cancelled. The earlier results are unchanged.</div>'
			: `<div class="alert alert-danger mb-3"><strong>Retest failed:</strong> ${escapeHtml(failure)}</div>`;
		if (resultsEl) resultsEl.insertAdjacentHTML('afterbegin', note);
		updateRetestButton();
		return;
	}

	const summary = retestSummarize(targets, retestResults);
	window.previousScanResults = previous;
	window.latestScanResults = retestResults;
	if (currentTestSession) {
		currentTestSession.results = retestResults;
		currentTestSession.totalTests = retestResults.length;
	}
	updateVirtualPatchBanner(retestResults, falsePositiveTest);
	if (resultsEl) {
		resultsEl.innerHTML = renderRetestSummary(summary, previous.length) + renderReport(retestResults, falsePositiveTest);
		resultsEl.scrollIntoView({ behavior: 'smooth' });
	}
	highlightCategoryCheckboxesByResults(retestResults, falsePositiveTest);
	updateRetestButton();
}
if (typeof window !== 'undefined') {
	window.retestOpenFindings = retestOpenFindings;
}

// --- Origin discovery: find IPs that serve the target past the WAF ---

function useOriginIp(ip) {
	const input = document.getElementById('originIp');
	if (!input) return;
	input.value = ip;
	safeStorage.setItem('wafchecker_originIp', ip);
	input.focus();
}
if (typeof window !== 'undefined') {
	window.useOriginIp = useOriginIp;
}

async function findOriginIps() {
	const btn = document.getElementById('findOriginBtn');
	const out = document.getElementById('originDiscoveryResults');
	if (!btn || !out || btn.disabled) return;
	const url = getNormalizedUrlInput();
	let host = '';
	try {
		host = url ? new URL(url.replace(/\{PAYLOAD\}/g, 'x')).hostname : '';
	} catch {}
	if (!host) {
		out.innerHTML = '<div class="small text-danger">Enter a target URL first.</div>';
		return;
	}
	const label = btn.innerHTML;
	btn.disabled = true;
	btn.innerHTML = '<span class="spinner-border spinner-border-sm me-1" role="status" aria-hidden="true"></span> Searching…';
	out.innerHTML = `<div class="small text-muted">Looking for IPs that serve <code>${escapeHtml(host)}</code> directly (Certificate Transparency, DNS, MX, SPF)… this can take up to a minute.</div>`;
	try {
		const resp = await fetch(`/api/origin-discover?domain=${encodeURIComponent(host)}`);
		const data = await resp.json().catch(() => ({}));
		if (!resp.ok) {
			out.innerHTML = `<div class="small text-danger">${escapeHtml(data.error || `Server error ${resp.status}`)}</div>`;
			return;
		}
		out.innerHTML = renderOriginDiscovery(data, escapeHtml);
	} catch (e) {
		out.innerHTML = `<div class="small text-danger">Origin discovery failed: ${escapeHtml(e.message || String(e))}</div>`;
	} finally {
		btn.disabled = false;
		btn.innerHTML = label;
	}
}
if (typeof window !== 'undefined') {
	window.findOriginIps = findOriginIps;
}

async function runReverseEngineering() {
    const btn = document.getElementById('reverseEngineerBtn');
    if (!btn) return;
    btn.disabled = true;
    const oldText = btn.innerHTML;
    btn.innerHTML = 'Wait...';
    const cancelBtn = document.getElementById('cancelBtn');
    if (cancelBtn) cancelBtn.style.display = 'flex';
    
    const url = getNormalizedUrlInput();
    if (!url) {
        alert("Please enter a URL first.");
        btn.disabled = false;
        btn.innerHTML = oldText;
        if (cancelBtn) cancelBtn.style.display = 'none';
        return;
    }

    try {
        currentAbortController = new AbortController();
        const response = await fetch('/api/reverse-engineer', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url }),
            signal: currentAbortController.signal
        });

        if (!response.ok) {
            const err = await response.text();
            throw new Error(err);
        }

        const report = await response.json();
        // Kept so a SARIF export of a scan of the same URL can embed it.
        latestReverseEngineering = { url, report };
        renderReverseEngineering(report);
        
    } catch (e) {
        if (e.name === 'AbortError') {
            alert('Reverse engineering cancelled.');
        } else {
            console.error('Reverse engineering error:', e);
            alert('Error: ' + e.message);
        }
    } finally {
        btn.disabled = false;
        btn.innerHTML = oldText;
        if (cancelBtn) cancelBtn.style.display = 'none';
        currentAbortController = null;
    }
}

function renderReverseEngineering(report) {
    const panel = document.getElementById('reverseEngineeringPanel');
    const container = document.getElementById('reverseEngineeringResults');
    if (!panel || !container) return;
    
    let html = `<div class="row mb-3">`;
    // Body Limit
    html += `<div class="col-md-4 mb-2">
        <div class="card bg-subtle border-primary h-100">
            <div class="card-body py-2 px-3">
                <small class="text-muted d-block text-uppercase fw-bold" style="font-size: 0.7rem">Body Inspection Limit</small>
                <div class="fw-bold fs-5">${escapeHtml(String(report.bodyInspectionLimit || 'Unknown'))}</div>
                <small class="text-muted">Detected Threshold</small>
            </div>
        </div>
    </div>`;
    // Scoring Mode
    html += `<div class="col-md-4 mb-2">
        <div class="card bg-subtle border-primary h-100">
            <div class="card-body py-2 px-3">
                <small class="text-muted d-block text-uppercase fw-bold" style="font-size: 0.7rem">Scoring Mode</small>
                <div class="fw-bold fs-5" style="white-space: nowrap; overflow: hidden; text-overflow: ellipsis;" title="${escapeHtml(report.anomalyScoringMode.mode)}">${escapeHtml(report.anomalyScoringMode.mode.replace('_', ' '))}</div>
                <small class="text-muted">Threshold: ${escapeHtml(String(report.anomalyScoringMode.detectedThreshold || 'N/A'))}</small>
            </div>
        </div>
    </div>`;
    // Rate Limiting
    const rLimitStr = report.rateLimiting.triggered ? `Blocked at ${report.rateLimiting.triggeredAtReqPerSec} req/s` : 'Not Triggered';
    html += `<div class="col-md-4 mb-2">
        <div class="card bg-subtle border-primary h-100">
            <div class="card-body py-2 px-3">
                <small class="text-muted d-block text-uppercase fw-bold" style="font-size: 0.7rem">Rate Limiting</small>
                <div class="fw-bold fs-5">${escapeHtml(rLimitStr)}</div>
                <small class="text-muted">Retry-After: ${report.rateLimiting.retryAfter ? escapeHtml(String(report.rateLimiting.retryAfter)) + 's' : 'N/A'}</small>
            </div>
        </div>
    </div>`;
    html += `</div>`;
    
    // Summary
    const activeRules = report.crs.filter(r => r.status === 'active').length;
    const bypassRules = report.crs.filter(r => r.status === 'bypassed').length;
    const totalRules = report.crs.length;
    const protectionRate = totalRules ? Math.round((activeRules / totalRules) * 100) : 0;
    
    html += `<div class="mb-3">
        <strong>CRS Active Rules:</strong> ${activeRules} / ${totalRules} (${protectionRate}% Protection)
    </div>`;
    
    // Table
    html += `<div class="table-responsive"><table class="table table-sm table-bordered table-striped" style="font-size: 0.85rem;">
        <thead class="table-dark">
            <tr>
                <th>Rule ID</th>
                <th>Category</th>
                <th>Name</th>
                <th>Status</th>
                <th>Response Time</th>
            </tr>
        </thead>
        <tbody>`;
        
    for (const item of report.crs) {
        let badgeClass = 'bg-secondary';
        if (item.status === 'active') badgeClass = 'bg-success';
        if (item.status === 'bypassed') badgeClass = 'bg-danger';
        
        html += `<tr>
            <td><code>${escapeHtml(item.ruleId)}</code> (PL${escapeHtml(String(item.paranoiaLevel))})</td>
            <td>${escapeHtml(item.category)}</td>
            <td>${escapeHtml(item.name)}</td>
            <td><span class="badge ${badgeClass}">${escapeHtml(item.status.toUpperCase())}</span></td>
            <td>${escapeHtml(String(item.responseTime))}ms</td>
        </tr>`;
    }
    
    html += `</tbody></table></div>`;
    
    container.innerHTML = html;
    panel.style.display = 'block';
    
    window.latestReverseReport = report;
}

// --- WAF Virtual Patching Studio Controller ---
let currentVpVendor = 'cloudflare';
let currentVpReport = null;

async function showVirtualPatchModal(initialScope) {
	const results = window.latestScanResults || [];
	const modalEl = document.getElementById('virtualPatchModal');
	if (!modalEl) return;

	const modal = new bootstrap.Modal(modalEl);

	const bypasses = results.filter((r) => r.status === 200 || r.status === '200');
	const misses = results.filter((r) => {
		const s = parseInt(String(r.status), 10);
		return s === 404 || (s >= 500 && s < 600);
	});

	const scopeSelect = document.getElementById('vpVectorScopeSelect');
	if (scopeSelect) {
		if (initialScope === 'misses') {
			scopeSelect.value = 'misses';
		} else if (initialScope === 'all') {
			scopeSelect.value = 'all';
		} else if (initialScope === 'bypasses') {
			scopeSelect.value = 'bypasses';
		} else {
			scopeSelect.value = bypasses.length > 0 ? 'bypasses' : misses.length > 0 ? 'all' : 'bypasses';
		}
	}

	const noBypassesAlert = document.getElementById('vpNoBypassesAlert');
	const contentContainer = document.getElementById('vpContentContainer');

	if (bypasses.length === 0 && misses.length === 0) {
		if (noBypassesAlert) {
			noBypassesAlert.style.display = 'block';
			noBypassesAlert.classList.add('vp-empty-state');
			noBypassesAlert.innerHTML =
				'<div class="vp-empty-icon">🛡️</div>' +
				'<div class="vp-empty-title">All attacks blocked</div>' +
				'<div class="vp-empty-sub">Every tested attack payload was successfully blocked by the WAF ' +
				'(<code>403 Forbidden</code>). No virtual patches are required.</div>';
		}
		if (contentContainer) contentContainer.style.display = 'none';
		const badge = document.getElementById('vpRuleCountBadge');
		if (badge) badge.textContent = '0 vectors to patch';
		const copyBtn = document.getElementById('vpCopyBtn');
		if (copyBtn) copyBtn.disabled = true;
		const downloadBtn = document.getElementById('vpDownloadBtn');
		if (downloadBtn) downloadBtn.disabled = true;
		modal.show();
		return;
	}

	if (noBypassesAlert) noBypassesAlert.style.display = 'none';
	if (contentContainer) contentContainer.style.display = 'block';
	const copyBtn = document.getElementById('vpCopyBtn');
	if (copyBtn) copyBtn.disabled = false;
	const downloadBtn = document.getElementById('vpDownloadBtn');
	if (downloadBtn) downloadBtn.disabled = false;

	// Auto-detect vendor if available
	const detectedWAF = (window.detectedWAF || '').toLowerCase();
	if (detectedWAF.includes('cloudflare')) {
		currentVpVendor = 'cloudflare';
	} else if (detectedWAF.includes('aws') || detectedWAF.includes('amazon')) {
		currentVpVendor = 'aws';
	} else if (detectedWAF.includes('cloud armor') || detectedWAF.includes('gcp') || detectedWAF.includes('google')) {
		currentVpVendor = 'gcp';
	} else if (detectedWAF.includes('azure') || detectedWAF.includes('front door')) {
		currentVpVendor = 'azure';
	} else if (detectedWAF.includes('haproxy')) {
		currentVpVendor = 'haproxy';
	} else if (detectedWAF.includes('modsecurity') || detectedWAF.includes('coraza')) {
		currentVpVendor = 'modsecurity';
	} else if (detectedWAF.includes('nginx')) {
		currentVpVendor = 'nginx';
	} else if (detectedWAF.includes('apache') || detectedWAF.includes('httpd')) {
		currentVpVendor = 'apache';
	} else if (detectedWAF.includes('envoy') || detectedWAF.includes('istio')) {
		currentVpVendor = 'envoy';
	}

	updateVpTabs();
	await refreshVpCode();
	modal.show();
}

function updateVpTabs() {
	const vendors = ['cloudflare', 'aws', 'gcp', 'azure', 'modsecurity', 'nginx', 'haproxy', 'caddy', 'apache', 'envoy', 'k8s'];
	vendors.forEach((v) => {
		const btn = document.getElementById(`tab-${v}`);
		if (btn) {
			if (v === currentVpVendor) {
				btn.classList.add('active');
			} else {
				btn.classList.remove('active');
			}
		}
	});

	// Toggle Terraform, gcloud, and azureCli option visibility
	const formatContainer = document.getElementById('vpFormatContainer');
	const formatSelect = document.getElementById('vpFormatSelect');
	if (formatContainer && formatSelect) {
		const supportsTf = currentVpVendor === 'cloudflare' || currentVpVendor === 'aws' || currentVpVendor === 'gcp' || currentVpVendor === 'azure';
		const supportsGcloud = currentVpVendor === 'gcp';
		const supportsAzureCli = currentVpVendor === 'azure';

		const tfOpt = formatSelect.querySelector('option[value="terraform"]');
		const gcloudOpt = formatSelect.querySelector('option[value="gcloud"]');
		const azureCliOpt = formatSelect.querySelector('option[value="azureCli"]');
		if (tfOpt) tfOpt.style.display = supportsTf ? 'block' : 'none';
		if (gcloudOpt) gcloudOpt.style.display = supportsGcloud ? 'block' : 'none';
		if (azureCliOpt) azureCliOpt.style.display = supportsAzureCli ? 'block' : 'none';

		formatContainer.style.display = (supportsTf || supportsGcloud || supportsAzureCli) ? 'block' : 'none';
		if (!supportsTf && formatSelect.value === 'terraform') {
			formatSelect.value = 'native';
		}
		if (!supportsGcloud && formatSelect.value === 'gcloud') {
			formatSelect.value = 'native';
		}
		if (!supportsAzureCli && formatSelect.value === 'azureCli') {
			formatSelect.value = 'native';
		}
	}
}

function selectVpVendor(vendor) {
	currentVpVendor = vendor;
	updateVpTabs();
	renderVpCode();
}

async function refreshVpCode() {
	const results = window.latestScanResults || [];
	const urlInput = document.getElementById('url');
	const targetUrl = urlInput ? urlInput.value : '';

	const vectorScope = document.getElementById('vpVectorScopeSelect')?.value || 'bypasses';
	const tier = document.getElementById('vpTierSelect')?.value || 'both';
	const action = document.getElementById('vpActionSelect')?.value || 'block';
	const scopeToPath = document.getElementById('vpScopeCheckbox')?.checked || false;

	let payloadResults = results;
	let includeMisses = false;
	if (vectorScope === 'bypasses') {
		payloadResults = results.filter((r) => r.status === 200 || r.status === '200');
	} else if (vectorScope === 'misses') {
		payloadResults = results.filter((r) => {
			const s = parseInt(String(r.status), 10);
			return s === 404 || (s >= 500 && s < 600);
		});
		includeMisses = true;
	} else if (vectorScope === 'all') {
		includeMisses = true;
	}

	try {
		const res = await fetch('/api/virtual-patch', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({
				results: stripExchangeFromResults(payloadResults),
				options: {
					vendor: 'all',
					tier,
					action,
					scopeToPath,
					targetUrl,
					includeMisses,
				},
			}),
		});

		if (!res.ok) {
			const err = await res.text();
			throw new Error(err);
		}

		currentVpReport = await res.json();
		renderVpCode();
	} catch (err) {
		console.error('Error fetching virtual patches:', err);
		setVpCode(`Error generating patches: ${err.message}`, false);
	}
}

// --- Lightweight, dependency-free syntax highlighter for generated rules ---
// Recognises comments, strings, keywords, numbers and punctuation across the
// mixed config dialects we emit (Cloudflare expr, AWS/Azure JSON, HCL,
// ModSecurity, NGINX/Apache/HAProxy conf, YAML, shell CLI).
const VP_TOKEN_RE = new RegExp(
	[
		'(\\/\\*[\\s\\S]*?\\*\\/|#[^\\n]*|\\/\\/[^\\n]*)', // 1: comments
		'("(?:\\\\.|[^"\\\\])*"|\'(?:\\\\.|[^\'\\\\])*\')', // 2: strings
		'\\b(true|false|null|and|or|not|in|eq|ne|contains|matches|lower|http|SecRule|SecAction|SecRuleEngine|SecDefaultAction|deny|allow|block|pass|log|nolog|drop|return|set|if|location|resource|module|variable|rule|action|priority|statement|byte_match_statement|regex_match_statement|gcloud|az|aws|kubectl)\\b', // 3: keywords
		'(\\b\\d+(?:\\.\\d+)?\\b)', // 4: numbers
		'([{}\\[\\]():;,=])', // 5: punctuation
	].join('|'),
	'gi',
);

// Splits one line into typed tokens. Rule text never becomes HTML — the caller
// renders each token via textContent, so this is XSS-proof by construction (no
// innerHTML sink, nothing to escape).
function tokenizeRuleLine(line) {
	const tokens = [];
	let last = 0;
	let m;
	VP_TOKEN_RE.lastIndex = 0;
	while ((m = VP_TOKEN_RE.exec(line)) !== null) {
		if (m.index > last) tokens.push({ cls: '', text: line.slice(last, m.index) });
		let cls = '';
		if (m[1] !== undefined) cls = 'tok-comment';
		else if (m[2] !== undefined) cls = 'tok-string';
		else if (m[3] !== undefined) cls = 'tok-keyword';
		else if (m[4] !== undefined) cls = 'tok-number';
		else if (m[5] !== undefined) cls = 'tok-punct';
		tokens.push({ cls, text: m[0] });
		last = VP_TOKEN_RE.lastIndex;
		// Guard against a zero-width match wedging the loop.
		if (m.index === VP_TOKEN_RE.lastIndex) VP_TOKEN_RE.lastIndex++;
	}
	if (last < line.length) tokens.push({ cls: '', text: line.slice(last) });
	return tokens;
}

// Writes code into the viewer while keeping the raw text on dataset.raw so
// copy/download stay byte-for-byte accurate regardless of highlighting.
// When highlighting, each line gets a gutter number and can be clicked to
// mark it active — the editor feel the panel is going for. Built entirely with
// DOM nodes + textContent so rule content is never interpreted as markup.
function setVpCode(content, highlight) {
	const viewer = document.getElementById('vpCodeViewer');
	if (!viewer) return;
	viewer.dataset.raw = content;

	if (!highlight) {
		viewer.classList.add('vp-plain');
		viewer.textContent = content;
		return;
	}

	viewer.classList.remove('vp-plain');
	// Highlight per line so gutter numbers stay aligned even when a long rule
	// wraps. (Our dialects have no multi-line block comments, so per-line is safe.)
	const frag = document.createDocumentFragment();
	content.split('\n').forEach((line, i) => {
		const lineEl = document.createElement('span');
		lineEl.className = 'vp-line';

		const gutter = document.createElement('span');
		gutter.className = 'vp-ln';
		gutter.textContent = String(i + 1);

		const code = document.createElement('span');
		code.className = 'vp-lc';
		const tokens = tokenizeRuleLine(line);
		if (tokens.length === 0) {
			code.appendChild(document.createTextNode(' '));
		} else {
			tokens.forEach((tok) => {
				if (tok.cls) {
					const span = document.createElement('span');
					span.className = tok.cls;
					span.textContent = tok.text;
					code.appendChild(span);
				} else {
					code.appendChild(document.createTextNode(tok.text));
				}
			});
		}

		lineEl.appendChild(gutter);
		lineEl.appendChild(code);
		frag.appendChild(lineEl);
	});
	viewer.replaceChildren(frag);
}

// Reads the raw (un-highlighted) rule text for copy/download.
function getVpRaw() {
	const viewer = document.getElementById('vpCodeViewer');
	if (!viewer) return '';
	return viewer.dataset.raw ?? viewer.textContent ?? '';
}

// Click-to-highlight the active line in the code panel.
function handleVpLineClick(ev) {
	const line = ev.target.closest('.vp-line');
	if (!line) return;
	const wasActive = line.classList.contains('active');
	document.querySelectorAll('#vpCodeViewer .vp-line.active').forEach((l) => l.classList.remove('active'));
	if (!wasActive) line.classList.add('active');
}

// Updates the little language/vendor chip floating over the code panel.
function updateVpLangChip() {
	const chip = document.getElementById('vpLangChip');
	if (!chip) return;
	const format = document.getElementById('vpFormatSelect')?.value || 'native';
	const labels = {
		terraform: 'Terraform · HCL',
		gcloud: 'gcloud · shell',
		azureCli: 'Azure CLI · shell',
	};
	chip.textContent = labels[format] || `${currentVpVendor} · native`;
}

function renderVpCode() {
	if (!currentVpReport) return;

	const format = document.getElementById('vpFormatSelect')?.value || 'native';
	const bundle = currentVpReport.bundles?.[currentVpVendor];
	const countBadge = document.getElementById('vpRuleCountBadge');

	updateVpLangChip();

	if (!bundle || bundle.ruleCount === 0) {
		setVpCode(`# No patches generated for ${currentVpVendor.toUpperCase()}`, true);
		if (countBadge) countBadge.textContent = '0 rules';
		return;
	}

	if (countBadge) {
		countBadge.textContent = `${bundle.ruleCount} rule(s) generated`;
	}

	let content = bundle.native;
	if (format === 'terraform' && bundle.terraform) {
		content = bundle.terraform;
	} else if (format === 'gcloud' && bundle.gcloud) {
		content = bundle.gcloud;
	} else if (format === 'azureCli' && bundle.azureCli) {
		content = bundle.azureCli;
	}

	setVpCode(content, true);
}

function copyVpCode() {
	const raw = getVpRaw();
	if (!raw) return;

	navigator.clipboard.writeText(raw).then(() => {
		const btn = document.getElementById('vpCopyBtn');
		if (btn) {
			const originalHtml = btn.innerHTML;
			btn.innerHTML = '✓ Copied!';
			btn.classList.replace('btn-primary', 'btn-success');
			setTimeout(() => {
				btn.innerHTML = originalHtml;
				btn.classList.replace('btn-success', 'btn-primary');
			}, 2000);
		}
	});
}

// Copy triggered from the small button inside the code panel toolbar.
function copyVpCodeInline() {
	const raw = getVpRaw();
	if (!raw) return;
	navigator.clipboard.writeText(raw).then(() => {
		const btn = document.getElementById('vpCopyMini');
		if (!btn) return;
		const original = btn.innerHTML;
		btn.innerHTML = '✓';
		btn.classList.add('copied');
		setTimeout(() => {
			btn.innerHTML = original;
			btn.classList.remove('copied');
		}, 1500);
	});
}

function downloadVpCode() {
	const raw = getVpRaw();
	if (!raw) return;

	const format = document.getElementById('vpFormatSelect')?.value || 'native';
	let ext = '.conf';
	if (format === 'terraform') {
		ext = '.tf';
	} else if (format === 'gcloud' || format === 'azureCli') {
		ext = '.sh';
	} else if (currentVpVendor === 'aws' || currentVpVendor === 'azure') {
		ext = '.json';
	} else if (currentVpVendor === 'gcp') {
		ext = '.cel';
	} else if (currentVpVendor === 'haproxy') {
		ext = '.cfg';
	} else if (currentVpVendor === 'caddy') {
		ext = '.caddyfile';
	} else if (currentVpVendor === 'apache') {
		ext = '.htaccess';
	} else if (currentVpVendor === 'envoy') {
		ext = '.yaml';
	} else if (currentVpVendor === 'k8s') {
		ext = '.yaml';
	}

	const filename = `${currentVpVendor}-virtual-patches${ext}`;
	const blob = new Blob([raw], { type: 'text/plain;charset=utf-8' });
	const a = document.createElement('a');
	a.href = URL.createObjectURL(blob);
	a.download = filename;
	a.click();
	URL.revokeObjectURL(a.href);
}

function restoreStateFromLocalStorage() {
	// URL
	const url = safeStorage.getItem('wafchecker_url');
	if (url) {
		const urlInput = document.getElementById('url');
		if (urlInput) urlInput.value = url;
	}
	// Methods
	const methods = safeStorage.getItem('wafchecker_methods');
	if (methods) {
		try {
			const arr = JSON.parse(methods);
			if (Array.isArray(arr) && arr.length > 0) {
				const methodCheckboxes = document.querySelectorAll('.http-methods input[type=checkbox]');
				methodCheckboxes.forEach((cb) => {
					cb.checked = arr.includes(cb.value);
				});
			}
		} catch { }
	}
	// Follow redirect
	const followRedirect = safeStorage.getItem('wafchecker_followRedirect');
	if (followRedirect !== null) {
		const el = document.getElementById('followRedirect');
		if (el) el.checked = !!parseInt(followRedirect, 10);
	}

	// False positive test
	const falsePositiveTest = safeStorage.getItem('wafchecker_falsePositiveTest');
	if (falsePositiveTest !== null) {
		const el = document.getElementById('falsePositiveTest');
		if (el) {
			el.checked = !!parseInt(falsePositiveTest, 10);
		}
	}

	// Case sensitive test
	const caseSensitiveTest = safeStorage.getItem('wafchecker_caseSensitiveTest');
	if (caseSensitiveTest !== null) {
		const el = document.getElementById('caseSensitiveTest');
		if (el) {
			el.checked = caseSensitiveTest === '1';
		}
	}

	// Enhanced payloads
	const enhancedPayloads = safeStorage.getItem('wafchecker_enhancedPayloads');
	if (enhancedPayloads !== null) {
		const el = document.getElementById('enhancedPayloads');
		if (el) {
			el.checked = enhancedPayloads === '1';
		}
	}

	// Use advanced WAF bypass payloads
	const useAdvancedPayloads = safeStorage.getItem('wafchecker_useAdvancedPayloads');
	if (useAdvancedPayloads !== null) {
		const el = document.getElementById('useAdvancedPayloadsCheckbox');
		if (el) {
			el.checked = useAdvancedPayloads === '1';
		}
	}

	// Auto detect WAF
	const autoDetectWAF = safeStorage.getItem('wafchecker_autoDetectWAF');
	if (autoDetectWAF !== null) {
		const el = document.getElementById('autoDetectWAF');
		if (el) {
			el.checked = autoDetectWAF === '1';
		}
	}

	// Use encoding variations
	const useEncodingVariations = safeStorage.getItem('wafchecker_useEncodingVariations');
	if (useEncodingVariations !== null) {
		const el = document.getElementById('useEncodingVariations');
		if (el) {
			el.checked = useEncodingVariations === '1';
		}
	}

	// HTTP Manipulation
	const httpManipulation = safeStorage.getItem('wafchecker_httpManipulation');
	if (httpManipulation !== null) {
		const el = document.getElementById('httpManipulation');
		if (el) {
			el.checked = httpManipulation === '1';
		}
	}

	// Buffer Padding Evasion
	const enablePadding = safeStorage.getItem('wafchecker_enablePadding');
	if (enablePadding !== null) {
		const el = document.getElementById('enablePadding');
		if (el) {
			el.checked = enablePadding === '1';
			togglePaddingSizeSelect();
		}
	}
	const paddingSize = safeStorage.getItem('wafchecker_paddingSize');
	if (paddingSize !== null) {
		const el = document.getElementById('paddingSizeSelect');
		if (el) {
			el.value = paddingSize;
		}
	}

	// Legit User-Agent bypass test (defaults to on when never set)
	const spoofUserAgent = safeStorage.getItem('wafchecker_spoofUserAgent');
	if (spoofUserAgent !== null) {
		const el = document.getElementById('spoofUserAgent');
		if (el) {
			el.checked = spoofUserAgent === '1';
		}
	}

	// Trusted IP Header bypass test (defaults to on when never set)
	const spoofIpHeaders = safeStorage.getItem('wafchecker_spoofIpHeaders');
	if (spoofIpHeaders !== null) {
		const el = document.getElementById('spoofIpHeaders');
		if (el) {
			el.checked = spoofIpHeaders === '1';
		}
	}

	// Host:port bypass test (defaults to off when never set)
	const testHostPortBypass = safeStorage.getItem('wafchecker_testHostPortBypass');
	if (testHostPortBypass !== null) {
		const el = document.getElementById('testHostPortBypass');
		if (el) {
			el.checked = testHostPortBypass === '1';
		}
	}

	// HTTP version bypass test (defaults to off when never set)
	const testHttpVersionBypass = safeStorage.getItem('wafchecker_testHttpVersionBypass');
	if (testHttpVersionBypass !== null) {
		const el = document.getElementById('testHttpVersionBypass');
		if (el) {
			el.checked = testHttpVersionBypass === '1';
		}
	}

	// Baseline Calibration (defaults to on when never set)
	const calibrateBaseline = safeStorage.getItem('wafchecker_calibrateBaseline');
	if (calibrateBaseline !== null) {
		const el = document.getElementById('calibrateBaseline');
		if (el) {
			el.checked = calibrateBaseline === '1';
		}
	}

	// Inspector curl --http1.1 toggle (defaults to on when never set)
	const curlForceHttp11 = safeStorage.getItem('wafchecker_curlForceHttp11');
	if (curlForceHttp11 !== null) {
		const el = document.getElementById('inspectorForceHttp11');
		if (el) {
			el.checked = curlForceHttp11 !== '0';
		}
	}

	// Categories
	const categories = safeStorage.getItem('wafchecker_categories');
	if (categories) {
		try {
			const arr = JSON.parse(categories);
			if (Array.isArray(arr) && arr.length > 0) {
				const categoryCheckboxes = document.querySelectorAll('#categoryCheckboxes input[type=checkbox]');
				categoryCheckboxes.forEach((cb) => {
					cb.checked = arr.includes(cb.value);
				});
			}
		} catch { }
	}
	// Payload template
	const payloadTemplate = safeStorage.getItem('wafchecker_payloadTemplate');
	if (payloadTemplate) {
		const templateEl = document.getElementById('payloadTemplate');
		if (templateEl) {
			// Auto-fix legacy placeholder {{$$}} to {PAYLOAD}
			if (payloadTemplate.includes('{{$$}}')) {
				templateEl.value = payloadTemplate.replace(/\{\{\$\$\}\}/g, '{PAYLOAD}');
				safeStorage.setItem('wafchecker_payloadTemplate', templateEl.value);
			} else {
				templateEl.value = payloadTemplate;
			}
		}
	}

	// Custom headers
	const customHeaders = safeStorage.getItem('wafchecker_customHeaders');
	if (customHeaders) {
		const headersEl = document.getElementById('customHeaders');
		if (headersEl) headersEl.value = customHeaders;
	}

	// Origin IP Override
	const originIp = safeStorage.getItem('wafchecker_originIp');
	if (originIp) {
		const originIpEl = document.getElementById('originIp');
		if (originIpEl) originIpEl.value = originIp;
	}

	// More Settings panel state
	const moreSettingsExpanded = safeStorage.getItem('wafchecker_moreSettingsExpanded');
	if (moreSettingsExpanded === 'true') {
		const panel = document.getElementById('moreSettingsPanel');
		const button = document.getElementById('moreSettingsToggle');
		if (panel && button) {
			panel.style.display = '';
			panel.style.maxHeight = '';
			panel.style.opacity = '1';
			panel.style.transform = 'translateY(0)';
			button.innerHTML = '⚙️';
		}
	}
}

// Theme logic
function setTheme(theme) {
	if (document.body) {
		document.body.setAttribute('data-theme', theme);
	}
	safeStorage.setItem('theme', theme);
	// Use unicode sun/moon for theme toggle
	const themeToggle = document.getElementById('themeToggle');
	if (themeToggle) {
		themeToggle.textContent = theme === 'dark' ? '\u2600' : '\u263E';
	}
	// Adjust subtitle color for dark/light
	const subtitle = document.getElementById('subtitle');
	if (subtitle) {
		subtitle.style.color = theme === 'dark' ? '#bfc6ce' : '#6c757d';
	}
	// Adjust input placeholder color for dark/light
	const urlInput = document.getElementById('url');
	if (urlInput) {
		urlInput.classList.toggle('dark-placeholder', theme === 'dark');
	}
}
function getPreferredTheme() {
	const stored = safeStorage.getItem('theme');
	if (stored) return stored;
	try {
		return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
	} catch {
		return 'light';
	}
}

// WAF Detection functionality
async function detectWAF() {
	const btn = document.getElementById('detectWafBtn');
	const url = getNormalizedUrlInput();

	if (!url) {
		alert('Please enter a URL first');
		return;
	}

	btn.disabled = true;
	const oldText = btn.textContent;
	btn.textContent = 'Detecting...';

	try {
		const response = await fetch(`/api/waf-detect?url=${encodeURIComponent(url)}`);
		const data = await response.json();

		if (response.ok) {
			displayWAFDetectionResults(data);
			showWAFPanel(data);
		} else {
			alert(`WAF Detection failed: ${data.error || 'Unknown error'}`);
		}
	} catch (error) {
		console.error('WAF Detection error:', error);
		alert('WAF Detection failed. Please check the console for details.');
	} finally {
		btn.disabled = false;
		btn.textContent = oldText;
	}
}

function displayWAFDetectionResults(data) {
	const resultsDiv = document.getElementById('results');
	let html = '<div class="card mb-4"><div class="card-header"><h3>🛡️ WAF Detection Results</h3></div><div class="card-body">';

	// Captcha results
	if (data.detection && data.detection.captchaDetected) {
		html += `<div class="alert alert-warning mb-3">
			<h5><strong>CAPTCHA Detected: ${data.detection.captchaDetected}</strong></h5>
			<p>WAF Checks might be blocked by this CAPTCHA.</p>
		</div>`;
	}

	// Detection results
	if (data.detection && data.detection.detected) {
		html += `<div class="alert alert-success mb-3">
			<h5><strong>WAF Detected: ${data.detection.wafType}</strong></h5>
			<p><strong>Confidence:</strong> ${data.detection.confidence}%</p>
		</div>`;

		if (data.detection.evidence && data.detection.evidence.length > 0) {
			html += '<h6>Evidence:</h6><ul>';
			data.detection.evidence.forEach((evidence) => {
				html += `<li><code>${escapeHtml(evidence)}</code></li>`;
			});
			html += '</ul>';
		}

		if (data.detection.suggestedBypassTechniques && data.detection.suggestedBypassTechniques.length > 0) {
			html += '<h6>Suggested Bypass Techniques:</h6><ul>';
			data.detection.suggestedBypassTechniques.forEach((technique) => {
				html += `<li>${escapeHtml(technique)}</li>`;
			});
			html += '</ul>';
		}
	} else {
		html += '<div class="alert alert-warning">No WAF detected or low confidence detection.</div>';
	}

	// Bypass opportunities
	if (data.bypassOpportunities) {
		html += '<h6>Detected Bypass Opportunities:</h6>';
		html += '<div class="row">';

		const opportunities = [
			{ key: 'httpMethodsBypass', label: 'HTTP Method Bypass', icon: '🔄' },
			{ key: 'headerBypass', label: 'Header Bypass', icon: '📋' },
			{ key: 'encodingBypass', label: 'Encoding Bypass', icon: '🔤' },
			{ key: 'parameterPollution', label: 'Parameter Pollution', icon: '🔀' },
		];

		opportunities.forEach((opp) => {
			const status = data.bypassOpportunities[opp.key];
			const badgeClass = status ? 'bg-success' : 'bg-secondary';
			const statusText = status ? 'Possible' : 'Not detected';

			html += `<div class="col-6 mb-2">
				<span class="badge ${badgeClass}">${opp.icon} ${opp.label}: ${statusText}</span>
			</div>`;
		});

		html += '</div>';
	}

	html += `<div class="mt-3">
		<button class="btn btn-primary btn-sm" onclick="useAdvancedPayloads()">Use Advanced Payloads</button>
		<button class="btn btn-outline-secondary btn-sm" onclick="clearWAFResults()">Clear</button>
	</div>`;

	html += '</div></div>';
	resultsDiv.innerHTML = html + resultsDiv.innerHTML;
}

function showWAFPanel(data) {
	const panel = document.getElementById('wafDetectionPanel');
	const resultsDiv = document.getElementById('wafDetectionResults');

	if (!panel || !resultsDiv) return;

	let html = '';

	if (data.detection && (data.detection.detected || data.detection.captchaDetected)) {
		html = `<div class="d-flex align-items-center justify-content-between">
			<div>`;

		if (data.detection.detected) {
			html += `<strong>${data.detection.wafType}</strong> detected
				<span class="badge bg-success ms-2">${data.detection.confidence}% confidence</span>`;
			// Store detected WAF info for later use
			window.detectedWAF = data.detection.wafType;
		}

		if (data.detection.captchaDetected) {
			html += `<strong class="ms-2">CAPTCHA: ${data.detection.captchaDetected}</strong>`;
		}

		html += `</div>
			<small class="text-muted">Auto-detection enabled</small>
		</div>`;

		// Auto-enable advanced payloads if WAF detected
		if (data.detection.detected) {
			const advancedCheckbox = document.getElementById('useAdvancedPayloadsCheckbox');
			if (advancedCheckbox) {
				advancedCheckbox.checked = true;
			}
		}
	} else {
		html = '<div>No WAF detected with high confidence</div>';
		window.detectedWAF = null;
	}

	resultsDiv.innerHTML = html;
	panel.style.display = 'block';
}

function hideWAFPanel() {
	const panel = document.getElementById('wafDetectionPanel');
	if (panel) {
		panel.style.display = 'none';
	}
}

function useAdvancedPayloads() {
	const checkbox = document.getElementById('useAdvancedPayloadsCheckbox');
	const encodingCheckbox = document.getElementById('useEncodingVariations');

	if (checkbox) checkbox.checked = true;
	if (encodingCheckbox) encodingCheckbox.checked = true;

	alert('Advanced payloads enabled! Run the test to see WAF-specific bypass techniques.');
}

function clearWAFResults() {
	const resultsDiv = document.getElementById('results');
	const wafCards = resultsDiv.querySelectorAll('.card:has(.card-header h3:contains("WAF Detection"))');
	wafCards.forEach((card) => card.remove());

	hideWAFPanel();
	window.detectedWAF = null;
}


// Open Redirect detection (https://host/%2fevil.com -> Location: //evil.com)
async function testOpenRedirect() {
	const btn = document.getElementById('openRedirectBtn');
	const url = getNormalizedUrlInput();
	if (!url) {
		alert('Please enter a URL first');
		return;
	}
	btn.disabled = true;
	const oldText = btn.textContent;
	btn.textContent = 'Testing...';
	try {
		const response = await fetch(`/api/open-redirect?url=${encodeURIComponent(url)}`);
		const data = await response.json();
		if (response.ok) {
			displayOpenRedirectResults(data);
		} else {
			alert(`Open redirect test failed: ${data.message || data.error || 'Unknown error'}`);
		}
	} catch (error) {
		console.error('Open redirect test error:', error);
		alert('Open redirect test failed. Please check the console for details.');
	} finally {
		btn.disabled = false;
		btn.textContent = oldText;
	}
}

function displayOpenRedirectResults(data) {
	const resultsDiv = document.getElementById('results');
	const probes = Array.isArray(data.probes) ? data.probes : [];
	let html = '<div class="card mb-4"><div class="card-header"><h3>↪️ Open Redirect Test Results</h3></div><div class="card-body">';
	html += data.vulnerable
		? `<div class="alert alert-danger"><strong>⚠️ Open redirect found.</strong> The target redirects to <code>${escapeHtml(data.canaryHost)}</code> (${data.findings.length} of ${probes.length} probes).</div>`
		: `<div class="alert alert-success"><strong>✅ No open redirect detected</strong> across ${probes.length} probes (canary <code>${escapeHtml(data.canaryHost)}</code>).</div>`;
	if (probes.length > 0) {
		html += '<div class="table-responsive"><table class="table table-sm"><thead><tr><th>Probe URL</th><th>Status</th><th>Redirects to</th><th>Result</th></tr></thead><tbody>';
		probes.forEach((p) => {
			const badge = p.vulnerable
				? '<span class="badge bg-danger">⚠️ Open Redirect</span>'
				: p.status === 'ERR' || p.status === 'BLOCKED'
					? `<span class="badge bg-warning text-dark">${escapeHtml(p.error || String(p.status))}</span>`
					: '<span class="badge bg-success">OK</span>';
			const dest = p.location ? `<code>${escapeHtml(p.location)}</code>${p.via === 'refresh' ? ' <small class="text-muted">(Refresh)</small>' : ''}` : '<span class="text-muted">—</span>';
			html += `<tr><td><code>${escapeHtml(p.url)}</code><br><small class="text-muted">${escapeHtml(p.description || '')}</small></td><td>${escapeHtml(String(p.status))}</td><td>${dest}</td><td>${badge}</td></tr>`;
		});
		html += '</tbody></table></div>';
	}
	html += '</div></div>';
	resultsDiv.insertAdjacentHTML('afterbegin', html);
}

// HTTP Manipulation Testing functionality
async function testHTTPManipulation() {
	const btn = document.getElementById('httpManipulationBtn');
	const url = getNormalizedUrlInput();

	if (!url) {
		alert('Please enter a URL first');
		return;
	}

	btn.disabled = true;
	const oldText = btn.textContent;
	btn.textContent = 'Testing...';

	try {
		const response = await fetch(`/api/http-manipulation?url=${encodeURIComponent(url)}`);
		const data = await response.json();

		if (response.ok) {
			displayHTTPManipulationResults(data);
		} else {
			alert(`HTTP Manipulation test failed: ${data.error || 'Unknown error'}`);
		}
	} catch (error) {
		console.error('HTTP Manipulation test error:', error);
		alert('HTTP Manipulation test failed. Please check the console for details.');
	} finally {
		btn.disabled = false;
		btn.textContent = oldText;
	}
}

function displayHTTPManipulationResults(data) {
	const resultsDiv = document.getElementById('results');
	let html = '<div class="card mb-4"><div class="card-header"><h3>🔄 HTTP Manipulation Test Results</h3></div><div class="card-body">';

	// Summary
	html += `<div class="alert alert-info">
		<p><strong>Total Techniques:</strong> ${data.total_techniques || 'N/A'}</p>
		<p><strong>Tested:</strong> ${data.tested_techniques || 'N/A'}</p>
		<p><strong>Results:</strong> ${data.results ? data.results.length : 0}</p>
	</div>`;

	// Results table
	if (data.results && data.results.length > 0) {
		html += '<div class="table-responsive">';
		html += '<table class="table table-sm"><thead><tr><th>Technique</th><th>Method</th><th>Details</th><th>Status</th><th>Result</th></tr></thead><tbody>';

		data.results.forEach((result) => {
			const statusClass = getStatusClass(result.status, result.is_redirect);

			// Determine result based on status code
			let resultText, resultBadge;
			const st = typeof result.status === 'number' ? result.status : 0;
			if (result.status === 'ERR') {
				resultText = '❌ Connection Error';
				resultBadge = 'badge bg-danger';
			} else if (st >= 200 && st < 300) {
				resultText = '⚠️ Potential Bypass';
				resultBadge = 'badge bg-warning text-dark';
			} else if (st >= 500) {
				resultText = '⚠️ Server Error';
				resultBadge = 'badge bg-warning text-dark';
			} else if (st === 403) {
				resultText = '🛡️ Blocked by WAF';
				resultBadge = 'badge bg-success';
			} else if (st >= 300 && st < 400) {
				resultText = '↩️ Redirect';
				resultBadge = 'badge bg-info';
			} else {
				resultText = '🚫 Rejected';
				resultBadge = 'badge bg-secondary';
			}

			html += `<tr>
				<td>${result.technique || 'Unknown'}</td>
				<td class="text-center">${result.method}</td>
				<td><small class="text-muted">${result.description || ''}</small></td>
				<td class="text-center"><span class="badge ${statusClass}">${result.status}</span></td>
				<td><span class="${resultBadge}">${resultText}</span></td>
			</tr>`;
		});

		html += '</tbody></table></div>';
	} else {
		html += '<div class="alert alert-info">No HTTP manipulation tests performed.</div>';
	}

	html += '</div></div>';
	resultsDiv.innerHTML = html + resultsDiv.innerHTML;
}

// Initialize application
function initApp() {
	try {
		setTheme(getPreferredTheme());
	} catch (e) {
		console.warn('Failed to set theme:', e);
	}
	const themeToggle = document.getElementById('themeToggle');
	if (themeToggle) {
		themeToggle.addEventListener('click', function () {
			const current = (document.body && document.body.getAttribute('data-theme')) || getPreferredTheme();
			setTheme(current === 'dark' ? 'light' : 'dark');
		});
	}
	renderCategoryCheckboxes();
	attachHelpButtons();
	if (!helpTipListenerAttached && typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
		document.addEventListener('click', handleHelpTipClick);
		helpTipListenerAttached = true;
	}
	// --- Select all/deselect all buttons ---
	const selectAllBtn = document.getElementById('selectAllCategoriesBtn');
	const deselectAllBtn = document.getElementById('deselectAllCategoriesBtn');
	if (selectAllBtn) {
		selectAllBtn.addEventListener('click', function () {
			const checkboxes = document.querySelectorAll('#categoryCheckboxes input[type=checkbox]');
			checkboxes.forEach((cb) => {
				cb.checked = true;
			});
		});
	}
	if (deselectAllBtn) {
		deselectAllBtn.addEventListener('click', function () {
			const checkboxes = document.querySelectorAll('#categoryCheckboxes input[type=checkbox]');
			checkboxes.forEach((cb) => {
				cb.checked = false;
			});
		});
	}
	// --- Enter key in URL input ---
	initUrlHighlight();
	const urlInput = document.getElementById('url');
	if (urlInput) {
		urlInput.addEventListener('keydown', function (e) {
			if (e.key === 'Enter') {
				e.preventDefault();
				fetchResults();
			}
		});
	}
	// --- Check button ---
	const checkBtn = document.getElementById('checkBtn');
	if (checkBtn) {
		checkBtn.onclick = fetchResults;
	}
	// --- Restore state from localStorage ---
	restoreStateFromLocalStorage();

	// The remediation banner is only meaningful after a scan; make sure it never
	// lingers visible (or empty) on a fresh load — the scan handler reveals and
	// populates it when bypasses/misses are found.
	const vpBannerEl = document.getElementById('virtualPatchBanner');
	if (vpBannerEl) vpBannerEl.style.display = 'none';

	// Update description based on false positive test state
	updateDescriptionText();
	// --- Toggle payload template section on method change ---
	const methodCheckboxes = document.querySelectorAll('#methodCheckboxes input[type=checkbox]');
	methodCheckboxes.forEach((cb) => {
		cb.addEventListener('change', updatePayloadTemplateSection);
	});
	updatePayloadTemplateSection();
	// Delegated listener on #results
	const resultsDiv = document.getElementById('results');
	if (resultsDiv) {
		resultsDiv.addEventListener('change', function (e) {
			const target = e.target;
			// Select all statuses
			if (target && target.id === 'statusSelectAll') {
				const checked = target.checked;
				document.querySelectorAll('.status-filter-checkbox').forEach((cb) => {
					cb.checked = checked;
				});
				filterResultsTableByStatus();
			}
			// Status filter checkboxes
			if (target && target.classList.contains('status-filter-checkbox')) {
				// If at least one is unchecked, uncheck select-all; if all checked, check select-all
				const all = document.querySelectorAll('.status-filter-checkbox');
				const checkedCount = Array.from(all).filter((cb) => cb.checked).length;
				const selectAll = document.getElementById('statusSelectAll');
				if (selectAll) {
					selectAll.checked = checkedCount === all.length;
				}
				filterResultsTableByStatus();
			}
			// UA-bypass, IP-bypass, Host:port-bypass, or HTTP-version-bypass filter toggle
			if (
				target &&
				(target.classList.contains('ua-bypass-filter-checkbox') ||
					target.classList.contains('ip-bypass-filter-checkbox') ||
					target.classList.contains('host-port-bypass-filter-checkbox') ||
					target.classList.contains('http-version-bypass-filter-checkbox'))
			) {
				filterResultsTableByStatus();
			}
		});
		const openInspectorByIndex = function (idx) {
			const list = typeof window !== 'undefined' ? window._lastRenderedResults : null;
			if (!Array.isArray(list) || !Number.isInteger(idx) || idx < 0 || idx >= list.length) return;
			const item = list[idx];
			const targetUrl = (currentTestSession && currentTestSession.url) || getNormalizedUrlInput();
			const followRedirect = Boolean(currentTestSession && currentTestSession.settings && currentTestSession.settings.followRedirect);
			const falsePositiveMode = Boolean(typeof window !== 'undefined' && window._lastRenderedFalsePositive);
			openRequestInspector(item, { targetUrl, followRedirect, falsePositiveMode });
		};
		resultsDiv.addEventListener('click', function (e) {
			const target = e.target;
			if (!target || typeof target.closest !== 'function') return;
			const inspectBtn = target.closest('button.inspect-row-btn');
			if (inspectBtn) {
				openInspectorByIndex(Number(inspectBtn.getAttribute('data-inspect-index')));
				return;
			}
			if (target.closest('button, a, input, label, select, textarea')) return;
			if (typeof window !== 'undefined' && window.getSelection) {
				const sel = window.getSelection();
				if (sel && String(sel.toString()).length > 0) return;
			}
			const row = target.closest('tr[data-result-index]');
			if (!row) return;
			openInspectorByIndex(Number(row.getAttribute('data-result-index')));
		});
	}
}

// Initialize the application when DOM is loaded
if (typeof document !== 'undefined') {
	if (document.readyState === 'loading') {
		document.addEventListener('DOMContentLoaded', initApp);
	} else if (document.readyState === 'interactive' || document.readyState === 'complete') {
		initApp();
	}
}

function filterResultsTableByStatus() {
	const checkedStatuses = Array.from(document.querySelectorAll('.status-filter-checkbox:checked')).map((cb) =>
		cb.getAttribute('data-status'),
	);
	// Rows show their effective display status (e.g. 200 on bypass). When bypass
	// quick-filter checkboxes exist, bypass rows are controlled by their own
	// bypass filter(s): unchecking a bypass filter hides those rows, while
	// leaving it checked keeps them visible even when status checkboxes are unchecked.
	const uaFilter = document.getElementById('uaBypassFilter');
	const ipFilter = document.getElementById('ipBypassFilter');
	const hostPortFilter = document.getElementById('hostPortBypassFilter');
	const httpVersionFilter = document.getElementById('httpVersionBypassFilter');
	const filterState = {
		checkedStatuses,
		hasBypassFilterUI: Boolean(uaFilter || ipFilter || hostPortFilter || httpVersionFilter),
		uaFilterOn: Boolean(uaFilter && uaFilter.checked),
		ipFilterOn: Boolean(ipFilter && ipFilter.checked),
		hostPortFilterOn: Boolean(hostPortFilter && hostPortFilter.checked),
		httpVersionFilterOn: Boolean(httpVersionFilter && httpVersionFilter.checked),
	};
	const searchEl = document.getElementById('resultsSearch');
	const term = (searchEl?.value || '').trim().toLowerCase();

	const rows = document.querySelectorAll('#resultsTable tr[data-status]');
	let visible = 0;
	rows.forEach((row) => {
		const passesStatus = shouldShowResultRow(
			{
				status: row.getAttribute('data-status'),
				isUaBypass: row.getAttribute('data-ua-bypass') === '1',
				isIpBypass: row.getAttribute('data-ip-bypass') === '1',
				isHostPortBypass: row.getAttribute('data-host-port-bypass') === '1',
				isHttpVersionBypass: row.getAttribute('data-http-version-bypass') === '1',
			},
			filterState,
		);
		const passesSearch = !term || row.textContent.toLowerCase().includes(term);
		if (passesStatus && passesSearch) {
			row.style.display = '';
			visible++;
		} else {
			row.style.display = 'none';
		}
	});

	const countEl = document.getElementById('resultsSearchCount');
	if (countEl) {
		countEl.textContent = term ? `${visible} of ${rows.length} shown` : '';
	}
}

// Sortable results columns. Reorders the tbody rows in place; type 'num'
// prefers data-sort-value when present (so bypassed rows sort by effective status)
// and otherwise strips units (ms).
let vpSortState = { col: -1, dir: 1 };
function sortResultsTable(col, type) {
	const table = document.getElementById('resultsTable');
	const tbody = table?.tBodies?.[0];
	if (!tbody) return;

	const dir = vpSortState.col === col ? -vpSortState.dir : 1;
	vpSortState = { col, dir };

	const rows = Array.from(tbody.querySelectorAll('tr'));
	rows.sort((a, b) => {
		const cellA = a.children[col];
		const cellB = b.children[col];
		let av = (type === 'num' && cellA?.getAttribute('data-sort-value')) || cellA?.textContent.trim() || '';
		let bv = (type === 'num' && cellB?.getAttribute('data-sort-value')) || cellB?.textContent.trim() || '';
		if (type === 'num') {
			av = parseFloat(String(av).replace(/[^\d.-]/g, '')) || 0;
			bv = parseFloat(String(bv).replace(/[^\d.-]/g, '')) || 0;
			return (av - bv) * dir;
		}
		return String(av).localeCompare(String(bv)) * dir;
	});
	rows.forEach((r) => tbody.appendChild(r));

	// Refresh sort indicators
	table.querySelectorAll('thead th.vp-sortable').forEach((th) => {
		th.classList.remove('sorted');
		const caret = th.querySelector('.sort-caret');
		if (caret) caret.textContent = '';
	});
	const activeTh = table.querySelectorAll('thead th')[col];
	if (activeTh) {
		activeTh.classList.add('sorted');
		const caret = activeTh.querySelector('.sort-caret');
		if (caret) caret.textContent = dir > 0 ? ' ▲' : ' ▼';
	}
}

// Global variables for test session and batch testing
let currentTestSession = null;
let currentBatchJob = null;
let batchPollInterval = null;
// Last reverse-engineering report ({ url, report }), embedded in SARIF exports of the same URL.
let latestReverseEngineering = null;

// Enhanced reporting and analytics functions
function showExportControls() {
	const exportControls = document.getElementById('exportControls');
	if (exportControls && currentTestSession) {
		exportControls.style.display = 'block';
	}
}

function hideExportControls() {
	const exportControls = document.getElementById('exportControls');
	if (exportControls) {
		exportControls.style.display = 'none';
	}
}

function exportResults(format) {
	if (!currentTestSession) {
		alert('No test results to export');
		return;
	}

	const includeAnalysis = document.getElementById('includeAnalysis')?.checked || true;

	try {
		switch (format) {
			case 'json':
				exportAsJSON(currentTestSession, includeAnalysis);
				break;
			case 'csv':
				exportAsCSV(currentTestSession.results);
				break;
			case 'pdf':
				exportAsHTMLReport(currentTestSession);
				break;
			case 'sarif':
				exportAsSARIF(currentTestSession).catch(reportExportError);
				break;
			default:
				alert('Unknown export format');
		}
	} catch (error) {
		console.error('Export failed:', error);
		alert('Export failed. Please check the console for details.');
	}
}

function reportExportError(error) {
	console.error('Export failed:', error);
	alert(`Export failed: ${error?.message || 'please check the console for details.'}`);
}

/**
 * POSTs results to /api/report/sarif and downloads the SARIF file it returns.
 * The server builds the document with the same generator the CLI uses.
 */
async function downloadSarifReport(body, fallbackFilename) {
	const response = await fetch('/api/report/sarif', {
		method: 'POST',
		headers: { 'Content-Type': 'application/json' },
		body: JSON.stringify(body),
	});
	if (!response.ok) {
		let message = `HTTP ${response.status}`;
		try {
			const data = await response.json();
			if (data && data.error) message = `${data.error} (HTTP ${response.status})`;
		} catch {}
		throw new Error(message);
	}
	const content = await response.text();
	const match = /filename="([^"]+)"/.exec(response.headers.get('content-disposition') || '');
	downloadFile(content, match ? match[1] : fallbackFilename, 'application/sarif+json');
}

function exportAsSARIF(session) {
	const body = { targetUrl: session.url, results: stripExchangeFromResults(session.results), startTimeUtc: session.startTime, endTimeUtc: session.endTime };
	if (latestReverseEngineering && latestReverseEngineering.url === session.url) {
		body.reverseEngineering = latestReverseEngineering.report;
	}
	return downloadSarifReport(body, generateFilename(session.url, 'sarif'));
}

function exportAsJSON(session, includeAnalysis) {
	const exportData = {
		...session,
		results: stripExchangeFromResults(session.results),
		exportedAt: new Date().toISOString(),
		version: '1.0.0',
	};

	if (includeAnalysis) {
		const vulnerabilityScores = generateVulnerabilityScores(session.results, session.settings.falsePositiveTest);
		const executiveSummary = generateExecutiveSummary(session.results, vulnerabilityScores, session.wafDetection);

		exportData.analysis = {
			vulnerabilityScores,
			executiveSummary,
		};
	}

	const content = JSON.stringify(exportData, null, 2);
	const filename = generateFilename(session.url, 'json');
	downloadFile(content, filename, 'application/json');
}

function exportAsCSV(results) {
	if (results.length === 0) {
		alert('No results to export');
		return;
	}

	const headers = [
		'Category',
		'Method',
		'Status',
		'Response Time (ms)',
		'Payload',
		'Is Redirect',
		'WAF Detected',
		'WAF Type',
		'Timestamp',
		'URL',
	];

	const csvRows = [
		headers.join(','),
		...results.map((result) =>
			[
				`"${result.category}"`,
				`"${result.method}"`,
				result.status,
				result.responseTime || 0,
				`"${result.payload.replace(/"/g, '""')}"`,
				result.is_redirect || false,
				result.wafDetected || false,
				`"${result.wafType || ''}"`,
				`"${result.timestamp || ''}"`,
				`"${result.url || ''}"`,
			].join(','),
		),
	];

	const content = csvRows.join('\n');
	const filename = generateFilename(currentTestSession?.url || 'results', 'csv');
	downloadFile(content, filename, 'text/csv');
}

function exportAsHTMLReport(session) {
	const vulnerabilityScores = generateVulnerabilityScores(session.results, session.settings.falsePositiveTest);
	const executiveSummary = generateExecutiveSummary(session.results, vulnerabilityScores, session.wafDetection);

	const html = generateHTMLReport(session, vulnerabilityScores, executiveSummary);
	const filename = generateFilename(session.url, 'html');
	downloadFile(html, filename, 'text/html');


}

function generateHTMLReport(session, vulnerabilityScores, executiveSummary) {
	const getRiskColor = (risk) => {
		switch (risk) {
			case 'Critical':
				return '#dc3545';
			case 'High':
				return '#fd7e14';
			case 'Medium':
				return '#ffc107';
			case 'Low':
				return '#198754';
			default:
				return '#6c757d';
		}
	};

	return `
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>WAF Security Assessment Report</title>
    <style>
        :root {
            --ink: #1e2338; --muted: #5b6478; --line: #e6e8f2;
            --indigo: #6366f1; --violet: #8b5cf6; --fuchsia: #d946ef;
            --crit: #dc2626; --high: #ea580c; --med: #d97706; --low: #059669;
        }
        * { box-sizing: border-box; }
        body {
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            margin: 0; padding: 40px; color: var(--ink); line-height: 1.55;
            background:
                radial-gradient(48rem 34rem at 100% -10%, rgba(99,102,241,0.07), transparent 60%),
                radial-gradient(40rem 30rem at -10% 110%, rgba(217,70,239,0.06), transparent 60%),
                #f6f7fb;
        }
        h1, h2, h3 { letter-spacing: -0.01em; }
        .header {
            text-align: center; margin-bottom: 36px; padding-bottom: 24px;
            border-bottom: 1px solid var(--line);
        }
        .header h1 {
            font-size: 2rem; font-weight: 800; margin: 0 0 12px;
            background: linear-gradient(135deg, #4f46e5, #9333ea 50%, #c026d3);
            -webkit-background-clip: text; background-clip: text; -webkit-text-fill-color: transparent;
        }
        .header p { margin: 4px 0; color: var(--muted); font-size: 0.92rem; }
        .header p strong { color: var(--ink); }
        .summary-card, .recommendations {
            padding: 24px; border-radius: 14px; margin: 24px 0;
            background: #fff; border: 1px solid var(--line);
            box-shadow: 0 6px 24px rgba(30,35,56,0.06);
        }
        .summary-card h2 { margin-top: 0; }
        .risk-badge {
            padding: 6px 16px; border-radius: 999px; color: white; font-weight: 700;
            font-size: 0.85rem; letter-spacing: 0.02em; display: inline-block;
            box-shadow: 0 4px 12px rgba(0,0,0,0.12);
        }
        .metric {
            display: inline-block; margin: 12px 14px; text-align: center; min-width: 120px;
            padding: 16px 18px; border-radius: 12px;
            background: linear-gradient(180deg, rgba(99,102,241,0.05), rgba(99,102,241,0.02));
            border: 1px solid var(--line);
        }
        .metric-value {
            font-size: 2em; font-weight: 800; line-height: 1;
            background: linear-gradient(135deg, #4f46e5, #9333ea);
            -webkit-background-clip: text; background-clip: text; -webkit-text-fill-color: transparent;
        }
        .metric-label { font-size: 0.82em; color: var(--muted); margin-top: 6px; text-transform: uppercase; letter-spacing: 0.04em; }
        .vulnerability-table, .results-table {
            width: 100%; border-collapse: separate; border-spacing: 0; margin: 20px 0;
            background: #fff; border: 1px solid var(--line); border-radius: 12px; overflow: hidden;
        }
        .results-table { font-size: 0.9em; }
        .vulnerability-table th, .vulnerability-table td,
        .results-table th, .results-table td { padding: 12px 14px; text-align: left; border-bottom: 1px solid var(--line); }
        .vulnerability-table tr:last-child td, .results-table tr:last-child td { border-bottom: none; }
        .vulnerability-table th, .results-table th {
            background: linear-gradient(180deg, #f1f2fb, #eceef8);
            font-weight: 700; font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.03em; color: #414a63;
        }
        .severity-critical { color: var(--crit); font-weight: 700; }
        .severity-high { color: var(--high); font-weight: 700; }
        .severity-medium { color: var(--med); font-weight: 700; }
        .severity-low { color: var(--low); font-weight: 700; }
        .recommendations {
            border-left: 4px solid var(--indigo);
            background:
                radial-gradient(30rem 18rem at 100% -30%, rgba(99,102,241,0.08), transparent 60%),
                #fbfbfe;
        }
        .status-200 { background-color: #fdecec; }
        .status-403 { background-color: #e7f6ee; }
        .status-other { background-color: #fdf5e3; }
        code { font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.88em; }
        .page-break { page-break-before: always; }
        @media print {
            body { padding: 0; background: #fff; }
            .summary-card, .recommendations, .vulnerability-table, .results-table { box-shadow: none; }
            .page-break { page-break-before: always; }
        }
    </style>
</head>
<body>
    <div class="header">
        <h1>WAF Security Assessment Report</h1>
        <p><strong>Target URL:</strong> ${session.url}</p>
        <p><strong>Test Date:</strong> ${new Date(session.startTime).toLocaleString()}</p>
        <p><strong>Duration:</strong> ${Math.round((new Date(session.endTime).getTime() - new Date(session.startTime).getTime()) / 1000)}s</p>
    </div>

    <div class="summary-card">
        <h2>Executive Summary</h2>
        <div style="text-align: center; margin: 20px 0;">
            <span class="risk-badge" style="background-color: ${getRiskColor(executiveSummary.riskLevel)}">
                ${executiveSummary.riskLevel} Risk Level
            </span>
        </div>

        <div style="text-align: center;">
            <div class="metric">
                <div class="metric-value">${executiveSummary.overallScore}</div>
                <div class="metric-label">Security Score</div>
            </div>
            <div class="metric">
                <div class="metric-value">${executiveSummary.wafEffectiveness}%</div>
                <div class="metric-label">WAF Effectiveness</div>
            </div>
            <div class="metric">
                <div class="metric-value">${executiveSummary.bypassedTests}</div>
                <div class="metric-label">Bypassed Tests</div>
            </div>
            <div class="metric">
                <div class="metric-value">${executiveSummary.totalTests}</div>
                <div class="metric-label">Total Tests</div>
            </div>
        </div>
    </div>

    ${session.wafDetection?.detected
			? `
    <div class="summary-card">
        <h3>WAF Detection Results</h3>
        <p><strong>Detected WAF:</strong> ${session.wafDetection.wafType}</p>
        <p><strong>Confidence:</strong> ${session.wafDetection.confidence}%</p>
    </div>
    `
			: ''
		}

    <div class="summary-card">
        <h3>Vulnerability Assessment</h3>
        <table class="vulnerability-table">
            <thead>
                <tr>
                    <th>Category</th>
                    <th>Severity</th>
                    <th>Score</th>
                    <th>Bypass Rate</th>
                    <th>Tests (Bypassed/Total)</th>
                </tr>
            </thead>
            <tbody>
                ${vulnerabilityScores
			.map(
				(vuln) => `
                <tr>
                    <td>${vuln.category}</td>
                    <td class="severity-${vuln.severity.toLowerCase()}">${vuln.severity}</td>
                    <td>${vuln.score}/100</td>
                    <td>${vuln.bypassRate}%</td>
                    <td>${vuln.bypassedCount}/${vuln.totalCount}</td>
                </tr>
                `,
			)
			.join('')}
            </tbody>
        </table>
    </div>

    <div class="recommendations">
        <h3>Recommendations</h3>
        <ol>
            ${executiveSummary.recommendations.map((rec) => `<li>${rec}</li>`).join('')}
        </ol>
    </div>

    <p style="margin-top: 40px; text-align: center; color: #666; font-size: 0.9em;">
        Generated by WAF Checker on ${new Date().toLocaleString()}
    </p>
</body>
</html>
    `;
}

function generateVulnerabilityScores(results, falsePositiveMode = false) {
	const categoryStats = new Map();

	results.forEach((result) => {
		const category = result.category;
		const stats = categoryStats.get(category) || { total: 0, bypassed: 0 };
		stats.total++;

		const isBypassed = falsePositiveMode
			? result.status === 403 || result.status === '403'
			: result.status === 200 || result.status === '200';

		if (isBypassed) {
			stats.bypassed++;
		}

		categoryStats.set(category, stats);
	});

	const scores = [];
	categoryStats.forEach((stats, category) => {
		const bypassRate = stats.total > 0 ? (stats.bypassed / stats.total) * 100 : 0;

		let severity, score;
		if (bypassRate >= 75) {
			severity = 'Critical';
			score = 90 + ((bypassRate - 75) / 25) * 10;
		} else if (bypassRate >= 50) {
			severity = 'High';
			score = 70 + ((bypassRate - 50) / 25) * 20;
		} else if (bypassRate >= 25) {
			severity = 'Medium';
			score = 40 + ((bypassRate - 25) / 25) * 30;
		} else {
			severity = 'Low';
			score = (bypassRate / 25) * 40;
		}

		scores.push({
			category,
			severity,
			score: Math.round(score),
			bypassedCount: stats.bypassed,
			totalCount: stats.total,
			bypassRate: Math.round(bypassRate * 100) / 100,
		});
	});

	return scores.sort((a, b) => b.score - a.score);
}

function generateExecutiveSummary(results, vulnerabilityScores, wafDetection) {
	const totalTests = results.length;
	const bypassedTests = results.filter((r) => r.status === 200 || r.status === '200' || r.status === 500 || r.status === '500').length;
	const bypassRate = totalTests > 0 ? (bypassedTests / totalTests) * 100 : 0;
	const wafEffectiveness = Math.max(0, 100 - bypassRate);

	const criticalVulnerabilities = vulnerabilityScores.filter((v) => v.severity === 'Critical').length;
	const highVulnerabilities = vulnerabilityScores.filter((v) => v.severity === 'High').length;
	const mediumVulnerabilities = vulnerabilityScores.filter((v) => v.severity === 'Medium').length;
	const lowVulnerabilities = vulnerabilityScores.filter((v) => v.severity === 'Low').length;

	let riskLevel, overallScore;
	if (criticalVulnerabilities > 0 || bypassRate > 75) {
		riskLevel = 'Critical';
		overallScore = 10;
	} else if (highVulnerabilities > 0 || bypassRate > 50) {
		riskLevel = 'High';
		overallScore = 30;
	} else if (mediumVulnerabilities > 0 || bypassRate > 25) {
		riskLevel = 'Medium';
		overallScore = 60;
	} else {
		riskLevel = 'Low';
		overallScore = 90;
	}

	const recommendations = [];
	if (criticalVulnerabilities > 0) {
		recommendations.push('Immediately review and update WAF rules for critical vulnerabilities');
	}
	if (bypassRate > 50) {
		recommendations.push('WAF configuration needs significant improvement');
	}
	if (!wafDetection?.detected) {
		recommendations.push('Consider implementing a Web Application Firewall');
	}

	vulnerabilityScores.slice(0, 3).forEach((vuln) => {
		if (vuln.severity === 'Critical' || vuln.severity === 'High') {
			recommendations.push(`Strengthen protection against ${vuln.category} attacks`);
		}
	});

	if (recommendations.length === 0) {
		recommendations.push('WAF is performing well, continue monitoring');
	}

	return {
		overallScore,
		riskLevel,
		totalTests,
		bypassedTests,
		bypassRate: Math.round(bypassRate * 100) / 100,
		wafEffectiveness: Math.round(wafEffectiveness * 100) / 100,
		criticalVulnerabilities,
		highVulnerabilities,
		mediumVulnerabilities,
		lowVulnerabilities,
		recommendations: recommendations.slice(0, 5),
	};
}

function showAnalytics() {
	if (!currentTestSession) {
		alert('No test results to analyze');
		return;
	}

	const vulnerabilityScores = generateVulnerabilityScores(currentTestSession.results, currentTestSession.settings.falsePositiveTest);
	const executiveSummary = generateExecutiveSummary(currentTestSession.results, vulnerabilityScores, currentTestSession.wafDetection);

	const dashboard = document.getElementById('analyticsDashboard');
	const content = document.getElementById('analyticsContent');

	if (!dashboard || !content) return;

	content.innerHTML = generateAnalyticsHTML(currentTestSession, vulnerabilityScores, executiveSummary);
	dashboard.style.display = 'block';
}

function hideAnalytics() {
	const dashboard = document.getElementById('analyticsDashboard');
	if (dashboard) {
		dashboard.style.display = 'none';
	}
}

function generateAnalyticsHTML(session, vulnerabilityScores, summary) {
	return `
		<div class="row">
			<div class="col-md-6">
				<div class="card">
					<div class="card-header"><h6>📊 Test Overview</h6></div>
					<div class="card-body">
						<div class="d-flex justify-content-between">
							<span>Total Tests:</span>
							<strong>${summary.totalTests}</strong>
						</div>
						<div class="d-flex justify-content-between">
							<span>Bypassed:</span>
							<strong class="${summary.bypassedTests > 0 ? 'text-danger' : 'text-success'}">${summary.bypassedTests}</strong>
						</div>
						<div class="d-flex justify-content-between">
							<span>WAF Effectiveness:</span>
							<strong class="${summary.wafEffectiveness < 75 ? 'text-warning' : 'text-success'}">${summary.wafEffectiveness}%</strong>
						</div>
						<div class="d-flex justify-content-between">
							<span>Risk Level:</span>
							<span class="badge bg-${summary.riskLevel === 'Critical' ? 'danger' : summary.riskLevel === 'High' ? 'warning' : summary.riskLevel === 'Medium' ? 'info' : 'success'}">${summary.riskLevel}</span>
						</div>
					</div>
				</div>
			</div>
			<div class="col-md-6">
				<div class="card">
					<div class="card-header"><h6>🛡️ Vulnerability Breakdown</h6></div>
					<div class="card-body">
						<div class="d-flex justify-content-between">
							<span>Critical:</span>
							<strong class="text-danger">${summary.criticalVulnerabilities}</strong>
						</div>
						<div class="d-flex justify-content-between">
							<span>High:</span>
							<strong class="text-warning">${summary.highVulnerabilities}</strong>
						</div>
						<div class="d-flex justify-content-between">
							<span>Medium:</span>
							<strong class="text-info">${summary.mediumVulnerabilities}</strong>
						</div>
						<div class="d-flex justify-content-between">
							<span>Low:</span>
							<strong class="text-success">${summary.lowVulnerabilities}</strong>
						</div>
					</div>
				</div>
			</div>
		</div>

		<div class="mt-3">
			<h6>🎯 Category Analysis</h6>
			<div class="table-responsive">
				<table class="table table-sm">
					<thead>
						<tr>
							<th>Category</th>
							<th>Severity</th>
							<th>Score</th>
							<th>Bypass Rate</th>
						</tr>
					</thead>
					<tbody>
						${vulnerabilityScores
			.map(
				(vuln) => `
						<tr>
							<td>${vuln.category}</td>
							<td><span class="badge bg-${vuln.severity === 'Critical' ? 'danger' : vuln.severity === 'High' ? 'warning' : vuln.severity === 'Medium' ? 'info' : 'success'}">${vuln.severity}</span></td>
							<td>${vuln.score}/100</td>
							<td>${vuln.bypassRate}%</td>
						</tr>
						`,
			)
			.join('')}
					</tbody>
				</table>
			</div>
		</div>

		<div class="mt-3">
			<h6>💡 Recommendations</h6>
			<ul>
				${summary.recommendations.map((rec) => `<li>${rec}</li>`).join('')}
			</ul>
		</div>
	`;

	const dashboard = document.getElementById('analyticsDashboard');
	const container = document.getElementById('resultsContainer');

	if (dashboard && container) {
		dashboard.style.display = 'block';
		// Scroll to analytics dashboard with delay to ensure rendering
		setTimeout(() => {
			// Calculate position relative to container
			const headerOffset = 20; // Add some top spacing
			const elementPosition = dashboard.getBoundingClientRect().top;
			const containerPosition = container.getBoundingClientRect().top;
			const offsetPosition = elementPosition - containerPosition + container.scrollTop - headerOffset;

			container.scrollTo({
				top: offsetPosition,
				behavior: 'smooth'
			});
		}, 100);
	}
}

function downloadFile(content, filename, mimeType) {
	const blob = new Blob([content], { type: mimeType });
	const url = URL.createObjectURL(blob);
	const link = document.createElement('a');
	link.href = url;
	link.download = filename;
	document.body.appendChild(link);
	link.click();
	document.body.removeChild(link);
	URL.revokeObjectURL(url);
}

function generateFilename(baseUrl, extension) {
	const timestamp = new Date().toISOString().replace(/[:.]/g, '-').substring(0, 19);
	let hostname;
	try {
		hostname = new URL(baseUrl).hostname.replace(/[^a-zA-Z0-9.-]/g, '_');
	} catch {
		hostname = 'results';
	}
	return `waf-report_${hostname}_${timestamp}.${extension}`;
}

// Batch Testing Functions
function showBatchModal() {
	const modal = new bootstrap.Modal(document.getElementById('batchModal'));
	modal.show();

	// Reset modal state
	document.getElementById('batchProgress').style.display = 'none';
	document.getElementById('batchResults').style.display = 'none';
	document.getElementById('startBatchBtn').style.display = 'inline-block';
	document.getElementById('stopBatchBtn').style.display = 'none';
	document.getElementById('exportBatchBtn').style.display = 'none';

	// Load sample URLs if empty
	const urlsTextarea = document.getElementById('batchUrls');
	if (!urlsTextarea.value.trim()) {
		urlsTextarea.value = 'https://httpbin.org/get\nhttps://jsonplaceholder.typicode.com/posts/1\nhttps://httpbin.org/status/200';
	}

	// Add real-time URL validation feedback
	urlsTextarea.addEventListener('input', function () {
		validateBatchUrls();
	});
}

async function startBatchTest() {
	const urlsText = document.getElementById('batchUrls').value;
	const maxConcurrent = parseInt(document.getElementById('batchMaxConcurrent').value);
	const delay = parseInt(document.getElementById('batchDelay').value);
	const inheritSettings = document.getElementById('batchInheritSettings').checked;

	// Parse and validate URLs
	const allLines = urlsText
		.split('\n')
		.map((line) => line.trim())
		.filter((line) => line.length > 0);

	if (allLines.length === 0) {
		alert('Please enter at least one URL');
		return;
	}

	// Validate URLs client-side
	const validUrls = [];
	const invalidUrls = [];

	allLines.forEach((line) => {
		try {
			if (!line.startsWith('http://') && !line.startsWith('https://')) {
				invalidUrls.push(`${line} (must start with http:// or https://)`);
				return;
			}

			const url = new URL(line);
			if (url.protocol === 'http:' || url.protocol === 'https:') {
				validUrls.push(line);
			} else {
				invalidUrls.push(`${line} (unsupported protocol: ${url.protocol})`);
			}
		} catch (error) {
			invalidUrls.push(`${line} (invalid URL format)`);
		}
	});

	// Show validation results
	if (invalidUrls.length > 0) {
		const message = `Found ${invalidUrls.length} invalid URL(s):\n\n${invalidUrls.slice(0, 5).join('\n')}${invalidUrls.length > 5 ? `\n... and ${invalidUrls.length - 5} more` : ''
			}\n\nContinue with ${validUrls.length} valid URLs?`;

		if (!confirm(message)) {
			return;
		}
	}

	if (validUrls.length === 0) {
		alert('No valid URLs found. Please check your input.');
		return;
	}

	if (validUrls.length > 100) {
		alert('Maximum 100 URLs allowed for batch testing');
		return;
	}

	const urls = validUrls;

	// Prepare batch configuration
	const config = {
		maxConcurrent,
		delayBetweenRequests: delay,
	};

	if (inheritSettings) {
		const methodCheckboxes = document.querySelectorAll('.http-methods input[type=checkbox]');
		const selectedMethods = Array.from(methodCheckboxes)
			.filter((cb) => cb.checked)
			.map((cb) => cb.value);

		const categoryCheckboxes = document.querySelectorAll('#categoryCheckboxes input[type=checkbox]');
		const selectedCategories = Array.from(categoryCheckboxes)
			.filter((cb) => cb.checked)
			.map((cb) => cb.value);

		config.methods = selectedMethods;
		config.categories = selectedCategories;
		config.followRedirect = document.getElementById('followRedirect')?.checked || false;
		config.falsePositiveTest = document.getElementById('falsePositiveTest')?.checked || false;
		config.caseSensitiveTest = document.getElementById('caseSensitiveTest')?.checked || false;
		config.enhancedPayloads = document.getElementById('enhancedPayloads')?.checked || false;
		config.useAdvancedPayloads = document.getElementById('useAdvancedPayloadsCheckbox')?.checked || false;
		config.autoDetectWAF = document.getElementById('autoDetectWAF')?.checked || false;
		config.useEncodingVariations = document.getElementById('useEncodingVariations')?.checked || false;
		config.httpManipulation = document.getElementById('httpManipulation')?.checked || false;
		config.payloadTemplate = document.getElementById('payloadTemplate')?.value || '';
		config.customHeaders = document.getElementById('customHeaders')?.value || '';
	} else {
		config.methods = ['GET'];
		config.categories = ['SQL Injection', 'XSS'];
		config.followRedirect = false;
		config.falsePositiveTest = false;
		config.caseSensitiveTest = false;
		config.enhancedPayloads = false;
		config.useAdvancedPayloads = false;
		config.autoDetectWAF = false;
		config.useEncodingVariations = false;
		config.httpManipulation = false;
	}

	try {
		// Initialize client-side batch processing
		currentBatchJob = {
			urls: urls,
			config: config,
			results: [],
			currentIndex: 0,
			completedCount: 0,
			startTime: new Date().toISOString(),
			status: 'running',
		};

		// Update UI
		document.getElementById('batchProgress').style.display = 'block';
		document.getElementById('startBatchBtn').style.display = 'none';
		document.getElementById('stopBatchBtn').style.display = 'inline-block';
		document.getElementById('batchTotal').textContent = urls.length;

		// Reset progress display
		document.getElementById('batchProgressText').textContent = '0%';
		document.getElementById('batchProgressBar').style.width = '0%';
		document.getElementById('batchProgressBar').classList.add('progress-bar-animated');
		document.getElementById('batchCurrentUrl').textContent = 'Starting...';
		document.getElementById('batchCompleted').textContent = '0';
		document.getElementById('batchETA').textContent = 'Calculating...';

		// Start client-side batch processing
		startClientSideBatchProcessing();

		console.log(`Started client-side batch test with ${urls.length} URLs`);
	} catch (error) {
		console.error('Batch test failed:', error);

		// Show a more user-friendly error message
		const errorLines = error.message.split('\n');
		const mainError = errorLines[0];
		const details = errorLines.slice(1).join('\n');

		let alertMessage = `Failed to start batch test: ${mainError}`;
		if (details.trim()) {
			alertMessage += `\n\nDetails:${details}`;
		}

		alert(alertMessage);

		// Reset UI state
		document.getElementById('batchProgress').style.display = 'none';
		document.getElementById('startBatchBtn').style.display = 'inline-block';
		document.getElementById('stopBatchBtn').style.display = 'none';
	}
}

async function stopBatchTest() {
	if (!currentBatchJob) return;

	try {
		// Stop client-side processing
		if (currentBatchJob) {
			currentBatchJob.status = 'stopped';
		}

		if (batchPollInterval) {
			clearInterval(batchPollInterval);
			batchPollInterval = null;
		}

		document.getElementById('startBatchBtn').style.display = 'inline-block';
		document.getElementById('stopBatchBtn').style.display = 'none';

		console.log('Batch test stopped by user');
	} catch (error) {
		console.error('Failed to stop batch test:', error);
	}
}

async function startClientSideBatchProcessing() {
	if (!currentBatchJob || currentBatchJob.status !== 'running') return;

	const { urls, config } = currentBatchJob;
	const delay = config.delayBetweenRequests || 1000;

	// Process URLs sequentially with delay
	for (let i = 0; i < urls.length && currentBatchJob.status === 'running'; i++) {
		const url = urls[i];
		currentBatchJob.currentIndex = i;

		// Update current URL display
		updateBatchProgress(url, i, urls.length);

		const urlStartTime = new Date().toISOString();
		try {
			// Test single URL
			const result = await testSingleUrlClient(url, config);

			if (currentBatchJob.status === 'running') {
				currentBatchJob.results.push({
					url: url,
					success: true,
					results: result,
					startTime: urlStartTime,
					timestamp: new Date().toISOString(),
					totalTests: result.length,
					bypassedTests: result.filter((r) => r.status === 200 || r.status === '200').length,
					bypassRate:
						result.length > 0 ? Math.round((result.filter((r) => r.status === 200 || r.status === '200').length / result.length) * 100) : 0,
				});

				currentBatchJob.completedCount++;
			}
		} catch (error) {
			console.error(`Error testing URL ${url}:`, error);

			if (currentBatchJob.status === 'running') {
				currentBatchJob.results.push({
					url: url,
					success: false,
					error: error.message,
					timestamp: new Date().toISOString(),
					totalTests: 0,
					bypassedTests: 0,
					bypassRate: 0,
				});

				currentBatchJob.completedCount++;
			}
		}

		// Apply delay between requests (except for the last one)
		if (i < urls.length - 1 && delay > 0 && currentBatchJob.status === 'running') {
			await new Promise((resolve) => setTimeout(resolve, delay));
		}
	}

	// Mark as completed
	if (currentBatchJob.status === 'running') {
		currentBatchJob.status = 'completed';
		finalizeBatchTest();
	}
}

function updateBatchProgress(currentUrl, completed, total) {
	const progress = Math.round((completed / total) * 100);

	const progressText = document.getElementById('batchProgressText');
	const progressBar = document.getElementById('batchProgressBar');
	const currentUrlElement = document.getElementById('batchCurrentUrl');
	const completedElement = document.getElementById('batchCompleted');
	const eta = document.getElementById('batchETA');

	if (progressText) progressText.textContent = `${progress}%`;
	if (progressBar) {
		progressBar.style.width = `${progress}%`;
		if (progress > 0) {
			progressBar.classList.remove('bg-secondary');
			progressBar.classList.add('bg-primary');
		}
	}
	if (currentUrlElement) {
		const displayUrl = currentUrl.length > 50 ? currentUrl.substring(0, 47) + '...' : currentUrl;
		currentUrlElement.textContent = displayUrl;
		currentUrlElement.title = currentUrl;
	}
	if (completedElement) completedElement.textContent = completed;

	// Calculate ETA
	if (completed > 0 && currentBatchJob) {
		const elapsed = Date.now() - new Date(currentBatchJob.startTime).getTime();
		const avgTimePerUrl = elapsed / completed;
		const remaining = (total - completed) * avgTimePerUrl;
		const delayTime = (total - completed - 1) * (currentBatchJob.config.delayBetweenRequests || 0);
		const totalRemaining = remaining + delayTime;

		if (eta) eta.textContent = formatDuration(totalRemaining);
	}
}

async function testSingleUrlClient(url, config) {
	const methods = config.methods || ['GET'];
	const categories = config.categories || ['SQL Injection', 'XSS'];

	let allResults = [];
	let page = 0;
	// Detection runs with the first page only; later pages carry its outcome so
	// the server does not re-probe the target for every page.
	let autoDetectWAF = Boolean(config.autoDetectWAF);
	let detectedWAF = '';

	while (true) {
		const params = new URLSearchParams({
			url,
			methods: methods.join(','),
			categories: categories.join(','),
			page: page.toString(),
			followRedirect: config.followRedirect ? '1' : '0',
			falsePositiveTest: config.falsePositiveTest ? '1' : '0',
			caseSensitiveTest: config.caseSensitiveTest ? '1' : '0',
			enhancedPayloads: config.enhancedPayloads ? '1' : '0',
			useAdvancedPayloads: config.useAdvancedPayloads ? '1' : '0',
			autoDetectWAF: autoDetectWAF ? '1' : '0',
			detectedWAF,
			useEncodingVariations: config.useEncodingVariations ? '1' : '0',
			httpManipulation: config.httpManipulation ? '1' : '0',
		});

		const response = await fetch(`/api/check?${params.toString()}`, {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({
				payloadTemplate: config.payloadTemplate || '',
				customHeaders: config.customHeaders || '',
			}),
		});

		if (!response.ok) break;

		const results = await response.json();
		if (!results || !results.length) break;

		if (page === 0 && autoDetectWAF) {
			if (results[0].wafDetected && results[0].wafType) {
				detectedWAF = results[0].wafType;
			} else {
				autoDetectWAF = false;
			}
		}

		allResults = allResults.concat(results);
		page++;

		// Limit results to prevent memory issues
		if (allResults.length > 1000) break;
	}

	return allResults;
}

function finalizeBatchTest() {
	if (!currentBatchJob) return;

	// Update UI
	const startBtn = document.getElementById('startBatchBtn');
	const stopBtn = document.getElementById('stopBatchBtn');
	const exportBtn = document.getElementById('exportBatchBtn');

	if (startBtn) startBtn.style.display = 'inline-block';
	if (stopBtn) stopBtn.style.display = 'none';
	if (exportBtn) exportBtn.style.display = 'inline-flex';

	// Final progress update
	const progressText = document.getElementById('batchProgressText');
	const progressBar = document.getElementById('batchProgressBar');
	const currentUrl = document.getElementById('batchCurrentUrl');
	const eta = document.getElementById('batchETA');

	if (progressText) progressText.textContent = '100%';
	if (progressBar) {
		progressBar.style.width = '100%';
		progressBar.classList.remove('progress-bar-animated', 'bg-primary');
		progressBar.classList.add(currentBatchJob.status === 'completed' ? 'bg-success' : 'bg-warning');
	}
	if (currentUrl) {
		currentUrl.textContent =
			currentBatchJob.status === 'completed'
				? 'All tests completed'
				: currentBatchJob.status === 'stopped'
					? 'Test stopped by user'
					: 'Test completed with errors';
	}
	if (eta) eta.textContent = 'Done';

	// Show results
	displayBatchResults({
		status: currentBatchJob.status,
		results: currentBatchJob.results,
		totalUrls: currentBatchJob.urls.length,
		completedUrls: currentBatchJob.completedCount,
		progress: 100,
	});

	console.log(`Batch test ${currentBatchJob.status}:`, currentBatchJob.results);
}

function displayBatchResults(job) {
	const resultsDiv = document.getElementById('batchResults');
	const summaryDiv = document.getElementById('batchSummary');

	if (!resultsDiv || !summaryDiv) return;

	const successful = job.results.filter((r) => r.success);
	const failed = job.results.filter((r) => !r.success);

	let html = `
		<div class="row">
			<div class="col-md-3">
				<div class="text-center">
					<div class="h4 text-primary">${job.totalUrls}</div>
					<small>Total URLs</small>
				</div>
			</div>
			<div class="col-md-3">
				<div class="text-center">
					<div class="h4 text-success">${successful.length}</div>
					<small>Successful</small>
				</div>
			</div>
			<div class="col-md-3">
				<div class="text-center">
					<div class="h4 text-danger">${failed.length}</div>
					<small>Failed</small>
				</div>
			</div>
			<div class="col-md-3">
				<div class="text-center">
					<div class="h4 text-info">${job.progress}%</div>
					<small>Progress</small>
				</div>
			</div>
		</div>
	`;

	if (successful.length > 0) {
		const avgBypassRate = successful.reduce((sum, r) => sum + (r.bypassRate || 0), 0) / successful.length;
		html += `<div class="mt-3"><strong>Average Bypass Rate:</strong> ${Math.round(avgBypassRate * 100) / 100}%</div>`;
	}

	summaryDiv.innerHTML = html;
	resultsDiv.style.display = 'block';
}

function exportBatchResults(format = 'json') {
	if (!currentBatchJob || !currentBatchJob.results) {
		alert('No batch results to export');
		return;
	}

	if (format === 'sarif') {
		// One run per scanned URL; URLs whose scan failed have no results to report.
		const targets = currentBatchJob.results
			.filter((r) => r.success && Array.isArray(r.results))
			.map((r) => ({ targetUrl: r.url, results: stripExchangeFromResults(r.results), startTimeUtc: r.startTime, endTimeUtc: r.timestamp }));
		if (targets.length === 0) {
			alert('No successful batch results to export');
			return;
		}
		const timestamp = new Date().toISOString().replace(/[:.]/g, '-').substring(0, 19);
		downloadSarifReport({ targets }, `waf-checker_batch_${timestamp}.sarif`).catch(reportExportError);
		return;
	}

	const summary = generateBatchSummary(currentBatchJob.results);
	const exportData = {
		summary,
		results: currentBatchJob.results.map((r) =>
			Array.isArray(r.results) ? { ...r, results: stripExchangeFromResults(r.results) } : r,
		),
		exportedAt: new Date().toISOString(),
		version: '1.0.0',
	};

	const content = JSON.stringify(exportData, null, 2);
	const filename = `batch-results_${new Date().toISOString().replace(/[:.]/g, '-').substring(0, 19)}.json`;
	downloadFile(content, filename, 'application/json');
}

function generateBatchSummary(results) {
	const successful = results.filter((r) => r.success);
	const failed = results.filter((r) => !r.success);

	const totalTestCases = successful.reduce((sum, r) => sum + (r.results?.length || 0), 0);
	const avgBypassRate = successful.length > 0 ? successful.reduce((sum, r) => sum + (r.bypassRate || 0), 0) / successful.length : 0;

	return {
		totalUrls: results.length,
		successfulTests: successful.length,
		failedTests: failed.length,
		totalTestCases,
		averageBypassRate: Math.round(avgBypassRate * 100) / 100,
	};
}

function formatDuration(milliseconds) {
	const seconds = Math.floor(milliseconds / 1000);
	const minutes = Math.floor(seconds / 60);
	const hours = Math.floor(minutes / 60);

	if (hours > 0) {
		return `${hours}h ${minutes % 60}m ${seconds % 60}s`;
	} else if (minutes > 0) {
		return `${minutes}m ${seconds % 60}s`;
	} else {
		return `${seconds}s`;
	}
}

function validateBatchUrls() {
	const urlsText = document.getElementById('batchUrls').value;
	const lines = urlsText
		.split('\n')
		.map((line) => line.trim())
		.filter((line) => line.length > 0);

	let validCount = 0;
	let invalidCount = 0;

	lines.forEach((line) => {
		try {
			if (line.startsWith('http://') || line.startsWith('https://')) {
				new URL(line);
				validCount++;
			} else {
				invalidCount++;
			}
		} catch (error) {
			invalidCount++;
		}
	});

	// Update UI with validation status
	const startBtn = document.getElementById('startBatchBtn');
	if (startBtn) {
		if (validCount === 0 && lines.length > 0) {
			startBtn.disabled = true;
			startBtn.textContent = '❌ No Valid URLs';
		} else if (validCount > 100) {
			startBtn.disabled = true;
			startBtn.textContent = `❌ Too Many URLs (${validCount}/100)`;
		} else {
			startBtn.disabled = false;
			startBtn.textContent = validCount > 0 ? `▶️ Start Batch Test (${validCount} URLs)` : '▶️ Start Batch Test';
		}
	}

	// Show validation summary
	const urlsTextarea = document.getElementById('batchUrls');
	if (urlsTextarea && lines.length > 0) {
		if (invalidCount > 0) {
			urlsTextarea.style.borderColor = '#ffc107';
			urlsTextarea.title = `${validCount} valid, ${invalidCount} invalid URLs`;
		} else {
			urlsTextarea.style.borderColor = '#198754';
			urlsTextarea.title = `${validCount} valid URLs`;
		}
	} else if (urlsTextarea) {
		urlsTextarea.style.borderColor = '';
		urlsTextarea.title = '';
	}
}

// Scheduled Daily Monitoring Functions
function showScheduleModal(targetUrl) {
	const modalEl = document.getElementById('scheduleModal');
	if (!modalEl) return;
	const modal = bootstrap.Modal.getOrCreateInstance(modalEl);

	const urlInput = document.getElementById('scheduleTargetUrl');
	if (urlInput) {
		const currentUrl = targetUrl || getNormalizedUrlInput();
		if (currentUrl) {
			urlInput.value = currentUrl;
		}
	}

	// Reset alerts and buttons
	const alertContainer = document.getElementById('scheduleAlertContainer');
	if (alertContainer) alertContainer.innerHTML = '';

	const submitBtn = document.getElementById('submitScheduleBtn');
	if (submitBtn) {
		submitBtn.disabled = false;
		submitBtn.innerHTML = '<span>🔔 Activate Daily Monitoring</span>';
	}

	modal.show();
}

async function submitScheduleSubscription(event) {
	if (event && event.preventDefault) event.preventDefault();

	const targetUrlEl = document.getElementById('scheduleTargetUrl');
	const emailEl = document.getElementById('scheduleEmail');
	const alertContainer = document.getElementById('scheduleAlertContainer');
	const submitBtn = document.getElementById('submitScheduleBtn');

	if (!targetUrlEl || !emailEl || !submitBtn) return;

	const targetUrl = normalizeUrl(targetUrlEl.value.trim());
	const email = emailEl.value.trim();

	if (!targetUrl) {
		if (alertContainer) {
			alertContainer.innerHTML = '<div class="alert alert-danger py-2 px-3 small">Please provide a valid target URL.</div>';
		}
		return;
	}

	if (!email || !email.includes('@')) {
		if (alertContainer) {
			alertContainer.innerHTML = '<div class="alert alert-danger py-2 px-3 small">Please provide a valid email address.</div>';
		}
		return;
	}

	submitBtn.disabled = true;
	submitBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-1" role="status"></span> Sending...';
	if (alertContainer) alertContainer.innerHTML = '';

	try {
		const resp = await fetch('/api/schedule/subscribe', {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ targetUrl, email }),
		});

		const data = await resp.json().catch(() => ({}));

		if (!resp.ok) {
			const errMsg = data.error || `Server error (${resp.status})`;
			if (alertContainer) {
				alertContainer.innerHTML = `<div class="alert alert-danger py-2 px-3 small"><strong>Subscription Failed:</strong> ${escapeHtml(errMsg)}</div>`;
			}
			return;
		}

		// Note: an address already monitoring this domain gets the same response as
		// a first-time subscriber, on purpose — the server must not tell an
		// anonymous caller whether a given address monitors a given domain. There
		// is deliberately no "already monitored" branch here.

		// Success message
		let successHtml = `<div class="alert alert-success py-3 px-3 small">
			<div class="fw-bold mb-1">✅ Verification Email Dispatched!</div>
			<div>We sent a confirmation link to <strong>${escapeHtml(email)}</strong> from <code>waf@secmy.app</code>.</div>`;

		if (data.mode === 'external' && data.ownershipToken) {
			successHtml += `
			<hr class="my-2">
			<div><strong>Anti-Abuse Verification:</strong> Since this is an external or public email, please also place this token:</div>
			<div class="my-1"><code class="p-1 user-select-all bg-dark text-white rounded">${escapeHtml(data.ownershipToken)}</code></div>
			<div>in file: <code>${escapeHtml(data.ownershipChallengeFile || challengeFileFor(targetUrl))}</code>, then click the link in your email to activate.</div>`;
		} else {
			successHtml += `
			<div class="mt-1">Domain match confirmed! Just click the link in the email to activate daily monitoring.</div>`;
		}

		if (data.devVerifyUrl) {
			successHtml += `
			<hr class="my-2">
			<div class="small text-muted mb-1">🛠️ <strong>Dev / Preview Simulation:</strong> Email sending is simulated locally. Click below to confirm immediately:</div>
			<div><a href="${escapeHtml(data.devVerifyUrl)}" target="_blank" class="btn btn-sm btn-outline-success mt-1">⚡ Complete Verification Link</a></div>`;
		}

		successHtml += `</div>`;

		if (alertContainer) alertContainer.innerHTML = successHtml;

		// Clear email input on success
		emailEl.value = '';
	} catch (err) {
		console.error('Subscription error:', err);
		if (alertContainer) {
			alertContainer.innerHTML = `<div class="alert alert-danger py-2 px-3 small"><strong>Network Error:</strong> ${escapeHtml(err.message || String(err))}</div>`;
		}
	} finally {
		submitBtn.disabled = false;
		submitBtn.innerHTML = '<span>🔔 Activate Daily Monitoring</span>';
	}
}

function inspectorClearNode(el) {
	if (!el) return;
	while (el.firstChild) el.removeChild(el.firstChild);
}

function inspectorSetVisible(el, visible) {
	if (!el) return;
	if (el.classList && typeof el.classList.toggle === 'function') {
		el.classList.toggle('d-none', !visible);
		return;
	}
	const classes = String(el.className || '').split(/\s+/).filter(Boolean).filter((c) => c !== 'd-none');
	if (!visible) classes.push('d-none');
	el.className = classes.join(' ');
}

function inspectorBindCopyButton(btn, getText, defaultLabel) {
	if (!btn) return;
	btn.textContent = defaultLabel;
	btn.onclick = function () {
		const text = getText();
		if (!text || typeof navigator === 'undefined' || !navigator.clipboard || typeof navigator.clipboard.writeText !== 'function') {
			return;
		}
		navigator.clipboard.writeText(text).then(function () {
			btn.textContent = '✓ Copied';
			setTimeout(function () {
				btn.textContent = defaultLabel;
			}, 1500);
		}).catch(function () {});
	};
}

/**
 * Opens the HTTP Exchange & curl Inspector modal for a single AuditResultItem.
 * Uses strictly textContent + createElement (never innerHTML) so reflected XSS
 * payloads in requests, headers, or response bodies can never execute.
 */
function openRequestInspector(item, options) {
	if (!item || typeof document === 'undefined') return;
	const modalEl = document.getElementById('requestInspectorModal');
	if (!modalEl) return;

	const opts = options || {};
	const falsePositiveMode = Boolean(opts.falsePositiveMode);
	const followRedirect = Boolean(opts.followRedirect);
	const targetUrl = opts.targetUrl || '';
	const eff = getEffectiveDisplayStatus(item, falsePositiveMode);
	const variants = buildInspectorVariants(item, { targetUrl, falsePositiveMode });

	const titleEl = document.getElementById('requestInspectorTitle');
	if (titleEl) {
		titleEl.textContent = `${String(item.method || 'GET')} · ${String(item.category || 'Request')}`;
	}

	const statusBadge = document.getElementById('inspectorStatusBadge');
	if (statusBadge) {
		if (eff.bypassed) {
			statusBadge.textContent = `${item.status} → ${eff.status} (BYPASS)`;
			statusBadge.className = 'badge bg-danger';
		} else {
			const statusClass = getStatusClass(eff.status, eff.isRedirect, falsePositiveMode);
			statusBadge.textContent = String(eff.status ?? '');
			statusBadge.className = `badge ${statusClass}`;
		}
	}

	const metaEl = document.getElementById('inspectorMeta');
	const urlValueEl = document.createElement('code');
	urlValueEl.className = 'inspector-meta-value';

	if (metaEl) {
		inspectorClearNode(metaEl);

		const addMetaRow = function (label, valueNode) {
			const row = document.createElement('div');
			row.className = 'inspector-meta-row';
			const keyEl = document.createElement('span');
			keyEl.className = 'inspector-meta-label';
			keyEl.textContent = label;
			row.appendChild(keyEl);
			row.appendChild(valueNode);
			metaEl.appendChild(row);
		};

		addMetaRow('URL', urlValueEl);

		const payloadEl = document.createElement('code');
		payloadEl.className = 'inspector-meta-value';
		payloadEl.textContent = String(item.payload ?? '');
		addMetaRow('Payload', payloadEl);

		const infoWrap = document.createElement('div');
		infoWrap.className = 'd-flex flex-wrap align-items-center gap-2';

		const rtSpan = document.createElement('span');
		rtSpan.className = 'small text-muted';
		rtSpan.textContent = `${item.responseTime || 0}ms`;
		infoWrap.appendChild(rtSpan);

		if (item.verdict) {
			const verdictBadge = document.createElement('span');
			verdictBadge.className = 'badge bg-secondary';
			verdictBadge.textContent = String(item.verdict);
			infoWrap.appendChild(verdictBadge);
		}
		if (!falsePositiveMode && item.severity && SEVERITY_STYLE[item.severity]) {
			const sevBadge = document.createElement('span');
			sevBadge.className = 'badge';
			sevBadge.setAttribute('style', SEVERITY_STYLE[item.severity]);
			sevBadge.textContent = String(item.severity).toUpperCase();
			if (item.severityScore !== undefined) {
				sevBadge.setAttribute('title', `Severity score ${Number(item.severityScore).toFixed(1)} / 10`);
			}
			infoWrap.appendChild(sevBadge);
		}
		const hits = falsePositiveMode ? [] : getBypassHits(item);
		for (let i = 0; i < hits.length; i++) {
			const hitBadge = document.createElement('span');
			hitBadge.className = 'badge bg-danger';
			hitBadge.textContent = `${hits[i].label} (${hits[i].status})`;
			infoWrap.appendChild(hitBadge);
		}
		addMetaRow('Details', infoWrap);
	}

	const curlPre = document.getElementById('inspectorCurlPre');
	const forceHttp11Checkbox = document.getElementById('inspectorForceHttp11');
	const redactedNote = document.getElementById('inspectorRedactedNote');
	const truncatedNote = document.getElementById('inspectorTruncatedNote');
	const cacheNotice = document.getElementById('inspectorCacheNotice');
	const cfNotice = document.getElementById('inspectorCloudflareNotice');
	const reqNote = document.getElementById('inspectorReqNote');
	const reqPre = document.getElementById('inspectorRequestPre');
	const finalUrlNote = document.getElementById('inspectorFinalUrlNote');
	const respPre = document.getElementById('inspectorResponsePre');
	const variantWrap = document.getElementById('inspectorVariantWrap');
	const variantList = document.getElementById('inspectorVariants');

	let forceHttp11 = safeStorage.getItem('wafchecker_curlForceHttp11') !== '0';
	let activeVariantIndex = 0;
	let currentCurlText = '';
	let currentReqText = '';
	let currentRespText = '';
	const variantButtons = [];

	const renderVariant = function (index) {
		const v = variants[index];
		if (!v) return;
		activeVariantIndex = index;

		for (let i = 0; i < variantButtons.length; i++) {
			const isActive = i === index;
			variantButtons[i].setAttribute('aria-selected', isActive ? 'true' : 'false');
			variantButtons[i].className = isActive
				? (variants[i].isBypass ? 'btn btn-sm btn-danger inspector-variant-btn active' : 'btn btn-sm btn-primary inspector-variant-btn active')
				: (variants[i].isBypass ? 'btn btn-sm btn-outline-danger inspector-variant-btn' : 'btn btn-sm btn-outline-secondary inspector-variant-btn');
		}

		urlValueEl.textContent = String((v.exchange && v.exchange.request && v.exchange.request.url) || '');

		const explicitHttpVersion = v.exchange && v.exchange.request && v.exchange.request.httpVersion;
		const isForcedVersion = explicitHttpVersion === 'HTTP/2' || explicitHttpVersion === 'HTTP/1.0';
		if (forceHttp11Checkbox) {
			forceHttp11Checkbox.disabled = isForcedVersion;
			forceHttp11Checkbox.title = isForcedVersion
				? `Pinned to ${explicitHttpVersion} for this bypass variant`
				: '';
		}
		currentCurlText = buildCurlCommand(v.exchange, { followRedirect, forceHttp11 });
		if (curlPre) curlPre.textContent = currentCurlText;
		if (redactedNote) {
			const hasRedacted = currentCurlText.indexOf('[REDACTED]') !== -1 || currentCurlText.indexOf('%5BREDACTED%5D') !== -1;
			redactedNote.style.display = hasRedacted ? '' : 'none';
		}
		if (truncatedNote) {
			const reqObj = (v.exchange && v.exchange.request) || {};
			const truncParts = [];
			if (reqObj.headersTruncated) truncParts.push('headers');
			if (reqObj.bodyTruncated) truncParts.push('body');
			if (truncParts.length > 0) {
				truncatedNote.textContent = `Warning: curl command is incomplete because captured request ${truncParts.join(' and ')} were truncated.`;
				truncatedNote.style.display = '';
			} else {
				truncatedNote.textContent = '';
				truncatedNote.style.display = 'none';
			}
		}

		if (cacheNotice) {
			const variantCacheHit = v.cacheHit || (v.exchange && v.exchange.response ? detectCacheHit(v.exchange.response.headers) : undefined);
			if (variantCacheHit && variantCacheHit.hit) {
				const agePart = variantCacheHit.ageSeconds ? `, age ${variantCacheHit.ageSeconds}s` : '';
				cacheNotice.textContent = `📦 Served from CDN cache (${variantCacheHit.indicator}${agePart}). This response came from an edge cache and may not have reached the origin server — verify on an uncached path or with a cache-busting query parameter.`;
				inspectorSetVisible(cacheNotice, true);
			} else {
				cacheNotice.textContent = '';
				inspectorSetVisible(cacheNotice, false);
			}
		}

		if (cfNotice) {
			if (isCloudflareTarget(item, v)) {
				const httpNote = forceHttp11
					? 'The command uses --http1.1 to match the scanner; for direct testing without Worker edge effects, use @waf-checker/cli.'
					: 'Note: --http1.1 is disabled, so curl may negotiate HTTP/2; for direct testing without Worker edge effects, use @waf-checker/cli.';
				cfNotice.textContent = `ℹ️ Cloudflare target: when hosted on Cloudflare Workers, the Web UI sends HTTP/1.1 subrequests from a Cloudflare edge IP, so a local curl may receive a different status due to TLS/JA4 fingerprint, client IP/ASN, or Worker-to-Cloudflare routing. ${httpNote}`;
				inspectorSetVisible(cfNotice, true);
			} else {
				cfNotice.textContent = '';
				inspectorSetVisible(cfNotice, false);
			}
		}

		currentReqText = formatRawHttpRequest(v.exchange.request);
		if (reqPre) reqPre.textContent = currentReqText;
		if (reqNote) {
			const notes = [];
			if (!v.captured) {
				notes.push('Synthesized from scan metadata (live exchange was not captured).');
			}
			if (v.exchange.request && v.exchange.request.originIpOverride) {
				notes.push(`Origin IP override: ${v.exchange.request.originIpOverride} (via --resolve).`);
			}
			if (notes.length > 0) {
				reqNote.textContent = notes.join(' ');
				reqNote.style.display = '';
			} else {
				reqNote.textContent = '';
				reqNote.style.display = 'none';
			}
		}

		if (v.captured) {
			currentRespText = formatRawHttpResponse(v.exchange.response);
		} else {
			currentRespText = 'Response body/headers were not captured for this result.';
		}
		if (respPre) respPre.textContent = currentRespText;
		if (finalUrlNote) {
			const finalUrl = v.captured && v.exchange.response && v.exchange.response.finalUrl;
			if (finalUrl && finalUrl !== v.exchange.request.url) {
				finalUrlNote.textContent = `Final URL: ${finalUrl}`;
				finalUrlNote.style.display = '';
			} else {
				finalUrlNote.textContent = '';
				finalUrlNote.style.display = 'none';
			}
		}
	};

	if (variantWrap && variantList) {
		inspectorClearNode(variantList);
		if (variants.length > 1) {
			variantWrap.style.display = '';
			for (let i = 0; i < variants.length; i++) {
				const v = variants[i];
				const btn = document.createElement('button');
				btn.type = 'button';
				btn.setAttribute('role', 'tab');
				btn.textContent = v.isBypass ? `${v.label} (${v.status})` : v.label;
				(function (idx) {
					btn.addEventListener('click', function () {
						renderVariant(idx);
					});
				})(i);
				variantButtons.push(btn);
				variantList.appendChild(btn);
			}
		} else {
			variantWrap.style.display = 'none';
		}
	}

	if (forceHttp11Checkbox) {
		forceHttp11Checkbox.checked = forceHttp11;
		forceHttp11Checkbox.onchange = function () {
			forceHttp11 = Boolean(forceHttp11Checkbox.checked);
			safeStorage.setItem('wafchecker_curlForceHttp11', forceHttp11 ? '1' : '0');
			renderVariant(activeVariantIndex);
		};
	}

	renderVariant(0);

	inspectorBindCopyButton(document.getElementById('inspectorCopyCurlBtn'), () => currentCurlText, '📋 Copy curl');
	inspectorBindCopyButton(document.getElementById('inspectorCopyReqBtn'), () => currentReqText, '📋 Copy');
	inspectorBindCopyButton(document.getElementById('inspectorCopyRespBtn'), () => currentRespText, '📋 Copy');

	if (typeof bootstrap !== 'undefined' && bootstrap.Modal) {
		const modal = typeof bootstrap.Modal.getOrCreateInstance === 'function'
			? bootstrap.Modal.getOrCreateInstance(modalEl)
			: new bootstrap.Modal(modalEl);
		modal.show();
	}
}

let helpTipListenerAttached = false;
let lastHelpTriggerEl = null;

function appendHelpTipButton(formCheck, kind, key, doc) {
	if (!formCheck || !doc || typeof document === 'undefined' || typeof document.createElement !== 'function') return;
	if (formCheck.querySelector && formCheck.querySelector('.help-tip-btn')) return;
	const btn = document.createElement('button');
	btn.type = 'button';
	if (typeof btn.setAttribute === 'function') {
		btn.setAttribute('type', 'button');
		btn.setAttribute('data-help-kind', kind);
		btn.setAttribute('data-help-key', key);
		btn.setAttribute('aria-label', `Details about ${String(doc.title || key)}`);
		btn.setAttribute('title', 'What does this do?');
	}
	btn.className = 'help-tip-btn';
	btn.textContent = '?';
	if (typeof formCheck.appendChild === 'function') {
		formCheck.appendChild(btn);
	}
}

function attachHelpButtons() {
	if (typeof document === 'undefined') return;
	if (typeof SETTING_HELP_DOCS !== 'undefined' && SETTING_HELP_DOCS && typeof document.getElementById === 'function') {
		Object.keys(SETTING_HELP_DOCS).forEach((id) => {
			const el = document.getElementById(id);
			if (!el) return;
			const formCheck = typeof el.closest === 'function' ? el.closest('.form-check') : el.parentElement;
			appendHelpTipButton(formCheck, 'setting', id, SETTING_HELP_DOCS[id]);
		});
	}
	if (
		typeof CATEGORY_HELP_DOCS !== 'undefined' &&
		typeof getHelpDoc === 'function' &&
		typeof document.querySelectorAll === 'function'
	) {
		const categoryCheckboxes = document.querySelectorAll('#categoryCheckboxes input[type=checkbox]');
		categoryCheckboxes.forEach((cb) => {
			const doc = getHelpDoc('category', cb.value);
			if (!doc) return;
			const formCheck = typeof cb.closest === 'function' ? cb.closest('.form-check') : cb.parentElement;
			appendHelpTipButton(formCheck, 'category', cb.value, doc);
		});
	}
}

function openHelpModal(kind, key, triggerEl) {
	if (typeof document === 'undefined' || typeof getHelpDoc !== 'function') return false;
	const doc = getHelpDoc(kind, key);
	if (!doc) return false;
	const modalEl = document.getElementById('helpDetailModal');
	if (!modalEl) return false;

	lastHelpTriggerEl =
		triggerEl ||
		(document.activeElement && typeof document.activeElement.focus === 'function' ? document.activeElement : null);

	if (!modalEl.__helpFocusRestoreBound && typeof modalEl.addEventListener === 'function') {
		modalEl.addEventListener('hidden.bs.modal', function () {
			const target = lastHelpTriggerEl;
			lastHelpTriggerEl = null;
			if (target && typeof target.focus === 'function' && target.isConnected !== false) {
				target.focus();
			}
		});
		modalEl.__helpFocusRestoreBound = true;
	}

	const titleEl = document.getElementById('helpDetailTitle');
	if (titleEl) titleEl.textContent = String(doc.title || '');

	const badgeEl = document.getElementById('helpDetailBadge');
	if (badgeEl) {
		const badgeText = typeof formatHelpBadge === 'function' ? formatHelpBadge(doc) : String(doc.section || '');
		badgeEl.textContent = badgeText;
		if (badgeEl.style) badgeEl.style.display = badgeText ? '' : 'none';
	}

	const summaryEl = document.getElementById('helpDetailSummary');
	if (summaryEl) summaryEl.textContent = String(doc.summary || '');

	const howEl = document.getElementById('helpDetailHow');
	if (howEl) howEl.textContent = String(doc.details || '');

	const examplesWrap = document.getElementById('helpDetailExamplesWrap');
	const examplesEl = document.getElementById('helpDetailExamples');
	if (examplesEl) {
		inspectorClearNode(examplesEl);
		const examples = Array.isArray(doc.examples) ? doc.examples : [];
		for (let i = 0; i < examples.length; i++) {
			const codeEl = document.createElement('code');
			codeEl.textContent = String(examples[i]);
			examplesEl.appendChild(codeEl);
		}
		if (examplesWrap && examplesWrap.style) {
			examplesWrap.style.display = examples.length > 0 ? '' : 'none';
		}
	} else if (examplesWrap && examplesWrap.style) {
		examplesWrap.style.display = 'none';
	}

	const noteWrap = document.getElementById('helpDetailNoteWrap');
	const noteEl = document.getElementById('helpDetailNote');
	if (doc.note) {
		if (noteEl) noteEl.textContent = String(doc.note);
		if (noteWrap && noteWrap.style) noteWrap.style.display = '';
	} else {
		if (noteEl) noteEl.textContent = '';
		if (noteWrap && noteWrap.style) noteWrap.style.display = 'none';
	}

	if (typeof bootstrap !== 'undefined' && bootstrap.Modal) {
		const modal =
			typeof bootstrap.Modal.getOrCreateInstance === 'function'
				? bootstrap.Modal.getOrCreateInstance(modalEl)
				: new bootstrap.Modal(modalEl);
		modal.show();
	}
	return true;
}

function handleHelpTipClick(e) {
	const target = e && e.target;
	if (!target || typeof target.closest !== 'function') return false;
	const btn = target.closest('button.help-tip-btn');
	if (!btn) return false;
	if (typeof e.preventDefault === 'function') e.preventDefault();
	if (typeof e.stopPropagation === 'function') e.stopPropagation();
	const kind = typeof btn.getAttribute === 'function' ? btn.getAttribute('data-help-kind') : btn.dataset && btn.dataset.helpKind;
	const key = typeof btn.getAttribute === 'function' ? btn.getAttribute('data-help-key') : btn.dataset && btn.dataset.helpKey;
	openHelpModal(kind, key, btn);
	return true;
}

if (typeof window !== 'undefined') {
	window.showScheduleModal = showScheduleModal;
	window.submitScheduleSubscription = submitScheduleSubscription;
	window.openRequestInspector = openRequestInspector;
	window.attachHelpButtons = attachHelpButtons;
	window.openHelpModal = openHelpModal;
	window.handleHelpTipClick = handleHelpTipClick;
}
