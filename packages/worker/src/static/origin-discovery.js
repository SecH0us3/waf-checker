/*
 * Rendering of the /api/origin-discover report for the Web UI. A plain function with
 * no DOM access (the caller passes its HTML escaper), so it can be tested in Node:
 * packages/core/test/ui-origin-discovery.spec.ts.
 */

var ORIGIN_VERDICT_BADGES = {
	origin: { cls: 'bg-danger', label: 'ORIGIN' },
	responds: { cls: 'bg-warning text-dark', label: 'responds' },
	edge: { cls: 'bg-secondary', label: 'edge' },
	unreachable: { cls: 'bg-light text-dark border', label: 'no answer' },
};

/** Only a literal IPv4 / IPv6 address may reach an inline onclick handler. */
function originIpIsLiteral(ip) {
	return /^[0-9a-fA-F:.]+$/.test(String(ip)) && (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip) || String(ip).includes(':'));
}

function renderOriginDiscovery(report, esc) {
	const candidates = report.candidates || [];
	const shown = candidates.filter((c) => c.verdict !== 'unreachable');
	const silent = candidates.length - shown.length;
	const origins = candidates.filter((c) => c.verdict === 'origin');

	let html = `<div class="small mb-1">Front door: ${report.frontIps && report.frontIps.length ? report.frontIps.map(esc).join(', ') : 'does not resolve'}${
		report.referenceStatus !== undefined ? ` · page through the WAF: HTTP ${esc(String(report.referenceStatus))}` : ''
	}</div>`;
	for (const w of report.warnings || []) html += `<div class="small text-warning-emphasis">⚠️ ${esc(w)}</div>`;

	if (origins.length > 0) {
		html += `<div class="alert alert-danger py-1 px-2 my-2 small" role="alert"><strong>${origins.length} IP(s) serve the site directly</strong> — the WAF can be bypassed. Restrict the origin to your WAF/CDN egress ranges, then confirm with a scan using Origin IP Override.</div>`;
	} else if (candidates.length > 0) {
		html += `<div class="alert alert-success py-1 px-2 my-2 small" role="alert">No candidate served the same page as the site behind the WAF.</div>`;
	} else {
		html += `<div class="alert alert-success py-1 px-2 my-2 small" role="alert">No candidate IPs outside the WAF/CDN were found.</div>`;
	}

	if (shown.length > 0) {
		html += '<ul class="list-unstyled small mb-1">';
		for (const c of shown) {
			const badge = ORIGIN_VERDICT_BADGES[c.verdict] || ORIGIN_VERDICT_BADGES.unreachable;
			const sources = (c.sources || []).slice(0, 3).map(esc).join(', ') + ((c.sources || []).length > 3 ? ` +${c.sources.length - 3}` : '');
			const useBtn =
				(c.verdict === 'origin' || c.verdict === 'responds') && originIpIsLiteral(c.ip)
					? ` <button type="button" class="btn btn-outline-primary btn-sm py-0 px-1" onclick="useOriginIp('${esc(c.ip)}')">Use this IP</button>`
					: '';
			html += `<li class="mb-1"><span class="badge ${badge.cls}">${badge.label}</span> <code>${esc(c.ip)}</code>${useBtn}<div class="text-muted">${esc(c.reason || '')} · ${sources}</div></li>`;
		}
		html += '</ul>';
	}

	const notes = [];
	if (silent > 0) notes.push(`${silent} candidate(s) did not answer`);
	if (report.notProbed > 0) notes.push(`${report.notProbed} more candidate(s) not probed (limit ${report.limits ? report.limits.maxProbes : '?'}; the CLI has no limit)`);
	if (report.skipped && report.skipped.length > 0) notes.push(`${report.skipped.length} IP(s) skipped (front door, CDN edge or non-public)`);
	if (notes.length) html += `<div class="small text-muted">${notes.map(esc).join(' · ')}</div>`;
	return html;
}
