import { detectOpenRedirect, isValidTargetUrl, isValidCanaryHost } from '@waf-checker/core';

const JSON_HEADERS = { 'content-type': 'application/json; charset=UTF-8' };

/**
 * Same-site hops followed per probe. Keeps a full run (up to 14 probe URLs when the
 * target has a path) within the Worker's 50-subrequest budget: 14 × (1 + 2) = 42.
 */
const WORKER_MAX_HOPS = 2;

export async function handleOpenRedirect(request: Request): Promise<Response> {
	const urlObj = new URL(request.url);
	const targetUrl = urlObj.searchParams.get('url');
	const canary = urlObj.searchParams.get('canary') || undefined;

	if (!targetUrl) {
		return new Response(JSON.stringify({ error: 'Missing url parameter' }), { status: 400, headers: JSON_HEADERS });
	}
	const resolvedUrl = targetUrl.replace(/\{PAYLOAD\}/g, '');
	if (!isValidTargetUrl(resolvedUrl)) {
		return new Response(JSON.stringify({ error: 'Invalid URL or restricted IP' }), { status: 400, headers: JSON_HEADERS });
	}
	if (canary !== undefined && !isValidCanaryHost(canary)) {
		return new Response(JSON.stringify({ error: 'Invalid canary host' }), { status: 400, headers: JSON_HEADERS });
	}

	try {
		const report = await detectOpenRedirect(resolvedUrl, { canaryHost: canary, maxHops: WORKER_MAX_HOPS, quiet: true });
		return new Response(JSON.stringify(report), { headers: JSON_HEADERS });
	} catch (error) {
		return new Response(
			JSON.stringify({ error: 'Open redirect test failed', message: error instanceof Error ? error.message : 'Unknown error' }),
			{ status: 500, headers: JSON_HEADERS },
		);
	}
}
