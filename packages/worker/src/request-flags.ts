/**
 * Padding flags of /api/check.
 *
 * An explicit `enablePadding` wins. The Web UI always sends `paddingSize` (its
 * dropdown value) next to `enablePadding=0|1`; treating the size alone as "on" padded
 * every UI scan with 16KB of junk. Raw API callers that send only `paddingSize` still
 * enable padding.
 */
export function parsePaddingFlags(params: URLSearchParams): { enablePadding: boolean; paddingSize: string } {
	const enablePaddingParam = params.get('enablePadding');
	const paddingSizeParam = params.get('paddingSize');
	return {
		enablePadding: enablePaddingParam !== null ? enablePaddingParam === '1' : Boolean(paddingSizeParam),
		paddingSize: paddingSizeParam || '16kb',
	};
}
