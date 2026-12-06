/**
 * Kept out of api.ts: the Worker entry module may export only handlers, so a
 * constant exported from there stops the runtime from starting.
 */

/** Most tests, and total key characters, one retest request may name. */
export const MAX_ONLY_TESTS = 5000;
export const MAX_ONLY_TESTS_CHARS = 2_000_000;

/**
 * Validate the `onlyTests` list of a retest request. Returns the set of test
 * keys, or an error message for the 400 response.
 */
export function parseOnlyTests(value: unknown): Set<string> | string {
	if (!Array.isArray(value) || value.length === 0) return 'onlyTests must be a non-empty array of test keys';
	if (value.length > MAX_ONLY_TESTS) return `onlyTests may name at most ${MAX_ONLY_TESTS} tests`;
	let chars = 0;
	const keys = new Set<string>();
	for (const k of value) {
		if (typeof k !== 'string') return 'onlyTests must contain only strings';
		chars += k.length;
		if (chars > MAX_ONLY_TESTS_CHARS) return 'onlyTests is too large';
		keys.add(k);
	}
	return keys;
}
