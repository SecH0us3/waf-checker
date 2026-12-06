import { SELF } from 'cloudflare:test';
import { describe, it, expect } from 'vitest';
import { parseOnlyTests, MAX_ONLY_TESTS } from '../src/only-tests';

describe('parseOnlyTests', () => {
	it('accepts a list of keys and deduplicates it', () => {
		const set = parseOnlyTests(['a\u0000GET\u0000\u0000x', 'a\u0000GET\u0000\u0000x', 'b']);
		expect(set).toBeInstanceOf(Set);
		expect((set as Set<string>).size).toBe(2);
	});

	it('rejects anything else with a message', () => {
		expect(parseOnlyTests([])).toMatch(/non-empty array/);
		expect(parseOnlyTests('x')).toMatch(/non-empty array/);
		expect(parseOnlyTests([1])).toMatch(/only strings/);
		expect(parseOnlyTests(Array.from({ length: MAX_ONLY_TESTS + 1 }, (_, i) => `k${i}`))).toMatch(/at most/);
		expect(parseOnlyTests(['x'.repeat(1_000_001), 'y'.repeat(1_000_001)])).toMatch(/too large/);
	});
});

describe('/api/check onlyTests (retest)', () => {
	const call = (body: unknown) =>
		SELF.fetch('https://example.com/api/check?url=https://example.com&methods=GET&categories=SQL%20Injection&envelope=1&pageSize=15', {
			method: 'POST',
			headers: { 'content-type': 'application/json' },
			body: JSON.stringify(body),
		});

	it('returns 400 for an empty or malformed onlyTests', async () => {
		for (const onlyTests of [[], 'nope', [1, 2]]) {
			const res = await call({ onlyTests });
			expect(res.status).toBe(400);
			expect((await res.json<{ error: string }>()).error).toMatch(/onlyTests/);
		}
	});

	it('sends nothing for keys the plan does not contain, and keeps paging', async () => {
		const res = await call({ onlyTests: ['nope\u0000GET\u0000Standard\u0000nope'] });
		expect(res.status).toBe(200);
		const env = await res.json<{ results: unknown[]; total: number; hasMore: boolean }>();
		expect(env.results).toEqual([]);
		// The plan itself is still paged, so the client must follow hasMore, not an empty page.
		expect(env.total).toBeGreaterThan(15);
		expect(env.hasMore).toBe(true);
	});
});
