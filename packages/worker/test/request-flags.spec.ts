import { describe, it, expect } from 'vitest';
import { parsePaddingFlags } from '../src/request-flags';

const flags = (q: string) => parsePaddingFlags(new URLSearchParams(q));

describe('parsePaddingFlags', () => {
	it('keeps padding off when the UI sends enablePadding=0 with its paddingSize', () => {
		expect(flags('enablePadding=0&paddingSize=16kb')).toEqual({ enablePadding: false, paddingSize: '16kb' });
	});

	it('turns padding on for enablePadding=1, with the chosen size', () => {
		expect(flags('enablePadding=1&paddingSize=64kb')).toEqual({ enablePadding: true, paddingSize: '64kb' });
		expect(flags('enablePadding=1')).toEqual({ enablePadding: true, paddingSize: '16kb' });
	});

	it('still treats a bare paddingSize from a raw API caller as opting in', () => {
		expect(flags('paddingSize=8kb')).toEqual({ enablePadding: true, paddingSize: '8kb' });
	});

	it('treats an empty enablePadding as absent', () => {
		expect(flags('enablePadding=&paddingSize=8kb')).toEqual({ enablePadding: true, paddingSize: '8kb' });
		expect(flags('enablePadding=')).toEqual({ enablePadding: false, paddingSize: '16kb' });
	});

	it('only the value 1 turns padding on', () => {
		for (const v of ['0', 'true', 'yes']) expect(flags(`enablePadding=${v}&paddingSize=16kb`).enablePadding).toBe(false);
	});

	it('is off by default', () => {
		expect(flags('')).toEqual({ enablePadding: false, paddingSize: '16kb' });
	});
});
