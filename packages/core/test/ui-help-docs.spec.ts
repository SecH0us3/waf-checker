import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { PAYLOADS } from '../src/payloads';
import { LEGIT_USER_AGENTS } from '../src/payloads-data/legit-user-agents';
import { TRUSTED_IP_HEADERS } from '../src/payloads-data/trusted-ip-headers';
import { MAX_REDIRECTS } from '../src/check';

const helpDocsSource = readFileSync(fileURLToPath(new URL('../../worker/src/static/help-docs.js', import.meta.url)), 'utf8');
const mainJsSource = readFileSync(fileURLToPath(new URL('../../worker/src/static/main.js', import.meta.url)), 'utf8');
const indexHtmlSource = readFileSync(fileURLToPath(new URL('../../worker/src/static/index.html', import.meta.url)), 'utf8');

const ctx: any = vm.createContext({});
vm.runInContext(helpDocsSource, ctx);

const { SETTING_HELP_DOCS, CATEGORY_HELP_DOCS, getHelpDoc, formatHelpBadge } = ctx;

function extractPayloadCategories(): string[] {
	const match = mainJsSource.match(/const PAYLOAD_CATEGORIES = (\[[\s\S]*?\]);/);
	if (!match) {
		throw new Error('Could not find PAYLOAD_CATEGORIES in main.js');
	}
	return vm.runInNewContext(match[1]);
}

function extractRightPanelSettings(): Map<string, string> {
	const sections = ['Testing Options', 'Advanced Payloads', 'Protocol Testing'];
	const found = new Map<string, string>();
	for (const section of sections) {
		const headerRe = new RegExp(`<div class="section-label">[^<]*${section}<\\/div>([\\s\\S]*?)<!--`);
		const match = headerRe.exec(indexHtmlSource);
		if (!match) {
			throw new Error(`Could not find settings section "${section}" in index.html`);
		}
		const block = match[1];
		const inputRe = /<input\b[^>]*type="checkbox"[^>]*>/g;
		let inputMatch: RegExpExecArray | null;
		while ((inputMatch = inputRe.exec(block)) !== null) {
			const idMatch = /\bid="([^"]+)"/.exec(inputMatch[0]);
			if (!idMatch) {
				throw new Error(`Checkbox without id in section "${section}": ${inputMatch[0]}`);
			}
			found.set(idMatch[1], section);
		}
	}
	return found;
}

describe('Web UI help-docs.js coverage and accuracy', () => {
	it('covers 100% of PAYLOAD_CATEGORIES with no missing or extra entries', () => {
		const expectedCategories = extractPayloadCategories();
		const actualKeys = Object.keys(CATEGORY_HELP_DOCS);
		expect(expectedCategories).toHaveLength(25);
		expect(new Set(actualKeys)).toEqual(new Set(expectedCategories));
		expect(actualKeys).toHaveLength(expectedCategories.length);
	});

	it('matches PAYLOADS[category].type and pathPayloads metadata for every category', () => {
		const categories = extractPayloadCategories();
		for (const cat of categories) {
			const doc = CATEGORY_HELP_DOCS[cat];
			const spec = PAYLOADS[cat];
			expect(spec, `PAYLOADS["${cat}"] must exist`).toBeDefined();
			expect(doc.title, `${cat}.title`).toBe(cat);
			expect(doc.section, `${cat}.section`).toBe('Attack Category');
			expect(doc.delivery, `${cat}.delivery`).toBe(spec.type);

			const specHasPaths = Boolean(spec.pathPayloads && spec.pathPayloads.length > 0);
			expect(Boolean(doc.hasPathPayloads), `${cat}.hasPathPayloads`).toBe(specHasPaths);
			if (specHasPaths) {
				expect(doc.details).toMatch(/pathPayloads|\/%2fevil\.com/);
				expect(formatHelpBadge(doc)).toContain('Path');
			}
		}
	});

	it('covers 100% of right-panel settings checkboxes with matching section names', () => {
		const expectedSettings = extractRightPanelSettings();
		const expectedIds = [...expectedSettings.keys()];
		const actualIds = Object.keys(SETTING_HELP_DOCS);
		expect(expectedIds).toHaveLength(13);
		expect(new Set(actualIds)).toEqual(new Set(expectedIds));
		expect(actualIds).toHaveLength(expectedIds.length);

		for (const [id, section] of expectedSettings.entries()) {
			expect(SETTING_HELP_DOCS[id].section, `${id}.section`).toBe(section);
		}
	});

	it('has non-empty required fields on all 38 entries and examples on all categories', () => {
		for (const [key, doc] of Object.entries<any>(SETTING_HELP_DOCS)) {
			expect(typeof doc.title === 'string' && doc.title.trim().length > 0, `setting ${key} title`).toBe(true);
			expect(typeof doc.section === 'string' && doc.section.trim().length > 0, `setting ${key} section`).toBe(true);
			expect(typeof doc.summary === 'string' && doc.summary.trim().length > 0, `setting ${key} summary`).toBe(true);
			expect(typeof doc.details === 'string' && doc.details.trim().length > 0, `setting ${key} details`).toBe(true);
			if (doc.examples !== undefined) {
				expect(Array.isArray(doc.examples), `setting ${key} examples array`).toBe(true);
				for (const ex of doc.examples) {
					expect(typeof ex === 'string' && ex.trim().length > 0, `setting ${key} example`).toBe(true);
				}
			}
		}
		for (const [key, doc] of Object.entries<any>(CATEGORY_HELP_DOCS)) {
			expect(typeof doc.title === 'string' && doc.title.trim().length > 0, `category ${key} title`).toBe(true);
			expect(typeof doc.section === 'string' && doc.section.trim().length > 0, `category ${key} section`).toBe(true);
			expect(typeof doc.summary === 'string' && doc.summary.trim().length > 0, `category ${key} summary`).toBe(true);
			expect(typeof doc.details === 'string' && doc.details.trim().length > 0, `category ${key} details`).toBe(true);
			expect(Array.isArray(doc.examples) && doc.examples.length >= 1, `category ${key} has >= 1 example`).toBe(true);
			for (const ex of doc.examples) {
				expect(typeof ex === 'string' && ex.trim().length > 0, `category ${key} example`).toBe(true);
			}
		}
	});

	it('keeps core constants and runtime limitations accurately documented', () => {
		expect(SETTING_HELP_DOCS.spoofUserAgent.details).toContain(String(LEGIT_USER_AGENTS.length));
		expect(SETTING_HELP_DOCS.spoofIpHeaders.details).toContain(String(TRUSTED_IP_HEADERS.length));
		expect(SETTING_HELP_DOCS.followRedirect.details).toContain(String(MAX_REDIRECTS));
		expect(SETTING_HELP_DOCS.testHostPortBypass.note).toMatch(/CLI-only/i);
		expect(SETTING_HELP_DOCS.httpManipulation.summary).toMatch(/Parameter Pollution/i);
	});

	it('guards getHelpDoc against prototype keys and unknown lookups', () => {
		expect(getHelpDoc('setting', '__proto__')).toBeNull();
		expect(getHelpDoc('category', 'constructor')).toBeNull();
		expect(getHelpDoc('other', 'XSS')).toBeNull();
		expect(getHelpDoc('setting', '')).toBeNull();
		expect(getHelpDoc('setting', 'followRedirect')).toBe(SETTING_HELP_DOCS.followRedirect);
		expect(getHelpDoc('category', 'Open Redirect')).toBe(CATEGORY_HELP_DOCS['Open Redirect']);
	});
});
