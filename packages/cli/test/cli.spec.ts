import { vi, describe, it, expect, beforeEach, afterEach } from 'vitest';

// Mock the core package first
vi.mock('@waf-checker/core', async () => {
	const actual = await vi.importActual<typeof import('@waf-checker/core')>('@waf-checker/core');
	return {
		...actual,
		isValidTargetUrl: vi.fn((url: string) => {
			return !url.includes('restricted') && !url.includes('invalid') && url.startsWith('http');
		}),
		handleApiCheckFiltered: vi.fn().mockResolvedValue([
			{ status: 403, method: 'GET', payload: 'test', responseTime: 120, category: 'SQL Injection' }
		]),
		WAFDetector: {
			activeDetection: vi.fn().mockResolvedValue({
				detected: true,
				wafType: 'Cloudflare',
				confidence: 85,
				evidence: ['Mock header evidence'],
				suggestedBypassTechniques: ['Mock bypass technique']
			}),
			getSupportedWafs: () => ['Cloudflare', 'AWS WAF', 'Imperva']
		}
	};
});

let mockFileContent = '';

vi.mock('fs', async () => {
	const actual = await vi.importActual<typeof import('fs')>('fs');
	return {
		...actual,
		existsSync: vi.fn((path: string) => {
			if (path === 'targets.txt') return true;
			return actual.existsSync(path);
		}),
		readFileSync: vi.fn((path: any, options?: any) => {
			if (path === 'targets.txt') {
				return mockFileContent;
			}
			return actual.readFileSync(path, options);
		}),
		writeFileSync: vi.fn(),
		mkdirSync: vi.fn(),
	};
});

vi.mock('../src/report', async () => {
	const actual = await vi.importActual<typeof import('../src/report')>('../src/report');
	return {
		...actual,
		writeReport: vi.fn(),
	};
});

import * as fs from 'fs';
import { program, originIpLookup, normalizeOriginIp, getFetch, generateCompletion, collectCommandMeta, COMPLETION_SHELLS, fishSingleQuoteEscape } from '../src/index';
import * as core from '@waf-checker/core';
import { writeReport } from '../src/report';

describe('CLI Argument Processing', () => {
	let exitCode: number | null = null;
	let consoleErrorSpy: any;
	let consoleLogSpy: any;
	let consoleWarnSpy: any;

	beforeEach(() => {
		exitCode = null;
		vi.spyOn(process, 'exit').mockImplementation((code?: number) => {
			exitCode = code ?? 0;
			throw new Error(`process.exit(${exitCode})`);
		});

		consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
		consoleLogSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
		consoleWarnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});

		// Reset commander option values to their defaults
		program.commands.forEach((cmd: any) => {
			const defaults: any = {};
			cmd.options.forEach((opt: any) => {
				defaults[opt.attributeName()] = opt.defaultValue;
			});
			cmd._optionValues = defaults;
		});
		const programDefaults: any = {};
		program.options.forEach((opt: any) => {
			programDefaults[opt.attributeName()] = opt.defaultValue;
		});
		(program as any)._optionValues = programDefaults;

		// Reset mocks
		vi.mocked(core.isValidTargetUrl).mockClear();
		vi.mocked(core.handleApiCheckFiltered).mockClear();
		vi.mocked(core.WAFDetector.activeDetection).mockClear();
		vi.mocked(writeReport).mockClear();
	});

	afterEach(() => {
		vi.clearAllMocks();
	});

	it('should register detect, check, and batch commands', () => {
		const commandNames = program.commands.map(cmd => cmd.name());
		expect(commandNames).toContain('detect');
		expect(commandNames).toContain('check');
		expect(commandNames).toContain('batch');
	});

	describe('list commands', () => {
		it('should register list-wafs and list-categories commands', () => {
			const commandNames = program.commands.map(cmd => cmd.name());
			expect(commandNames).toContain('list-wafs');
			expect(commandNames).toContain('list-categories');
		});

		it('list-wafs --json prints a JSON array of vendors', async () => {
			await program.parseAsync(['node', 'index.js', 'list-wafs', '--json']);
			const out = consoleLogSpy.mock.calls.map((c: any[]) => c[0]).join('\n');
			const parsed = JSON.parse(out);
			expect(Array.isArray(parsed)).toBe(true);
			expect(parsed).toContain('Cloudflare');
			expect(exitCode).toBeNull();
		});

		it('list-categories --json prints objects with name and type', async () => {
			await program.parseAsync(['node', 'index.js', 'list-categories', '--json']);
			const out = consoleLogSpy.mock.calls.map((c: any[]) => c[0]).join('\n');
			const parsed = JSON.parse(out);
			expect(Array.isArray(parsed)).toBe(true);
			expect(parsed.length).toBeGreaterThan(0);
			expect(parsed.every((c: any) => typeof c.name === 'string' && typeof c.type === 'string')).toBe(true);
			expect(exitCode).toBeNull();
		});

		it('list-wafs (text mode) prints a human-readable list', async () => {
			await program.parseAsync(['node', 'index.js', 'list-wafs']);
			const out = consoleLogSpy.mock.calls.map((c: any[]) => c[0]).join('\n');
			expect(out).toContain('Supported WAF vendors');
			expect(out).toContain('Cloudflare');
		});
	});

	describe('detect command', () => {
		it('should succeed with valid URL and call activeDetection', async () => {
			await expect(
				program.parseAsync(['node', 'index.js', 'detect', 'https://example.com'])
			).resolves.toBeDefined();

			expect(core.isValidTargetUrl).toHaveBeenCalledWith('https://example.com');
			expect(core.WAFDetector.activeDetection).toHaveBeenCalledWith('https://example.com', expect.any(Object));
			expect(exitCode).toBeNull();
		});

		it('should exit with 1 for invalid URL', async () => {
			await expect(
				program.parseAsync(['node', 'index.js', 'detect', 'http://restricted.local'])
			).rejects.toThrow('process.exit(1)');

			expect(core.isValidTargetUrl).toHaveBeenCalledWith('http://restricted.local');
			expect(core.WAFDetector.activeDetection).not.toHaveBeenCalled();
			expect(exitCode).toBe(1);
			expect(consoleErrorSpy).toHaveBeenCalledWith(expect.stringContaining('Invalid target URL'));
		});
	});

	describe('check command', () => {
		it('should parse defaults correctly', async () => {
			await expect(
				program.parseAsync(['node', 'index.js', 'check', 'https://example.com'])
			).resolves.toBeDefined();

			expect(core.handleApiCheckFiltered).toHaveBeenCalledWith(
				'https://example.com',
				0,
				['GET'],
				undefined,
				undefined,
				false,
				undefined,
				false,
				false,
				false,
				false,
				false,
				false,
				undefined,
				undefined,
				expect.any(Object)
			);
			expect(exitCode).toBeNull();
		});

		it('passes a valid --origin-ip through as originIpOverride', async () => {
			await expect(
				program.parseAsync(['node', 'index.js', 'check', 'https://example.com', '--origin-ip', '8.8.8.8'])
			).resolves.toBeDefined();

			const opts = (core.handleApiCheckFiltered as any).mock.calls.at(-1).at(-1);
			expect(opts.originIpOverride).toBe('8.8.8.8');
			expect(exitCode).toBeNull();
		});

		it('exits 1 for a private/restricted --origin-ip and never scans', async () => {
			await expect(
				program.parseAsync(['node', 'index.js', 'check', 'https://example.com', '--origin-ip', '10.0.0.1'])
			).rejects.toThrow('process.exit(1)');

			expect(exitCode).toBe(1);
			expect(core.handleApiCheckFiltered).not.toHaveBeenCalled();
			expect(consoleErrorSpy).toHaveBeenCalledWith(expect.stringContaining('not a valid public IP'));
		});

		it('exits 1 when --origin-ip is combined with --proxy', async () => {
			await expect(
				program.parseAsync([
					'node', 'index.js', 'check', 'https://example.com',
					'--origin-ip', '8.8.8.8', '--proxy', 'http://127.0.0.1:8080',
				])
			).rejects.toThrow('process.exit(1)');

			expect(exitCode).toBe(1);
			expect(core.handleApiCheckFiltered).not.toHaveBeenCalled();
			expect(consoleErrorSpy).toHaveBeenCalledWith(expect.stringContaining('cannot be combined with --proxy'));
		});

		it('--limit caps via pageSize and disables baseline + UA/IP probes for an exact request count', async () => {
			await expect(
				program.parseAsync(['node', 'index.js', 'check', 'https://example.com', '--limit', '1'])
			).resolves.toBeDefined();
			const opts = (core.handleApiCheckFiltered as any).mock.calls.at(-1).at(-1);
			expect(opts.pageSize).toBe(1);
			// Every extra request is suppressed so N tests == N requests.
			expect(opts.spoofUserAgents).toBe(false);
			expect(opts.spoofIpHeaders).toBe(false);
			expect(opts.testHostPortBypass).toBe(false);
			expect(opts.calibrateBaseline).toBe(false);
			expect(exitCode).toBeNull();
		});

		it('warns when --limit is combined with --threshold (approximate score)', async () => {
			await expect(
				program.parseAsync(['node', 'index.js', 'check', 'https://example.com', '--limit', '1', '--threshold', '90'])
			).resolves.toBeDefined();
			expect(consoleErrorSpy).toHaveBeenCalledWith(expect.stringContaining('--threshold gating on a limited run is unreliable'));
		});

		it('without --limit, probes and baseline stay enabled by default', async () => {
			await expect(
				program.parseAsync(['node', 'index.js', 'check', 'https://example.com'])
			).resolves.toBeDefined();
			const opts = (core.handleApiCheckFiltered as any).mock.calls.at(-1).at(-1);
			expect(opts.spoofUserAgents).toBe(true);
			expect(opts.spoofIpHeaders).toBe(true);
			expect(opts.testHostPortBypass).toBe(true);
			expect(opts.calibrateBaseline).toBe(true);
		});

		it('rejects a fractional or garbage-suffixed --limit', async () => {
			await expect(
				program.parseAsync(['node', 'index.js', 'check', 'https://example.com', '--limit', '1abc'])
			).rejects.toThrow('process.exit(1)');
			expect(exitCode).toBe(1);
			expect(core.handleApiCheckFiltered).not.toHaveBeenCalled();
		});

		it('--max-requests is an alias for --limit', async () => {
			await expect(
				program.parseAsync(['node', 'index.js', 'check', 'https://example.com', '--max-requests', '5'])
			).resolves.toBeDefined();
			const opts = (core.handleApiCheckFiltered as any).mock.calls.at(-1).at(-1);
			expect(opts.pageSize).toBe(5);
		});

		it('exits 1 for a non-positive or non-numeric --limit and never scans', async () => {
			await expect(
				program.parseAsync(['node', 'index.js', 'check', 'https://example.com', '--limit', '0'])
			).rejects.toThrow('process.exit(1)');
			expect(exitCode).toBe(1);
			expect(core.handleApiCheckFiltered).not.toHaveBeenCalled();
			expect(consoleErrorSpy).toHaveBeenCalledWith(expect.stringContaining('must be a positive integer'));
		});

		it('--insecure warns that TLS verification is disabled but still scans', async () => {
			await expect(
				program.parseAsync(['node', 'index.js', 'check', 'https://example.com', '--insecure'])
			).resolves.toBeDefined();
			expect(consoleErrorSpy).toHaveBeenCalledWith(expect.stringContaining('TLS certificate verification is DISABLED'));
			expect(core.handleApiCheckFiltered).toHaveBeenCalled();
			expect(exitCode).toBeNull();
		});

		it('should parse custom methods, categories, and detected WAF', async () => {
			await expect(
				program.parseAsync([
					'node', 'index.js', 'check', 'https://example.com',
					'-m', 'GET,POST',
					'-c', 'SQL Injection,XSS',
					'--detected-waf', 'Cloudflare',
					'--follow-redirects',
					'--enhanced',
					'--advanced',
					'--encoding-variations',
					'--http-manipulation'
				])
			).resolves.toBeDefined();

			expect(core.handleApiCheckFiltered).toHaveBeenCalledWith(
				'https://example.com',
				0,
				['GET', 'POST'],
				['SQL Injection', 'XSS'],
				undefined,
				true,
				undefined,
				false,
				false,
				true,
				true,
				false,
				true,
				'Cloudflare',
				{
					enableParameterPollution: true,
					enableVerbTampering: true,
					enableContentTypeConfusion: true,
					enableInspectionLimitPadding: false,
					paddingSize: '16kb',
				},
				expect.any(Object)
			);
		});

		it('should parse --padding option correctly', async () => {
			await expect(
				program.parseAsync([
					'node', 'index.js', 'check', 'https://example.com',
					'--padding', '64kb'
				])
			).resolves.toBeDefined();

			expect(core.handleApiCheckFiltered).toHaveBeenCalledWith(
				'https://example.com',
				0,
				['GET'],
				undefined,
				undefined,
				false,
				undefined,
				false,
				false,
				false,
				false,
				false,
				false,
				undefined,
				{
					enableParameterPollution: false,
					enableVerbTampering: false,
					enableContentTypeConfusion: false,
					enableInspectionLimitPadding: true,
					paddingSize: '64kb',
				},
				expect.any(Object)
			);
		});

		it('should disable color when --no-color flag is passed', async () => {
			await expect(
				program.parseAsync(['node', 'index.js', 'check', 'https://example.com', '--no-color'])
			).resolves.toBeDefined();

			expect(core.handleApiCheckFiltered).toHaveBeenCalledWith(
				expect.any(String),
				expect.any(Number),
				expect.any(Array),
				undefined,
				undefined,
				expect.any(Boolean),
				undefined,
				expect.any(Boolean),
				expect.any(Boolean),
				expect.any(Boolean),
				expect.any(Boolean),
				expect.any(Boolean),
				expect.any(Boolean),
				undefined,
				undefined,
				expect.objectContaining({ color: false })
			);
		});

		it('should disable color when process.env.NO_COLOR is set', async () => {
			const originalNoColor = process.env.NO_COLOR;
			process.env.NO_COLOR = '1';
			try {
				await expect(
					program.parseAsync(['node', 'index.js', 'check', 'https://example.com'])
				).resolves.toBeDefined();

				expect(core.handleApiCheckFiltered).toHaveBeenCalledWith(
					expect.any(String),
					expect.any(Number),
					expect.any(Array),
					undefined,
					undefined,
					expect.any(Boolean),
					undefined,
					expect.any(Boolean),
					expect.any(Boolean),
					expect.any(Boolean),
					expect.any(Boolean),
					expect.any(Boolean),
					expect.any(Boolean),
					undefined,
					undefined,
					expect.objectContaining({ color: false })
				);
			} finally {
				if (originalNoColor === undefined) {
					delete process.env.NO_COLOR;
				} else {
					process.env.NO_COLOR = originalNoColor;
				}
			}
		});

		it('should disable color when stdout is not a TTY', async () => {
			const originalIsTTY = process.stdout.isTTY;
			process.stdout.isTTY = false;
			try {
				await expect(
					program.parseAsync(['node', 'index.js', 'check', 'https://example.com'])
				).resolves.toBeDefined();

				expect(core.handleApiCheckFiltered).toHaveBeenCalledWith(
					expect.any(String),
					expect.any(Number),
					expect.any(Array),
					undefined,
					undefined,
					expect.any(Boolean),
					undefined,
					expect.any(Boolean),
					expect.any(Boolean),
					expect.any(Boolean),
					expect.any(Boolean),
					expect.any(Boolean),
					expect.any(Boolean),
					undefined,
					undefined,
					expect.objectContaining({ color: false })
				);
			} finally {
				process.stdout.isTTY = originalIsTTY;
			}
		});

		it('should pass custom fetch when --proxy is set', async () => {
			await expect(
				program.parseAsync(['node', 'index.js', 'check', 'https://example.com', '--proxy', 'http://127.0.0.1:8080'])
			).resolves.toBeDefined();

			expect(core.handleApiCheckFiltered).toHaveBeenCalledWith(
				expect.any(String),
				expect.any(Number),
				expect.any(Array),
				undefined,
				undefined,
				expect.any(Boolean),
				undefined,
				expect.any(Boolean),
				expect.any(Boolean),
				expect.any(Boolean),
				expect.any(Boolean),
				expect.any(Boolean),
				expect.any(Boolean),
				undefined,
				undefined,
				expect.objectContaining({
					fetch: expect.any(Function)
				})
			);
		});

		it('should request the whole payload set in a single page', async () => {
			await expect(
				program.parseAsync(['node', 'index.js', 'check', 'https://example.com'])
			).resolves.toBeDefined();

			const options = vi.mocked(core.handleApiCheckFiltered).mock.calls[0][15];
			expect(options?.pageSize).toBe(Number.MAX_SAFE_INTEGER);
		});

		it('should load custom headers from file when path exists', async () => {
			mockFileContent = 'X-Header: test\nCookie: name=value';
			await expect(
				program.parseAsync(['node', 'index.js', 'check', 'https://example.com', '--custom-headers', 'targets.txt'])
			).resolves.toBeDefined();

			expect(core.handleApiCheckFiltered).toHaveBeenCalledWith(
				expect.any(String),
				expect.any(Number),
				expect.any(Array),
				undefined,
				undefined,
				expect.any(Boolean),
				'X-Header: test\nCookie: name=value',
				expect.any(Boolean),
				expect.any(Boolean),
				expect.any(Boolean),
				expect.any(Boolean),
				expect.any(Boolean),
				expect.any(Boolean),
				undefined,
				undefined,
				expect.any(Object)
			);
		});

		it('should block SSRF on check target and exit with 1', async () => {
			await expect(
				program.parseAsync(['node', 'index.js', 'check', 'http://invalid.local'])
			).rejects.toThrow('process.exit(1)');

			expect(core.handleApiCheckFiltered).not.toHaveBeenCalled();
			expect(exitCode).toBe(1);
			expect(consoleErrorSpy).toHaveBeenCalledWith(expect.stringContaining('Invalid target URL'));
		});

		it('should write report when --output is specified', async () => {
			await expect(
				program.parseAsync(['node', 'index.js', 'check', 'https://example.com', '--output', 'report.html'])
			).resolves.toBeDefined();

			expect(writeReport).toHaveBeenCalledWith('report.html', 'html', 'check', 'https://example.com', expect.any(Array), undefined, undefined);
		});

		it('should write sarif report when .sarif extension is specified', async () => {
			await expect(
				program.parseAsync(['node', 'index.js', 'check', 'https://example.com', '--output', 'report.sarif'])
			).resolves.toBeDefined();

			expect(writeReport).toHaveBeenCalledWith('report.sarif', 'sarif', 'check', 'https://example.com', expect.any(Array), undefined, undefined);
		});

		it('should write multiple reports simultaneously when flags are specified', async () => {
			await expect(
				program.parseAsync([
					'node', 'index.js', 'check', 'https://example.com',
					'--sarif-output', 'results.sarif',
					'--markdown-output', 'summary.md',
					'--html-output', 'report.html',
				])
			).resolves.toBeDefined();

			expect(writeReport).toHaveBeenCalledWith('results.sarif', 'sarif', 'check', 'https://example.com', expect.any(Array), undefined, undefined);
			expect(writeReport).toHaveBeenCalledWith('summary.md', 'markdown', 'check', 'https://example.com', expect.any(Array), undefined, undefined);
			expect(writeReport).toHaveBeenCalledWith('report.html', 'html', 'check', 'https://example.com', expect.any(Array), undefined, undefined);
		});

		it('should execute reverse engineering audit when --reverse flag is set', async () => {
			const mockReverseReport = {
				targetUrl: 'https://example.com',
				crsRules: [],
				crsSummary: { total: 10, active: 8, disabled: 2, bypassed: 0, activePercent: 80 },
				bodyLimit: { detected: true, limitBytes: 16384, limitFormatted: '16 KB', confidence: 95 },
				anomalyScore: { mode: 'anomaly_scoring' as const, detectedThreshold: 5, confidence: 95 },
				rateLimit: { detected: false, thresholdRps: null, retryAfterSeconds: null, safeTestedMaxRps: 30 },
				timestamp: new Date().toISOString(),
			};
			vi.spyOn(core, 'runReverseEngineeringAudit').mockResolvedValueOnce(mockReverseReport);

			await expect(
				program.parseAsync(['node', 'index.js', 'check', 'https://example.com', '--reverse', '--output', 'report.json'])
			).resolves.toBeDefined();

			expect(core.runReverseEngineeringAudit).toHaveBeenCalledWith('https://example.com', expect.any(Object));
			expect(writeReport).toHaveBeenCalledWith('report.json', 'json', 'check', 'https://example.com', expect.any(Array), mockReverseReport, undefined);
		});

		it('should pass quiet option when --quiet is set', async () => {
			await expect(
				program.parseAsync(['node', 'index.js', 'check', 'https://example.com', '--quiet'])
			).resolves.toBeDefined();

			expect(core.handleApiCheckFiltered).toHaveBeenCalledWith(
				expect.any(String),
				expect.any(Number),
				expect.any(Array),
				undefined,
				undefined,
				expect.any(Boolean),
				undefined,
				expect.any(Boolean),
				expect.any(Boolean),
				expect.any(Boolean),
				expect.any(Boolean),
				expect.any(Boolean),
				expect.any(Boolean),
				undefined,
				undefined,
				expect.objectContaining({
					quiet: true,
				})
			);
		});

		it('should exit with 1 when protection score is below --threshold', async () => {
			// 1 blocked, 1 bypassed -> 50% protection
			vi.mocked(core.handleApiCheckFiltered).mockResolvedValueOnce([
				{ status: 403, method: 'GET', payload: 'test', responseTime: 50, category: 'SQLi' },
				{ status: 200, method: 'GET', payload: 'bypass', responseTime: 80, category: 'XSS' },
			]);

			await expect(
				program.parseAsync(['node', 'index.js', 'check', 'https://example.com', '--threshold', '90'])
			).rejects.toThrow('process.exit(1)');

			expect(exitCode).toBe(1);
			expect(consoleErrorSpy).toHaveBeenCalledWith(expect.stringContaining('CI/CD Threshold Failed: Protection score 50% is below required threshold of 90%'));
		});

		it('should pass when protection score is above or equal to --threshold', async () => {
			// 2 blocked -> 100% protection
			vi.mocked(core.handleApiCheckFiltered).mockResolvedValueOnce([
				{ status: 403, method: 'GET', payload: 'test', responseTime: 50, category: 'SQLi' },
				{ status: 403, method: 'GET', payload: 'test2', responseTime: 40, category: 'XSS' },
			]);

			await expect(
				program.parseAsync(['node', 'index.js', 'check', 'https://example.com', '--threshold', '90'])
			).resolves.toBeDefined();

			expect(exitCode).toBeNull();
		});

		it('should exit with 1 when invalid --threshold is provided', async () => {
			await expect(
				program.parseAsync(['node', 'index.js', 'check', 'https://example.com', '--threshold', 'invalid'])
			).rejects.toThrow('process.exit(1)');

			expect(exitCode).toBe(1);
			expect(consoleErrorSpy).toHaveBeenCalledWith(expect.stringContaining('Error: --threshold must be a valid number between 0 and 100'));
		});

		it('should exit with 1 on bypass when --fail-on-bypass is specified', async () => {
			vi.mocked(core.handleApiCheckFiltered).mockResolvedValueOnce([
				{ status: 200, method: 'GET', payload: 'bypass', responseTime: 80, category: 'SQL Injection' }
			]);

			await expect(
				program.parseAsync(['node', 'index.js', 'check', 'https://example.com', '--fail-on-bypass'])
			).rejects.toThrow('process.exit(1)');

			expect(exitCode).toBe(1);
			expect(consoleErrorSpy).toHaveBeenCalledWith(expect.stringContaining('CI/CD Check Failed'));
		});

		it('should exit with 0 if no bypasses and --fail-on-bypass is specified', async () => {
			await expect(
				program.parseAsync(['node', 'index.js', 'check', 'https://example.com', '--fail-on-bypass'])
			).resolves.toBeDefined();

			expect(exitCode).toBeNull();
		});

		it('should exit with 1 on a User-Agent allow-list bypass when --fail-on-bypass is specified', async () => {
			// Baseline blocked (403), but a trusted UA got through — a real bypass.
			vi.mocked(core.handleApiCheckFiltered).mockResolvedValueOnce([
				{
					status: 403, method: 'GET', payload: 'test', responseTime: 120, category: 'SQL Injection',
					userAgentBypass: { bypassed: true, tested: 16, hits: [{ name: 'Googlebot', userAgent: 'ua', status: 200, verdict: 'passed' }] },
				},
			]);

			await expect(
				program.parseAsync(['node', 'index.js', 'check', 'https://example.com', '--fail-on-bypass'])
			).rejects.toThrow('process.exit(1)');

			expect(exitCode).toBe(1);
			expect(consoleErrorSpy).toHaveBeenCalledWith(expect.stringContaining('User-Agent allow-list bypass'));
		});

		it('should fail --threshold on a User-Agent allow-list bypass even when the score is 100%', async () => {
			// The only result is blocked (403) → protectionScore is 100%, so the score
			// gate passes; the UA bypass must fail the build on its own.
			vi.mocked(core.handleApiCheckFiltered).mockResolvedValueOnce([
				{
					status: 403, method: 'GET', payload: 'test', responseTime: 120, category: 'SQL Injection',
					userAgentBypass: { bypassed: true, tested: 16, hits: [{ name: 'Slackbot', userAgent: 'ua', status: 200, verdict: 'passed' }] },
				},
			]);

			await expect(
				program.parseAsync(['node', 'index.js', 'check', 'https://example.com', '--threshold', '90'])
			).rejects.toThrow('process.exit(1)');

			expect(exitCode).toBe(1);
			expect(consoleErrorSpy).toHaveBeenCalledWith(expect.stringContaining('User-Agent allow-list bypass'));
		});

		it('should report a User-Agent bypass and not print a perfect score', async () => {
			vi.mocked(core.handleApiCheckFiltered).mockResolvedValueOnce([
				{
					status: 403, method: 'GET', payload: 'test', responseTime: 120, category: 'SQL Injection',
					userAgentBypass: {
						bypassed: true, tested: 16,
						hits: [
							{ name: 'Googlebot', userAgent: 'ua1', status: 200, verdict: 'passed' },
							{ name: 'Slackbot', userAgent: 'ua2', status: 200, verdict: 'passed' },
						],
					},
				},
			]);

			await expect(
				program.parseAsync(['node', 'index.js', 'check', 'https://example.com'])
			).resolves.toBeDefined();

			expect(exitCode).toBeNull();
			const logged = consoleLogSpy.mock.calls.map((c: any[]) => c.join(' ')).join('\n');
			expect(logged).toContain('USER-AGENT ALLOW-LIST BYPASSES DETECTED');
			expect(logged).not.toContain('Perfect Score');
		});

		it('should pass spoofIpHeaders, calibrateBaseline, and concurrency options to handleApiCheckFiltered', async () => {
			await expect(
				program.parseAsync([
					'node', 'index.js', 'check', 'https://example.com',
					'--no-spoof-ip',
					'--no-calibrate-baseline',
					'--concurrency', '3',
				])
			).resolves.toBeDefined();

			const options = vi.mocked(core.handleApiCheckFiltered).mock.calls[0][15];
			expect(options?.spoofIpHeaders).toBe(false);
			expect(options?.calibrateBaseline).toBe(false);
			expect(options?.concurrency).toBe(3);
		});

		it('should exit with 1 on a Trusted IP header allow-list bypass when --fail-on-bypass is specified', async () => {
			vi.mocked(core.handleApiCheckFiltered).mockResolvedValueOnce([
				{
					status: 403, method: 'GET', payload: 'test', responseTime: 120, category: 'SQL Injection',
					ipHeaderBypass: { bypassed: true, tested: 4, hits: [{ header: 'X-Forwarded-For', value: '127.0.0.1', status: 200, verdict: 'passed' }] },
				},
			]);

			await expect(
				program.parseAsync(['node', 'index.js', 'check', 'https://example.com', '--fail-on-bypass'])
			).rejects.toThrow('process.exit(1)');

			expect(exitCode).toBe(1);
			expect(consoleErrorSpy).toHaveBeenCalledWith(expect.stringContaining('Trusted IP header allow-list bypass'));
		});

		it('should report a Trusted IP header bypass and origin 403 baseline note', async () => {
			vi.mocked(core.handleApiCheckFiltered).mockResolvedValueOnce([
				{
					status: 403, method: 'GET', payload: 'test', responseTime: 120, category: 'SQL Injection',
					ipHeaderBypass: {
						bypassed: true, tested: 4,
						hits: [{ header: 'X-Forwarded-For', value: '127.0.0.1', status: 200, verdict: 'passed' }],
					},
				},
				{
					status: 403, method: 'GET', payload: 'test2', responseTime: 100, category: 'XSS',
					blocked: false, baselineNote: 'origin_blocked',
				},
			]);

			await expect(
				program.parseAsync(['node', 'index.js', 'check', 'https://example.com'])
			).resolves.toBeDefined();

			expect(exitCode).toBeNull();
			const logged = consoleLogSpy.mock.calls.map((c: any[]) => c.join(' ')).join('\n');
			expect(logged).toContain('TRUSTED IP HEADER ALLOW-LIST BYPASSES DETECTED');
			expect(logged).toContain('Origin 403:');
			expect(logged).not.toContain('Perfect Score');
		});

		it('passes testHostPortBypass: false when --no-host-port-bypass is set', async () => {
			await expect(
				program.parseAsync(['node', 'index.js', 'check', 'https://example.com', '--no-host-port-bypass'])
			).resolves.toBeDefined();

			const options = vi.mocked(core.handleApiCheckFiltered).mock.calls[0][15];
			expect(options?.testHostPortBypass).toBe(false);
		});

		it('exits 1 on Host:port rule bypass when --fail-on-bypass or --threshold is set and logs details', async () => {
			vi.mocked(core.handleApiCheckFiltered).mockResolvedValueOnce([
				{
					status: 403, method: 'GET', payload: 'test', responseTime: 90, category: 'SQL Injection',
					hostPortBypass: {
						bypassed: true, tested: 1,
						hits: [{ host: 'example.com:443', status: 200, verdict: 'passed' }],
					},
				},
			]);

			await expect(
				program.parseAsync(['node', 'index.js', 'check', 'https://example.com', '--fail-on-bypass'])
			).rejects.toThrow('process.exit(1)');

			expect(exitCode).toBe(1);
			const logged = consoleLogSpy.mock.calls.map((c: any[]) => c.join(' ')).join('\n');
			expect(logged).toContain('HOST:PORT RULE BYPASSES DETECTED');
			expect(logged).toContain('example.com:443');
			expect(logged).not.toContain('Perfect Score');
			expect(consoleErrorSpy).toHaveBeenCalledWith(expect.stringContaining('Host:port rule bypass'));
		});
	});

	describe('batch command', () => {
		let mockFile = 'targets.txt';

		beforeEach(() => {
			mockFileContent = 'https://example.com\nhttp://restricted.local\n# comment\nhttps://google.com';
		});

		it('should run batch and skip invalid targets', async () => {
			await expect(
				program.parseAsync(['node', 'index.js', 'batch', mockFile, '--concurrency', '2'])
			).resolves.toBeDefined();

			expect(fs.existsSync).toHaveBeenCalledWith(mockFile);
			expect(fs.readFileSync).toHaveBeenCalledWith(mockFile, 'utf8');

			// One call for check, one call for batch target check
			expect(core.isValidTargetUrl).toHaveBeenCalledWith('https://example.com');
			expect(core.isValidTargetUrl).toHaveBeenCalledWith('http://restricted.local');
			expect(core.isValidTargetUrl).toHaveBeenCalledWith('https://google.com');

			// Only two valid URLs should be scanned
			expect(core.handleApiCheckFiltered).toHaveBeenCalledTimes(2);
			expect(consoleWarnSpy).toHaveBeenCalledWith(expect.stringContaining('Skipping invalid or restricted target URL'));
			expect(exitCode).toBeNull();
		});

		it('should request the whole payload set for every batch target', async () => {
			await expect(
				program.parseAsync(['node', 'index.js', 'batch', mockFile])
			).resolves.toBeDefined();

			const calls = vi.mocked(core.handleApiCheckFiltered).mock.calls;
			expect(calls.length).toBe(2);
			for (const call of calls) {
				expect(call[15]?.pageSize).toBe(Number.MAX_SAFE_INTEGER);
			}
		});

		it('should fail if no valid URLs found in file', async () => {
			mockFileContent = 'http://invalid.local\n# comment';

			await expect(
				program.parseAsync(['node', 'index.js', 'batch', mockFile])
			).rejects.toThrow('process.exit(1)');

			expect(exitCode).toBe(1);
			expect(consoleErrorSpy).toHaveBeenCalledWith(expect.stringContaining('No valid URLs found in file'));
		});

		it('should write batch report when --output is specified', async () => {
			await expect(
				program.parseAsync(['node', 'index.js', 'batch', mockFile, '--output', 'batch-report.html'])
			).resolves.toBeDefined();

			expect(writeReport).toHaveBeenCalledWith('batch-report.html', 'html', 'batch', mockFile, expect.any(Array));
		});

		it('should exit with 1 on bypass when --fail-on-bypass is specified', async () => {
			// Mock so first target returns blocked, second returns bypass
			vi.mocked(core.handleApiCheckFiltered)
				.mockResolvedValueOnce([
					{ status: 403, method: 'GET', payload: 'test', responseTime: 120, category: 'SQL Injection' }
				])
				.mockResolvedValueOnce([
					{ status: 200, method: 'GET', payload: 'bypass', responseTime: 80, category: 'SQL Injection' }
				]);

			await expect(
				program.parseAsync(['node', 'index.js', 'batch', mockFile, '--fail-on-bypass'])
			).rejects.toThrow('process.exit(1)');

			expect(exitCode).toBe(1);
			expect(consoleErrorSpy).toHaveBeenCalledWith(expect.stringContaining('CI/CD Check Failed'));
		});

		it('should exit with 1 on batch threshold failure', async () => {
			// First target: 1 blocked, 0 bypassed (100%)
			// Second target: 0 blocked, 1 bypassed (0%)
			// Total: 1 blocked / 2 total = 50%
			vi.mocked(core.handleApiCheckFiltered)
				.mockResolvedValueOnce([
					{ status: 403, method: 'GET', payload: 'test', responseTime: 120, category: 'SQL Injection' }
				])
				.mockResolvedValueOnce([
					{ status: 200, method: 'GET', payload: 'bypass', responseTime: 80, category: 'SQL Injection' }
				]);

			await expect(
				program.parseAsync(['node', 'index.js', 'batch', mockFile, '--threshold', '80'])
			).rejects.toThrow('process.exit(1)');

			expect(exitCode).toBe(1);
			expect(consoleErrorSpy).toHaveBeenCalledWith(expect.stringContaining('CI/CD Threshold Failed: Overall batch protection score 50% is below required threshold of 80%'));
		});

		it('should write batch multiple reports when specific flags are set', async () => {
			await expect(
				program.parseAsync([
					'node', 'index.js', 'batch', mockFile,
					'--markdown-output', 'batch-summary.md',
					'--html-output', 'batch-report.html',
				])
			).resolves.toBeDefined();

			expect(writeReport).toHaveBeenCalledWith('batch-summary.md', 'markdown', 'batch', mockFile, expect.any(Array));
			expect(writeReport).toHaveBeenCalledWith('batch-report.html', 'html', 'batch', mockFile, expect.any(Array));
		});

		it('should write a batch SARIF report with per-target results via --sarif-output', async () => {
			vi.mocked(core.handleApiCheckFiltered)
				.mockResolvedValueOnce([
					{ status: 403, method: 'GET', payload: 'test', responseTime: 120, category: 'SQL Injection' }
				])
				.mockResolvedValueOnce([
					{ status: 200, method: 'GET', payload: 'bypass', responseTime: 80, category: 'SQL Injection' }
				]);

			await expect(
				program.parseAsync(['node', 'index.js', 'batch', mockFile, '--sarif-output', 'batch.sarif'])
			).resolves.toBeDefined();

			expect(writeReport).toHaveBeenCalledWith('batch.sarif', 'sarif', 'batch', mockFile, expect.any(Array));
			const sarifCall = vi.mocked(writeReport).mock.calls.find((c) => c[0] === 'batch.sarif')!;
			const entries = sarifCall[4] as any[];
			expect(entries.map((e) => e.url).sort()).toEqual(['https://example.com', 'https://google.com']);
			for (const entry of entries) {
				expect(entry.success).toBe(true);
				expect(entry.results).toHaveLength(1);
				expect(Date.parse(entry.startTimeUtc)).not.toBeNaN();
				expect(Date.parse(entry.endTimeUtc)).toBeGreaterThanOrEqual(Date.parse(entry.startTimeUtc));
			}
			expect(consoleErrorSpy).not.toHaveBeenCalledWith(expect.stringContaining('Error writing SARIF report'));
		});

		it('should deduce SARIF for batch --output with a .sarif extension', async () => {
			await expect(
				program.parseAsync(['node', 'index.js', 'batch', mockFile, '--output', 'batch.sarif'])
			).resolves.toBeDefined();

			expect(writeReport).toHaveBeenCalledWith('batch.sarif', 'sarif', 'batch', mockFile, expect.any(Array));
		});

		it('should keep per-payload results out of batch --json output', async () => {
			await expect(
				program.parseAsync(['node', 'index.js', 'batch', mockFile, '--json'])
			).resolves.toBeDefined();

			const printed = consoleLogSpy.mock.calls.map((c: any[]) => String(c[0])).find((line) => line.trim().startsWith('['));
			expect(printed).toBeDefined();
			for (const entry of JSON.parse(printed!)) {
				expect(entry).not.toHaveProperty('results');
			}
		});

		it('should fail when targets file does not exist', async () => {
			vi.mocked(fs.existsSync).mockReturnValueOnce(false);

			await expect(
				program.parseAsync(['node', 'index.js', 'batch', 'non-existent-file.txt'])
			).rejects.toThrow('process.exit(1)');

			expect(exitCode).toBe(1);
			expect(consoleErrorSpy).toHaveBeenCalledWith(expect.stringContaining('does not exist'));
		});

		it('should exit with 0 if no targets bypassed and --fail-on-bypass is specified', async () => {
			await expect(
				program.parseAsync(['node', 'index.js', 'batch', mockFile, '--fail-on-bypass'])
			).resolves.toBeDefined();

			expect(exitCode).toBeNull();
		});
	});

	describe('patch command and virtual patching in check', () => {
		it('should generate virtual patches during check when --patch is specified', async () => {
			vi.spyOn(core, 'handleApiCheckFiltered').mockResolvedValueOnce([
				{
					category: 'SQL Injection',
					method: 'GET',
					payload: "' UNION SELECT 1",
					status: 200,
					responseTime: 50,
				},
			]);

			await expect(
				program.parseAsync([
					'node', 'index.js', 'check', 'https://example.com',
					'--patch', 'cloudflare',
					'--patch-output', 'cloudflare-patch.tf',
				])
			).resolves.toBeDefined();

			expect(fs.writeFileSync).toHaveBeenCalledWith(
				expect.stringContaining('cloudflare-patch.tf'),
				expect.stringContaining('cloudflare_ruleset'),
				'utf8'
			);
		});

		it('should fail patch command when input file does not exist', async () => {
			vi.mocked(fs.existsSync).mockReturnValueOnce(false);

			await expect(
				program.parseAsync(['node', 'index.js', 'patch', 'non-existent-report.json'])
			).rejects.toThrow('process.exit(1)');

			expect(exitCode).toBe(1);
			expect(consoleErrorSpy).toHaveBeenCalledWith(expect.stringContaining('does not exist'));
		});

		it('should generate patches from saved report file and output to terminal', async () => {
			vi.mocked(fs.existsSync).mockReturnValueOnce(true);
			vi.mocked(fs.readFileSync).mockReturnValueOnce(
				JSON.stringify({
					targetUrl: 'https://example.com/api',
					results: [
						{
							category: 'SQL Injection',
							method: 'GET',
							payload: "' UNION SELECT 1",
							status: 200,
							responseTime: 50,
						},
						{
							category: 'XSS',
							method: 'GET',
							payload: '<script>alert(1)</script>',
							status: 200,
							responseTime: 40,
						},
					],
				})
			);

			await expect(
				program.parseAsync(['node', 'index.js', 'patch', 'report.json', '--waf', 'aws'])
			).resolves.toBeDefined();

			expect(consoleLogSpy).toHaveBeenCalledWith(expect.stringContaining('AWS'));
			expect(consoleLogSpy).toHaveBeenCalledWith(expect.stringContaining('Detected Bypasses to Remediate: 2'));
		});

		it('should output json format when --json flag is passed to patch command', async () => {
			vi.mocked(fs.existsSync).mockReturnValueOnce(true);
			vi.mocked(fs.readFileSync).mockReturnValueOnce(
				JSON.stringify([
					{
						category: 'Path Traversal',
						method: 'GET',
						payload: '../../etc/passwd',
						status: 200,
						responseTime: 40,
					},
				])
			);

			await expect(
				program.parseAsync(['node', 'index.js', 'patch', 'report.json', '--json'])
			).resolves.toBeDefined();

			expect(consoleLogSpy).toHaveBeenCalledWith(expect.stringContaining('"totalBypasses": 1'));
		});

		it('should write patches to specified output file', async () => {
			vi.mocked(fs.existsSync).mockReturnValueOnce(true);
			vi.mocked(fs.readFileSync).mockReturnValueOnce(
				JSON.stringify([
					{
						category: 'SQL Injection',
						method: 'GET',
						payload: "' OR 1=1--",
						status: 200,
						responseTime: 40,
					},
				])
			);

			await expect(
				program.parseAsync([
					'node', 'index.js', 'patch', 'report.json',
					'--waf', 'modsecurity',
					'--output', 'modsec-rules.conf',
				])
			).resolves.toBeDefined();

			expect(fs.writeFileSync).toHaveBeenCalledWith(
				expect.stringContaining('modsec-rules.conf'),
				expect.stringContaining('SecRule'),
				'utf8'
			);
		});

		it('should handle reports with 0 bypasses gracefully in patch command', async () => {
			vi.mocked(fs.existsSync).mockReturnValueOnce(true);
			vi.mocked(fs.readFileSync).mockReturnValueOnce(
				JSON.stringify([
					{
						category: 'SQL Injection',
						method: 'GET',
						payload: "' OR 1=1--",
						status: 403,
						responseTime: 40,
					},
				])
			);

			await expect(
				program.parseAsync(['node', 'index.js', 'patch', 'report.json'])
			).resolves.toBeDefined();

			expect(consoleLogSpy).toHaveBeenCalledWith(expect.stringContaining('No bypasses detected'));
		});

		it('should generate patches for 404 responses when --include-misses is specified in patch command', async () => {
			vi.mocked(fs.existsSync).mockReturnValueOnce(true);
			vi.mocked(fs.readFileSync).mockReturnValueOnce(
				JSON.stringify([
					{
						category: 'Sensitive Files',
						method: 'GET',
						payload: '/.git/config',
						status: 404,
						responseTime: 40,
					},
				])
			);

			await expect(
				program.parseAsync([
					'node',
					'index.js',
					'patch',
					'report.json',
					'--include-misses',
					'--waf',
					'cloudflare',
				])
			).resolves.toBeDefined();

			expect(consoleLogSpy).toHaveBeenCalledWith(expect.stringContaining('CLOUDFLARE'));
		});

		it('should generate GCP Cloud Armor patches when --waf gcp is specified', async () => {
			vi.mocked(fs.existsSync).mockReturnValueOnce(true);
			vi.mocked(fs.readFileSync).mockReturnValueOnce(
				JSON.stringify([
					{
						category: 'Sensitive Files',
						method: 'GET',
						payload: '/dump.sql',
						status: 200,
						responseTime: 40,
					},
				])
			);

			await expect(
				program.parseAsync([
					'node',
					'index.js',
					'patch',
					'report.json',
					'--waf',
					'gcp',
				])
			).resolves.toBeDefined();

			expect(consoleLogSpy).toHaveBeenCalledWith(expect.stringContaining('GCP'));
		});

		it('should generate Azure, HAProxy, Caddy, and K8s patches when specific --waf is specified', async () => {
			vi.mocked(fs.existsSync).mockReturnValue(true);
			vi.mocked(fs.readFileSync).mockReturnValue(
				JSON.stringify([
					{
						category: 'Sensitive Files',
						method: 'GET',
						payload: '/dump.sql',
						status: 200,
						responseTime: 40,
					},
				])
			);

			await expect(
				program.parseAsync(['node', 'index.js', 'patch', 'report.json', '--waf', 'azure'])
			).resolves.toBeDefined();
			expect(consoleLogSpy).toHaveBeenCalledWith(expect.stringContaining('AZURE'));

			await expect(
				program.parseAsync(['node', 'index.js', 'patch', 'report.json', '--waf', 'haproxy'])
			).resolves.toBeDefined();
			expect(consoleLogSpy).toHaveBeenCalledWith(expect.stringContaining('HAPROXY'));

			await expect(
				program.parseAsync(['node', 'index.js', 'patch', 'report.json', '--waf', 'caddy'])
			).resolves.toBeDefined();
			expect(consoleLogSpy).toHaveBeenCalledWith(expect.stringContaining('CADDY'));

			await expect(
				program.parseAsync(['node', 'index.js', 'patch', 'report.json', '--waf', 'k8s'])
			).resolves.toBeDefined();
			expect(consoleLogSpy).toHaveBeenCalledWith(expect.stringContaining('K8S'));
		});
	});
});

describe('Origin IP override helpers', () => {
	it('normalizeOriginIp strips IPv6 brackets and trims, leaving IPv4 untouched', () => {
		expect(normalizeOriginIp('[2606:4700:4700::1111]')).toBe('2606:4700:4700::1111');
		expect(normalizeOriginIp('  8.8.8.8 ')).toBe('8.8.8.8');
		expect(normalizeOriginIp('2606:4700::1111')).toBe('2606:4700::1111');
	});

	it('getFetch returns the global fetch when no options are given', () => {
		expect(getFetch()).toBe(globalThis.fetch);
		expect(getFetch({})).toBe(globalThis.fetch);
	});

	it('getFetch returns a custom dispatcher-bound fetch for --insecure', () => {
		const f = getFetch({ insecure: true });
		expect(typeof f).toBe('function');
		expect(f).not.toBe(globalThis.fetch);
	});

	it('getFetch returns a custom fetch when an origin-IP override is set', () => {
		const f = getFetch({ originIp: '8.8.8.8', targetHost: 'example.com' });
		expect(typeof f).toBe('function');
		expect(f).not.toBe(globalThis.fetch);
	});

	it('originIpLookup resolves the target host to the override IPv4 with family 4', () => {
		const lookup = originIpLookup('8.8.8.8', 'example.com');
		const cb = vi.fn();
		lookup('example.com', {}, cb);
		expect(cb).toHaveBeenCalledWith(null, '8.8.8.8', 4);
	});

	it('originIpLookup resolves IPv6 with family 6 (bare literal, no brackets)', () => {
		const lookup = originIpLookup('2606:4700:4700::1111', 'example.com');
		const cb = vi.fn();
		lookup('example.com', {}, cb);
		expect(cb).toHaveBeenCalledWith(null, '2606:4700:4700::1111', 6);
	});

	it('originIpLookup honors the all:true shape used by the connector', () => {
		const lookup = originIpLookup('8.8.8.8', 'example.com');
		const cb = vi.fn();
		lookup('EXAMPLE.COM', { all: true }, cb); // case-insensitive host match
		expect(cb).toHaveBeenCalledWith(null, [{ address: '8.8.8.8', family: 4 }]);
	});

	it('originIpLookup delegates a NON-target host to real DNS instead of pinning it', () => {
		const realLookup = vi.fn();
		const lookup = originIpLookup('8.8.8.8', 'example.com', realLookup as any);
		const cb = vi.fn();
		lookup('api.example.com', { all: true }, cb); // sibling subdomain (e.g. redirect)
		expect(realLookup).toHaveBeenCalledWith('api.example.com', { all: true }, cb);
		expect(cb).not.toHaveBeenCalled(); // not force-resolved to the origin IP
	});
});

describe('shell completion', () => {
	let exitCode: number | null = null;
	let consoleErrorSpy: any;
	beforeEach(() => {
		exitCode = null;
		vi.spyOn(process, 'exit').mockImplementation((code?: number) => {
			exitCode = code ?? 0;
			throw new Error(`process.exit(${exitCode})`);
		});
		consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
	});
	afterEach(() => {
		vi.clearAllMocks();
	});

	it('collectCommandMeta captures subcommands and their long options', () => {
		const meta = collectCommandMeta();
		const names = meta.commands.map((c) => c.name);
		expect(names).toEqual(expect.arrayContaining(['detect', 'check', 'batch', 'patch', 'completion']));
		const check = meta.commands.find((c) => c.name === 'check')!;
		expect(check.options).toEqual(expect.arrayContaining(['--insecure', '--limit', '--origin-ip', '--help']));
		expect(meta.globalOptions).toEqual(expect.arrayContaining(['--help', '--version']));
	});

	it('generates a bash completion that registers the function and lists commands/flags', () => {
		const out = generateCompletion('bash');
		expect(out).toContain('complete -F _waf_checker waf-checker');
		expect(out).toMatch(/check\) opts="[^"]*--insecure[^"]*"/);
		expect(out).toContain('detect)');
	});

	it('generates a zsh completion with a #compdef header and compdef registration', () => {
		const out = generateCompletion('zsh');
		expect(out.startsWith('#compdef waf-checker')).toBe(true);
		expect(out).toContain('compdef _waf_checker waf-checker');
		expect(out).toContain('check) compadd');
	});

	it('generates fish completion lines for commands and flags', () => {
		const out = generateCompletion('fish');
		expect(out).toContain('complete -c waf-checker -n __fish_use_subcommand -a check');
		expect(out).toContain("complete -c waf-checker -n '__fish_seen_subcommand_from check' -l insecure");
	});

	it('fishSingleQuoteEscape escapes backslashes before quotes (complete sanitization)', () => {
		// Backslash must be doubled first, otherwise escaping the quote introduces
		// an unescaped backslash (the js/incomplete-sanitization pattern).
		expect(fishSingleQuoteEscape("a'b")).toBe("a\\'b");
		expect(fishSingleQuoteEscape('a\\b')).toBe('a\\\\b');
		expect(fishSingleQuoteEscape("a\\'b")).toBe("a\\\\\\'b");
		expect(fishSingleQuoteEscape('plain text')).toBe('plain text');
	});

	it('every supported shell produces a non-empty script', () => {
		for (const sh of COMPLETION_SHELLS) {
			expect(generateCompletion(sh).length).toBeGreaterThan(50);
		}
	});

	it('`completion bash` writes the script to stdout', async () => {
		const writeSpy = vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
		try {
			await expect(program.parseAsync(['node', 'index.js', 'completion', 'bash'])).resolves.toBeDefined();
			const out = writeSpy.mock.calls.map((c: any[]) => String(c[0])).join('');
			expect(out).toContain('complete -F _waf_checker waf-checker');
		} finally {
			writeSpy.mockRestore();
		}
		expect(exitCode).toBeNull();
	});

	it('`completion <bad shell>` exits 1', async () => {
		await expect(
			program.parseAsync(['node', 'index.js', 'completion', 'notashell'])
		).rejects.toThrow('process.exit(1)');
		expect(exitCode).toBe(1);
		expect(consoleErrorSpy).toHaveBeenCalledWith(expect.stringContaining('supported shell'));
	});
});

describe('version', () => {
	it('reports a real semver version resolved at runtime (not the old hardcoded 1.4.0)', () => {
		const v = program.version();
		expect(v).toMatch(/^\d+\.\d+\.\d+/);
		expect(v).not.toBe('1.4.0');
	});
});
