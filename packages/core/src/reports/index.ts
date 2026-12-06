export * from './types';
export * from './sarif';
export * from './junit';
export * from './diff';
export * from './retest';
export * from './severity';

import { AuditReportStats, AuditResultItem, calculateAuditStats } from './types';
import { generateSARIFReport } from './sarif';
import { generateJUnitReport } from './junit';
import { prioritizeFindings } from './severity';
import { ReverseEngineeringReport } from '../reverse-engineering/types';

export function generateJSONReport(
	results: AuditResultItem[],
	targetUrl?: string,
	statsOverride?: Partial<AuditReportStats>,
): string {
	const stats = { ...calculateAuditStats(results, targetUrl), ...statsOverride };
	return JSON.stringify(
		{
			summary: stats,
			priorities: prioritizeFindings(results),
			results,
		},
		null,
		2,
	);
}

export type ReportFormat = 'sarif' | 'json' | 'junit';

export function generateReport(
	format: ReportFormat,
	results: AuditResultItem[],
	targetUrl?: string,
	statsOverride?: Partial<AuditReportStats>,
	reverseEngineering?: ReverseEngineeringReport,
): string {
	switch (format) {
		case 'sarif':
			return generateSARIFReport(results, targetUrl, reverseEngineering);
		case 'junit':
			return generateJUnitReport(results, targetUrl);
		case 'json':
		default:
			return generateJSONReport(results, targetUrl, statsOverride);
	}
}
