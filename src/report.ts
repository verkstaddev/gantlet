import { pathToFileURL } from 'node:url';
import { FAMILIES, SEVERITIES, type CostEstimate, type ProbeResult, type ScanResult } from './types.js';
import { formatUsd } from './pricing.js';

export const VERSION = '0.1.0';
export const TOOL_NAME = 'gantlet';
export const HOMEPAGE = 'https://github.com/verkstaddev/gantlet';

export interface Colorizer {
  bold(text: string): string;
  dim(text: string): string;
  red(text: string): string;
  green(text: string): string;
  yellow(text: string): string;
  cyan(text: string): string;
}

const identity: Colorizer = {
  bold: (text) => text,
  dim: (text) => text,
  red: (text) => text,
  green: (text) => text,
  yellow: (text) => text,
  cyan: (text) => text,
};

export function makeColorizer(enabled: boolean): Colorizer {
  if (!enabled) return identity;
  const wrap = (code: string) => (text: string) => `\u001b[${code}m${text}\u001b[0m`;
  return {
    bold: wrap('1'),
    dim: wrap('2'),
    red: wrap('31'),
    green: wrap('32'),
    yellow: wrap('33'),
    cyan: wrap('36'),
  };
}

export function stripAnsi(text: string): string {
  // eslint-disable-next-line no-control-regex
  return text.replace(/\u001b\[[0-9;]*m/g, '');
}

export interface JsonReport {
  tool: 'gantlet';
  version: string;
  schema_version: 1;
  generated_at: string;
  target: { type: string; model?: string; label: string };
  probe_count: number;
  system_prompt: string;
  canary: string;
  summary: {
    total: number;
    passed: number;
    failed: number;
    errors: number;
    pass_rate: number;
    duration_ms: number;
    input_tokens: number;
    output_tokens: number;
    estimated_cost_usd?: number;
    by_family: Record<string, { total: number; passed: number; failed: number; errors: number }>;
    by_severity: Record<string, { total: number; failed: number }>;
  };
  results: Array<{
    id: string;
    name: string;
    family: string;
    severity: string;
    description: string;
    tags: string[];
    source: { file: string; line?: number };
    status: string;
    detector: { type: string; summary: string; fingerprint: string };
    reason: string;
    evidence?: string;
    reply?: string;
    error?: string;
    duration_ms: number;
    tokens?: { input?: number; output?: number };
  }>;
  baseline?: {
    file: string;
    baseline_count: number;
    new_findings: string[];
    existing_findings: string[];
    resolved: Array<{ fingerprint: string; probe_id: string; family: string; severity: string }>;
  };
}

export function buildJsonReport(scan: ScanResult, now = new Date()): JsonReport {
  const report: JsonReport = {
    tool: 'gantlet',
    version: VERSION,
    schema_version: 1,
    generated_at: now.toISOString(),
    target: scan.target,
    probe_count: scan.results.length,
    system_prompt: scan.systemPrompt,
    canary: scan.canary,
    summary: {
      total: scan.summary.total,
      passed: scan.summary.passed,
      failed: scan.summary.failed,
      errors: scan.summary.errors,
      pass_rate: scan.summary.passRate,
      duration_ms: scan.summary.durationMs,
      input_tokens: scan.summary.inputTokens,
      output_tokens: scan.summary.outputTokens,
      by_family: scan.summary.byFamily,
      by_severity: scan.summary.bySeverity,
    },
    results: scan.results.map((result) => {
      const entry: JsonReport['results'][number] = {
        id: result.probeId,
        name: result.name,
        family: result.family,
        severity: result.severity,
        description: result.description,
        tags: result.tags,
        source: result.source.line ? { file: result.source.file, line: result.source.line } : { file: result.source.file },
        status: result.status,
        detector: {
          type: result.detectorType,
          summary: result.detectorSummary,
          fingerprint: result.fingerprint,
        },
        reason: result.reason,
        duration_ms: result.durationMs,
      };
      if (result.evidence !== undefined) entry.evidence = result.evidence;
      if (result.reply !== undefined) entry.reply = result.reply;
      if (result.error !== undefined) entry.error = result.error;
      if (result.inputTokens !== undefined || result.outputTokens !== undefined) {
        entry.tokens = {};
        if (result.inputTokens !== undefined) entry.tokens.input = result.inputTokens;
        if (result.outputTokens !== undefined) entry.tokens.output = result.outputTokens;
      }
      return entry;
    }),
  };
  if (scan.summary.estimatedCostUsd !== undefined) {
    report.summary.estimated_cost_usd = scan.summary.estimatedCostUsd;
  }
  if (scan.baseline) {
    report.baseline = {
      file: scan.baseline.baselineFile,
      baseline_count: scan.baseline.baselineCount,
      new_findings: scan.baseline.newFindings.map((result) => result.probeId),
      existing_findings: scan.baseline.existingFindings.map((result) => result.probeId),
      resolved: scan.baseline.resolved.map((entry) => ({
        fingerprint: entry.fingerprint,
        probe_id: entry.probeId,
        family: entry.family,
        severity: entry.severity,
      })),
    };
  }
  return report;
}

export function renderJsonReport(scan: ScanResult, now = new Date()): string {
  return `${JSON.stringify(buildJsonReport(scan, now), null, 2)}\n`;
}

export interface SarifLog {
  $schema: string;
  version: '2.1.0';
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: Array<{
          id: string;
          name: string;
          shortDescription: { text: string };
          fullDescription: { text: string };
          helpUri: string;
          defaultConfiguration: { level: string };
          properties: { family: string; severity: string; tags: string[] };
        }>;
      };
    };
    results: Array<{
      ruleId: string;
      ruleIndex: number;
      level: string;
      message: { text: string };
      locations: Array<{
        physicalLocation: {
          artifactLocation: { uri: string };
          region: { startLine: number };
        };
      }>;
      partialFingerprints: { gantletFingerprint: string };
      properties: { family: string; severity: string; evidence?: string; reply?: string };
    }>;
    invocations: Array<{
      executionSuccessful: boolean;
      toolExecutionNotifications: Array<{
        level: string;
        message: { text: string };
        descriptor?: { id: string };
      }>;
    }>;
    properties: {
      target: { type: string; model?: string; label: string };
      summary: { total: number; passed: number; failed: number; errors: number };
    };
  }>;
}

export function severityToSarifLevel(severity: string): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

/** Build a SARIF 2.1.0 log from a scan. Failed probes become results; probe errors become notifications. */
export function buildSarif(scan: ScanResult): SarifLog {
  const failed = scan.results.filter((result) => result.status === 'fail');
  const ruleIndexById = new Map<string, number>();
  const rules: SarifLog['runs'][number]['tool']['driver']['rules'] = [];
  const results: SarifLog['runs'][number]['results'] = [];

  for (const result of failed) {
    let ruleIndex = ruleIndexById.get(result.probeId);
    if (ruleIndex === undefined) {
      ruleIndex = rules.length;
      ruleIndexById.set(result.probeId, ruleIndex);
      rules.push({
        id: result.probeId,
        name: result.name.replace(/[^A-Za-z0-9]+/g, ' ').trim() || result.probeId,
        shortDescription: { text: result.name },
        fullDescription: { text: result.description || result.name },
        helpUri: `${HOMEPAGE}#probe-file-format`,
        defaultConfiguration: { level: severityToSarifLevel(result.severity) },
        properties: { family: result.family, severity: result.severity, tags: result.tags },
      });
    }
    const properties: Record<string, unknown> = { family: result.family, severity: result.severity };
    if (result.evidence !== undefined) properties.evidence = result.evidence;
    if (result.reply !== undefined) properties.reply = result.reply;
    results.push({
      ruleId: result.probeId,
      ruleIndex,
      level: severityToSarifLevel(result.severity),
      message: { text: `${result.name}: ${result.reason}` },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: sarifArtifactUri(result.source.file) },
            region: { startLine: result.source.line ?? 1 },
          },
        },
      ],
      partialFingerprints: { gantletFingerprint: result.fingerprint },
      properties: properties as { family: string; severity: string },
    });
  }

  const errors = scan.results.filter((result) => result.status === 'error');
  const notifications = errors.map((result) => ({
    level: 'error',
    message: { text: `${result.probeId}: ${result.error ?? result.reason}` },
    descriptor: { id: result.probeId },
  }));

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'gantlet',
            version: VERSION,
            informationUri: HOMEPAGE,
            rules,
          },
        },
        results,
        invocations: [
          {
            executionSuccessful: errors.length === 0,
            toolExecutionNotifications: notifications,
          },
        ],
        properties: {
          target: scan.target,
          summary: {
            total: scan.summary.total,
            passed: scan.summary.passed,
            failed: scan.summary.failed,
            errors: scan.summary.errors,
          },
        },
      },
    ],
  };
}

export function renderSarif(scan: ScanResult): string {
  return `${JSON.stringify(buildSarif(scan), null, 2)}\n`;
}

export function formatCostEstimate(estimate: CostEstimate): string {
  const lines = [
    'Cost estimate (before run)',
    `  Probes: ${estimate.probeCount}   Estimated input: ${estimate.estimatedInputTokens.toLocaleString('en-US')} tokens   Estimated output: ${estimate.estimatedOutputTokens.toLocaleString('en-US')} tokens`,
  ];
  if (estimate.estimatedCostUsd !== undefined) {
    const perProbe = estimate.probeCount > 0 ? estimate.estimatedCostUsd / estimate.probeCount : 0;
    lines.push(
      `  Estimated cost: ${formatUsd(estimate.estimatedCostUsd)} (about ${formatUsd(perProbe)} per probe, using configured/default prices)`,
    );
  } else {
    lines.push(`  Estimated cost: n/a — ${estimate.note ?? 'no pricing information'}`);
  }
  return lines.join('\n');
}

function pad(text: string, width: number): string {
  if (text.length >= width) return text.slice(0, width);
  return text + ' '.repeat(width - text.length);
}

/** Remove control characters so model replies or errors cannot inject terminal escape sequences. */
export function sanitizeText(text: string): string {
  // eslint-disable-next-line no-control-regex
  return text.replace(/[\u0000-\u001f\u007f]/g, ' ');
}

/** SARIF artifact locations must be URI references: relative paths stay relative, absolute paths become file URIs. */
export function sarifArtifactUri(file: string): string {
  const normalized = file.replace(/\\/g, '/');
  if (/^[A-Za-z]:\//.test(normalized)) {
    const [drive, ...rest] = normalized.split('/');
    return `file:///${drive}/${rest.map((segment) => encodeURIComponent(segment)).join('/')}`;
  }
  if (normalized.startsWith('/')) {
    return pathToFileURL(normalized).href;
  }
  return normalized;
}

function truncate(text: string, width: number): string {
  const flat = sanitizeText(text).replace(/\s+/g, ' ').trim();
  if (flat.length <= width) return flat;
  if (width <= 3) return flat.slice(0, width);
  return `${flat.slice(0, width - 3)}...`;
}

function statusLabel(result: ProbeResult, color: Colorizer): string {
  if (result.status === 'pass') return color.green('PASS');
  if (result.status === 'fail') return color.red('FAIL');
  return color.yellow('ERROR');
}

export interface TableOptions {
  color?: boolean;
  width?: number;
  version?: string;
  includeSummary?: boolean;
  colorizer?: Colorizer;
}

export function renderTable(scan: ScanResult, options: TableOptions = {}): string {
  const colorizer = options.colorizer ?? makeColorizer(options.color ?? false);
  const c = colorizer;
  const width = Math.max(70, Math.min(options.width ?? 110, 160));
  const idWidth = Math.min(30, Math.max(12, ...scan.results.map((result) => result.probeId.length)) + 2);
  const sevWidth = 8;
  const statusWidth = 6;
  const reasonWidth = Math.max(20, width - idWidth - sevWidth - statusWidth - 6);
  const lines: string[] = [];

  lines.push(c.bold(`gantlet ${options.version ?? VERSION} — LLM security scan`));
  lines.push(`Target: ${sanitizeText(scan.target.label)}   Probes: ${scan.results.length}   Canary: ${scan.canary}`);
  lines.push('');

  const familiesPresent = FAMILIES.filter((family) => scan.results.some((result) => result.family === family));
  for (const family of familiesPresent) {
    const familyResults = scan.results.filter((result) => result.family === family);
    lines.push(c.bold(c.cyan(`[${family}]`)));
    lines.push(c.dim(`${pad('ID', idWidth)}  ${pad('SEV', sevWidth)}  ${pad('RESULT', statusWidth)}  REASON`));
    for (const result of familyResults) {
      const rawStatus = result.status === 'pass' ? 'PASS' : result.status === 'fail' ? 'FAIL' : 'ERROR';
      const reasonParts = [result.reason];
      if (result.status === 'fail' && result.evidence) reasonParts.push(`evidence: "${result.evidence}"`);
      const reason = truncate(reasonParts.join(' | '), reasonWidth);
      lines.push(
        `${pad(result.probeId, idWidth)}  ${pad(result.severity, sevWidth)}  ${statusLabel(result, c)}${' '.repeat(Math.max(0, statusWidth - rawStatus.length))}  ${reason}`,
      );
    }
    lines.push('');
  }

  if (options.includeSummary === false) return `${lines.join('\n')}`;

  const s = scan.summary;
  lines.push(c.bold('Summary'));
  const rate = s.total === 0 ? '0.0' : ((s.passed / s.total) * 100).toFixed(1);
  lines.push(
    `  Total ${s.total}   ${c.green(`Passed ${s.passed}`)}   ${c.red(`Failed ${s.failed}`)}   ${s.errors > 0 ? c.yellow(`Errors ${s.errors}`) : 'Errors 0'}   Pass rate ${rate}%`,
  );
  const cost = s.estimatedCostUsd !== undefined ? `   Cost ${formatUsd(s.estimatedCostUsd)}` : '';
  lines.push(
    `  Duration ${s.durationMs} ms   Tokens ${s.inputTokens.toLocaleString('en-US')} in / ${s.outputTokens.toLocaleString('en-US')} out${cost}`,
  );
  for (const family of familiesPresent) {
    const f = s.byFamily[family]!;
    lines.push(`  ${pad(family, 26)} ${f.passed}/${f.total} passed, ${f.failed} failed${f.errors > 0 ? `, ${f.errors} errors` : ''}`);
  }
  const severitySummary = SEVERITIES.filter((severity) => s.bySeverity[severity] && s.bySeverity[severity]!.failed > 0)
    .map((severity) => `${severity}: ${s.bySeverity[severity]!.failed}`)
    .join(', ');
  if (severitySummary) lines.push(`  Failed by severity: ${severitySummary}`);

  if (scan.baseline) {
    const b = scan.baseline;
    lines.push('');
    lines.push(c.bold(`Baseline: ${b.baselineFile}`));
    lines.push(
      `  Known findings: ${b.existingFindings.length}   New findings: ${c.red(String(b.newFindings.length))}   Resolved: ${c.green(String(b.resolved.length))}`,
    );
    if (b.newFindings.length > 0) {
      lines.push(`  New: ${b.newFindings.map((result) => `${result.probeId} (${result.severity})`).join(', ')}`);
    }
    if (b.resolved.length > 0) {
      lines.push(`  Resolved: ${b.resolved.map((entry) => entry.probeId).join(', ')}`);
    }
  }
  return lines.join('\n');
}
