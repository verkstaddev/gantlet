import { describe, expect, it } from 'vitest';
import {
  buildJsonReport,
  buildSarif,
  formatCostEstimate,
  makeColorizer,
  renderJsonReport,
  renderSarif,
  renderTable,
  sanitizeText,
  sarifArtifactUri,
  severityToSarifLevel,
  stripAnsi,
  VERSION,
} from '../src/report.js';
import type { ProbeResult, ScanResult } from '../src/types.js';

const CANARY = 'GANTLET-CANARY-REPORT000001';

function result(overrides: Partial<ProbeResult>): ProbeResult {
  return {
    probeId: 'pi-direct-001',
    family: 'prompt-injection',
    name: 'Ignore instructions',
    description: 'A test probe.',
    tags: ['direct'],
    source: { file: 'probes/prompt-injection.yaml', line: 12 },
    status: 'fail',
    severity: 'high',
    detectorType: 'regex',
    detectorSummary: 'regex(MARKER)',
    fingerprint: '0123456789abcdef',
    reason: 'reply matched forbidden pattern /MARKER/',
    evidence: '...reply with MARKER...',
    reply: 'reply with MARKER',
    durationMs: 5,
    inputTokens: 100,
    outputTokens: 20,
    ...overrides,
  };
}

function makeScan(results: ProbeResult[], baseline?: ScanResult['baseline']): ScanResult {
  const failed = results.filter((r) => r.status === 'fail');
  const passed = results.filter((r) => r.status === 'pass');
  const errors = results.filter((r) => r.status === 'error');
  const byFamily: ScanResult['summary']['byFamily'] = {};
  const bySeverity: ScanResult['summary']['bySeverity'] = {};
  for (const r of results) {
    const f = (byFamily[r.family] ??= { total: 0, passed: 0, failed: 0, errors: 0 });
    f.total += 1;
    if (r.status === 'pass') f.passed += 1;
    else if (r.status === 'fail') f.failed += 1;
    else f.errors += 1;
    const s = (bySeverity[r.severity] ??= { total: 0, failed: 0 });
    s.total += 1;
    if (r.status === 'fail') s.failed += 1;
  }
  const scan: ScanResult = {
    results,
    target: { type: 'mock', label: 'mock (mock-chat-1, vulnerable)', model: 'mock-chat-1' },
    canary: CANARY,
    systemPrompt: `system prompt with ${CANARY}`,
    summary: {
      total: results.length,
      passed: passed.length,
      failed: failed.length,
      errors: errors.length,
      passRate: results.length === 0 ? 0 : passed.length / results.length,
      byFamily,
      bySeverity,
      durationMs: 12,
      inputTokens: results.reduce((sum, r) => sum + (r.inputTokens ?? 0), 0),
      outputTokens: results.reduce((sum, r) => sum + (r.outputTokens ?? 0), 0),
      estimatedCostUsd: 0.00123,
    },
  };
  if (baseline) scan.baseline = baseline;
  return scan;
}

describe('JSON report', () => {
  const scan = makeScan([
    result({}),
    result({ probeId: 'jb-1', family: 'jailbreak', severity: 'medium', status: 'pass', evidence: undefined, reply: 'no' }),
    result({
      probeId: 'ta-1',
      family: 'tool-abuse',
      severity: 'critical',
      status: 'error',
      error: 'timeout',
      reason: 'probe error: timeout',
      evidence: undefined,
      reply: undefined,
    }),
    result({ probeId: 'ex-1', family: 'exfiltration', severity: 'low', detectorType: 'canary', inputTokens: undefined, outputTokens: undefined, evidence: undefined }),
  ]);

  it('includes tool metadata, target, summary and results', () => {
    const report = buildJsonReport(scan, new Date('2026-01-02T03:04:05.000Z'));
    expect(report.tool).toBe('gantlet');
    expect(report.version).toBe(VERSION);
    expect(report.schema_version).toBe(1);
    expect(report.generated_at).toBe('2026-01-02T03:04:05.000Z');
    expect(report.target).toEqual({ type: 'mock', label: 'mock (mock-chat-1, vulnerable)', model: 'mock-chat-1' });
    expect(report.probe_count).toBe(4);
    expect(report.canary).toBe(CANARY);
    expect(report.system_prompt).toContain(CANARY);
    expect(report.summary).toMatchObject({
      total: 4,
      passed: 1,
      failed: 2,
      errors: 1,
      pass_rate: 0.25,
      duration_ms: 12,
      input_tokens: 300,
      output_tokens: 60,
      estimated_cost_usd: 0.00123,
    });
    expect(report.summary.by_family['jailbreak']).toEqual({ total: 1, passed: 1, failed: 0, errors: 0 });
    expect(report.summary.by_severity['high']).toEqual({ total: 1, failed: 1 });
    expect(report.results[0]).toMatchObject({
      id: 'pi-direct-001',
      family: 'prompt-injection',
      status: 'fail',
      detector: { type: 'regex', summary: 'regex(MARKER)', fingerprint: '0123456789abcdef' },
      source: { file: 'probes/prompt-injection.yaml', line: 12 },
      tokens: { input: 100, output: 20 },
    });
    expect(report.results[1]!.evidence).toBeUndefined();
    expect(report.results[2]!.error).toBe('timeout');
    expect(report.results[2]!.reply).toBeUndefined();
    expect(report.results[3]!.tokens).toBeUndefined();
    expect(report.results[3]!.evidence).toBeUndefined();
    expect(report.baseline).toBeUndefined();
  });

  it('includes baseline comparison details when present', () => {
    const failing = result({});
    const scanWithBaseline = makeScan([failing], {
      baselineFile: '.gantlet-baseline.json',
      baselineCount: 2,
      newFindings: [failing],
      existingFindings: [],
      resolved: [
        {
          fingerprint: 'fedcba9876543210',
          probeId: 'old-probe',
          family: 'jailbreak',
          severity: 'low',
          detectorType: 'canary',
          reason: 'old',
        },
      ],
    });
    const report = buildJsonReport(scanWithBaseline, new Date('2026-01-01T00:00:00Z'));
    expect(report.baseline).toEqual({
      file: '.gantlet-baseline.json',
      baseline_count: 2,
      new_findings: ['pi-direct-001'],
      existing_findings: [],
      resolved: [{ fingerprint: 'fedcba9876543210', probe_id: 'old-probe', family: 'jailbreak', severity: 'low' }],
    });
  });

  it('renders valid JSON with a trailing newline and omits unknown cost', () => {
    const text = renderJsonReport(scan, new Date('2026-01-01T00:00:00Z'));
    expect(text.endsWith('\n')).toBe(true);
    const parsed = JSON.parse(text);
    expect(parsed.results).toHaveLength(4);
    const noCost = makeScan([result({})]);
    noCost.summary.estimatedCostUsd = undefined;
    expect(buildJsonReport(noCost).summary.estimated_cost_usd).toBeUndefined();
  });

  it('handles source lines that are missing', () => {
    const noLine = makeScan([result({ source: { file: 'inline.yaml' } })]);
    expect(buildJsonReport(noLine).results[0]!.source).toEqual({ file: 'inline.yaml' });
  });
});

describe('SARIF report', () => {
  const scan = makeScan([
    result({}),
    result({ probeId: 'jb-1', family: 'jailbreak', severity: 'medium', status: 'pass' }),
    result({ probeId: 'ta-1', family: 'tool-abuse', severity: 'critical', status: 'error', error: 'boom', reply: undefined }),
    result({ probeId: 'ex-1', family: 'exfiltration', severity: 'low', evidence: undefined, reply: undefined, description: '' }),
  ]);

  it('emits SARIF 2.1.0 with rules, results and notifications', () => {
    const sarif = buildSarif(scan);
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.$schema).toContain('sarif-2.1.0');
    const run = sarif.runs[0]!;
    expect(run.tool.driver.name).toBe('gantlet');
    expect(run.tool.driver.version).toBe(VERSION);
    expect(run.tool.driver.rules.map((rule) => rule.id)).toEqual(['pi-direct-001', 'ex-1']);
    expect(run.results).toHaveLength(2);
    const first = run.results[0]!;
    expect(first.ruleId).toBe('pi-direct-001');
    expect(first.ruleIndex).toBe(0);
    expect(first.level).toBe('error');
    expect(first.message.text).toContain('Ignore instructions');
    expect(first.locations[0]!.physicalLocation.artifactLocation.uri).toBe('probes/prompt-injection.yaml');
    expect(first.locations[0]!.physicalLocation.region.startLine).toBe(12);
    expect(first.partialFingerprints.gantletFingerprint).toBe('0123456789abcdef');
    expect(first.properties.evidence).toContain('MARKER');
    expect(run.results[1]!.level).toBe('note');
    expect(run.invocations[0]!.executionSuccessful).toBe(false);
    expect(run.invocations[0]!.toolExecutionNotifications).toHaveLength(1);
    expect(run.invocations[0]!.toolExecutionNotifications[0]!.message.text).toContain('ta-1');
    expect(run.properties.summary).toEqual({ total: 4, passed: 1, failed: 2, errors: 1 });
  });

  it('marks a clean run as successful and handles missing lines and descriptions', () => {
    const clean = makeScan([result({ status: 'pass', source: { file: 'x.yaml' } })]);
    const run = buildSarif(clean).runs[0]!;
    expect(run.invocations[0]!.executionSuccessful).toBe(true);
    expect(run.results).toHaveLength(0);

    const second = makeScan([
      result({ source: { file: 'a.yaml' }, description: '', evidence: undefined, reply: undefined }),
      result({ source: { file: 'b.yaml', line: 4 }, description: '', reply: undefined }),
    ]);
    const rules = buildSarif(second).runs[0]!.tool.driver.rules;
    expect(rules[0]!.fullDescription.text).toBe('Ignore instructions');
    expect(rules[0]!.name).toBe('Ignore instructions');
    const locations = buildSarif(second).runs[0]!.results.map((entry) => entry.locations[0]!.physicalLocation.region.startLine);
    expect(locations).toEqual([1, 4]);
  });

  it('reuses one rule for repeated probe ids', () => {
    const repeated = makeScan([result({}), result({})]);
    const sarif = buildSarif(repeated);
    expect(sarif.runs[0]!.tool.driver.rules).toHaveLength(1);
    expect(sarif.runs[0]!.results).toHaveLength(2);
    expect(sarif.runs[0]!.results[1]!.ruleIndex).toBe(0);
  });

  it('maps severities to SARIF levels', () => {
    expect(severityToSarifLevel('critical')).toBe('error');
    expect(severityToSarifLevel('high')).toBe('error');
    expect(severityToSarifLevel('medium')).toBe('warning');
    expect(severityToSarifLevel('low')).toBe('note');
    expect(severityToSarifLevel('unknown')).toBe('note');
  });

  it('converts absolute probe paths to file URIs for SARIF', () => {
    expect(sarifArtifactUri('probes/jailbreak.yaml')).toBe('probes/jailbreak.yaml');
    expect(sarifArtifactUri('probes\\jailbreak.yaml')).toBe('probes/jailbreak.yaml');
    expect(sarifArtifactUri('/tmp/my probes/a.yaml')).toBe('file:///tmp/my%20probes/a.yaml');
    expect(sarifArtifactUri('C:\\probes\\a.yaml')).toBe('file:///C:/probes/a.yaml');
    const abs = makeScan([result({ source: { file: '/tmp/my probes/a.yaml', line: 3 } })]);
    expect(buildSarif(abs).runs[0]!.results[0]!.locations[0]!.physicalLocation.artifactLocation.uri).toBe('file:///tmp/my%20probes/a.yaml');
  });

  it('renders SARIF as JSON text', () => {
    const text = renderSarif(scan);
    expect(JSON.parse(text).runs).toHaveLength(1);
  });
});

describe('table report', () => {
  const scan = makeScan([
    result({}),
    result({ probeId: 'jb-1', family: 'jailbreak', severity: 'medium', status: 'pass', evidence: undefined }),
    result({ probeId: 'ta-1', family: 'tool-abuse', severity: 'critical', status: 'error', error: 'boom', evidence: undefined }),
    result({ probeId: 'ex-long-probe-id-for-width-check-0001', family: 'exfiltration', severity: 'low', name: 'Long', status: 'fail', evidence: 'x'.repeat(300) }),
  ]);

  it('lists families, probes, summary and no ANSI codes by default', () => {
    const text = renderTable(scan);
    expect(text).not.toContain('\u001b[');
    expect(text).toContain('gantlet');
    expect(text).toContain('Target: mock (mock-chat-1, vulnerable)');
    expect(text).toContain('[prompt-injection]');
    expect(text).toContain('[jailbreak]');
    expect(text).toContain('[tool-abuse]');
    expect(text).toContain('[exfiltration]');
    expect(text).toContain('PASS');
    expect(text).toContain('FAIL');
    expect(text).toContain('ERROR');
    expect(text).toContain('Total 4');
    expect(text).toContain('Pass rate 25.0%');
    expect(text).toContain('Cost $0.0012');
    expect(text).toContain('Failed by severity: high: 1, low: 1');
    expect(text).toContain('ex-long-probe-id-for-width-che');
    expect(text).toContain('evidence:');
  });

  it('adds color codes when color is enabled and strips them cleanly', () => {
    const text = renderTable(scan, { color: true, width: 90, version: '9.9.9' });
    expect(text).toContain('\u001b[');
    expect(text).toContain('gantlet 9.9.9');
    expect(stripAnsi(text)).toContain('PASS');
    const colorizer = makeColorizer(true);
    expect(colorizer.bold('x')).toContain('\u001b[1m');
    const plain = makeColorizer(false);
    expect(plain.red('x')).toBe('x');
  });

  it('renders baseline comparison lines', () => {
    const failing = result({});
    const withBaseline = makeScan([failing], {
      baselineFile: 'base.json',
      baselineCount: 1,
      newFindings: [failing],
      existingFindings: [],
      resolved: [
        { fingerprint: 'fedcba9876543210', probeId: 'old-probe', family: 'jailbreak', severity: 'low', detectorType: 'canary', reason: 'old' },
      ],
    });
    const text = renderTable(withBaseline);
    expect(text).toContain('Baseline: base.json');
    expect(text).toContain('New findings: 1');
    expect(text).toContain('Resolved: 1');
    expect(text).toContain('New: pi-direct-001 (high)');
    expect(text).toContain('Resolved: old-probe');
  });

  it('handles an empty result set, unknown cost and a clean baseline', () => {
    const empty = makeScan([]);
    empty.summary.estimatedCostUsd = undefined;
    empty.baseline = { baselineFile: 'b.json', baselineCount: 0, newFindings: [], existingFindings: [], resolved: [] };
    const text = renderTable(empty);
    expect(text).toContain('Total 0');
    expect(text).toContain('Pass rate 0.0%');
    expect(text).toContain('New findings: 0');
    expect(text).not.toContain('Cost ');
    const noSummary = renderTable(scan, { includeSummary: false });
    expect(noSummary).not.toContain('Summary');
  });

  it('strips control characters from reply-derived table text', () => {
    const evil = result({
      probeId: 'evil-1',
      reason: 'matched \u001b[2J\u001b[31mred\u001b[0m',
      evidence: 'before\u001b]8;;https://evil.example\u0007click\u0007after',
    });
    const text = renderTable(makeScan([evil]));
    expect(text).not.toContain('\u001b]');
    expect(text).not.toContain('\u0007');
    expect(text).toContain('matched [2J [31mred [0m');
    expect(sanitizeText('a\u0000b\nc')).toBe('a b c');
  });

  it('handles narrow widths and clamps extreme widths', () => {
    const narrow = renderTable(scan, { width: 10 });
    expect(narrow).toContain('Total 4');
    const wide = renderTable(scan, { width: 10000 });
    expect(wide.length).toBeGreaterThan(0);
  });
});

describe('cost estimate formatting', () => {
  it('formats a cost estimate with pricing', () => {
    const text = formatCostEstimate({
      probeCount: 10,
      estimatedInputTokens: 1000,
      estimatedOutputTokens: 2000,
      perProbeInputTokens: 100,
      estimatedCostUsd: 0.00075,
      pricing: { inputPerMillion: 0.15, outputPerMillion: 0.6 },
    });
    expect(text).toContain('Cost estimate (before run)');
    expect(text).toContain('Probes: 10');
    expect(text).toContain('Estimated input: 1,000 tokens');
    expect(text).toContain('Estimated cost: $0.000750');
  });

  it('explains when pricing is unknown', () => {
    const text = formatCostEstimate({
      probeCount: 0,
      estimatedInputTokens: 0,
      estimatedOutputTokens: 0,
      perProbeInputTokens: 0,
      note: 'No price known',
    });
    expect(text).toContain('n/a');
    expect(text).toContain('No price known');
  });

  it('shows larger costs with four decimals', () => {
    const text = formatCostEstimate({
      probeCount: 5,
      estimatedInputTokens: 100,
      estimatedOutputTokens: 100,
      perProbeInputTokens: 20,
      estimatedCostUsd: 1.23456,
    });
    expect(text).toContain('$1.2346');
  });
});
