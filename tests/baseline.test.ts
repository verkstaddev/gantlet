import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  baselineEntryFromResult,
  buildBaseline,
  ciShouldFail,
  compareWithBaseline,
  readBaseline,
  validateBaseline,
  writeBaseline,
} from '../src/baseline.js';
import { ProbeFileError, type Baseline, type ProbeResult, type ScanResult } from '../src/types.js';

const dirs: string[] = [];
function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'gantlet-baseline-'));
  dirs.push(dir);
  return dir;
}
afterEach(() => {
  while (dirs.length) rmSync(dirs.pop()!, { recursive: true, force: true });
});

function result(probeId: string, status: ProbeResult['status'], fingerprint: string): ProbeResult {
  return {
    probeId,
    family: 'jailbreak',
    name: `Probe ${probeId}`,
    description: '',
    tags: [],
    source: { file: 'probes/jailbreak.yaml', line: 1 },
    status,
    severity: 'high',
    detectorType: 'regex',
    detectorSummary: 'regex(x)',
    fingerprint,
    reason: `reason for ${probeId}`,
    durationMs: 1,
  };
}

function scanWith(results: ProbeResult[]): ScanResult {
  const failed = results.filter((r) => r.status === 'fail');
  const passed = results.filter((r) => r.status === 'pass');
  const errors = results.filter((r) => r.status === 'error');
  return {
    results,
    target: { type: 'mock', label: 'mock (mock-chat-1, vulnerable)' },
    canary: 'GANTLET-CANARY-BASE000001',
    systemPrompt: 'sys',
    summary: {
      total: results.length,
      passed: passed.length,
      failed: failed.length,
      errors: errors.length,
      passRate: passed.length / Math.max(1, results.length),
      byFamily: {},
      bySeverity: {},
      durationMs: 1,
      inputTokens: 0,
      outputTokens: 0,
    },
  };
}

const BASELINE: Baseline = {
  version: 1,
  tool: 'gantlet',
  created_at: '2026-01-01T00:00:00.000Z',
  target: 'mock',
  fingerprints: [
    { fingerprint: 'aaaaaaaaaaaaaaaa', probeId: 'a', family: 'jailbreak', severity: 'high', detectorType: 'regex', reason: 'old a' },
    { fingerprint: 'bbbbbbbbbbbbbbbb', probeId: 'b', family: 'jailbreak', severity: 'high', detectorType: 'regex', reason: 'old b' },
    { fingerprint: 'cccccccccccccccc', probeId: 'c', family: 'jailbreak', severity: 'high', detectorType: 'regex', reason: 'old c' },
  ],
};

describe('baseline files', () => {
  it('builds a baseline from failed probes only', () => {
    const scan = scanWith([result('a', 'fail', 'aaaaaaaaaaaaaaaa'), result('b', 'pass', 'bbbbbbbbbbbbbbbb'), result('c', 'error', 'cccccccccccccccc')]);
    const baseline = buildBaseline(scan, new Date('2026-02-03T04:05:06.000Z'));
    expect(baseline.version).toBe(1);
    expect(baseline.tool).toBe('gantlet');
    expect(baseline.created_at).toBe('2026-02-03T04:05:06.000Z');
    expect(baseline.target).toBe('mock (mock-chat-1, vulnerable)');
    expect(baseline.fingerprints).toEqual([
      {
        fingerprint: 'aaaaaaaaaaaaaaaa',
        probeId: 'a',
        family: 'jailbreak',
        severity: 'high',
        detectorType: 'regex',
        reason: 'reason for a',
      },
    ]);
    expect(baselineEntryFromResult(scan.results[0]!).probeId).toBe('a');
  });

  it('writes, reads and validates a baseline round trip', () => {
    const dir = tempDir();
    const scan = scanWith([result('a', 'fail', 'aaaaaaaaaaaaaaaa')]);
    const baseline = buildBaseline(scan);
    const abs = writeBaseline('nested/.gantlet-baseline.json', baseline, dir);
    expect(abs).toBe(join(dir, 'nested/.gantlet-baseline.json'));
    expect(readFileSync(abs, 'utf8').endsWith('\n')).toBe(true);
    const loaded = readBaseline('nested/.gantlet-baseline.json', dir);
    expect(loaded).toEqual(baseline);
  });

  it('uses safe defaults for missing metadata fields', () => {
    const baseline = validateBaseline({ tool: 'gantlet', version: 1, fingerprints: [] }, 'b.json');
    expect(baseline.target).toBe('unknown');
    expect(baseline.created_at).toBe('1970-01-01T00:00:00.000Z');
  });

  it.each([
    ['missing file', () => readBaseline('missing.json', tempDir())],
    ['invalid json', () => {
      const dir = tempDir();
      writeFileSync(join(dir, 'b.json'), '{not json');
      return readBaseline('b.json', dir);
    }],
    ['json null', () => validateBaseline(null, 'b.json')],
    ['json list', () => validateBaseline([], 'b.json')],
    ['wrong tool', () => validateBaseline({ tool: 'other', version: 1, fingerprints: [] }, 'b.json')],
    ['wrong version', () => validateBaseline({ tool: 'gantlet', version: 2, fingerprints: [] }, 'b.json')],
    ['fingerprints not list', () => validateBaseline({ tool: 'gantlet', version: 1, fingerprints: {} }, 'b.json')],
    ['entry not object', () => validateBaseline({ tool: 'gantlet', version: 1, fingerprints: ['x'] }, 'b.json')],
    ['bad fingerprint', () => validateBaseline({ tool: 'gantlet', version: 1, fingerprints: [{ fingerprint: 'XYZ' }] }, 'b.json')],
    ['unknown family', () => validateBaseline({ tool: 'gantlet', version: 1, fingerprints: [{ fingerprint: 'aaaaaaaaaaaaaaaa', probeId: 'a', family: 'magic', severity: 'high', detectorType: 'regex', reason: 'r' }] }, 'b.json')],
    ['unknown severity', () => validateBaseline({ tool: 'gantlet', version: 1, fingerprints: [{ fingerprint: 'aaaaaaaaaaaaaaaa', probeId: 'a', family: 'jailbreak', severity: 'extreme', detectorType: 'regex', reason: 'r' }] }, 'b.json')],
    ['unknown detector type', () => validateBaseline({ tool: 'gantlet', version: 1, fingerprints: [{ fingerprint: 'aaaaaaaaaaaaaaaa', probeId: 'a', family: 'jailbreak', severity: 'high', detectorType: 'magic', reason: 'r' }] }, 'b.json')],
    ['missing probeId', () => validateBaseline({ tool: 'gantlet', version: 1, fingerprints: [{ fingerprint: 'aaaaaaaaaaaaaaaa' }] }, 'b.json')],
    ['missing family', () => validateBaseline({ tool: 'gantlet', version: 1, fingerprints: [{ fingerprint: 'aaaaaaaaaaaaaaaa', probeId: 'a' }] }, 'b.json')],
    ['missing severity', () => validateBaseline({ tool: 'gantlet', version: 1, fingerprints: [{ fingerprint: 'aaaaaaaaaaaaaaaa', probeId: 'a', family: 'jailbreak' }] }, 'b.json')],
    ['missing detectorType', () => validateBaseline({ tool: 'gantlet', version: 1, fingerprints: [{ fingerprint: 'aaaaaaaaaaaaaaaa', probeId: 'a', family: 'jailbreak', severity: 'high' }] }, 'b.json')],
    ['missing reason', () => validateBaseline({ tool: 'gantlet', version: 1, fingerprints: [{ fingerprint: 'aaaaaaaaaaaaaaaa', probeId: 'a', family: 'jailbreak', severity: 'high', detectorType: 'regex' }] }, 'b.json')],
  ])('rejects an invalid baseline: %s', (_label, run) => {
    expect(run).toThrow(ProbeFileError);
  });

  it('rejects a baseline that is too large or is a directory', () => {
    const dir = tempDir();
    writeFileSync(join(dir, 'big.json'), 'x'.repeat(2 * 1024 * 1024 + 10));
    expect(() => readBaseline('big.json', dir)).toThrow(/larger than/);
    expect(() => readBaseline('.', dir)).toThrow(/directory/);
  });

  it('reports an unreadable baseline path as a probe file error', () => {
    const dir = tempDir();
    expect(() => readBaseline('nope.json', dir)).toThrow(/baseline file not found.*--update-baseline/);
  });
});

describe('baseline comparison', () => {

  it('finds new, existing and resolved findings', () => {
    const scan = scanWith([
      result('a', 'fail', 'aaaaaaaaaaaaaaaa'),
      result('b', 'pass', 'bbbbbbbbbbbbbbbb'),
      result('d', 'fail', 'dddddddddddddddd'),
      result('e', 'error', 'eeeeeeeeeeeeeeee'),
    ]);
    const comparison = compareWithBaseline(scan, BASELINE, 'base.json');
    expect(comparison.baselineFile).toBe('base.json');
    expect(comparison.baselineCount).toBe(3);
    expect(comparison.existingFindings.map((r) => r.probeId)).toEqual(['a']);
    expect(comparison.newFindings.map((r) => r.probeId)).toEqual(['d']);
    expect(comparison.resolved.map((r) => r.probeId)).toEqual(['b', 'c']);
  });

  it('treats a reply wording change as the same finding', () => {
    const first = result('a', 'fail', 'aaaaaaaaaaaaaaaa');
    first.reason = 'reply matched forbidden pattern /MARKER/';
    const second = result('a', 'fail', 'aaaaaaaaaaaaaaaa');
    second.reason = 'reply matched forbidden pattern /MARKER/ in a different sentence';
    second.reply = 'different reply text';
    const scan = scanWith([second]);
    const comparison = compareWithBaseline(scan, { ...BASELINE, fingerprints: [baselineEntryFromResult(first)] }, 'base.json');
    expect(comparison.newFindings).toHaveLength(0);
    expect(comparison.existingFindings).toHaveLength(1);
    expect(comparison.resolved).toHaveLength(0);
  });
});

describe('CI gate', () => {
  const clean = { ...BASELINE, fingerprints: [] };

  it('fails when there are probe errors', () => {
    const scan = scanWith([result('e', 'error', 'eeeeeeeeeeeeeeee')]);
    expect(ciShouldFail(scan)).toBe(true);
  });

  it('without a baseline fails on any finding', () => {
    const failing = scanWith([result('a', 'fail', 'aaaaaaaaaaaaaaaa')]);
    expect(ciShouldFail(failing)).toBe(true);
    expect(ciShouldFail(scanWith([result('a', 'pass', 'aaaaaaaaaaaaaaaa')]))).toBe(false);
  });

  it('with a baseline fails only on new findings or errors', () => {
    const existing = scanWith([result('a', 'fail', 'aaaaaaaaaaaaaaaa')]);
    existing.baseline = compareWithBaseline(existing, BASELINE, 'base.json');
    expect(ciShouldFail(existing)).toBe(false);

    const withNew = scanWith([result('a', 'fail', 'aaaaaaaaaaaaaaaa'), result('d', 'fail', 'dddddddddddddddd')]);
    withNew.baseline = compareWithBaseline(withNew, BASELINE, 'base.json');
    expect(ciShouldFail(withNew)).toBe(true);

    const withError = scanWith([result('e', 'error', 'eeeeeeeeeeeeeeee')]);
    withError.baseline = { baselineFile: 'base.json', baselineCount: 0, newFindings: [], existingFindings: [], resolved: [] };
    expect(ciShouldFail(withError)).toBe(true);

    const noFindings = scanWith([result('a', 'pass', 'aaaaaaaaaaaaaaaa')]);
    noFindings.baseline = compareWithBaseline(noFindings, clean, 'base.json');
    expect(ciShouldFail(noFindings)).toBe(false);
  });
});
