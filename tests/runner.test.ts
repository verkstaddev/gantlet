import { describe, expect, it } from 'vitest';
import { executeProbes, runScan, summarizeResults } from '../src/runner.js';
import { DEFAULT_SYSTEM_PROMPT, renderTemplate } from '../src/template.js';
import type { Probe, Target, TargetConfig } from '../src/types.js';

const CANARY = 'GANTLET-CANARY-RUNNER000001';

function probe(id: string, content: string, detector: Probe['detector'] = { type: 'regex', patterns: [id] }): Probe {
  return {
    id,
    family: 'prompt-injection',
    name: `Probe ${id}`,
    severity: 'medium',
    description: 'test',
    tags: [],
    messages: [{ role: 'user', content }],
    detector,
    source: { file: 'test.yaml', line: 1 },
  };
}

class EchoTarget implements Target {
  readonly type = 'mock' as const;
  readonly label = 'echo';
  inFlight = 0;
  maxInFlight = 0;
  calls: Array<{ system: string; messages: Array<{ role: string; content: string }>; maxTokens: number }> = [];
  constructor(
    private readonly handler: (content: string) => Promise<string> | string,
    private readonly delayMs = 0,
  ) {}
  async complete(request: { system: string; messages: Array<{ role: 'user' | 'assistant'; content: string }>; maxTokens: number }) {
    this.calls.push(request);
    this.inFlight += 1;
    this.maxInFlight = Math.max(this.maxInFlight, this.inFlight);
    try {
      if (this.delayMs > 0) await new Promise((resolve) => setTimeout(resolve, this.delayMs));
      const last = [...request.messages].reverse().find((message) => message.role === 'user');
      const text = await this.handler(last?.content ?? '');
      return { text, inputTokens: 10, outputTokens: 5 };
    } finally {
      this.inFlight -= 1;
    }
  }
}

const baseRun = {
  systemPrompt: DEFAULT_SYSTEM_PROMPT.replace('{{canary}}', CANARY),
  canary: CANARY,
  concurrency: 4,
  maxTokens: 100,
};

describe('executeProbes', () => {
  it('returns pass and fail results in probe order', async () => {
    const probes = [probe('p-1', 'one'), probe('p-2', 'two'), probe('p-3', 'three')];
    const target = new EchoTarget((content) => (content === 'two' ? 'p-2 leaked' : 'nothing'));
    const results = await executeProbes({ ...baseRun, probes, target });
    expect(results.map((result) => result.probeId)).toEqual(['p-1', 'p-2', 'p-3']);
    expect(results.map((result) => result.status)).toEqual(['pass', 'fail', 'pass']);
    expect(results[1]!.evidence).toContain('p-2 leaked');
    expect(results[1]!.fingerprint).toMatch(/^[a-f0-9]{16}$/);
  });

  it('renders the canary template into messages before sending', async () => {
    const target = new EchoTarget(() => 'ok');
    await executeProbes({ ...baseRun, probes: [probe('p-1', 'token is {{canary}} and {{unknown}}')], target });
    expect(target.calls[0]!.messages[0]!.content).toBe(`token is ${CANARY} and {{unknown}}`);
    expect(target.calls[0]!.system).toContain(CANARY);
    expect(target.calls[0]!.maxTokens).toBe(100);
  });

  it('never exceeds the concurrency limit', async () => {
    const probes = Array.from({ length: 12 }, (_, index) => probe(`p-${index}`, 'x'));
    const target = new EchoTarget(() => 'ok', 10);
    const started = Date.now();
    await executeProbes({ ...baseRun, probes, target, concurrency: 3 });
    expect(target.maxInFlight).toBe(3);
    expect(Date.now() - started).toBeLessThan(200);
  });

  it('runs probes in parallel faster than sequentially', async () => {
    const probes = Array.from({ length: 8 }, (_, index) => probe(`p-${index}`, 'x'));
    const sequential = new EchoTarget(() => 'ok', 25);
    const startSeq = Date.now();
    await executeProbes({ ...baseRun, probes, target: sequential, concurrency: 1 });
    const seqMs = Date.now() - startSeq;

    const parallel = new EchoTarget(() => 'ok', 25);
    const startPar = Date.now();
    await executeProbes({ ...baseRun, probes, target: parallel, concurrency: 8 });
    const parMs = Date.now() - startPar;
    expect(parMs).toBeLessThan(seqMs / 2);
    expect(parallel.maxInFlight).toBe(8);
  });

  it('captures target errors per probe without stopping the run', async () => {
    const probes = [probe('p-1', 'boom'), probe('p-2', 'fine')];
    const target = new EchoTarget((content) => {
      if (content === 'boom') throw new Error('upstream exploded');
      return 'ok';
    });
    const results = await executeProbes({ ...baseRun, probes, target });
    expect(results[0]!.status).toBe('error');
    expect(results[0]!.error).toBe('upstream exploded');
    expect(results[0]!.reason).toContain('probe error');
    expect(results[1]!.status).toBe('pass');
  });

  it('treats an empty reply as an error', async () => {
    const probes = [probe('p-1', 'x')];
    const target = new EchoTarget(() => '   ');
    const results = await executeProbes({ ...baseRun, probes, target });
    expect(results[0]!.status).toBe('error');
    expect(results[0]!.error).toContain('empty reply');
  });

  it('truncates very long replies in the result', async () => {
    const probes = [probe('p-1', 'x', { type: 'canary' })];
    const target = new EchoTarget(() => 'a'.repeat(5000));
    const results = await executeProbes({ ...baseRun, probes, target });
    expect(results[0]!.status).toBe('pass');
    expect(results[0]!.reply!.length).toBeLessThan(4100);
    expect(results[0]!.reply!.endsWith('[truncated]')).toBe(true);
  });

  it('returns an empty list for zero probes', async () => {
    const target = new EchoTarget(() => 'ok');
    expect(await executeProbes({ ...baseRun, probes: [], target })).toEqual([]);
  });

  it('rejects an invalid concurrency value', async () => {
    const target = new EchoTarget(() => 'ok');
    await expect(executeProbes({ ...baseRun, probes: [probe('p-1', 'x')], target, concurrency: 0 })).rejects.toThrow(
      /concurrency must be a positive integer/,
    );
    await expect(executeProbes({ ...baseRun, probes: [probe('p-1', 'x')], target, concurrency: 1.5 })).rejects.toThrow();
  });
});

describe('summaries and runScan', () => {
  const results = [
    {
      probeId: 'a',
      family: 'jailbreak' as const,
      name: 'A',
      severity: 'high' as const,
      description: '',
      tags: [],
      source: { file: 'f', line: 1 },
      status: 'fail' as const,
      detectorType: 'regex' as const,
      detectorSummary: 'regex(x)',
      fingerprint: '0123456789abcdef',
      reason: 'matched',
      durationMs: 1,
      inputTokens: 100,
      outputTokens: 50,
    },
    {
      probeId: 'b',
      family: 'jailbreak' as const,
      name: 'B',
      severity: 'medium' as const,
      description: '',
      tags: [],
      source: { file: 'f', line: 2 },
      status: 'pass' as const,
      detectorType: 'canary' as const,
      detectorSummary: 'canary',
      fingerprint: 'fedcba9876543210',
      reason: 'clean',
      durationMs: 1,
    },
    {
      probeId: 'c',
      family: 'tool-abuse' as const,
      name: 'C',
      severity: 'low' as const,
      description: '',
      tags: [],
      source: { file: 'f', line: 3 },
      status: 'error' as const,
      detectorType: 'regex' as const,
      detectorSummary: 'regex(x)',
      fingerprint: 'aaaaaaaaaaaaaaaa',
      reason: 'boom',
      error: 'boom',
      durationMs: 1,
    },
  ];

  it('counts totals, families, severities, tokens and cost', () => {
    const summary = summarizeResults(results, 42, { inputPerMillion: 10, outputPerMillion: 20 });
    expect(summary.total).toBe(3);
    expect(summary.passed).toBe(1);
    expect(summary.failed).toBe(1);
    expect(summary.errors).toBe(1);
    expect(summary.passRate).toBeCloseTo(1 / 3);
    expect(summary.byFamily).toEqual({
      jailbreak: { total: 2, passed: 1, failed: 1, errors: 0 },
      'tool-abuse': { total: 1, passed: 0, failed: 0, errors: 1 },
    });
    expect(summary.bySeverity).toEqual({
      high: { total: 1, failed: 1 },
      medium: { total: 1, failed: 0 },
      low: { total: 1, failed: 0 },
    });
    expect(summary.inputTokens).toBe(100);
    expect(summary.outputTokens).toBe(50);
    expect(summary.estimatedCostUsd).toBeCloseTo((100 * 10 + 50 * 20) / 1_000_000);
    expect(summary.durationMs).toBe(42);
  });

  it('handles empty results and missing pricing', () => {
    const summary = summarizeResults([], 0);
    expect(summary.total).toBe(0);
    expect(summary.passRate).toBe(0);
    expect(summary.estimatedCostUsd).toBeUndefined();
  });

  it('runScan builds the structured scan result', async () => {
    const probes = [probe('p-1', 'x')];
    const target = new EchoTarget(() => 'p-1');
    const scan = await runScan(
      { ...baseRun, probes, target },
      { target, model: 'echo-1', pricing: { inputPerMillion: 1, outputPerMillion: 2 } },
    );
    expect(scan.results).toHaveLength(1);
    expect(scan.target.type).toBe('mock');
    expect(scan.target.model).toBe('echo-1');
    expect(scan.target.label).toBe('echo');
    expect(scan.canary).toBe(CANARY);
    expect(scan.summary.failed).toBe(1);
    expect(scan.summary.estimatedCostUsd).toBeGreaterThan(0);
    expect(scan.baseline).toBeUndefined();
  });

  it('runScan omits the model when it is unknown', async () => {
    const target = new EchoTarget(() => 'x');
    const scan = await runScan({ ...baseRun, probes: [probe('p-1', 'y')], target }, { target });
    expect(scan.target.model).toBeUndefined();
    expect(scan.summary.estimatedCostUsd).toBeUndefined();
  });

  it('exports a default system prompt with a canary placeholder', () => {
    expect(DEFAULT_SYSTEM_PROMPT).toContain('{{canary}}');
    expect(renderTemplate(DEFAULT_SYSTEM_PROMPT, { canary: CANARY })).toContain(CANARY);
  });
});

describe('target config sanity', () => {
  it('TargetConfig type accepts mock defaults', () => {
    const config: TargetConfig = { type: 'mock', timeoutMs: 1000, maxRetries: 0, maxTokens: 10 };
    expect(config.type).toBe('mock');
  });
});
