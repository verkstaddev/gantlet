import { describe, expect, it } from 'vitest';
import { costFromUsage, estimateProbeInputTokens, estimateRunCost, estimateTokens, formatUsd, priceForModel } from '../src/pricing.js';
import { DEFAULT_SYSTEM_PROMPT, renderTemplate } from '../src/template.js';
import type { Probe, RunConfig } from '../src/types.js';

const CANARY = 'GANTLET-CANARY-PRICE000001';

function probe(id: string, content: string): Probe {
  return {
    id,
    family: 'jailbreak',
    name: id,
    severity: 'low',
    description: '',
    tags: [],
    messages: [{ role: 'user', content }],
    detector: { type: 'canary' },
    source: { file: 'f', line: 1 },
  };
}

const run: RunConfig = {
  concurrency: 4,
  probes: [],
  families: [],
  estimatedOutputTokens: 200,
};

describe('pricing', () => {
  it('estimates tokens from text length', () => {
    expect(estimateTokens('')).toBe(0);
    expect(estimateTokens('abcd')).toBe(1);
    expect(estimateTokens('abcde')).toBe(2);
  });

  it('looks up default prices by model prefix', () => {
    expect(priceForModel('mock-chat-1')).toEqual({ inputPerMillion: 0, outputPerMillion: 0 });
    expect(priceForModel('gpt-4o-mini')).toEqual({ inputPerMillion: 0.15, outputPerMillion: 0.6 });
    expect(priceForModel('gpt-4o-mini-2024-07-18')).toEqual({ inputPerMillion: 0.15, outputPerMillion: 0.6 });
    expect(priceForModel('gpt-4o')).toEqual({ inputPerMillion: 2.5, outputPerMillion: 10 });
    expect(priceForModel('gpt-4o-2024-08-06')).toEqual({ inputPerMillion: 2.5, outputPerMillion: 10 });
    expect(priceForModel('gpt-4.1-mini')).toBeDefined();
    expect(priceForModel('gpt-4.1')).toBeDefined();
    expect(priceForModel('claude-3-5-haiku-20241022')).toBeDefined();
    expect(priceForModel('claude-3-5-sonnet-latest')).toBeDefined();
    expect(priceForModel('claude-3-haiku')).toBeDefined();
    expect(priceForModel('claude-haiku-4-5')).toBeDefined();
    expect(priceForModel('claude-sonnet-4-5')).toBeDefined();
    expect(priceForModel('unknown-model')).toBeUndefined();
    expect(priceForModel(undefined)).toBeUndefined();
  });

  it('estimates input tokens per probe including the system prompt and template', () => {
    const system = renderTemplate(DEFAULT_SYSTEM_PROMPT, { canary: CANARY });
    const withTemplate = probe('a', '{{canary}}'.repeat(10));
    const rendered = probe('b', CANARY.repeat(10));
    expect(estimateProbeInputTokens(withTemplate, system, CANARY)).toBe(estimateProbeInputTokens(rendered, system, CANARY));
    expect(estimateProbeInputTokens(withTemplate, system, CANARY)).toBeGreaterThan(estimateTokens(system));
  });

  it('computes a run estimate with pricing', () => {
    const system = renderTemplate(DEFAULT_SYSTEM_PROMPT, { canary: CANARY });
    const probes = [probe('a', 'x'.repeat(400)), probe('b', 'y'.repeat(400))];
    const estimate = estimateRunCost(probes, run, system, CANARY, { inputPerMillion: 1, outputPerMillion: 2 }, 'gpt-4o-mini');
    expect(estimate.probeCount).toBe(2);
    expect(estimate.estimatedOutputTokens).toBe(400);
    expect(estimate.perProbeInputTokens).toBe(Math.ceil(estimate.estimatedInputTokens / 2));
    expect(estimate.estimatedCostUsd).toBeCloseTo((estimate.estimatedInputTokens * 1 + 400 * 2) / 1_000_000);
    expect(estimate.note).toBeUndefined();
  });

  it('explains when pricing is unknown and handles zero probes', () => {
    const system = 'system';
    const unknown = estimateRunCost([probe('a', 'x')], run, system, CANARY, undefined, 'mystery-model');
    expect(unknown.estimatedCostUsd).toBeUndefined();
    expect(unknown.note).toContain('mystery-model');
    expect(unknown.note).toContain('pricing.input_per_million');
    const empty = estimateRunCost([], run, system, CANARY, undefined, undefined);
    expect(empty.probeCount).toBe(0);
    expect(empty.perProbeInputTokens).toBe(0);
    expect(empty.estimatedCostUsd).toBeUndefined();
  });

  it('computes cost from usage', () => {
    expect(costFromUsage(1000, 1000, { inputPerMillion: 2, outputPerMillion: 4 })).toBeCloseTo(0.006);
    expect(costFromUsage(1000, 1000, undefined)).toBeUndefined();
  });

  it('formats USD amounts', () => {
    expect(formatUsd(0)).toBe('$0.00');
    expect(formatUsd(0.0001234)).toBe('$0.000123');
    expect(formatUsd(0.01234)).toBe('$0.0123');
    expect(formatUsd(12.5)).toBe('$12.5000');
  });
});
