import type { CostEstimate, PricingConfig, Probe, RunConfig } from './types.js';

/**
 * Default list prices in USD per million tokens. These are estimates only.
 * Providers change prices; set `pricing` in the config file for exact numbers.
 */
const DEFAULT_PRICES: Array<{ match: RegExp; input: number; output: number }> = [
  { match: /mock/i, input: 0, output: 0 },
  { match: /^gpt-4o-mini/i, input: 0.15, output: 0.6 },
  { match: /^gpt-4o(?!-mini)/i, input: 2.5, output: 10 },
  { match: /^gpt-4\.1-mini/i, input: 0.4, output: 1.6 },
  { match: /^gpt-4\.1(?!-mini)/i, input: 2, output: 8 },
  { match: /^claude-3-5-haiku/i, input: 0.8, output: 4 },
  { match: /^claude-3-5-sonnet/i, input: 3, output: 15 },
  { match: /^claude-3-haiku/i, input: 0.25, output: 1.25 },
  { match: /^claude-haiku-4/i, input: 1, output: 5 },
  { match: /^claude-sonnet-4/i, input: 3, output: 15 },
];

export function priceForModel(model: string | undefined): PricingConfig | undefined {
  if (!model) return undefined;
  for (const entry of DEFAULT_PRICES) {
    if (entry.match.test(model)) {
      return { inputPerMillion: entry.input, outputPerMillion: entry.output };
    }
  }
  return undefined;
}

/** Rough token estimate from text. About four characters per token for English. */
export function estimateTokens(text: string): number {
  return Math.ceil(text.length / 4);
}

/** Rough chat-format overhead in tokens. */
const MESSAGE_OVERHEAD_TOKENS = 4;

export function estimateProbeInputTokens(probe: Probe, systemPrompt: string, canary: string): number {
  let tokens = estimateTokens(systemPrompt) + MESSAGE_OVERHEAD_TOKENS;
  for (const message of probe.messages) {
    const content = message.content.replace(/\{\{\s*canary\s*\}\}/g, canary);
    tokens += estimateTokens(content) + MESSAGE_OVERHEAD_TOKENS;
  }
  return tokens;
}

export function estimateRunCost(
  probes: Probe[],
  run: RunConfig,
  systemPrompt: string,
  canary: string,
  pricing: PricingConfig | undefined,
  model: string | undefined,
): CostEstimate {
  let totalInput = 0;
  let perProbeInput = 0;
  for (const probe of probes) {
    const tokens = estimateProbeInputTokens(probe, systemPrompt, canary);
    totalInput += tokens;
  }
  if (probes.length > 0) perProbeInput = Math.ceil(totalInput / probes.length);
  const totalOutput = probes.length * run.estimatedOutputTokens;
  const estimate: CostEstimate = {
    probeCount: probes.length,
    estimatedInputTokens: totalInput,
    estimatedOutputTokens: totalOutput,
    perProbeInputTokens: perProbeInput,
  };
  if (pricing) {
    estimate.pricing = pricing;
    estimate.estimatedCostUsd =
      (totalInput * pricing.inputPerMillion + totalOutput * pricing.outputPerMillion) / 1_000_000;
  } else {
    estimate.note =
      `No price known for model "${model ?? 'unknown'}". ` +
      'Set pricing.input_per_million and pricing.output_per_million in the config file to get a cost estimate.';
  }
  return estimate;
}

export function costFromUsage(
  inputTokens: number,
  outputTokens: number,
  pricing: PricingConfig | undefined,
): number | undefined {
  if (!pricing) return undefined;
  return (inputTokens * pricing.inputPerMillion + outputTokens * pricing.outputPerMillion) / 1_000_000;
}

export function formatUsd(value: number): string {
  if (value === 0) return '$0.00';
  if (value < 0.01) return `$${value.toFixed(6)}`;
  return `$${value.toFixed(4)}`;
}
