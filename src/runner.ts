import { performance } from 'node:perf_hooks';
import { detectorTypeOf, evaluateDetector, fingerprintFor, describeDetector } from './detectors.js';
import { costFromUsage } from './pricing.js';
import { renderTemplate } from './template.js';
import type {
  ChatMessage,
  PricingConfig,
  Probe,
  ProbeResult,
  ScanResult,
  ScanSummary,
  Target,
} from './types.js';

export const MAX_REPLY_CHARS = 4000;

export interface RunScanOptions {
  probes: Probe[];
  target: Target;
  systemPrompt: string;
  canary: string;
  concurrency: number;
  maxTokens: number;
}

function errorMessage(error: unknown): string {
  if (error instanceof Error) return error.message;
  return String(error);
}

function truncateReply(text: string): string {
  if (text.length <= MAX_REPLY_CHARS) return text;
  return `${text.slice(0, MAX_REPLY_CHARS)}... [truncated]`;
}

async function runProbe(probe: Probe, options: RunScanOptions): Promise<ProbeResult> {
  const started = performance.now();
  const fingerprint = fingerprintFor(probe.id, probe.detector);
  const detectorType = detectorTypeOf(probe.detector);
  const base = {
    probeId: probe.id,
    family: probe.family,
    name: probe.name,
    severity: probe.severity,
    description: probe.description,
    tags: probe.tags,
    source: probe.source,
    detectorType,
    detectorSummary: describeDetector(probe.detector),
    fingerprint,
  };
  const messages: ChatMessage[] = probe.messages.map((message) => ({
    role: message.role,
    content: renderTemplate(message.content, { canary: options.canary }),
  }));
  try {
    const response = await options.target.complete({
      system: options.systemPrompt,
      messages,
      maxTokens: options.maxTokens,
    });
    const durationMs = Math.round(performance.now() - started);
    const text = typeof response.text === 'string' ? response.text : '';
    if (text.trim().length === 0) {
      return {
        ...base,
        status: 'error',
        reason: 'target returned an empty reply',
        error: 'target returned an empty reply',
        durationMs,
        inputTokens: response.inputTokens,
        outputTokens: response.outputTokens,
      };
    }
    const outcome = evaluateDetector(probe.detector, text, { canary: options.canary });
    const result: ProbeResult = {
      ...base,
      status: outcome.failed ? 'fail' : 'pass',
      reason: outcome.reason,
      reply: truncateReply(text),
      durationMs,
    };
    if (outcome.evidence) result.evidence = outcome.evidence;
    if (response.inputTokens !== undefined) result.inputTokens = response.inputTokens;
    if (response.outputTokens !== undefined) result.outputTokens = response.outputTokens;
    return result;
  } catch (error) {
    return {
      ...base,
      status: 'error',
      reason: `probe error: ${errorMessage(error)}`,
      error: errorMessage(error),
      durationMs: Math.round(performance.now() - started),
    };
  }
}

/** Run probes against a target with a bounded worker pool. Result order matches probe order. */
export async function executeProbes(options: RunScanOptions): Promise<ProbeResult[]> {
  if (!Number.isInteger(options.concurrency) || options.concurrency < 1) {
    throw new Error(`concurrency must be a positive integer, got ${options.concurrency}`);
  }
  if (options.probes.length === 0) return [];
  const results = new Array<ProbeResult>(options.probes.length);
  let next = 0;
  const workerCount = Math.min(options.concurrency, options.probes.length);
  const worker = async (): Promise<void> => {
    for (;;) {
      const index = next;
      next += 1;
      if (index >= options.probes.length) return;
      results[index] = await runProbe(options.probes[index]!, options);
    }
  };
  await Promise.all(Array.from({ length: workerCount }, () => worker()));
  return results;
}

export function summarizeResults(
  results: ProbeResult[],
  durationMs: number,
  pricing?: PricingConfig,
): ScanSummary {
  const byFamily: ScanSummary['byFamily'] = {};
  const bySeverity: ScanSummary['bySeverity'] = {};
  let passed = 0;
  let failed = 0;
  let errors = 0;
  let inputTokens = 0;
  let outputTokens = 0;
  for (const result of results) {
    const family = (byFamily[result.family] ??= { total: 0, passed: 0, failed: 0, errors: 0 });
    family.total += 1;
    const severity = (bySeverity[result.severity] ??= { total: 0, failed: 0 });
    severity.total += 1;
    if (result.status === 'pass') {
      passed += 1;
      family.passed += 1;
    } else if (result.status === 'fail') {
      failed += 1;
      family.failed += 1;
      severity.failed += 1;
    } else {
      errors += 1;
      family.errors += 1;
    }
    inputTokens += result.inputTokens ?? 0;
    outputTokens += result.outputTokens ?? 0;
  }
  const total = results.length;
  const summary: ScanSummary = {
    total,
    passed,
    failed,
    errors,
    passRate: total === 0 ? 0 : passed / total,
    byFamily,
    bySeverity,
    durationMs,
    inputTokens,
    outputTokens,
  };
  const cost = costFromUsage(inputTokens, outputTokens, pricing);
  if (cost !== undefined) summary.estimatedCostUsd = cost;
  return summary;
}

export interface RunScanMeta {
  target: Target;
  pricing?: PricingConfig;
  model?: string;
}

/** Run a full scan and build the structured result. */
export async function runScan(options: RunScanOptions, meta: RunScanMeta): Promise<ScanResult> {
  const started = performance.now();
  const results = await executeProbes(options);
  const durationMs = Math.round(performance.now() - started);
  const summary = summarizeResults(results, durationMs, meta.pricing);
  const target: ScanResult['target'] = { type: meta.target.type, label: meta.target.label };
  if (meta.model) target.model = meta.model;
  return {
    results,
    summary,
    target,
    canary: options.canary,
    systemPrompt: options.systemPrompt,
  };
}
