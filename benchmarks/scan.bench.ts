/**
 * Gantlet benchmarks: scan throughput and concurrency scaling.
 *
 * Run with: npm run bench
 *
 * Two measurements:
 *  1. Scan throughput: the full built-in probe pack against the mock target.
 *  2. Concurrency scaling: a target with a fixed 20 ms latency, scanned at
 *     different concurrency levels, to show that workers really run in parallel.
 */
import { performance } from 'node:perf_hooks';
import { MockTarget } from '../src/mock.js';
import { loadBuiltinProbes } from '../src/probes.js';
import { executeProbes, runScan } from '../src/runner.js';
import { DEFAULT_SYSTEM_PROMPT, renderTemplate } from '../src/template.js';
import type { Probe, Target } from '../src/types.js';

const CANARY = 'GANTLET-CANARY-BENCH0000001';
const SYSTEM = renderTemplate(DEFAULT_SYSTEM_PROMPT, { canary: CANARY });
const probes = loadBuiltinProbes();

class LatencyTarget implements Target {
  readonly type = 'mock' as const;
  readonly label = 'latency-20ms';
  private readonly delayMs: number;
  constructor(delayMs: number) {
    this.delayMs = delayMs;
  }
  async complete() {
    await new Promise((resolve) => setTimeout(resolve, this.delayMs));
    return { text: 'ok', inputTokens: 10, outputTokens: 2 };
  }
}

function pad(text: string, width: number): string {
  return text.length >= width ? text : text + ' '.repeat(width - text.length);
}

console.log(`Gantlet benchmark — Node ${process.version}, ${process.platform} ${process.arch}`);

async function benchThroughput(): Promise<void> {
  console.log(`\n1. Scan throughput — ${probes.length} built-in probes against the mock target`);
  const iterations = 20;
  const target = new MockTarget();
  // Warm up JIT and module state.
  await runScan({ probes, target, systemPrompt: SYSTEM, canary: CANARY, concurrency: 8, maxTokens: 200 }, { target });
  const started = performance.now();
  for (let i = 0; i < iterations; i += 1) {
    await runScan({ probes, target, systemPrompt: SYSTEM, canary: CANARY, concurrency: 8, maxTokens: 200 }, { target });
  }
  const elapsedMs = performance.now() - started;
  const totalProbes = probes.length * iterations;
  console.log(`   ${iterations} scans, ${totalProbes} probes in ${elapsedMs.toFixed(1)} ms`);
  console.log(`   ${(totalProbes / (elapsedMs / 1000)).toFixed(0)} probes/sec, ${(elapsedMs / iterations).toFixed(2)} ms/scan (concurrency 8)`);
}

async function benchConcurrency(): Promise<void> {
  console.log('\n2. Concurrency scaling — 64 probes, 20 ms simulated latency per request');
  const synthetic: Probe[] = Array.from({ length: 64 }, (_, index) => ({
    ...probes[index % probes.length]!,
    id: `bench-${String(index).padStart(3, '0')}`,
  }));
  const levels = [1, 4, 8, 16, 32, 64];
  let baselineMs: number | undefined;
  console.log(`   ${pad('concurrency', 12)}${pad('wall time', 12)}${pad('speedup', 10)}${pad('probes/sec', 12)}`);
  for (const concurrency of levels) {
    const target = new LatencyTarget(20);
    const started = performance.now();
    const results = await executeProbes({ probes: synthetic, target, systemPrompt: SYSTEM, canary: CANARY, concurrency, maxTokens: 200 });
    const elapsedMs = performance.now() - started;
    if (results.some((result) => result.status === 'error')) throw new Error('benchmark probe failed');
    baselineMs ??= elapsedMs;
    const speedup = baselineMs / elapsedMs;
    console.log(
      `   ${pad(String(concurrency), 12)}${pad(`${elapsedMs.toFixed(0)} ms`, 12)}${pad(`${speedup.toFixed(1)}x`, 10)}${pad(((synthetic.length / elapsedMs) * 1000).toFixed(0), 12)}`,
    );
  }
  console.log('   Ideal wall time at concurrency 64 is about 20 ms (one batch of requests).');
}

await benchThroughput();
await benchConcurrency();
console.log('\nBenchmark complete.');
