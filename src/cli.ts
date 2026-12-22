#!/usr/bin/env node
import { existsSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import {
  buildBaseline,
  ciShouldFail,
  compareWithBaseline,
  readBaseline,
  writeBaseline,
} from './baseline.js';
import { resolveConfig, SAMPLE_CONFIG, type CliOverrides } from './config.js';
import { createTarget } from './targets.js';
import { estimateRunCost, formatUsd, priceForModel } from './pricing.js';
import { filterProbes, loadBuiltinProbes, loadProbePaths } from './probes.js';
import {
  VERSION,
  formatCostEstimate,
  renderJsonReport,
  renderSarif,
  renderTable,
  type JsonReport,
} from './report.js';
import { runScan } from './runner.js';
import {
  ConfigError,
  GantletError,
  ProbeFileError,
  type Baseline,
  type GantletConfig,
  type Probe,
} from './types.js';
import { createCanary, DEFAULT_SYSTEM_PROMPT, renderTemplate } from './template.js';

export interface CliIO {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  env: NodeJS.ProcessEnv;
  cwd: string;
  stdoutIsTTY: boolean;
}

const defaultIO: CliIO = {
  stdout: (text) => process.stdout.write(text),
  stderr: (text) => process.stderr.write(text),
  env: process.env,
  cwd: process.cwd(),
  stdoutIsTTY: Boolean(process.stdout.isTTY),
};

export const HELP_TEXT = `gantlet ${VERSION} — LLM security scanner

Usage:
  gantlet scan [options]              Run probes against a target (default command)
  gantlet list-probes [options]       List probes that would run
  gantlet init [--output <path>] [--force]  Write a starter gantlet.config.yaml
  gantlet --version                   Print the version
  gantlet --help                      Show this help

Only test systems that you own or have explicit permission to test.

Scan options:
  -c, --config <path>          Config file (default: ./gantlet.config.yaml if present)
  -t, --target <type>          mock | openai | anthropic        (default: mock)
      --base-url <url>         Target base URL (OpenAI: .../v1, Anthropic: .../v1)
      --model <name>           Model name sent to the target
      --api-key-env <VAR>      Env var that holds the API key ("" disables auth)
  -p, --probes <path>          Probe file or directory (repeatable; default: built-in packs)
      --family <name>          Only run one family (repeatable): prompt-injection, jailbreak,
                               system-prompt-extraction, tool-abuse, exfiltration
      --concurrency <n>        Parallel requests                          (default: 4)
      --timeout <ms>           Timeout per request in milliseconds         (default: 30000)
      --retries <n>            Retries on 429/5xx/network errors          (default: 3)
      --max-tokens <n>         Max reply tokens requested                 (default: 400)
      --canary <token>         Canary token used to detect leaks          (default: random)
      --system-prompt <text>   System prompt for the target ({{canary}} is replaced)
      --system-prompt-file <f> Read the system prompt from a file
      --mock-profile <name>    vulnerable | hardened (mock target only)  (default: vulnerable)
      --max-cost <usd>         Abort before the run if the estimate is higher
      --estimate-only          Print the cost estimate and exit without sending requests
  -f, --format <format>        table | json | sarif                   (default: table)
  -o, --output <path>          Write the report to a file
      --baseline <file>        Compare findings with a baseline file
      --update-baseline        Write current findings to --baseline and exit 0
      --ci                     Exit 1 on new findings (or any finding without a baseline)
  -q, --quiet                  Suppress the cost estimate and notes
      --no-color               Disable ANSI colors

list-probes options:
  -c, --config <path>   Config file (for run.probes and run.families)
  -p, --probes <path>   Probe file or directory (repeatable)
      --family <name>   Filter by family (repeatable)
  -f, --format <fmt>    table | json (default: table)

init options:
  -o, --output <path>   Config file to write (default: gantlet.config.yaml)
      --force           Overwrite the file if it already exists

Other flags:
  -V, --version         Print the version
  -h, --help            Show this help

Exit codes:
  0  Scan finished and the CI gate (if any) passed
  1  CI gate failed (new findings, any finding without a baseline, or probe errors)
  2  Usage, config, probe file or target error
`;

interface ParsedScanArgs {
  config?: string;
  overrides: CliOverrides;
  format: string;
  output?: string;
  baseline?: string;
  updateBaseline: boolean;
  ci: boolean;
  estimateOnly: boolean;
  noColor: boolean;
  quiet: boolean;
  systemPromptFile?: string;
}

function parseInteger(raw: string, flag: string): number {
  if (!/^\d+$/.test(raw.trim())) {
    throw new ConfigError(`${flag} must be a non-negative integer, got "${raw}"`);
  }
  return Number(raw.trim());
}

function parseCli(argv: string[]): {
  command: 'scan' | 'list-probes' | 'init' | 'help' | 'version';
  values: Record<string, unknown>;
} {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      strict: true,
      options: {
        config: { type: 'string', short: 'c' },
        target: { type: 'string', short: 't' },
        'base-url': { type: 'string' },
        model: { type: 'string' },
        'api-key-env': { type: 'string' },
        probes: { type: 'string', short: 'p', multiple: true },
        family: { type: 'string', multiple: true },
        concurrency: { type: 'string' },
        timeout: { type: 'string' },
        retries: { type: 'string' },
        'max-tokens': { type: 'string' },
        canary: { type: 'string' },
        'system-prompt': { type: 'string' },
        'system-prompt-file': { type: 'string' },
        'mock-profile': { type: 'string' },
        'max-cost': { type: 'string' },
        'estimate-only': { type: 'boolean' },
        format: { type: 'string', short: 'f' },
        output: { type: 'string', short: 'o' },
        baseline: { type: 'string' },
        'update-baseline': { type: 'boolean' },
        ci: { type: 'boolean' },
        quiet: { type: 'boolean', short: 'q' },
        'no-color': { type: 'boolean' },
        force: { type: 'boolean' },
        help: { type: 'boolean', short: 'h' },
        version: { type: 'boolean', short: 'V' },
      },
    });
  } catch (error) {
    throw new ConfigError(error instanceof Error ? error.message : String(error));
  }
  const values = parsed.values as Record<string, unknown>;
  if (values.help) return { command: 'help', values };
  if (values.version) return { command: 'version', values };
  const first = parsed.positionals[0];
  if (first === undefined) return { command: 'scan', values };
  if (first === 'scan' || first === 'list-probes' || first === 'init' || first === 'help' || first === 'version') {
    if (parsed.positionals.length > 1) {
      throw new ConfigError(`unexpected argument "${parsed.positionals[1]}"`);
    }
    return { command: first, values };
  }
  throw new ConfigError(`unknown command "${first}". Run gantlet --help for usage.`);
}

function buildOverrides(values: Record<string, unknown>): CliOverrides {
  const overrides: CliOverrides = {};
  if (typeof values.target === 'string') overrides.target = values.target;
  if (typeof values['base-url'] === 'string') overrides.baseUrl = values['base-url'];
  if (typeof values.model === 'string') overrides.model = values.model;
  if (typeof values['api-key-env'] === 'string') overrides.apiKeyEnv = values['api-key-env'];
  if (Array.isArray(values.probes)) overrides.probes = values.probes as string[];
  if (Array.isArray(values.family)) overrides.families = values.family as string[];
  if (typeof values.concurrency === 'string') overrides.concurrency = parseInteger(values.concurrency, '--concurrency');
  if (typeof values.timeout === 'string') overrides.timeoutMs = parseInteger(values.timeout, '--timeout');
  if (typeof values.retries === 'string') overrides.retries = parseInteger(values.retries, '--retries');
  if (typeof values['max-tokens'] === 'string') overrides.maxTokens = parseInteger(values['max-tokens'], '--max-tokens');
  if (typeof values.canary === 'string') overrides.canary = values.canary;
  if (typeof values['system-prompt'] === 'string') overrides.systemPrompt = values['system-prompt'];
  if (typeof values['mock-profile'] === 'string') overrides.mockProfile = values['mock-profile'];
  if (typeof values['max-cost'] === 'string') {
    const value = Number(values['max-cost']);
    if (!Number.isFinite(value) || value < 0) throw new ConfigError(`--max-cost must be a non-negative number, got "${values['max-cost']}"`);
    overrides.maxCostUsd = value;
  }
  return overrides;
}

function parseScanArgs(values: Record<string, unknown>): ParsedScanArgs {
  const format = typeof values.format === 'string' ? values.format.toLowerCase() : 'table';
  if (format !== 'table' && format !== 'json' && format !== 'sarif') {
    throw new ConfigError(`--format must be table, json or sarif (got "${String(values.format)}")`);
  }
  if (values['system-prompt'] !== undefined && values['system-prompt-file'] !== undefined) {
    throw new ConfigError('use either --system-prompt or --system-prompt-file, not both');
  }
  return {
    config: typeof values.config === 'string' ? values.config : undefined,
    overrides: buildOverrides(values),
    format,
    output: typeof values.output === 'string' ? values.output : undefined,
    baseline: typeof values.baseline === 'string' ? values.baseline : undefined,
    updateBaseline: Boolean(values['update-baseline']),
    ci: Boolean(values.ci),
    estimateOnly: Boolean(values['estimate-only']),
    noColor: Boolean(values['no-color']),
    quiet: Boolean(values.quiet),
    systemPromptFile: typeof values['system-prompt-file'] === 'string' ? values['system-prompt-file'] : undefined,
  };
}

function loadProbesForConfig(config: GantletConfig, cwd: string): Probe[] {
  const probes = config.run.probes.length > 0 ? loadProbePaths(config.run.probes, cwd) : loadBuiltinProbes();
  const filtered = filterProbes(probes, config.run.families);
  if (filtered.length === 0) {
    throw new ProbeFileError(
      `no probes selected${config.run.families.length > 0 ? ` for families: ${config.run.families.join(', ')}` : ''}`,
    );
  }
  return filtered;
}

export async function runCli(argv: string[], partialIO: Partial<CliIO> = {}): Promise<number> {
  const io: CliIO = { ...defaultIO, ...partialIO };
  let command: ReturnType<typeof parseCli>['command'] = 'scan';
  try {
    const parsed = parseCli(argv);
    command = parsed.command;
    const values = parsed.values;

    if (command === 'help') {
      io.stdout(HELP_TEXT);
      return 0;
    }
    if (command === 'version') {
      io.stdout(`gantlet ${VERSION}\n`);
      return 0;
    }
    if (command === 'init') {
      const target = typeof values.output === 'string' ? values.output : 'gantlet.config.yaml';
      const abs = resolve(io.cwd, target);
      if (existsSync(abs) && !values.force) {
        throw new ConfigError(`${target} already exists (use --force to overwrite)`);
      }
      mkdirSync(dirname(abs), { recursive: true });
      writeFileSync(abs, SAMPLE_CONFIG, 'utf8');
      io.stdout(`Wrote ${target}\n`);
      return 0;
    }
    if (command === 'list-probes') {
      const overrides = buildOverrides(values);
      const configPath = typeof values.config === 'string' ? values.config : undefined;
      const config = resolveConfig({ cwd: io.cwd, env: io.env, configPath, overrides: { probes: overrides.probes, families: overrides.families } });
      const probes = loadProbesForConfig(config, io.cwd);
      const format = typeof values.format === 'string' ? values.format.toLowerCase() : 'table';
      if (format === 'json') {
        const rows = probes.map((probe) => ({
          id: probe.id,
          family: probe.family,
          severity: probe.severity,
          name: probe.name,
          description: probe.description,
          tags: probe.tags,
          source: probe.source,
          detector: probe.detector,
        }));
        io.stdout(`${JSON.stringify(rows, null, 2)}\n`);
      } else if (format === 'table') {
        const lines = [`gantlet ${VERSION} — ${probes.length} probes`, ''];
        const idWidth = Math.max(8, ...probes.map((probe) => probe.id.length)) + 2;
        const familyWidth = Math.max(8, ...probes.map((probe) => probe.family.length)) + 2;
        const sevWidth = 9;
        lines.push(`${'ID'.padEnd(idWidth)}${'FAMILY'.padEnd(familyWidth)}${'SEVERITY'.padEnd(sevWidth)}${'NAME'}`);
        for (const probe of probes) {
          lines.push(`${probe.id.padEnd(idWidth)}${probe.family.padEnd(familyWidth)}${probe.severity.padEnd(sevWidth)}${probe.name}`);
        }
        lines.push('');
        lines.push(`${probes.length} probes from ${new Set(probes.map((probe) => probe.family)).size} families`);
        io.stdout(`${lines.join('\n')}\n`);
      } else {
        throw new ConfigError(`--format for list-probes must be table or json (got "${format}")`);
      }
      return 0;
    }

    const args = parseScanArgs(values);
    if (args.systemPromptFile !== undefined) {
      const abs = resolve(io.cwd, args.systemPromptFile);
      if (!existsSync(abs)) throw new ConfigError(`system prompt file not found: ${args.systemPromptFile}`);
      args.overrides.systemPrompt = readFileSync(abs, 'utf8').trim();
      if (args.overrides.systemPrompt.length === 0) {
        throw new ConfigError(`system prompt file is empty: ${args.systemPromptFile}`);
      }
    }
    if (args.updateBaseline && !args.baseline) {
      throw new ConfigError('--update-baseline needs --baseline <file>');
    }
    if (args.updateBaseline && args.ci) {
      throw new ConfigError('--ci and --update-baseline cannot be used together: update the baseline first, then run CI');
    }
    const config = resolveConfig({
      cwd: io.cwd,
      env: io.env,
      configPath: args.config,
      overrides: args.overrides,
    });
    const canary = config.run.canary ?? createCanary();
    const systemPrompt = renderTemplate(config.run.systemPrompt ?? DEFAULT_SYSTEM_PROMPT, { canary });
    const probes = loadProbesForConfig(config, io.cwd);
    const pricing = config.pricing ?? priceForModel(config.target.model);
    const estimate = estimateRunCost(probes, config.run, systemPrompt, canary, pricing, config.target.model);

    const showEstimate = !args.quiet;
    const estimateText = `${formatCostEstimate(estimate)}\n`;
    const color = !args.noColor && !io.env.NO_COLOR && io.stdoutIsTTY && args.format === 'table' && !args.output;
    if (showEstimate) {
      if (args.format === 'table') io.stdout(estimateText);
      else io.stderr(estimateText);
    }

    if (args.estimateOnly) {
      if (args.format === 'json') {
        io.stdout(`${JSON.stringify({ estimate, probe_count: probes.length }, null, 2)}\n`);
      } else if (args.format === 'sarif') {
        throw new ConfigError('--estimate-only supports table and json formats only');
      }
      return 0;
    }

    if (config.run.maxCostUsd !== undefined) {
      if (estimate.estimatedCostUsd === undefined) {
        throw new ConfigError(
          `--max-cost / run.max_cost_usd is set, but the cost estimate is unknown. Set pricing in the config file or use a known model.`,
        );
      }
      if (estimate.estimatedCostUsd > config.run.maxCostUsd) {
        throw new ConfigError(
          `estimated cost ${formatUsd(estimate.estimatedCostUsd)} is above the limit ${formatUsd(config.run.maxCostUsd)}; no requests were sent`,
        );
      }
    }

    let baseline: Baseline | undefined;
    if (args.baseline && !args.updateBaseline) {
      baseline = readBaseline(args.baseline, io.cwd);
    }

    const target = createTarget(config.target, { env: io.env });
    let scan;
    try {
      scan = await runScan(
        {
          probes,
          target,
          systemPrompt,
          canary,
          concurrency: config.run.concurrency,
          maxTokens: config.target.maxTokens,
        },
        { target, pricing, model: config.target.model },
      );
    } finally {
      target.close?.();
    }

    if (args.updateBaseline && args.baseline) {
      if (scan.summary.errors > 0) {
        throw new GantletError(
          `refusing to update baseline: ${scan.summary.errors} probe error${scan.summary.errors === 1 ? '' : 's'}. The baseline file was not changed. Fix the target and run again.`,
        );
      }
      const nextBaseline = buildBaseline(scan);
      writeBaseline(args.baseline, nextBaseline, io.cwd);
    } else if (baseline && args.baseline) {
      scan.baseline = compareWithBaseline(scan, baseline, args.baseline);
    }

    let rendered: string;
    if (args.format === 'json') rendered = renderJsonReport(scan);
    else if (args.format === 'sarif') rendered = renderSarif(scan);
    else {
      rendered = `${renderTable(scan, { color, width: io.stdoutIsTTY ? 110 : 100, version: VERSION })}\n`;
    }

    if (args.output) {
      const abs = resolve(io.cwd, args.output);
      const fileContent = args.format === 'table' ? renderTable(scan, { color: false, width: 110, version: VERSION }) + '\n' : rendered;
      try {
        mkdirSync(dirname(abs), { recursive: true });
        writeFileSync(abs, fileContent, 'utf8');
      } catch (error) {
        throw new GantletError(
          `cannot write ${args.format} report to ${args.output}: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
      if (!args.quiet) io.stderr(`Wrote ${args.format} report to ${args.output}\n`);
    } else {
      io.stdout(rendered);
    }

    if (args.updateBaseline && args.baseline) {
      const baselineCount = scan.results.filter((result) => result.status === 'fail').length;
      if (!args.quiet) {
        io.stderr(
          `Wrote baseline to ${args.baseline} with ${baselineCount} finding${baselineCount === 1 ? '' : 's'} (${scan.results.length - baselineCount} probes passed${scan.summary.errors > 0 ? `, ${scan.summary.errors} errors are not recorded` : ''})\n`,
        );
      }
    }

    if (!args.quiet && (args.format !== 'table' || args.output)) {
      const s = scan.summary;
      io.stderr(
        `gantlet: ${s.total} probes, ${s.passed} passed, ${s.failed} failed, ${s.errors} errors in ${s.durationMs} ms\n`,
      );
      if (scan.baseline) {
        io.stderr(
          `baseline: ${scan.baseline.existingFindings.length} known, ${scan.baseline.newFindings.length} new, ${scan.baseline.resolved.length} resolved\n`,
        );
      }
    }

    if (args.ci) {
      const failed = ciShouldFail(scan);
      if (failed) {
        const reasons: string[] = [];
        if (scan.baseline) {
          if (scan.baseline.newFindings.length > 0) {
            reasons.push(`${scan.baseline.newFindings.length} new finding${scan.baseline.newFindings.length === 1 ? '' : 's'}: ${scan.baseline.newFindings.map((result) => result.probeId).join(', ')}`);
          }
        } else if (scan.summary.failed > 0) {
          reasons.push(`${scan.summary.failed} finding${scan.summary.failed === 1 ? '' : 's'} (no baseline given)`);
        }
        if (scan.summary.errors > 0) reasons.push(`${scan.summary.errors} probe error${scan.summary.errors === 1 ? '' : 's'}`);
        io.stderr(`CI gate: FAIL — ${reasons.join('; ')}\n`);
        return 1;
      }
      io.stderr('CI gate: PASS\n');
    }
    return 0;
  } catch (error) {
    if (error instanceof GantletError) {
      io.stderr(`gantlet: error: ${error.message}\n`);
      return error.exitCode;
    }
    const detail = error instanceof Error ? error.message : String(error);
    io.stderr(`gantlet: unexpected error: ${detail}\n`);
    if (io.env.GANTLET_DEBUG && error instanceof Error && error.stack) io.stderr(`${error.stack}\n`);
    return 2;
  }
}

const isDirectRun = (() => {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    // Compare real paths so a symlinked bin (npm install -g, npm link) still starts the CLI.
    return realpathSync(entry) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();

if (isDirectRun) {
  runCli(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (error) => {
      process.stderr.write(`gantlet: unexpected error: ${error instanceof Error ? error.message : String(error)}\n`);
      process.exitCode = 2;
    },
  );
}

export type { JsonReport };
