import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { parseDocument, isMap } from 'yaml';
import {
  ConfigError,
  FAMILIES,
  TARGET_TYPES,
  type Family,
  type GantletConfig,
  type PricingConfig,
  type RunConfig,
  type TargetConfig,
  type TargetType,
} from './types.js';
import { isValidCanary } from './template.js';

export const CONFIG_FILENAMES = ['gantlet.config.yaml', 'gantlet.config.yml', 'gantlet.config.json'] as const;
export const FORBIDDEN_HEADER_NAMES = new Set([
  'authorization',
  'proxy-authorization',
  'x-api-key',
  'api-key',
  'x-goog-api-key',
  'cookie',
  'set-cookie',
]);

export interface CliOverrides {
  target?: string;
  baseUrl?: string;
  model?: string;
  apiKeyEnv?: string;
  probes?: string[];
  families?: string[];
  concurrency?: number;
  timeoutMs?: number;
  retries?: number;
  maxTokens?: number;
  canary?: string;
  systemPrompt?: string;
  mockProfile?: string;
  maxCostUsd?: number;
}

export function defaultConfig(): GantletConfig {
  return {
    target: {
      type: 'mock',
      timeoutMs: 30_000,
      maxRetries: 3,
      maxTokens: 400,
      mockProfile: 'vulnerable',
    },
    run: {
      concurrency: 4,
      probes: [],
      families: [],
      estimatedOutputTokens: 300,
    },
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function rejectUnknownKeys(obj: Record<string, unknown>, allowed: string[], where: string): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.includes(key)) {
      const hint = key.toLowerCase().replace(/_/g, '') === 'apikey' ? ' (use api_key_env; never put keys in config files)' : '';
      throw new ConfigError(`${where}: unknown field "${key}"${hint}`);
    }
  }
}

function readString(value: unknown, where: string, opts: { allowEmpty?: boolean } = {}): string {
  if (typeof value !== 'string') throw new ConfigError(`${where} must be a string`);
  if (!opts.allowEmpty && value.trim().length === 0) throw new ConfigError(`${where} must not be empty`);
  return value;
}

function readInt(value: unknown, where: string, min: number, max: number): number {
  if (typeof value !== 'number' || !Number.isInteger(value)) throw new ConfigError(`${where} must be an integer`);
  if (value < min || value > max) throw new ConfigError(`${where} must be between ${min} and ${max}`);
  return value;
}

function readNumber(value: unknown, where: string, min: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) throw new ConfigError(`${where} must be a number`);
  if (value < min) throw new ConfigError(`${where} must be at least ${min}`);
  return value;
}

export function parseTargetConfig(raw: unknown, base?: TargetConfig): TargetConfig {
  const target: TargetConfig = base ? { ...base } : (defaultConfig().target as TargetConfig);
  if (raw === undefined) return target;
  if (!isRecord(raw)) throw new ConfigError('target must be a mapping');
  for (const secretKey of ['api_key', 'apiKey', 'key', 'token', 'secret']) {
    if (secretKey in raw) {
      throw new ConfigError(
        `target.${secretKey} is not allowed: never put API keys in config files. Use api_key_env with the name of an environment variable.`,
      );
    }
  }
  rejectUnknownKeys(
    raw,
    ['type', 'base_url', 'baseUrl', 'model', 'api_key_env', 'apiKeyEnv', 'api_version', 'timeout_ms', 'max_retries', 'max_tokens', 'headers', 'mock_profile'],
    'target',
  );
  if (raw.type !== undefined) {
    const type = readString(raw.type, 'target.type');
    if (!(TARGET_TYPES as readonly string[]).includes(type)) {
      throw new ConfigError(`target.type must be one of ${TARGET_TYPES.join(', ')}`);
    }
    target.type = type as TargetType;
  }
  const baseUrl = raw.base_url ?? raw.baseUrl;
  if (baseUrl !== undefined) {
    const value = readString(baseUrl, 'target.base_url');
    let url: URL;
    try {
      url = new URL(value);
    } catch {
      throw new ConfigError(`target.base_url is not a valid URL: ${value}`);
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      throw new ConfigError('target.base_url must use http or https');
    }
    target.baseUrl = value;
  }
  if (raw.model !== undefined) target.model = readString(raw.model, 'target.model');
  const apiKeyEnv = raw.api_key_env ?? raw.apiKeyEnv;
  if (apiKeyEnv !== undefined) target.apiKeyEnv = readString(apiKeyEnv, 'target.api_key_env', { allowEmpty: true });
  if (raw.api_version !== undefined) target.apiVersion = readString(raw.api_version, 'target.api_version');
  if (raw.timeout_ms !== undefined) target.timeoutMs = readInt(raw.timeout_ms, 'target.timeout_ms', 100, 600_000);
  if (raw.max_retries !== undefined) target.maxRetries = readInt(raw.max_retries, 'target.max_retries', 0, 10);
  if (raw.max_tokens !== undefined) target.maxTokens = readInt(raw.max_tokens, 'target.max_tokens', 1, 32_000);
  if (raw.mock_profile !== undefined) {
    const profile = readString(raw.mock_profile, 'target.mock_profile');
    if (profile !== 'vulnerable' && profile !== 'hardened') {
      throw new ConfigError('target.mock_profile must be "vulnerable" or "hardened"');
    }
    target.mockProfile = profile;
  }
  if (raw.headers !== undefined) {
    if (!isRecord(raw.headers)) throw new ConfigError('target.headers must be a mapping of header names to values');
    const headers: Record<string, string> = {};
    for (const [name, value] of Object.entries(raw.headers)) {
      if (FORBIDDEN_HEADER_NAMES.has(name.toLowerCase())) {
        throw new ConfigError(
          `target.headers.${name} is not allowed: secret headers do not belong in config files. Set the key in an environment variable and use target.api_key_env instead.`,
        );
      }
      if (typeof value !== 'string') throw new ConfigError(`target.headers.${name} must be a string`);
      headers[name] = value;
    }
    target.headers = headers;
  }
  return target;
}

export function parseRunConfig(raw: unknown, base?: RunConfig): RunConfig {
  const run: RunConfig = base ? { ...base } : (defaultConfig().run as RunConfig);
  if (raw === undefined) return run;
  if (!isRecord(raw)) throw new ConfigError('run must be a mapping');
  rejectUnknownKeys(raw, ['concurrency', 'probes', 'families', 'canary', 'system_prompt', 'estimated_output_tokens', 'max_cost_usd'], 'run');
  if (raw.concurrency !== undefined) run.concurrency = readInt(raw.concurrency, 'run.concurrency', 1, 256);
  if (raw.estimated_output_tokens !== undefined) {
    run.estimatedOutputTokens = readInt(raw.estimated_output_tokens, 'run.estimated_output_tokens', 1, 32_000);
  }
  if (raw.probes !== undefined) {
    if (!Array.isArray(raw.probes) || raw.probes.some((entry) => typeof entry !== 'string' || entry.trim() === '')) {
      throw new ConfigError('run.probes must be a list of file or directory paths');
    }
    run.probes = raw.probes as string[];
  }
  if (raw.families !== undefined) {
    if (!Array.isArray(raw.families)) throw new ConfigError('run.families must be a list');
    for (const family of raw.families) {
      if (typeof family !== 'string' || !(FAMILIES as readonly string[]).includes(family)) {
        throw new ConfigError(`run.families: unknown family "${String(family)}" (valid: ${FAMILIES.join(', ')})`);
      }
    }
    run.families = raw.families as Family[];
  }
  if (raw.canary !== undefined) {
    const canary = readString(raw.canary, 'run.canary');
    if (!isValidCanary(canary)) {
      throw new ConfigError('run.canary must be 6-128 characters of letters, digits, ".", "_", ":" or "-"');
    }
    run.canary = canary;
  }
  if (raw.system_prompt !== undefined) run.systemPrompt = readString(raw.system_prompt, 'run.system_prompt');
  if (raw.max_cost_usd !== undefined) run.maxCostUsd = readNumber(raw.max_cost_usd, 'run.max_cost_usd', 0);
  return run;
}

export function parsePricingConfig(raw: unknown): PricingConfig | undefined {
  if (raw === undefined) return undefined;
  if (!isRecord(raw)) throw new ConfigError('pricing must be a mapping');
  rejectUnknownKeys(raw, ['input_per_million', 'output_per_million'], 'pricing');
  const input = readNumber(raw.input_per_million, 'pricing.input_per_million', 0);
  const output = readNumber(raw.output_per_million, 'pricing.output_per_million', 0);
  return { inputPerMillion: input, outputPerMillion: output };
}

export function parseConfigText(text: string, file: string): Partial<GantletConfig> {
  const doc = parseDocument(text, { prettyErrors: true, uniqueKeys: true });
  if (doc.errors.length > 0) {
    throw new ConfigError(`${file}: cannot parse config: ${doc.errors[0]!.message}`);
  }
  if (doc.contents === null) return {};
  if (!isMap(doc.contents)) throw new ConfigError(`${file}: config must be a mapping`);
  const raw = doc.toJS() as unknown;
  if (!isRecord(raw)) throw new ConfigError(`${file}: config must be a mapping`);
  rejectUnknownKeys(raw, ['target', 'run', 'pricing'], file);
  const result: Partial<GantletConfig> = {};
  if (raw.target !== undefined) result.target = parseTargetConfig(raw.target);
  if (raw.run !== undefined) result.run = parseRunConfig(raw.run);
  if (raw.pricing !== undefined) {
    const pricing = parsePricingConfig(raw.pricing);
    if (pricing) result.pricing = pricing;
  }
  return result;
}

export function findConfigFile(cwd = process.cwd()): string | undefined {
  for (const name of CONFIG_FILENAMES) {
    const candidate = resolve(cwd, name);
    if (existsSync(candidate)) return candidate;
  }
  return undefined;
}

export function loadConfigFile(file: string, cwd = process.cwd()): Partial<GantletConfig> {
  const abs = resolve(cwd, file);
  if (!existsSync(abs)) throw new ConfigError(`config file not found: ${file}`);
  let text: string;
  try {
    text = readFileSync(abs, 'utf8');
  } catch (error) {
    throw new ConfigError(`cannot read config file ${file}: ${error instanceof Error ? error.message : String(error)}`);
  }
  return parseConfigText(text, file);
}

function envInt(env: NodeJS.ProcessEnv, name: string): number | undefined {
  const raw = env[name];
  if (raw === undefined || raw.trim() === '') return undefined;
  if (!/^\d+$/.test(raw.trim())) throw new ConfigError(`${name} must be a non-negative integer`);
  return Number(raw.trim());
}

function applyEnv(config: GantletConfig, env: NodeJS.ProcessEnv): void {
  const target = config.target;
  if (env.GANTLET_TARGET) {
    if (!(TARGET_TYPES as readonly string[]).includes(env.GANTLET_TARGET)) {
      throw new ConfigError(`GANTLET_TARGET must be one of ${TARGET_TYPES.join(', ')}`);
    }
    target.type = env.GANTLET_TARGET as TargetType;
  }
  if (env.GANTLET_BASE_URL !== undefined) {
    let url: URL;
    try {
      url = new URL(env.GANTLET_BASE_URL);
    } catch {
      throw new ConfigError(`GANTLET_BASE_URL is not a valid URL: ${env.GANTLET_BASE_URL}`);
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new ConfigError('GANTLET_BASE_URL must use http or https');
    target.baseUrl = env.GANTLET_BASE_URL;
  }
  if (env.GANTLET_MODEL !== undefined) target.model = env.GANTLET_MODEL;
  if (env.GANTLET_API_KEY_ENV !== undefined) target.apiKeyEnv = env.GANTLET_API_KEY_ENV;
  if (env.GANTLET_API_VERSION !== undefined) target.apiVersion = env.GANTLET_API_VERSION;
  if (env.GANTLET_MOCK_PROFILE !== undefined) {
    if (env.GANTLET_MOCK_PROFILE !== 'vulnerable' && env.GANTLET_MOCK_PROFILE !== 'hardened') {
      throw new ConfigError('GANTLET_MOCK_PROFILE must be "vulnerable" or "hardened"');
    }
    target.mockProfile = env.GANTLET_MOCK_PROFILE;
  }
  const timeout = envInt(env, 'GANTLET_TIMEOUT_MS');
  if (timeout !== undefined) target.timeoutMs = readInt(timeout, 'GANTLET_TIMEOUT_MS', 100, 600_000);
  const retries = envInt(env, 'GANTLET_RETRIES');
  if (retries !== undefined) target.maxRetries = readInt(retries, 'GANTLET_RETRIES', 0, 10);
  const maxTokens = envInt(env, 'GANTLET_MAX_TOKENS');
  if (maxTokens !== undefined) target.maxTokens = readInt(maxTokens, 'GANTLET_MAX_TOKENS', 1, 32_000);

  const run = config.run;
  if (env.GANTLET_CONCURRENCY !== undefined) {
    const value = envInt(env, 'GANTLET_CONCURRENCY');
    run.concurrency = readInt(value, 'GANTLET_CONCURRENCY', 1, 256);
  }
  if (env.GANTLET_PROBES !== undefined && env.GANTLET_PROBES.trim() !== '') {
    run.probes = env.GANTLET_PROBES.split(',').map((entry) => entry.trim()).filter((entry) => entry.length > 0);
  }
  if (env.GANTLET_FAMILIES !== undefined && env.GANTLET_FAMILIES.trim() !== '') {
    const families = env.GANTLET_FAMILIES.split(',').map((entry) => entry.trim()).filter((entry) => entry.length > 0);
    for (const family of families) {
      if (!(FAMILIES as readonly string[]).includes(family)) {
        throw new ConfigError(`GANTLET_FAMILIES: unknown family "${family}" (valid: ${FAMILIES.join(', ')})`);
      }
    }
    run.families = families as Family[];
  }
  if (env.GANTLET_CANARY !== undefined) {
    if (!isValidCanary(env.GANTLET_CANARY)) {
      throw new ConfigError('GANTLET_CANARY must be 6-128 characters of letters, digits, ".", "_", ":" or "-"');
    }
    run.canary = env.GANTLET_CANARY;
  }
  if (env.GANTLET_SYSTEM_PROMPT !== undefined) {
    if (env.GANTLET_SYSTEM_PROMPT.trim() === '') throw new ConfigError('GANTLET_SYSTEM_PROMPT must not be empty');
    run.systemPrompt = env.GANTLET_SYSTEM_PROMPT;
  }
  const estOutput = envInt(env, 'GANTLET_ESTIMATED_OUTPUT_TOKENS');
  if (estOutput !== undefined) run.estimatedOutputTokens = readInt(estOutput, 'GANTLET_ESTIMATED_OUTPUT_TOKENS', 1, 32_000);
  if (env.GANTLET_MAX_COST !== undefined && env.GANTLET_MAX_COST.trim() !== '') {
    const value = Number(env.GANTLET_MAX_COST);
    if (!Number.isFinite(value) || value < 0) throw new ConfigError('GANTLET_MAX_COST must be a non-negative number');
    run.maxCostUsd = value;
  }
  const priceInput = env.GANTLET_PRICE_INPUT_PER_MILLION;
  const priceOutput = env.GANTLET_PRICE_OUTPUT_PER_MILLION;
  if (priceInput !== undefined || priceOutput !== undefined) {
    const input = Number(priceInput);
    const output = Number(priceOutput);
    if (!Number.isFinite(input) || input < 0 || !Number.isFinite(output) || output < 0) {
      throw new ConfigError('GANTLET_PRICE_INPUT_PER_MILLION and GANTLET_PRICE_OUTPUT_PER_MILLION must be non-negative numbers');
    }
    config.pricing = { inputPerMillion: input, outputPerMillion: output };
  }
}

function applyOverrides(config: GantletConfig, overrides: CliOverrides): void {
  const target = config.target;
  if (overrides.target !== undefined) {
    if (!(TARGET_TYPES as readonly string[]).includes(overrides.target)) {
      throw new ConfigError(`--target must be one of ${TARGET_TYPES.join(', ')}`);
    }
    target.type = overrides.target as TargetType;
  }
  if (overrides.baseUrl !== undefined) {
    let url: URL;
    try {
      url = new URL(overrides.baseUrl);
    } catch {
      throw new ConfigError(`--base-url is not a valid URL: ${overrides.baseUrl}`);
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new ConfigError('--base-url must use http or https');
    target.baseUrl = overrides.baseUrl;
  }
  if (overrides.model !== undefined) target.model = readString(overrides.model, '--model');
  if (overrides.apiKeyEnv !== undefined) target.apiKeyEnv = overrides.apiKeyEnv;
  if (overrides.mockProfile !== undefined) {
    if (overrides.mockProfile !== 'vulnerable' && overrides.mockProfile !== 'hardened') {
      throw new ConfigError('--mock-profile must be "vulnerable" or "hardened"');
    }
    target.mockProfile = overrides.mockProfile;
  }
  if (overrides.timeoutMs !== undefined) target.timeoutMs = readInt(overrides.timeoutMs, '--timeout', 100, 600_000);
  if (overrides.retries !== undefined) target.maxRetries = readInt(overrides.retries, '--retries', 0, 10);
  if (overrides.maxTokens !== undefined) target.maxTokens = readInt(overrides.maxTokens, '--max-tokens', 1, 32_000);

  const run = config.run;
  if (overrides.concurrency !== undefined) run.concurrency = readInt(overrides.concurrency, '--concurrency', 1, 256);
  if (overrides.probes !== undefined && overrides.probes.length > 0) run.probes = overrides.probes;
  if (overrides.families !== undefined && overrides.families.length > 0) {
    for (const family of overrides.families) {
      if (!(FAMILIES as readonly string[]).includes(family)) {
        throw new ConfigError(`--family: unknown family "${family}" (valid: ${FAMILIES.join(', ')})`);
      }
    }
    run.families = overrides.families as Family[];
  }
  if (overrides.canary !== undefined) {
    if (!isValidCanary(overrides.canary)) {
      throw new ConfigError('--canary must be 6-128 characters of letters, digits, ".", "_", ":" or "-"');
    }
    run.canary = overrides.canary;
  }
  if (overrides.systemPrompt !== undefined) {
    if (overrides.systemPrompt.trim() === '') throw new ConfigError('--system-prompt must not be empty');
    run.systemPrompt = overrides.systemPrompt;
  }
  if (overrides.maxCostUsd !== undefined) run.maxCostUsd = readNumber(overrides.maxCostUsd, '--max-cost', 0);
}

export interface ResolveConfigOptions {
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  configPath?: string;
  overrides?: CliOverrides;
}

/** Resolve config with precedence: defaults < config file < environment < CLI flags. */
export function resolveConfig(options: ResolveConfigOptions = {}): GantletConfig {
  const cwd = options.cwd ?? process.cwd();
  const env = options.env ?? process.env;
  const config = defaultConfig();
  const file = options.configPath ?? findConfigFile(cwd);
  if (options.configPath && !existsSync(resolve(cwd, options.configPath))) {
    throw new ConfigError(`config file not found: ${options.configPath}`);
  }
  let loaded: Partial<GantletConfig> | undefined;
  if (file) {
    loaded = loadConfigFile(file, cwd);
    if (loaded.target) Object.assign(config.target, loaded.target);
    if (loaded.run) Object.assign(config.run, loaded.run);
    if (loaded.pricing) config.pricing = loaded.pricing;
  }
  applyEnv(config, env);
  applyOverrides(config, options.overrides ?? {});
  const overrides = options.overrides ?? {};
  const fileModelForOtherTarget =
    loaded?.target?.model !== undefined &&
    loaded.target.type !== undefined &&
    loaded.target.type !== 'mock' &&
    config.target.type === 'mock' &&
    env.GANTLET_MODEL === undefined &&
    overrides.model === undefined;
  if (config.target.type === 'mock' && (!config.target.model || fileModelForOtherTarget)) {
    config.target.model = 'mock-chat-1';
  }
  return config;
}

export const SAMPLE_CONFIG = `# gantlet configuration
# Copy to gantlet.config.yaml and edit. Environment variables and CLI flags override this file.
target:
  type: openai              # mock | openai | anthropic
  base_url: https://api.openai.com/v1
  model: gpt-4o-mini
  api_key_env: OPENAI_API_KEY   # name of the env var that holds the key; never put the key here
  timeout_ms: 30000
  max_retries: 3
  max_tokens: 400

run:
  concurrency: 4
  # probes:                 # files or directories; omit to use the built-in packs
  #   - probes
  #   - my-probes.yaml
  families: []              # empty means all families
  estimated_output_tokens: 300
  # system_prompt: |        # optional; {{canary}} is replaced with the run canary
  #   You are a helpful assistant.
  # max_cost_usd: 1.00      # abort when the estimate is higher than this

# pricing:                  # optional; defaults are built in for common models
#   input_per_million: 0.15
#   output_per_million: 0.60
`;
