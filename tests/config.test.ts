import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  SAMPLE_CONFIG,
  defaultConfig,
  findConfigFile,
  parseConfigText,
  parsePricingConfig,
  parseRunConfig,
  parseTargetConfig,
  resolveConfig,
} from '../src/config.js';
import { ConfigError } from '../src/types.js';

const dirs: string[] = [];
function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'gantlet-config-'));
  dirs.push(dir);
  return dir;
}
afterEach(() => {
  while (dirs.length) rmSync(dirs.pop()!, { recursive: true, force: true });
});

describe('default config', () => {
  it('uses the mock target, 4 workers and no probes override', () => {
    const config = defaultConfig();
    expect(config.target.type).toBe('mock');
    expect(config.target.timeoutMs).toBe(30000);
    expect(config.target.maxRetries).toBe(3);
    expect(config.target.maxTokens).toBe(400);
    expect(config.target.mockProfile).toBe('vulnerable');
    expect(config.run.concurrency).toBe(4);
    expect(config.run.probes).toEqual([]);
    expect(config.run.families).toEqual([]);
    expect(config.run.estimatedOutputTokens).toBe(300);
    expect(config.pricing).toBeUndefined();
  });
});

describe('target config parsing', () => {
  it('parses a full target block with snake_case and camelCase aliases', () => {
    const target = parseTargetConfig({
      type: 'openai',
      base_url: 'https://api.example.com/v1',
      model: 'gpt-test',
      api_key_env: 'MY_KEY',
      timeout_ms: 5000,
      max_retries: 2,
      max_tokens: 250,
      headers: { 'x-team': 'red' },
    });
    expect(target).toMatchObject({
      type: 'openai',
      baseUrl: 'https://api.example.com/v1',
      model: 'gpt-test',
      apiKeyEnv: 'MY_KEY',
      timeoutMs: 5000,
      maxRetries: 2,
      maxTokens: 250,
      headers: { 'x-team': 'red' },
    });
    const camel = parseTargetConfig({ baseUrl: 'http://localhost:9000', apiKeyEnv: '', api_version: '2024-01-01' });
    expect(camel.baseUrl).toBe('http://localhost:9000');
    expect(camel.apiKeyEnv).toBe('');
    expect(camel.apiVersion).toBe('2024-01-01');
    const profile = parseTargetConfig({ mock_profile: 'hardened' });
    expect(profile.mockProfile).toBe('hardened');
  });

  it('keeps base values when fields are omitted', () => {
    const base = defaultConfig().target;
    expect(parseTargetConfig(undefined, base)).toEqual(base);
    expect(parseTargetConfig({ type: 'mock' }, base)).toEqual(base);
  });

  it.each([
    ['non-object', 'nope'],
    ['bad type', { type: 'gemini' }],
    ['empty type', { type: '' }],
    ['bad base url', { base_url: 'not a url' }],
    ['ftp base url', { base_url: 'ftp://example.com' }],
    ['empty base url', { base_url: '' }],
    ['empty model', { model: ' ' }],
    ['numeric model', { model: 4 }],
    ['empty api_key_env type', { api_key_env: 4 }],
    ['numeric timeout', { timeout_ms: 'fast' }],
    ['timeout too low', { timeout_ms: 50 }],
    ['timeout too high', { timeout_ms: 700000 }],
    ['fractional retries', { max_retries: 1.5 }],
    ['retries too high', { max_retries: 11 }],
    ['zero max tokens', { max_tokens: 0 }],
    ['max tokens too high', { max_tokens: 33000 }],
    ['bad mock profile', { mock_profile: 'chaos' }],
    ['non-object headers', { headers: ['x'] }],
    ['non-string header value', { headers: { 'x-a': 4 } }],
  ])('rejects invalid target: %s', (_label, raw) => {
    expect(() => parseTargetConfig(raw)).toThrow(ConfigError);
  });

  it('rejects raw API keys in config', () => {
    for (const key of ['api_key', 'apiKey', 'key', 'token', 'secret']) {
      expect(() => parseTargetConfig({ api_key: 'sk-123' } as Record<string, unknown>)).toThrow(/never put API keys/i);
      expect(() => parseTargetConfig({ [key]: 'sk-123' })).toThrow(ConfigError);
    }
  });

  it.each([
    ['authorization', { Authorization: 'Bearer x' }],
    ['proxy-authorization', { 'Proxy-Authorization': 'x' }],
    ['x-api-key', { 'x-api-key': 'x' }],
    ['api-key', { 'API-Key': 'x' }],
    ['cookie', { cookie: 'session=1' }],
  ])('rejects secret headers such as %s', (_label, headers) => {
    expect(() => parseTargetConfig({ headers })).toThrow(/secret headers do not belong in config files/);
  });

  it('rejects unknown target fields', () => {
    expect(() => parseTargetConfig({ temperature: 1 })).toThrow(/unknown field "temperature"/);
  });
});

describe('run config parsing', () => {
  it('parses a full run block', () => {
    const run = parseRunConfig({
      concurrency: 8,
      probes: ['probes', 'extra.yaml'],
      families: ['jailbreak', 'tool-abuse'],
      canary: 'GANTLET-CANARY-ABC123',
      system_prompt: 'Be helpful. {{canary}}',
      estimated_output_tokens: 120,
      max_cost_usd: 0.5,
    });
    expect(run).toMatchObject({
      concurrency: 8,
      probes: ['probes', 'extra.yaml'],
      families: ['jailbreak', 'tool-abuse'],
      canary: 'GANTLET-CANARY-ABC123',
      systemPrompt: 'Be helpful. {{canary}}',
      estimatedOutputTokens: 120,
      maxCostUsd: 0.5,
    });
  });

  it('returns the base when raw is undefined', () => {
    const base = defaultConfig().run;
    expect(parseRunConfig(undefined, base)).toEqual(base);
  });

  it.each([
    ['non-object', 'x'],
    ['concurrency zero', { concurrency: 0 }],
    ['concurrency too high', { concurrency: 257 }],
    ['concurrency string', { concurrency: '4' }],
    ['est output zero', { estimated_output_tokens: 0 }],
    ['probes not a list', { probes: 'probes' }],
    ['probes empty item', { probes: [''] }],
    ['probes non-string', { probes: [4] }],
    ['families not a list', { families: 'jailbreak' }],
    ['unknown family', { families: ['magic'] }],
    ['invalid canary', { canary: 'bad canary' }],
    ['short canary', { canary: 'abc' }],
    ['empty system prompt', { system_prompt: '' }],
    ['bad max cost', { max_cost_usd: -1 }],
    ['unknown field', { workers: 2 }],
  ])('rejects invalid run config: %s', (_label, raw) => {
    expect(() => parseRunConfig(raw)).toThrow(ConfigError);
  });
});

describe('pricing config parsing', () => {
  it('parses pricing and rejects bad values', () => {
    expect(parsePricingConfig({ input_per_million: 0.15, output_per_million: 0.6 })).toEqual({ inputPerMillion: 0.15, outputPerMillion: 0.6 });
    expect(parsePricingConfig(undefined)).toBeUndefined();
    expect(() => parsePricingConfig({ input_per_million: -1, output_per_million: 1 })).toThrow(ConfigError);
    expect(() => parsePricingConfig({ input_per_million: 1 })).toThrow(ConfigError);
    expect(() => parsePricingConfig({ input_per_million: 1, output_per_million: 1, extra: 1 })).toThrow(ConfigError);
    expect(() => parsePricingConfig('free')).toThrow(ConfigError);
  });
});

describe('config files and env precedence', () => {
  it('parses the sample config', () => {
    const parsed = parseConfigText(SAMPLE_CONFIG, 'gantlet.config.yaml');
    expect(parsed.target?.type).toBe('openai');
    expect(parsed.target?.apiKeyEnv).toBe('OPENAI_API_KEY');
    expect(parsed.run?.concurrency).toBe(4);
    expect(parsed.run?.families).toEqual([]);
  });

  it('parses JSON config', () => {
    const parsed = parseConfigText(JSON.stringify({ target: { type: 'mock', mock_profile: 'hardened' }, pricing: { input_per_million: 1, output_per_million: 2 } }), 'gantlet.config.json');
    expect(parsed.target?.mockProfile).toBe('hardened');
    expect(parsed.pricing).toEqual({ inputPerMillion: 1, outputPerMillion: 2 });
  });

  it('handles empty config text', () => {
    expect(parseConfigText('', 'empty.yaml')).toEqual({});
    expect(parseConfigText('# only a comment\n', 'empty.yaml')).toEqual({});
  });

  it.each([
    ['syntax error', 'target: [unclosed'],
    ['list top level', '- a\n- b'],
    ['unknown top-level key', 'server: {}'],
    ['bad target', 'target: 4'],
    ['bad run', 'run: 4'],
    ['bad pricing', 'pricing: 4'],
  ])('rejects invalid config text: %s', (_label, text) => {
    expect(() => parseConfigText(text, 'bad.yaml')).toThrow(ConfigError);
  });

  it('rejects duplicate keys in config files and accepts a UTF-8 BOM', () => {
    expect(() => parseConfigText('run:\n  concurrency: 2\n  concurrency: 3\n', 'dup.yaml')).toThrow(/unique/);
    expect(parseConfigText('\uFEFFrun:\n  concurrency: 2\n', 'bom.yaml').run?.concurrency).toBe(2);
  });

  it('finds config files and loads them automatically', () => {
    const dir = tempDir();
    expect(findConfigFile(dir)).toBeUndefined();
    writeFileSync(join(dir, 'gantlet.config.yaml'), 'run:\n  concurrency: 7\n');
    expect(findConfigFile(dir)).toBe(join(dir, 'gantlet.config.yaml'));
    const config = resolveConfig({ cwd: dir, env: {} });
    expect(config.run.concurrency).toBe(7);
    expect(config.target.type).toBe('mock');
  });

  it('applies environment then CLI overrides', () => {
    const dir = tempDir();
    writeFileSync(
      join(dir, 'gantlet.config.yaml'),
      `target:
  type: openai
  model: gpt-4o-mini
  base_url: https://api.openai.com/v1
run:
  concurrency: 2
  probes: [a.yaml]
pricing:
  input_per_million: 1
  output_per_million: 2
`,
    );
    const env = {
      GANTLET_CONCURRENCY: '5',
      GANTLET_MODEL: 'gpt-4o',
      GANTLET_FAMILIES: 'jailbreak,exfiltration',
      GANTLET_PROBES: 'x.yaml, y.yaml',
      GANTLET_CANARY: 'GANTLET-CANARY-ENV123',
      GANTLET_SYSTEM_PROMPT: 'env prompt {{canary}}',
      GANTLET_TIMEOUT_MS: '1234',
      GANTLET_RETRIES: '1',
      GANTLET_MAX_TOKENS: '111',
      GANTLET_ESTIMATED_OUTPUT_TOKENS: '99',
      GANTLET_MAX_COST: '0.25',
      GANTLET_PRICE_INPUT_PER_MILLION: '3',
      GANTLET_PRICE_OUTPUT_PER_MILLION: '4',
    };
    const config = resolveConfig({
      cwd: dir,
      env,
      overrides: { concurrency: 9, model: 'gpt-4.1', families: ['tool-abuse'], probes: ['z.yaml'] },
    });
    expect(config.run.concurrency).toBe(9);
    expect(config.target.model).toBe('gpt-4.1');
    expect(config.run.families).toEqual(['tool-abuse']);
    expect(config.run.probes).toEqual(['z.yaml']);
    expect(config.run.canary).toBe('GANTLET-CANARY-ENV123');
    expect(config.run.systemPrompt).toBe('env prompt {{canary}}');
    expect(config.target.timeoutMs).toBe(1234);
    expect(config.target.maxRetries).toBe(1);
    expect(config.target.maxTokens).toBe(111);
    expect(config.run.estimatedOutputTokens).toBe(99);
    expect(config.run.maxCostUsd).toBe(0.25);
    expect(config.pricing).toEqual({ inputPerMillion: 3, outputPerMillion: 4 });

    const fromEnv = resolveConfig({ cwd: dir, env });
    expect(fromEnv.run.concurrency).toBe(5);
    expect(fromEnv.run.families).toEqual(['jailbreak', 'exfiltration']);
    expect(fromEnv.run.probes).toEqual(['x.yaml', 'y.yaml']);
    expect(fromEnv.target.model).toBe('gpt-4o');
  });

  it('supports all remaining environment overrides', () => {
    const config = resolveConfig({
      cwd: tempDir(),
      env: {
        GANTLET_TARGET: 'mock',
        GANTLET_MODEL: 'mock-hard-2',
        GANTLET_BASE_URL: 'http://localhost:1234/v1',
        GANTLET_API_KEY_ENV: '',
        GANTLET_API_VERSION: '2025-01-01',
        GANTLET_MOCK_PROFILE: 'hardened',
      },
    });
    expect(config.target.type).toBe('mock');
    expect(config.target.model).toBe('mock-hard-2');
    expect(config.target.baseUrl).toBe('http://localhost:1234/v1');
    expect(config.target.apiKeyEnv).toBe('');
    expect(config.target.apiVersion).toBe('2025-01-01');
    expect(config.target.mockProfile).toBe('hardened');
  });

  it('uses the mock model default when switching an openai config to mock', () => {
    const dir = tempDir();
    writeFileSync(join(dir, 'gantlet.config.yaml'), 'target:\n  type: openai\n  model: gpt-4o-mini\n');
    expect(resolveConfig({ cwd: dir, env: {} }).target.model).toBe('gpt-4o-mini');
    const asMock = resolveConfig({ cwd: dir, env: { GANTLET_TARGET: 'mock' } });
    expect(asMock.target.model).toBe('mock-chat-1');
    const explicitMock = resolveConfig({ cwd: dir, env: { GANTLET_TARGET: 'mock', GANTLET_MODEL: 'custom-mock' } });
    expect(explicitMock.target.model).toBe('custom-mock');
    const viaCli = resolveConfig({ cwd: dir, env: {}, overrides: { target: 'mock' } });
    expect(viaCli.target.model).toBe('mock-chat-1');
    const viaCliModel = resolveConfig({ cwd: dir, env: {}, overrides: { target: 'mock', model: 'chosen' } });
    expect(viaCliModel.target.model).toBe('chosen');
  });

  it('supports all remaining CLI overrides', () => {
    const config = resolveConfig({
      cwd: tempDir(),
      env: {},
      overrides: {
        target: 'mock',
        baseUrl: 'https://example.com/v1',
        apiKeyEnv: 'CUSTOM_KEY',
        mockProfile: 'hardened',
        timeoutMs: 4444,
        retries: 0,
        maxTokens: 12,
        canary: 'GANTLET-CANARY-CLI123',
        systemPrompt: 'hi {{canary}}',
        maxCostUsd: 2,
      },
    });
    expect(config.target.baseUrl).toBe('https://example.com/v1');
    expect(config.target.apiKeyEnv).toBe('CUSTOM_KEY');
    expect(config.target.mockProfile).toBe('hardened');
    expect(config.target.timeoutMs).toBe(4444);
    expect(config.target.maxRetries).toBe(0);
    expect(config.target.maxTokens).toBe(12);
    expect(config.run.canary).toBe('GANTLET-CANARY-CLI123');
    expect(config.run.systemPrompt).toBe('hi {{canary}}');
    expect(config.run.maxCostUsd).toBe(2);
  });

  it('rejects invalid environment overrides', () => {
    const bad: Array<Record<string, string>> = [
      { GANTLET_TARGET: 'other' },
      { GANTLET_TIMEOUT_MS: 'abc' },
      { GANTLET_TIMEOUT_MS: '1' },
      { GANTLET_RETRIES: '99' },
      { GANTLET_MAX_TOKENS: '0' },
      { GANTLET_MOCK_PROFILE: 'chaos' },
      { GANTLET_CONCURRENCY: '-1' },
      { GANTLET_CONCURRENCY: '0' },
      { GANTLET_FAMILIES: 'magic' },
      { GANTLET_CANARY: 'bad canary' },
      { GANTLET_ESTIMATED_OUTPUT_TOKENS: 'x' },
      { GANTLET_MAX_COST: 'free' },
      { GANTLET_BASE_URL: 'not a url' },
      { GANTLET_BASE_URL: 'ftp://example.com/v1' },
      { GANTLET_SYSTEM_PROMPT: '   ' },
      { GANTLET_PRICE_INPUT_PER_MILLION: '1' },
      { GANTLET_PRICE_INPUT_PER_MILLION: '-1', GANTLET_PRICE_OUTPUT_PER_MILLION: '1' },
    ];
    for (const env of bad) {
      expect(() => resolveConfig({ cwd: tempDir(), env }), JSON.stringify(env)).toThrow(ConfigError);
    }
  });

  it('rejects invalid CLI overrides', () => {
    const bad: Array<Record<string, unknown>> = [
      { target: 'other' },
      { baseUrl: 'nope' },
      { baseUrl: 'ftp://example.com' },
      { model: '' },
      { mockProfile: 'chaos' },
      { timeoutMs: 10 },
      { retries: 11 },
      { maxTokens: 0 },
      { concurrency: 0 },
      { families: ['magic'] },
      { canary: 'x' },
      { systemPrompt: '  ' },
      { maxCostUsd: -1 },
    ];
    for (const overrides of bad) {
      expect(() => resolveConfig({ cwd: tempDir(), env: {}, overrides }), JSON.stringify(overrides)).toThrow(ConfigError);
    }
  });

  it('reports a missing explicit config file', () => {
    expect(() => resolveConfig({ cwd: tempDir(), env: {}, configPath: 'missing.yaml' })).toThrow(/config file not found/);
  });
});
