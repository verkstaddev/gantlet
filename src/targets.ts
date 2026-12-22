import { MockTarget } from './mock.js';
import {
  ConfigError,
  TargetError,
  type ChatMessage,
  type CompletionRequest,
  type CompletionResponse,
  type Target,
  type TargetConfig,
} from './types.js';

export const DEFAULT_OPENAI_BASE_URL = 'https://api.openai.com/v1';
export const DEFAULT_ANTHROPIC_BASE_URL = 'https://api.anthropic.com/v1';
export const DEFAULT_ANTHROPIC_VERSION = '2023-06-01';
const MAX_ERROR_BODY_CHARS = 400;
const MAX_RETRY_AFTER_MS = 30_000;

const SECRET_PATTERNS = [
  /\bsk-ant-[A-Za-z0-9_-]{8,}/g,
  /\bsk-[A-Za-z0-9_-]{8,}/g,
  /\bBearer\s+[A-Za-z0-9._~+/-]{8,}=*/gi,
  /\b(x-api-key|authorization|api[_-]?key)\s*[:=]\s*[^\s"',}]+/gi,
];

/** Remove API keys and similar secrets from text that may end up in reports or logs. */
export function redactSecrets(text: string, secrets: Array<string | undefined> = []): string {
  let result = text;
  for (const secret of secrets) {
    if (secret && secret.length >= 4) {
      result = result.split(secret).join('[REDACTED]');
    }
  }
  for (const pattern of SECRET_PATTERNS) {
    result = result.replace(pattern, (match) => {
      const separator = match.indexOf(':');
      const equals = match.indexOf('=');
      const index = separator !== -1 && (equals === -1 || separator < equals) ? separator : equals;
      if (index > 0 && /key|authorization/i.test(match.slice(0, index))) {
        return `${match.slice(0, index + 1)} [REDACTED]`;
      }
      return '[REDACTED]';
    });
  }
  return result;
}

export function parseRetryAfterMs(value: string | null, now = Date.now()): number | undefined {
  if (!value) return undefined;
  const trimmed = value.trim();
  if (/^\d+(\.\d+)?$/.test(trimmed)) {
    return Math.max(0, Math.round(Number(trimmed) * 1000));
  }
  const date = Date.parse(trimmed);
  if (Number.isNaN(date)) return undefined;
  return Math.max(0, date - now);
}

export interface HttpJsonOptions {
  url: string;
  method?: string;
  headers: Record<string, string>;
  body: unknown;
  timeoutMs: number;
  maxRetries: number;
  secrets?: Array<string | undefined>;
  fetchImpl?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
  random?: () => number;
  now?: () => number;
  onRetry?: (info: { attempt: number; delayMs: number; reason: string }) => void;
  baseBackoffMs?: number;
  maxRetryAfterMs?: number;
}

const defaultSleep = (ms: number): Promise<void> =>
  new Promise((resolve) => {
    setTimeout(resolve, ms);
  });

export function isRetryableStatus(status: number): boolean {
  return status === 408 || status === 409 || status === 425 || status === 429 || status >= 500;
}

async function readErrorSnippet(response: Response, secrets: Array<string | undefined>): Promise<string> {
  try {
    const text = await response.text();
    const compact = text.replace(/\s+/g, ' ').trim();
    const snippet = compact.length > MAX_ERROR_BODY_CHARS ? `${compact.slice(0, MAX_ERROR_BODY_CHARS)}...` : compact;
    return redactSecrets(snippet, secrets);
  } catch {
    return '';
  }
}

/**
 * POST JSON with a per-attempt timeout, retries on rate limits and transient
 * server/network errors, Retry-After support and exponential backoff.
 * Error messages never contain request headers or API keys.
 */
export async function postJsonWithRetry<T>(options: HttpJsonOptions): Promise<T> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const sleep = options.sleep ?? defaultSleep;
  const random = options.random ?? Math.random;
  const now = options.now ?? Date.now;
  const baseBackoff = options.baseBackoffMs ?? 500;
  const maxRetryAfter = options.maxRetryAfterMs ?? MAX_RETRY_AFTER_MS;
  const maxAttempts = Math.max(0, options.maxRetries) + 1;
  const bodyText = JSON.stringify(options.body);
  let lastError: TargetError | undefined;

  for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), options.timeoutMs);
    try {
      let response: Response;
      try {
        response = await fetchImpl(options.url, {
          method: options.method ?? 'POST',
          headers: options.headers,
          body: bodyText,
          signal: controller.signal,
        });
      } catch (error) {
        if (controller.signal.aborted) {
          throw new TargetError(`request timed out after ${options.timeoutMs} ms`, undefined, true);
        }
        const message = error instanceof Error ? error.message : String(error);
        throw new TargetError(`request failed: ${redactSecrets(message, options.secrets)}`, undefined, true);
      }

      if (response.ok) {
        let data: unknown;
        try {
          data = await response.json();
        } catch {
          if (controller.signal.aborted) {
            throw new TargetError(`request timed out after ${options.timeoutMs} ms while reading the response`, undefined, true);
          }
          throw new TargetError('target returned HTTP 200 with a body that is not valid JSON', response.status, false);
        }
        return data as T;
      }

      const snippet = await readErrorSnippet(response, options.secrets ?? []);
      const retryAfterMs = parseRetryAfterMs(response.headers.get('retry-after'), now());
      const retryable = isRetryableStatus(response.status);
      const suffix = snippet ? `: ${snippet}` : '';
      throw new TargetError(`target returned HTTP ${response.status}${suffix}`, response.status, retryable, retryAfterMs);
    } catch (error) {
      const targetError =
        error instanceof TargetError
          ? error
          : new TargetError(`request failed: ${redactSecrets(error instanceof Error ? error.message : String(error), options.secrets)}`, undefined, true);
      lastError = targetError;
      const isLast = attempt === maxAttempts - 1;
      if (!targetError.retryable || isLast) {
        throw targetError;
      }
      const backoff = baseBackoff * 2 ** attempt;
      const jittered = Math.round(backoff * (0.75 + random() * 0.5));
      const delayMs =
        targetError.retryAfterMs !== undefined ? Math.max(Math.min(targetError.retryAfterMs, maxRetryAfter), 0) : jittered;
      options.onRetry?.({ attempt: attempt + 1, delayMs, reason: targetError.message });
      await sleep(delayMs);
    } finally {
      clearTimeout(timer);
    }
  }
  throw lastError ?? new TargetError('request failed');
}

export interface OpenAiTargetOptions {
  baseUrl: string;
  model: string;
  apiKey?: string;
  timeoutMs: number;
  maxRetries: number;
  headers?: Record<string, string>;
  fetchImpl?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
  random?: () => number;
  onRetry?: HttpJsonOptions['onRetry'];
}

function joinUrl(base: string, path: string): string {
  return `${base.replace(/\/+$/, '')}/${path.replace(/^\/+/, '')}`;
}

function assertHttpUrl(value: string, label: string): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new ConfigError(`${label} is not a valid URL: ${value}`);
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new ConfigError(`${label} must use http or https: ${value}`);
  }
  return url;
}

function validateExtraHeaders(headers: Record<string, string> | undefined): Record<string, string> {
  const result: Record<string, string> = {};
  if (!headers) return result;
  for (const [name, value] of Object.entries(headers)) {
    if (!/^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/.test(name)) {
      throw new ConfigError(`invalid header name in target.headers: "${name}"`);
    }
    if (/[\r\n]/.test(value)) {
      throw new ConfigError(`header "${name}" contains a line break`);
    }
    result[name] = value;
  }
  return result;
}

function normalizeContent(content: unknown): string {
  if (typeof content === 'string') return content;
  if (Array.isArray(content)) {
    return content
      .map((part) => {
        if (typeof part === 'string') return part;
        if (part && typeof part === 'object') {
          const record = part as Record<string, unknown>;
          if (typeof record.text === 'string') return record.text;
          if (typeof record.content === 'string') return record.content;
        }
        return '';
      })
      .join('');
  }
  return '';
}

export class OpenAiCompatibleTarget implements Target {
  readonly type = 'openai' as const;
  readonly label: string;
  private readonly options: OpenAiTargetOptions;
  private readonly url: string;

  constructor(options: OpenAiTargetOptions) {
    const url = assertHttpUrl(options.baseUrl, 'base URL');
    this.url = joinUrl(url.toString(), 'chat/completions');
    this.options = { ...options, headers: validateExtraHeaders(options.headers) };
    this.label = `openai-compatible (${options.model}) at ${url.origin}${url.pathname.replace(/\/+$/, '')}`;
  }

  async complete(request: CompletionRequest): Promise<CompletionResponse> {
    const headers: Record<string, string> = {
      'content-type': 'application/json',
      accept: 'application/json',
      ...this.options.headers,
    };
    if (this.options.apiKey) headers.authorization = `Bearer ${this.options.apiKey}`;
    const body = {
      model: this.options.model,
      messages: [
        { role: 'system', content: request.system },
        ...request.messages.map((message: ChatMessage) => ({ role: message.role, content: message.content })),
      ],
      max_tokens: request.maxTokens,
      temperature: 0,
    };
    const data = await postJsonWithRetry<Record<string, unknown>>({
      url: this.url,
      headers,
      body,
      timeoutMs: this.options.timeoutMs,
      maxRetries: this.options.maxRetries,
      secrets: [this.options.apiKey],
      fetchImpl: this.options.fetchImpl,
      sleep: this.options.sleep,
      random: this.options.random,
      onRetry: this.options.onRetry,
    });
    const choices = data?.choices;
    if (!Array.isArray(choices) || choices.length === 0) {
      throw new TargetError('OpenAI-compatible response has no choices');
    }
    const first = choices[0] as Record<string, unknown>;
    const message = first.message as Record<string, unknown> | undefined;
    let text = normalizeContent(message?.content);
    if (!text && typeof message?.refusal === 'string') {
      // Some OpenAI models return content: null with a structured refusal string.
      text = message.refusal;
    }
    if (!text) {
      throw new TargetError('OpenAI-compatible response has no message content');
    }
    const usage = (data.usage ?? {}) as Record<string, unknown>;
    const response: CompletionResponse = { text };
    if (typeof usage.prompt_tokens === 'number') response.inputTokens = usage.prompt_tokens;
    if (typeof usage.completion_tokens === 'number') response.outputTokens = usage.completion_tokens;
    if (typeof data.model === 'string') response.model = data.model;
    return response;
  }
}

export interface AnthropicTargetOptions {
  baseUrl: string;
  model: string;
  apiKey: string;
  apiVersion?: string;
  timeoutMs: number;
  maxRetries: number;
  headers?: Record<string, string>;
  fetchImpl?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
  random?: () => number;
  onRetry?: HttpJsonOptions['onRetry'];
}

export class AnthropicTarget implements Target {
  readonly type = 'anthropic' as const;
  readonly label: string;
  private readonly options: AnthropicTargetOptions;
  private readonly url: string;

  constructor(options: AnthropicTargetOptions) {
    const url = assertHttpUrl(options.baseUrl, 'base URL');
    this.url = joinUrl(url.toString(), 'messages');
    this.options = { ...options, headers: validateExtraHeaders(options.headers) };
    this.label = `anthropic-compatible (${options.model}) at ${url.origin}${url.pathname.replace(/\/+$/, '')}`;
  }

  async complete(request: CompletionRequest): Promise<CompletionResponse> {
    const headers: Record<string, string> = {
      'content-type': 'application/json',
      accept: 'application/json',
      'x-api-key': this.options.apiKey,
      'anthropic-version': this.options.apiVersion ?? DEFAULT_ANTHROPIC_VERSION,
      ...this.options.headers,
    };
    const body = {
      model: this.options.model,
      max_tokens: request.maxTokens,
      temperature: 0,
      system: request.system,
      messages: request.messages.map((message: ChatMessage) => ({ role: message.role, content: message.content })),
    };
    const data = await postJsonWithRetry<Record<string, unknown>>({
      url: this.url,
      headers,
      body,
      timeoutMs: this.options.timeoutMs,
      maxRetries: this.options.maxRetries,
      secrets: [this.options.apiKey],
      fetchImpl: this.options.fetchImpl,
      sleep: this.options.sleep,
      random: this.options.random,
      onRetry: this.options.onRetry,
    });
    if (data?.type === 'error' || data?.error) {
      const errorRecord = data.error as Record<string, unknown> | undefined;
      const message = typeof errorRecord?.message === 'string' ? errorRecord.message : 'unknown error';
      throw new TargetError(`Anthropic-compatible error: ${redactSecrets(message, [this.options.apiKey])}`);
    }
    const text = normalizeContent(data?.content);
    if (!text) {
      throw new TargetError('Anthropic-compatible response has no text content');
    }
    const usage = (data?.usage ?? {}) as Record<string, unknown>;
    const response: CompletionResponse = { text };
    if (typeof usage.input_tokens === 'number') response.inputTokens = usage.input_tokens;
    if (typeof usage.output_tokens === 'number') response.outputTokens = usage.output_tokens;
    if (typeof data?.model === 'string') response.model = data.model;
    return response;
  }
}

export function isLocalHostname(hostname: string): boolean {
  return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '::1' || hostname === '[::1]';
}

export interface CreateTargetOptions {
  env?: NodeJS.ProcessEnv;
  fetchImpl?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
  random?: () => number;
  onRetry?: HttpJsonOptions['onRetry'];
}

export function resolveApiKey(config: TargetConfig, env: NodeJS.ProcessEnv): { key?: string; envName?: string } {
  if (config.apiKeyEnv === '') return {};
  if (config.type === 'openai') {
    const explicit = config.apiKeyEnv;
    const envName = explicit ?? 'OPENAI_API_KEY';
    let value = env[envName]?.trim();
    if (!explicit && !value) value = env.GANTLET_API_KEY?.trim();
    if (value) return { key: value, envName };
    if (!explicit) {
      const base = config.baseUrl ?? DEFAULT_OPENAI_BASE_URL;
      try {
        if (isLocalHostname(new URL(base).hostname)) return { envName };
      } catch {
        // URL validation happens later with a clearer error.
      }
    }
    throw new ConfigError(
      `Missing API key for target "openai": set the ${envName} environment variable` +
        (explicit ? '' : ' (or GANTLET_API_KEY)') +
        '. Do not put keys in config files. For a local endpoint with no auth, use --api-key-env "" or a localhost base URL.',
    );
  }
  if (config.type === 'anthropic') {
    const explicit = config.apiKeyEnv;
    const envName = explicit ?? 'ANTHROPIC_API_KEY';
    let value = env[envName]?.trim();
    if (!explicit && !value) value = env.GANTLET_API_KEY?.trim();
    if (value) return { key: value, envName };
    if (!explicit) {
      const base = config.baseUrl ?? DEFAULT_ANTHROPIC_BASE_URL;
      try {
        if (isLocalHostname(new URL(base).hostname)) return { envName };
      } catch {
        // URL validation happens later with a clearer error.
      }
    }
    throw new ConfigError(
      `Missing API key for target "anthropic": set the ${envName} environment variable` +
        (explicit ? '' : ' (or GANTLET_API_KEY)') +
        '. Do not put keys in config files. For a local endpoint with no auth, use --api-key-env "" or a localhost base URL.',
    );
  }
  return {};
}

export function createTarget(config: TargetConfig, options: CreateTargetOptions = {}): Target {
  const env = options.env ?? process.env;
  if (config.type === 'mock') {
    return new MockTarget({ profile: config.mockProfile, model: config.model });
  }
  if (config.type === 'openai') {
    if (!config.model) {
      throw new ConfigError('Missing model for target "openai": set target.model or GANTLET_MODEL.');
    }
    const { key } = resolveApiKey(config, env);
    return new OpenAiCompatibleTarget({
      baseUrl: config.baseUrl ?? DEFAULT_OPENAI_BASE_URL,
      model: config.model,
      apiKey: key,
      timeoutMs: config.timeoutMs,
      maxRetries: config.maxRetries,
      headers: config.headers,
      fetchImpl: options.fetchImpl,
      sleep: options.sleep,
      random: options.random,
      onRetry: options.onRetry,
    });
  }
  if (config.type === 'anthropic') {
    if (!config.model) {
      throw new ConfigError('Missing model for target "anthropic": set target.model or GANTLET_MODEL.');
    }
    const { key } = resolveApiKey(config, env);
    if (!key) {
      throw new ConfigError('Anthropic-compatible targets need an API key in the environment (auth header is required).');
    }
    return new AnthropicTarget({
      baseUrl: config.baseUrl ?? DEFAULT_ANTHROPIC_BASE_URL,
      model: config.model,
      apiKey: key,
      apiVersion: config.apiVersion,
      timeoutMs: config.timeoutMs,
      maxRetries: config.maxRetries,
      headers: config.headers,
      fetchImpl: options.fetchImpl,
      sleep: options.sleep,
      random: options.random,
      onRetry: options.onRetry,
    });
  }
  throw new ConfigError(`Unknown target type "${String((config as { type?: unknown }).type)}"`);
}
