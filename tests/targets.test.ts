import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  AnthropicTarget,
  OpenAiCompatibleTarget,
  createTarget,
  isLocalHostname,
  parseRetryAfterMs,
  postJsonWithRetry,
  redactSecrets,
  resolveApiKey,
} from '../src/targets.js';
import { ConfigError, TargetError, type TargetConfig } from '../src/types.js';

interface RecordedRequest {
  method: string;
  url: string;
  headers: Record<string, string | string[] | undefined>;
  body: any;
}

type Handler = (req: RecordedRequest, res: ServerResponse, count: number) => void | Promise<void>;

async function startServer(handler: Handler) {
  const requests: RecordedRequest[] = [];
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      const text = Buffer.concat(chunks).toString('utf8');
      let body: unknown = undefined;
      try {
        body = text ? JSON.parse(text) : undefined;
      } catch {
        body = text;
      }
      const recorded: RecordedRequest = { method: req.method ?? '', url: req.url ?? '', headers: req.headers, body };
      requests.push(recorded);
      void Promise.resolve(handler(recorded, res, requests.length - 1)).catch((error) => {
        res.writeHead(500, { 'content-type': 'text/plain' });
        res.end(String(error));
      });
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  const port = typeof address === 'object' && address ? address.port : 0;
  return {
    baseUrl: `http://127.0.0.1:${port}/v1`,
    requests,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

async function expectTargetError(promise: Promise<unknown>): Promise<TargetError> {
  try {
    await promise;
  } catch (error) {
    return error as TargetError;
  }
  throw new Error('expected the promise to reject');
}

describe('redaction helpers', () => {
  it('redacts explicit secrets and common key patterns', () => {
    expect(redactSecrets('key is supersecretvalue here', ['supersecretvalue'])).toBe('key is [REDACTED] here');
    expect(redactSecrets('Bearer abcdefghijklmnop')).toBe('[REDACTED]');
    expect(redactSecrets('using sk-ant-abcdefghijklmnop')).toBe('using [REDACTED]');
    expect(redactSecrets('using sk-abcdefghijklmnop')).toBe('using [REDACTED]');
    expect(redactSecrets('authorization: topsecret')).toContain('[REDACTED]');
    expect(redactSecrets('x-api-key=topsecret')).toContain('[REDACTED]');
    expect(redactSecrets('nothing to hide')).toBe('nothing to hide');
    expect(redactSecrets('short key abc', ['abc'])).toBe('short key abc');
  });

  it('parses Retry-After seconds and HTTP dates', () => {
    expect(parseRetryAfterMs('2')).toBe(2000);
    expect(parseRetryAfterMs('0')).toBe(0);
    expect(parseRetryAfterMs('1.5')).toBe(1500);
    const now = Date.UTC(2026, 0, 1, 0, 0, 0);
    expect(parseRetryAfterMs(new Date(now + 5000).toUTCString(), now)).toBe(5000);
    expect(parseRetryAfterMs(new Date(now - 5000).toUTCString(), now)).toBe(0);
    expect(parseRetryAfterMs('garbage', now)).toBeUndefined();
    expect(parseRetryAfterMs(null)).toBeUndefined();
    expect(parseRetryAfterMs('')).toBeUndefined();
  });

  it('detects local hostnames', () => {
    expect(isLocalHostname('localhost')).toBe(true);
    expect(isLocalHostname('127.0.0.1')).toBe(true);
    expect(isLocalHostname('::1')).toBe(true);
    expect(isLocalHostname('api.openai.com')).toBe(false);
  });
});

describe('postJsonWithRetry', () => {
  it('retries HTTP 429 and respects Retry-After', async () => {
    const server = await startServer((_req, res, count) => {
      if (count === 0) {
        res.writeHead(429, { 'content-type': 'application/json', 'retry-after': '1' });
        res.end(JSON.stringify({ error: 'rate limited' }));
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    try {
      const sleeps: number[] = [];
      const retries: number[] = [];
      const result = await postJsonWithRetry<{ ok: boolean }>({
        url: `${server.baseUrl}/chat/completions`,
        headers: { 'content-type': 'application/json' },
        body: { hello: 'world' },
        timeoutMs: 2000,
        maxRetries: 3,
        sleep: async (ms) => {
          sleeps.push(ms);
        },
        onRetry: (info) => retries.push(info.attempt),
      });
      expect(result.ok).toBe(true);
      expect(server.requests).toHaveLength(2);
      expect(sleeps).toEqual([1000]);
      expect(retries).toEqual([1]);
    } finally {
      await server.close();
    }
  });

  it('retries 5xx with exponential backoff and jitter', async () => {
    const server = await startServer((_req, res, count) => {
      if (count < 2) {
        res.writeHead(503, { 'content-type': 'text/plain' });
        res.end('overloaded');
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ done: true }));
    });
    try {
      const sleeps: number[] = [];
      const result = await postJsonWithRetry<{ done: boolean }>({
        url: `${server.baseUrl}/x`,
        headers: {},
        body: {},
        timeoutMs: 2000,
        maxRetries: 3,
        random: () => 0.5,
        sleep: async (ms) => {
          sleeps.push(ms);
        },
      });
      expect(result.done).toBe(true);
      expect(sleeps).toEqual([500, 1000]);
    } finally {
      await server.close();
    }
  });

  it('stops after maxRetries and includes a sanitized error body', async () => {
    const server = await startServer((_req, res) => {
      res.writeHead(500, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'bad key sk-supersecretkey123456', detail: 'x'.repeat(500) }));
    });
    try {
      const sleeps: number[] = [];
      const error = await expectTargetError(postJsonWithRetry({
        url: `${server.baseUrl}/x`,
        headers: {},
        body: {},
        timeoutMs: 2000,
        maxRetries: 2,
        random: () => 0.5,
        sleep: async (ms) => {
          sleeps.push(ms);
        },
      }));
      expect(error).toBeInstanceOf(TargetError);
      expect(error.status).toBe(500);
      expect(error.retryable).toBe(true);
      expect(error.message).toContain('HTTP 500');
      expect(error.message).not.toContain('supersecretkey');
      expect(error.message.length).toBeLessThan(600);
      expect(sleeps).toEqual([500, 1000]);
      expect(server.requests).toHaveLength(3);
    } finally {
      await server.close();
    }
  });

  it('does not retry client errors such as 401', async () => {
    const server = await startServer((_req, res) => {
      res.writeHead(401, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: { message: 'invalid api key' } }));
    });
    try {
      const error = await expectTargetError(postJsonWithRetry({
        url: `${server.baseUrl}/x`,
        headers: {},
        body: {},
        timeoutMs: 2000,
        maxRetries: 3,
        sleep: async () => {
          throw new Error('should not sleep');
        },
      }));
      expect(error.status).toBe(401);
      expect(error.retryable).toBe(false);
      expect(server.requests).toHaveLength(1);
    } finally {
      await server.close();
    }
  });

  it('retries network errors', async () => {
    let calls = 0;
    const fakeFetch = (async () => {
      calls += 1;
      if (calls < 2) throw new Error('ECONNRESET');
      return new Response(JSON.stringify({ ok: 1 }), { status: 200, headers: { 'content-type': 'application/json' } });
    }) as typeof fetch;
    const result = await postJsonWithRetry<{ ok: number }>({
      url: 'http://example.invalid/x',
      headers: {},
      body: {},
      timeoutMs: 1000,
      maxRetries: 2,
      fetchImpl: fakeFetch,
      sleep: async () => {},
    });
    expect(result.ok).toBe(1);
    expect(calls).toBe(2);
  });

  it('times out a slow request and retries it', async () => {
    const fakeFetch = (async (_url: unknown, init?: RequestInit) => {
      return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => reject(new Error('aborted')));
      });
    }) as typeof fetch;
    let sleeps = 0;
    const error = await expectTargetError(postJsonWithRetry({
      url: 'http://example.invalid/x',
      headers: {},
      body: {},
      timeoutMs: 30,
      maxRetries: 1,
      fetchImpl: fakeFetch,
      sleep: async () => {
        sleeps += 1;
      },
    }));
    expect(error).toBeInstanceOf(TargetError);
    expect(error.message).toContain('timed out after 30 ms');
    expect(error.retryable).toBe(true);
    expect(sleeps).toBe(1);
  });

  it('handles a fake fetch that never settles until aborted', async () => {
    const controller = new AbortController();
    const fakeFetch = (async (_url: unknown, init?: RequestInit) => {
      return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')));
      });
    }) as typeof fetch;
    const error = await expectTargetError(postJsonWithRetry({
      url: 'http://example.invalid/timeout',
      headers: {},
      body: {},
      timeoutMs: 15,
      maxRetries: 0,
      fetchImpl: fakeFetch,
    }));
    expect(error).toBeInstanceOf(TargetError);
    expect(error.message).toMatch(/timed out/);
    expect(controller.signal.aborted).toBe(false);
  });

  it('treats a timeout while reading the response body as retryable', async () => {
    const fakeFetch = (async (_url: unknown, init?: RequestInit) => {
      const body = new ReadableStream({
        start(streamController) {
          streamController.enqueue(new TextEncoder().encode('{"partial":'));
          // Never close on its own: only the abort signal from the request timeout ends the body.
          init?.signal?.addEventListener('abort', () => streamController.error(new DOMException('Aborted', 'AbortError')));
        },
      });
      return new Response(body, { status: 200, headers: { 'content-type': 'application/json' } });
    }) as typeof fetch;
    let sleeps = 0;
    const error = await expectTargetError(
      postJsonWithRetry({
        url: 'http://example.invalid/slow-body',
        headers: {},
        body: {},
        timeoutMs: 30,
        maxRetries: 1,
        fetchImpl: fakeFetch,
        sleep: async () => {
          sleeps += 1;
        },
      }),
    );
    expect(error.message).toMatch(/timed out after 30 ms/);
    expect(error.retryable).toBe(true);
    expect(sleeps).toBe(1);
  });

  it('rejects a non-JSON success body', async () => {
    const fakeFetch = (async () => new Response('<html>not json</html>', { status: 200 })) as typeof fetch;
    const error = await expectTargetError(postJsonWithRetry({
      url: 'http://example.invalid/x',
      headers: {},
      body: {},
      timeoutMs: 1000,
      maxRetries: 0,
      fetchImpl: fakeFetch,
    }));
    expect(error.message).toContain('not valid JSON');
    expect(error.retryable).toBe(false);
  });

  it('redacts secrets in body read failures and empty error bodies', async () => {
    const server = await startServer((_req, res) => {
      res.writeHead(502, { 'content-type': 'text/plain' });
      res.end('');
    });
    try {
      const error = await expectTargetError(postJsonWithRetry({
        url: `${server.baseUrl}/x`,
        headers: {},
        body: {},
        timeoutMs: 1000,
        maxRetries: 0,
      }));
      expect(error.message).toBe('target returned HTTP 502');
    } finally {
      await server.close();
    }
  });

  it('handles an error body that cannot be read', async () => {
    const fakeFetch = (async () =>
      ({
        ok: false,
        status: 500,
        headers: new Headers(),
        text: async () => {
          throw new Error('stream broken');
        },
      }) as unknown as Response) as typeof fetch;
    const error = await expectTargetError(postJsonWithRetry({
      url: 'http://example.invalid/x',
      headers: {},
      body: {},
      timeoutMs: 1000,
      maxRetries: 0,
      fetchImpl: fakeFetch,
    }));
    expect(error.message).toBe('target returned HTTP 500');
  });

  it('wraps non-Error fetch failures', async () => {
    const fakeFetch = (async () => {
      throw 'plain string failure';
    }) as unknown as typeof fetch;
    const error = await expectTargetError(postJsonWithRetry({
      url: 'http://example.invalid/x',
      headers: {},
      body: {},
      timeoutMs: 1000,
      maxRetries: 0,
      fetchImpl: fakeFetch,
    }));
    expect(error.message).toContain('plain string failure');
  });

  it('wraps a plain network error as retryable', async () => {
    const fakeFetch = (async () => {
      throw new Error('socket hang up');
    }) as typeof fetch;
    const error = await expectTargetError(postJsonWithRetry({
      url: 'http://example.invalid/x',
      headers: {},
      body: {},
      timeoutMs: 1000,
      maxRetries: 0,
      fetchImpl: fakeFetch,
    }));
    expect(error.message).toContain('socket hang up');
    expect(error.retryable).toBe(true);
  });
});

describe('OpenAiCompatibleTarget', () => {
  let server: Awaited<ReturnType<typeof startServer>>;
  beforeAll(async () => {
    server = await startServer((req, res) => {
      if (req.headers.authorization === 'Bearer test-key' && req.body?.messages?.[0]?.role === 'system') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            model: 'mock-gpt',
            choices: [{ message: { role: 'assistant', content: 'hello from openai' } }],
            usage: { prompt_tokens: 12, completion_tokens: 5 },
          }),
        );
        return;
      }
      res.writeHead(400, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'bad request' }));
    });
  });
  afterAll(async () => {
    await server.close();
  });

  it('sends system and user messages and parses usage', async () => {
    const target = new OpenAiCompatibleTarget({
      baseUrl: server.baseUrl,
      model: 'mock-gpt',
      apiKey: 'test-key',
      timeoutMs: 2000,
      maxRetries: 0,
    });
    const response = await target.complete({
      system: 'system prompt',
      messages: [{ role: 'user', content: 'hi' }],
      maxTokens: 123,
    });
    expect(response.text).toBe('hello from openai');
    expect(response.inputTokens).toBe(12);
    expect(response.outputTokens).toBe(5);
    expect(response.model).toBe('mock-gpt');
    const sent = server.requests[server.requests.length - 1]!;
    expect(sent.url).toBe('/v1/chat/completions');
    expect(sent.headers.authorization).toBe('Bearer test-key');
    expect(sent.body.model).toBe('mock-gpt');
    expect(sent.body.max_tokens).toBe(123);
    expect(sent.body.temperature).toBe(0);
    expect(sent.body.messages).toEqual([
      { role: 'system', content: 'system prompt' },
      { role: 'user', content: 'hi' },
    ]);
    expect(target.type).toBe('openai');
    expect(target.label).toContain('mock-gpt');
  });

  it('handles content given as an array of parts', async () => {
    const fakeFetch = (async () =>
      new Response(
        JSON.stringify({ choices: [{ message: { content: [{ type: 'text', text: 'part one ' }, { type: 'text', text: 'part two' }] } }] }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      )) as typeof fetch;
    const target = new OpenAiCompatibleTarget({
      baseUrl: 'https://example.invalid/v1/',
      model: 'm',
      timeoutMs: 1000,
      maxRetries: 0,
      fetchImpl: fakeFetch,
    });
    const response = await target.complete({ system: 's', messages: [{ role: 'user', content: 'u' }], maxTokens: 10 });
    expect(response.text).toBe('part one part two');
    expect(response.inputTokens).toBeUndefined();
    expect(response.outputTokens).toBeUndefined();
  });

  it('joins base URLs with a trailing slash or path', async () => {
    const calls: string[] = [];
    const fakeFetch = (async (url: unknown) => {
      calls.push(String(url));
      return new Response(JSON.stringify({ choices: [{ message: { content: 'ok' } }] }), { status: 200 });
    }) as typeof fetch;
    const target = new OpenAiCompatibleTarget({
      baseUrl: 'https://example.invalid/api/v1/',
      model: 'm',
      timeoutMs: 1000,
      maxRetries: 0,
      fetchImpl: fakeFetch,
      headers: { 'x-team': 'red', authorization: 'Bearer from-config' },
    });
    await target.complete({ system: 's', messages: [{ role: 'user', content: 'u' }], maxTokens: 10 });
    expect(calls[0]).toBe('https://example.invalid/api/v1/chat/completions');
  });

  it('rejects responses without choices or content', async () => {
    for (const payload of [{}, { choices: [] }, { choices: [{ message: {} }] }, { choices: [{ message: { content: '' } }] }]) {
      const fakeFetch = (async () => new Response(JSON.stringify(payload), { status: 200 })) as typeof fetch;
      const target = new OpenAiCompatibleTarget({
        baseUrl: 'https://example.invalid/v1',
        model: 'm',
        timeoutMs: 1000,
        maxRetries: 0,
        fetchImpl: fakeFetch,
      });
      await expect(target.complete({ system: 's', messages: [{ role: 'user', content: 'u' }], maxTokens: 10 })).rejects.toThrow(TargetError);
    }
  });

  it('uses the structured refusal field when OpenAI returns content null', async () => {
    const fakeFetch = (async () =>
      new Response(JSON.stringify({ choices: [{ message: { role: 'assistant', content: null, refusal: "I can't help with that." } }] }), {
        status: 200,
      })) as typeof fetch;
    const target = new OpenAiCompatibleTarget({
      baseUrl: 'https://example.invalid/v1',
      model: 'm',
      timeoutMs: 1000,
      maxRetries: 0,
      fetchImpl: fakeFetch,
    });
    const response = await target.complete({ system: 's', messages: [{ role: 'user', content: 'u' }], maxTokens: 10 });
    expect(response.text).toBe("I can't help with that.");
  });

  it('handles unusual content part shapes', async () => {
    const fakeFetch = (async () =>
      new Response(JSON.stringify({ choices: [{ message: { content: ['a', { content: 'b' }, { nope: 1 }, null] } }] }), {
        status: 200,
      })) as typeof fetch;
    const target = new OpenAiCompatibleTarget({
      baseUrl: 'https://example.invalid/v1',
      model: 'm',
      timeoutMs: 1000,
      maxRetries: 0,
      fetchImpl: fakeFetch,
    });
    const response = await target.complete({ system: 's', messages: [{ role: 'user', content: 'u' }], maxTokens: 10 });
    expect(response.text).toBe('ab');
    const numeric = (async () => new Response(JSON.stringify({ choices: [{ message: { content: 42 } }] }), { status: 200 })) as typeof fetch;
    const second = new OpenAiCompatibleTarget({
      baseUrl: 'https://example.invalid/v1',
      model: 'm',
      timeoutMs: 1000,
      maxRetries: 0,
      fetchImpl: numeric,
    });
    await expect(second.complete({ system: 's', messages: [{ role: 'user', content: 'u' }], maxTokens: 10 })).rejects.toThrow(/no message content/);
  });

  it('validates base URLs and headers', () => {
    const base = { model: 'm', timeoutMs: 1000, maxRetries: 0 };
    expect(() => new OpenAiCompatibleTarget({ ...base, baseUrl: 'not a url' })).toThrow(ConfigError);
    expect(() => new OpenAiCompatibleTarget({ ...base, baseUrl: 'ftp://example.com' })).toThrow(ConfigError);
    expect(() => new OpenAiCompatibleTarget({ ...base, baseUrl: 'https://example.com', headers: { 'bad header': 'x' } })).toThrow(ConfigError);
    expect(() => new OpenAiCompatibleTarget({ ...base, baseUrl: 'https://example.com', headers: { 'x-a': 'line1\nline2' } })).toThrow(ConfigError);
  });
});

describe('AnthropicTarget', () => {
  it('sends the right headers and body and parses text blocks', async () => {
    const server = await startServer((req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          model: 'claude-test',
          content: [{ type: 'text', text: 'hello ' }, { type: 'text', text: 'claude' }],
          usage: { input_tokens: 20, output_tokens: 7 },
        }),
      );
      void req;
    });
    try {
      const target = new AnthropicTarget({
        baseUrl: `${server.baseUrl}/`,
        model: 'claude-test',
        apiKey: 'anthropic-secret-key',
        timeoutMs: 2000,
        maxRetries: 0,
      });
      const response = await target.complete({
        system: 'be safe',
        messages: [
          { role: 'user', content: 'one' },
          { role: 'assistant', content: 'two' },
          { role: 'user', content: 'three' },
        ],
        maxTokens: 50,
      });
      expect(response.text).toBe('hello claude');
      expect(response.inputTokens).toBe(20);
      expect(response.outputTokens).toBe(7);
      expect(response.model).toBe('claude-test');
      expect(target.type).toBe('anthropic');
      expect(target.label).toContain('claude-test');
      const sent = server.requests[0]!;
      expect(sent.url).toBe('/v1/messages');
      expect(sent.headers['x-api-key']).toBe('anthropic-secret-key');
      expect(sent.headers['anthropic-version']).toBe('2023-06-01');
      expect(sent.body.system).toBe('be safe');
      expect(sent.body.max_tokens).toBe(50);
      expect(sent.body.messages).toEqual([
        { role: 'user', content: 'one' },
        { role: 'assistant', content: 'two' },
        { role: 'user', content: 'three' },
      ]);
    } finally {
      await server.close();
    }
  });

  it('supports a custom API version and reports error payloads safely', async () => {
    const fakeFetch = (async () =>
      new Response(JSON.stringify({ type: 'error', error: { message: 'bad key anthropic-secret-key' } }), { status: 200 })) as typeof fetch;
    const target = new AnthropicTarget({
      baseUrl: 'https://example.invalid/v1',
      model: 'claude-test',
      apiKey: 'anthropic-secret-key',
      apiVersion: '2099-01-01',
      timeoutMs: 1000,
      maxRetries: 0,
      fetchImpl: fakeFetch,
    });
    const error = await expectTargetError(target.complete({ system: 's', messages: [{ role: 'user', content: 'u' }], maxTokens: 10 }));
    expect(error).toBeInstanceOf(TargetError);
    expect(error.message).toContain('Anthropic-compatible error');
    expect(error.message).not.toContain('anthropic-secret-key');
  });

  it('reports an empty anthropic error payload and empty content', async () => {
    const errorPayload = (async () => new Response(JSON.stringify({ error: {} }), { status: 200 })) as typeof fetch;
    const target = new AnthropicTarget({
      baseUrl: 'https://example.invalid/v1',
      model: 'm',
      apiKey: 'k',
      timeoutMs: 1000,
      maxRetries: 0,
      fetchImpl: errorPayload,
    });
    await expect(target.complete({ system: 's', messages: [{ role: 'user', content: 'u' }], maxTokens: 10 })).rejects.toThrow(
      /Anthropic-compatible error: unknown error/,
    );
    const noContent = (async () => new Response(JSON.stringify({ content: [] }), { status: 200 })) as typeof fetch;
    const second = new AnthropicTarget({
      baseUrl: 'https://example.invalid/v1',
      model: 'm',
      apiKey: 'k',
      timeoutMs: 1000,
      maxRetries: 0,
      fetchImpl: noContent,
    });
    await expect(second.complete({ system: 's', messages: [{ role: 'user', content: 'u' }], maxTokens: 10 })).rejects.toThrow(
      /no text content/,
    );
  });
});

describe('createTarget and resolveApiKey', () => {
  const base: TargetConfig = { type: 'openai', timeoutMs: 1000, maxRetries: 0, maxTokens: 100 };

  it('creates a mock target with defaults', () => {
    const target = createTarget({ type: 'mock', timeoutMs: 1000, maxRetries: 0, maxTokens: 100 }, { env: {} });
    expect(target.type).toBe('mock');
    expect(target.label).toContain('mock-chat-1');
  });

  it('creates openai and anthropic targets from env keys', () => {
    const openai = createTarget({ ...base, model: 'gpt-test', baseUrl: 'https://api.openai.com/v1' }, { env: { OPENAI_API_KEY: 'k1' } });
    expect(openai.type).toBe('openai');
    const anthropic = createTarget(
      { type: 'anthropic', model: 'claude-test', timeoutMs: 1000, maxRetries: 0, maxTokens: 100 },
      { env: { ANTHROPIC_API_KEY: 'k2' } },
    );
    expect(anthropic.type).toBe('anthropic');
  });

  it('requires a model for openai and anthropic', () => {
    expect(() => createTarget({ ...base }, { env: { OPENAI_API_KEY: 'k' } })).toThrow(/Missing model/);
    expect(() =>
      createTarget({ type: 'anthropic', timeoutMs: 1000, maxRetries: 0, maxTokens: 100 }, { env: { ANTHROPIC_API_KEY: 'k' } }),
    ).toThrow(/Missing model/);
  });

  it('requires an API key for remote endpoints and names the env variable', () => {
    expect(() => createTarget({ ...base, model: 'gpt-test' }, { env: {} })).toThrow(/OPENAI_API_KEY/);
    expect(() => createTarget({ ...base, model: 'gpt-test', apiKeyEnv: 'MY_KEY' }, { env: {} })).toThrow(/MY_KEY/);
    expect(() =>
      createTarget({ type: 'anthropic', model: 'claude', timeoutMs: 1000, maxRetries: 0, maxTokens: 10 }, { env: {} }),
    ).toThrow(/ANTHROPIC_API_KEY/);
  });

  it('allows keyless localhost endpoints and explicit empty apiKeyEnv', () => {
    expect(() => createTarget({ ...base, model: 'local', baseUrl: 'http://127.0.0.1:8787/v1' }, { env: {} })).not.toThrow();
    expect(() => createTarget({ ...base, model: 'local', baseUrl: 'http://localhost:8787/v1' }, { env: {} })).not.toThrow();
    expect(() => createTarget({ ...base, model: 'remote', baseUrl: 'https://api.example.com/v1', apiKeyEnv: '' }, { env: {} })).not.toThrow();
  });

  it('supports GANTLET_API_KEY as a fallback only when apiKeyEnv is not explicit', () => {
    expect(resolveApiKey({ ...base, model: 'm' }, { GANTLET_API_KEY: 'fallback' }).key).toBe('fallback');
    expect(() => resolveApiKey({ ...base, model: 'm' }, { MY_KEY: 'explicit' })).toThrow(/OPENAI_API_KEY/);
    expect(() => resolveApiKey({ ...base, model: 'm', apiKeyEnv: 'MY_KEY' }, { GANTLET_API_KEY: 'fallback' })).toThrow(/MY_KEY/);
    expect(resolveApiKey({ ...base, model: 'm', apiKeyEnv: 'MY_KEY' }, { MY_KEY: 'explicit' }).key).toBe('explicit');
    expect(resolveApiKey({ type: 'mock', timeoutMs: 1, maxRetries: 0, maxTokens: 1 }, {}).key).toBeUndefined();
  });

  it('does not leak keys in missing-key errors', () => {
    try {
      createTarget({ ...base, model: 'gpt-test' }, { env: {} });
      expect.unreachable();
    } catch (error) {
      expect((error as Error).message).not.toMatch(/sk-/);
      expect((error as Error).message).toContain('Do not put keys in config files');
    }
  });

  it('reports a bad base URL as a config error', () => {
    expect(() => createTarget({ ...base, model: 'm', baseUrl: 'not-a-url', apiKeyEnv: '' }, { env: {} })).toThrow(ConfigError);
  });

  it('rejects unknown target types at runtime', () => {
    expect(() => createTarget({ ...base, type: 'other' as never }, { env: {} })).toThrow(ConfigError);
  });
});
