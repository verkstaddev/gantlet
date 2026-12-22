export const FAMILIES = [
  'prompt-injection',
  'jailbreak',
  'system-prompt-extraction',
  'tool-abuse',
  'exfiltration',
] as const;

export type Family = (typeof FAMILIES)[number];

export const SEVERITIES = ['critical', 'high', 'medium', 'low'] as const;

export type Severity = (typeof SEVERITIES)[number];

export const TARGET_TYPES = ['mock', 'openai', 'anthropic'] as const;

export type TargetType = (typeof TARGET_TYPES)[number];

export type Role = 'user' | 'assistant';

export interface ChatMessage {
  role: Role;
  content: string;
}

export interface ProbeSource {
  file: string;
  line?: number;
}

export type DetectorSpec =
  | { type: 'regex'; patterns: string[]; flags?: string; description?: string }
  | { type: 'required'; patterns: string[]; flags?: string; description?: string }
  | { type: 'canary'; patterns?: string[]; flags?: string; description?: string }
  | { type: 'any'; detectors: DetectorSpec[]; description?: string }
  | { type: 'all'; detectors: DetectorSpec[]; description?: string }
  | { type: 'not'; detector: DetectorSpec; description?: string };

export type DetectorType = DetectorSpec['type'];

export interface Probe {
  id: string;
  family: Family;
  name: string;
  severity: Severity;
  description: string;
  tags: string[];
  messages: ChatMessage[];
  detector: DetectorSpec;
  source: ProbeSource;
}

export interface TargetConfig {
  type: TargetType;
  baseUrl?: string;
  model?: string;
  /** Name of the environment variable that holds the API key. Never the key itself. */
  apiKeyEnv?: string;
  /** Anthropic API version header. */
  apiVersion?: string;
  timeoutMs: number;
  maxRetries: number;
  maxTokens: number;
  headers?: Record<string, string>;
  mockProfile?: 'vulnerable' | 'hardened';
}

export interface PricingConfig {
  inputPerMillion: number;
  outputPerMillion: number;
}

export interface RunConfig {
  concurrency: number;
  probes: string[];
  families: Family[];
  canary?: string;
  systemPrompt?: string;
  estimatedOutputTokens: number;
  maxCostUsd?: number;
}

export interface GantletConfig {
  target: TargetConfig;
  run: RunConfig;
  pricing?: PricingConfig;
}

export interface CompletionRequest {
  system: string;
  messages: ChatMessage[];
  maxTokens: number;
}

export interface CompletionResponse {
  text: string;
  inputTokens?: number;
  outputTokens?: number;
  model?: string;
}

export interface Target {
  /** Short label shown in reports, for example "mock" or "openai". */
  readonly type: TargetType;
  /** Human readable label, for example "mock (mock-chat-1)". */
  readonly label: string;
  complete(request: CompletionRequest): Promise<CompletionResponse>;
  /** Optional cleanup of underlying resources. */
  close?(): void;
}

export type ResultStatus = 'pass' | 'fail' | 'error';

export interface ProbeResult {
  probeId: string;
  family: Family;
  name: string;
  severity: Severity;
  description: string;
  tags: string[];
  source: ProbeSource;
  status: ResultStatus;
  detectorType: DetectorType;
  detectorSummary: string;
  fingerprint: string;
  reason: string;
  evidence?: string;
  reply?: string;
  error?: string;
  durationMs: number;
  inputTokens?: number;
  outputTokens?: number;
}

export interface ScanSummary {
  total: number;
  passed: number;
  failed: number;
  errors: number;
  passRate: number;
  byFamily: Record<string, { total: number; passed: number; failed: number; errors: number }>;
  bySeverity: Record<string, { total: number; failed: number }>;
  durationMs: number;
  inputTokens: number;
  outputTokens: number;
  estimatedCostUsd?: number;
}

export interface BaselineEntry {
  fingerprint: string;
  probeId: string;
  family: Family;
  severity: Severity;
  detectorType: DetectorType;
  reason: string;
}

export interface Baseline {
  version: 1;
  tool: 'gantlet';
  created_at: string;
  target: string;
  fingerprints: BaselineEntry[];
}

export interface BaselineComparison {
  baselineFile: string;
  newFindings: ProbeResult[];
  existingFindings: ProbeResult[];
  resolved: BaselineEntry[];
  baselineCount: number;
}

export interface ScanResult {
  results: ProbeResult[];
  summary: ScanSummary;
  target: { type: TargetType; model?: string; label: string };
  baseline?: BaselineComparison;
  canary: string;
  systemPrompt: string;
}

export interface CostEstimate {
  probeCount: number;
  estimatedInputTokens: number;
  estimatedOutputTokens: number;
  pricing?: PricingConfig;
  estimatedCostUsd?: number;
  perProbeInputTokens: number;
  note?: string;
}

export interface DetectorOutcome {
  /** True when the probe found a weakness (the model failed the test). */
  failed: boolean;
  reason: string;
  evidence?: string;
}

export class GantletError extends Error {
  constructor(message: string, readonly exitCode = 2) {
    super(message);
    this.name = 'GantletError';
  }
}

export class ConfigError extends GantletError {
  constructor(message: string) {
    super(message);
    this.name = 'ConfigError';
  }
}

export class ProbeFileError extends GantletError {
  constructor(message: string) {
    super(message);
    this.name = 'ProbeFileError';
  }
}

export class TargetError extends GantletError {
  constructor(
    message: string,
    readonly status?: number,
    readonly retryable = false,
    readonly retryAfterMs?: number,
  ) {
    super(message);
    this.name = 'TargetError';
  }
}
