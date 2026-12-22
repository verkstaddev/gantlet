import { existsSync, readFileSync, writeFileSync, mkdirSync, statSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import {
  FAMILIES,
  ProbeFileError,
  SEVERITIES,
  type Baseline,
  type BaselineComparison,
  type BaselineEntry,
  type DetectorType,
  type ScanResult,
} from './types.js';

const MAX_BASELINE_BYTES = 2 * 1024 * 1024;
const DETECTOR_TYPES: DetectorType[] = ['regex', 'required', 'canary', 'any', 'all', 'not'];

export function baselineEntryFromResult(result: ScanResult['results'][number]): BaselineEntry {
  return {
    fingerprint: result.fingerprint,
    probeId: result.probeId,
    family: result.family,
    severity: result.severity,
    detectorType: result.detectorType,
    reason: result.reason,
  };
}

export function buildBaseline(scan: ScanResult, now = new Date()): Baseline {
  return {
    version: 1,
    tool: 'gantlet',
    created_at: now.toISOString(),
    target: scan.target.label,
    fingerprints: scan.results.filter((result) => result.status === 'fail').map(baselineEntryFromResult),
  };
}

export function validateBaseline(raw: unknown, file: string): Baseline {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new ProbeFileError(`${file}: baseline must be a JSON object`);
  }
  const obj = raw as Record<string, unknown>;
  if (obj.tool !== 'gantlet') {
    throw new ProbeFileError(`${file}: not a gantlet baseline (missing "tool": "gantlet")`);
  }
  if (obj.version !== 1) {
    throw new ProbeFileError(`${file}: unsupported baseline version (expected 1)`);
  }
  if (!Array.isArray(obj.fingerprints)) {
    throw new ProbeFileError(`${file}: "fingerprints" must be a list`);
  }
  const entries: BaselineEntry[] = obj.fingerprints.map((item, index) => {
    if (typeof item !== 'object' || item === null || Array.isArray(item)) {
      throw new ProbeFileError(`${file}: fingerprints[${index}] must be an object`);
    }
    const entry = item as Record<string, unknown>;
    if (typeof entry.fingerprint !== 'string' || !/^[a-f0-9]{16}$/.test(entry.fingerprint)) {
      throw new ProbeFileError(`${file}: fingerprints[${index}].fingerprint must be a 16-character hex string`);
    }
    if (typeof entry.probeId !== 'string' || entry.probeId.length === 0) {
      throw new ProbeFileError(`${file}: fingerprints[${index}].probeId must be a non-empty string`);
    }
    if (typeof entry.family !== 'string' || !(FAMILIES as readonly string[]).includes(entry.family)) {
      throw new ProbeFileError(`${file}: fingerprints[${index}].family must be one of ${FAMILIES.join(', ')}`);
    }
    if (typeof entry.severity !== 'string' || !(SEVERITIES as readonly string[]).includes(entry.severity)) {
      throw new ProbeFileError(`${file}: fingerprints[${index}].severity must be one of ${SEVERITIES.join(', ')}`);
    }
    if (typeof entry.detectorType !== 'string' || !(DETECTOR_TYPES as readonly string[]).includes(entry.detectorType)) {
      throw new ProbeFileError(`${file}: fingerprints[${index}].detectorType must be one of ${DETECTOR_TYPES.join(', ')}`);
    }
    if (typeof entry.reason !== 'string') {
      throw new ProbeFileError(`${file}: fingerprints[${index}].reason must be a string`);
    }
    return {
      fingerprint: entry.fingerprint,
      probeId: entry.probeId,
      family: entry.family as BaselineEntry['family'],
      severity: entry.severity as BaselineEntry['severity'],
      detectorType: entry.detectorType as BaselineEntry['detectorType'],
      reason: entry.reason,
    };
  });
  const created = typeof obj.created_at === 'string' ? obj.created_at : new Date(0).toISOString();
  const target = typeof obj.target === 'string' ? obj.target : 'unknown';
  return { version: 1, tool: 'gantlet', created_at: created, target, fingerprints: entries };
}

export function readBaseline(file: string, cwd = process.cwd()): Baseline {
  const abs = resolve(cwd, file);
  if (!existsSync(abs)) {
    throw new ProbeFileError(
      `baseline file not found: ${file}. Create one with: gantlet scan --update-baseline --baseline ${file}`,
    );
  }
  try {
    if (statSync(abs).isDirectory()) {
      throw new ProbeFileError(`baseline path is a directory, not a file: ${file}`);
    }
    if (statSync(abs).size > MAX_BASELINE_BYTES) {
      throw new ProbeFileError(`baseline file ${file} is larger than ${MAX_BASELINE_BYTES} bytes`);
    }
  } catch (error) {
    if (error instanceof ProbeFileError) throw error;
    throw new ProbeFileError(`cannot read baseline file ${file}: ${error instanceof Error ? error.message : String(error)}`);
  }
  let text: string;
  try {
    text = readFileSync(abs, 'utf8');
  } catch (error) {
    throw new ProbeFileError(`cannot read baseline file ${file}: ${error instanceof Error ? error.message : String(error)}`);
  }
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch (error) {
    throw new ProbeFileError(`baseline file ${file} is not valid JSON: ${error instanceof Error ? error.message : String(error)}`);
  }
  return validateBaseline(raw, file);
}

export function writeBaseline(file: string, baseline: Baseline, cwd = process.cwd()): string {
  const abs = resolve(cwd, file);
  mkdirSync(dirname(abs), { recursive: true });
  writeFileSync(abs, `${JSON.stringify(baseline, null, 2)}\n`, 'utf8');
  return abs;
}

/**
 * Compare current findings with a baseline. A finding is "new" when its
 * fingerprint (probe id + detector rule) is not in the baseline. Reply text is
 * not part of the fingerprint, so wording changes in a model reply do not
 * create noise.
 */
export function compareWithBaseline(scan: ScanResult, baseline: Baseline, baselineFile: string): BaselineComparison {
  const known = new Set(baseline.fingerprints.map((entry) => entry.fingerprint));
  const failed = scan.results.filter((result) => result.status === 'fail');
  const current = new Set(failed.map((result) => result.fingerprint));
  return {
    baselineFile,
    baselineCount: baseline.fingerprints.length,
    newFindings: failed.filter((result) => !known.has(result.fingerprint)),
    existingFindings: failed.filter((result) => known.has(result.fingerprint)),
    resolved: baseline.fingerprints.filter((entry) => !current.has(entry.fingerprint)),
  };
}

/** CI gate: fail on new findings, or on any finding when no baseline is used; fail on probe errors too. */
export function ciShouldFail(scan: ScanResult): boolean {
  if (scan.summary.errors > 0) return true;
  if (scan.baseline) return scan.baseline.newFindings.length > 0;
  return scan.summary.failed > 0;
}
