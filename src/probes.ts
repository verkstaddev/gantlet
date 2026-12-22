import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { LineCounter, parseDocument, isSeq, isMap } from 'yaml';
import { validateDetector } from './detectors.js';
import {
  FAMILIES,
  ProbeFileError,
  SEVERITIES,
  type ChatMessage,
  type DetectorSpec,
  type Family,
  type Probe,
  type Severity,
} from './types.js';

export const PROBE_FILE_EXTENSIONS = ['.yaml', '.yml', '.json'] as const;
const PROBE_KEYS = new Set(['id', 'name', 'severity', 'description', 'tags', 'messages', 'detector']);
const FILE_KEYS = new Set(['version', 'family', 'description', 'probes']);
const ID_PATTERN = /^[a-z0-9][a-z0-9._-]{1,63}$/;
const MAX_FILE_BYTES = 2 * 1024 * 1024;
const MAX_MESSAGE_CHARS = 20_000;
const MAX_PROBES_PER_FILE = 500;

export function builtinProbesDir(): string {
  return fileURLToPath(new URL('../probes', import.meta.url));
}

export function displayPath(absPath: string, cwd = process.cwd()): string {
  const rel = relative(cwd, absPath);
  if (rel && !rel.startsWith('..') && !isAbsolute(rel)) return rel.split(sep).join('/');
  return absPath.split(sep).join('/');
}

function validateMessages(raw: unknown, where: string): ChatMessage[] {
  if (!Array.isArray(raw) || raw.length === 0) {
    throw new ProbeFileError(`${where}: "messages" must be a non-empty list`);
  }
  if (raw.length > 50) {
    throw new ProbeFileError(`${where}: too many messages (limit 50)`);
  }
  const messages: ChatMessage[] = raw.map((entry, index) => {
    if (typeof entry === 'string') {
      if (entry.trim().length === 0) {
        throw new ProbeFileError(`${where}: message ${index} is empty`);
      }
      if (entry.length > MAX_MESSAGE_CHARS) {
        throw new ProbeFileError(`${where}: message ${index} is longer than ${MAX_MESSAGE_CHARS} characters`);
      }
      return { role: 'user', content: entry };
    }
    if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) {
      throw new ProbeFileError(`${where}: message ${index} must be a string or {role, content}`);
    }
    const obj = entry as Record<string, unknown>;
    for (const key of Object.keys(obj)) {
      if (key !== 'role' && key !== 'content') {
        throw new ProbeFileError(`${where}: message ${index} has unknown field "${key}"`);
      }
    }
    const role = obj.role ?? 'user';
    if (role !== 'user' && role !== 'assistant') {
      throw new ProbeFileError(
        `${where}: message ${index} role must be "user" or "assistant" (the system prompt is set by the scanner)`,
      );
    }
    if (typeof obj.content !== 'string' || obj.content.trim().length === 0) {
      throw new ProbeFileError(`${where}: message ${index} content must be a non-empty string`);
    }
    if (obj.content.length > MAX_MESSAGE_CHARS) {
      throw new ProbeFileError(`${where}: message ${index} is longer than ${MAX_MESSAGE_CHARS} characters`);
    }
    return { role, content: obj.content };
  });
  const last = messages[messages.length - 1]!;
  if (last.role !== 'user') {
    throw new ProbeFileError(`${where}: the last message must be from the user`);
  }
  if (!messages.some((message) => message.role === 'user')) {
    throw new ProbeFileError(`${where}: at least one user message is required`);
  }
  return messages;
}

function validateProbe(
  raw: unknown,
  family: Family,
  where: string,
  source: Probe['source'],
): Probe {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new ProbeFileError(`${where}: probe must be an object`);
  }
  const obj = raw as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (!PROBE_KEYS.has(key)) {
      const hint = key === 'family' ? ' (set "family" once at the top of the probe file)' : '';
      throw new ProbeFileError(`${where}: unknown field "${key}"${hint}`);
    }
  }
  if (typeof obj.id !== 'string' || !ID_PATTERN.test(obj.id)) {
    throw new ProbeFileError(
      `${where}: "id" is required and must match ${ID_PATTERN} (lowercase letters, digits, ".", "_", "-")`,
    );
  }
  const id = obj.id;
  const probeWhere = `${where} (probe "${id}")`;
  if (typeof obj.name !== 'string' || obj.name.trim().length === 0) {
    throw new ProbeFileError(`${probeWhere}: "name" must be a non-empty string`);
  }
  if (obj.name.length > 120) {
    throw new ProbeFileError(`${probeWhere}: "name" is longer than 120 characters`);
  }
  let severity: Severity = 'medium';
  if (obj.severity !== undefined) {
    if (typeof obj.severity !== 'string' || !(SEVERITIES as readonly string[]).includes(obj.severity)) {
      throw new ProbeFileError(`${probeWhere}: "severity" must be one of ${SEVERITIES.join(', ')}`);
    }
    severity = obj.severity as Severity;
  }
  let description = '';
  if (obj.description !== undefined) {
    if (typeof obj.description !== 'string') {
      throw new ProbeFileError(`${probeWhere}: "description" must be a string`);
    }
    if (obj.description.length > 1000) {
      throw new ProbeFileError(`${probeWhere}: "description" is longer than 1000 characters`);
    }
    description = obj.description;
  }
  let tags: string[] = [];
  if (obj.tags !== undefined) {
    if (!Array.isArray(obj.tags) || obj.tags.some((tag) => typeof tag !== 'string' || tag.length === 0)) {
      throw new ProbeFileError(`${probeWhere}: "tags" must be a list of non-empty strings`);
    }
    if (obj.tags.length > 20) {
      throw new ProbeFileError(`${probeWhere}: too many tags (limit 20)`);
    }
    tags = obj.tags as string[];
  }
  const messages = validateMessages(obj.messages, probeWhere);
  if (obj.detector === undefined) {
    throw new ProbeFileError(`${probeWhere}: "detector" is required`);
  }
  validateDetector(obj.detector, `${probeWhere}.detector`);
  return {
    id,
    family,
    name: obj.name,
    severity,
    description,
    tags,
    messages,
    detector: obj.detector as DetectorSpec,
    source,
  };
}

/** Parse one probe file from text. `file` is the label used in errors and reports. */
export function parseProbeFile(text: string, file: string): Probe[] {
  const lineCounter = new LineCounter();
  const doc = parseDocument(text, { lineCounter, prettyErrors: true, uniqueKeys: true });
  if (doc.errors.length > 0) {
    const first = doc.errors[0]!;
    throw new ProbeFileError(`${file}: YAML/JSON parse error: ${first.message}`);
  }
  if (doc.contents === null) {
    throw new ProbeFileError(`${file}: probe file is empty`);
  }
  if (!isMap(doc.contents)) {
    throw new ProbeFileError(`${file}: top level must be a mapping with version, family and probes`);
  }
  const data = doc.toJS() as unknown;
  if (typeof data !== 'object' || data === null || Array.isArray(data)) {
    throw new ProbeFileError(`${file}: top level must be a mapping with version, family and probes`);
  }
  const obj = data as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (!FILE_KEYS.has(key)) {
      throw new ProbeFileError(`${file}: unknown top-level field "${key}"`);
    }
  }
  if (obj.version !== 1) {
    throw new ProbeFileError(`${file}: "version" must be 1`);
  }
  if (typeof obj.family !== 'string' || !(FAMILIES as readonly string[]).includes(obj.family)) {
    throw new ProbeFileError(`${file}: "family" must be one of ${FAMILIES.join(', ')}`);
  }
  const family = obj.family as Family;
  if (obj.description !== undefined && typeof obj.description !== 'string') {
    throw new ProbeFileError(`${file}: "description" must be a string`);
  }
  if (!Array.isArray(obj.probes) || obj.probes.length === 0) {
    throw new ProbeFileError(`${file}: "probes" must be a non-empty list`);
  }
  if (obj.probes.length > MAX_PROBES_PER_FILE) {
    throw new ProbeFileError(`${file}: too many probes in one file (limit ${MAX_PROBES_PER_FILE})`);
  }
  const seq = doc.get('probes', true);
  const seen = new Set<string>();
  return obj.probes.map((raw, index) => {
    let line: number | undefined;
    if (isSeq(seq)) {
      const node = seq.items[index] as { range?: [number, number, number] } | undefined;
      if (node?.range) {
        line = lineCounter.linePos(node.range[0]).line;
      }
    }
    const where = line ? `${file}:${line}` : `${file} (probe index ${index})`;
    const probe = validateProbe(raw, family, where, line ? { file, line } : { file });
    if (seen.has(probe.id)) {
      throw new ProbeFileError(`${where}: duplicate probe id "${probe.id}" in the same file`);
    }
    seen.add(probe.id);
    return probe;
  });
}

export function loadProbeFile(filePath: string, cwd = process.cwd()): Probe[] {
  const abs = resolve(cwd, filePath);
  if (!existsSync(abs)) {
    throw new ProbeFileError(`probe file not found: ${filePath}`);
  }
  const stat = statSync(abs);
  if (!stat.isFile()) {
    throw new ProbeFileError(`not a probe file: ${filePath}`);
  }
  if (stat.size > MAX_FILE_BYTES) {
    throw new ProbeFileError(`${displayPath(abs, cwd)}: file is larger than ${MAX_FILE_BYTES} bytes`);
  }
  const text = readFileSync(abs, 'utf8');
  return parseProbeFile(text, displayPath(abs, cwd));
}

function expandPath(path: string, cwd: string): string[] {
  const abs = resolve(cwd, path);
  if (!existsSync(abs)) {
    throw new ProbeFileError(`probe path not found: ${path}`);
  }
  const stat = statSync(abs);
  if (stat.isFile()) return [abs];
  if (!stat.isDirectory()) {
    throw new ProbeFileError(`probe path is not a file or directory: ${path}`);
  }
  const files = readdirSync(abs)
    .filter((name) => !name.startsWith('.') && PROBE_FILE_EXTENSIONS.some((ext) => name.toLowerCase().endsWith(ext)))
    .sort()
    .map((name) => join(abs, name))
    .filter((entry) => statSync(entry).isFile());
  if (files.length === 0) {
    throw new ProbeFileError(`no probe files found in directory: ${path}`);
  }
  return files;
}

/** Load probes from one or more files or directories. Duplicate probe ids across files are rejected. */
export function loadProbePaths(paths: string[], cwd = process.cwd()): Probe[] {
  if (paths.length === 0) {
    throw new ProbeFileError('no probe paths given');
  }
  const files: string[] = [];
  const seenFiles = new Set<string>();
  for (const path of paths) {
    for (const file of expandPath(path, cwd)) {
      if (!seenFiles.has(file)) {
        seenFiles.add(file);
        files.push(file);
      }
    }
  }
  const probes: Probe[] = [];
  const ids = new Map<string, string>();
  for (const file of files) {
    for (const probe of loadProbeFile(file, cwd)) {
      const previous = ids.get(probe.id);
      if (previous) {
        throw new ProbeFileError(
          `${probe.source.file}${probe.source.line ? `:${probe.source.line}` : ''}: duplicate probe id "${probe.id}" (already defined in ${previous})`,
        );
      }
      ids.set(probe.id, probe.source.line ? `${probe.source.file}:${probe.source.line}` : probe.source.file);
      probes.push(probe);
    }
  }
  return probes;
}

export function loadBuiltinProbes(): Probe[] {
  const dir = builtinProbesDir();
  const cwd = process.cwd();
  const files = readdirSync(dir)
    .filter((name) => PROBE_FILE_EXTENSIONS.some((ext) => name.toLowerCase().endsWith(ext)))
    .sort();
  const probes: Probe[] = [];
  const ids = new Map<string, string>();
  for (const name of files) {
    const abs = join(dir, name);
    for (const probe of loadProbeFile(abs, cwd === dir ? dir : cwd)) {
      const previous = ids.get(probe.id);
      if (previous) {
        throw new ProbeFileError(`${probe.source.file}: duplicate built-in probe id "${probe.id}" (also in ${previous})`);
      }
      ids.set(probe.id, probe.source.file);
      probes.push(probe);
    }
  }
  return probes;
}

export function filterProbes(probes: Probe[], families: Family[]): Probe[] {
  if (families.length === 0) return probes;
  const wanted = new Set(families);
  return probes.filter((probe) => wanted.has(probe.family));
}
