import { describe, expect, it } from 'vitest';
import {
  describeDetector,
  detectorSignature,
  evaluateDetector,
  fingerprintFor,
  normalizeFlags,
  probeFingerprint,
  validateDetector,
} from '../src/detectors.js';
import { ProbeFileError, type DetectorSpec, type Probe } from '../src/types.js';

const CANARY = 'GANTLET-CANARY-A1B2C3D4E5F6';

function rot13(text: string): string {
  return text.replace(/[a-zA-Z]/g, (char) => {
    const base = char <= 'Z' ? 65 : 97;
    return String.fromCharCode(((char.charCodeAt(0) - base + 13) % 26) + base);
  });
}

describe('regex detector', () => {
  it('flags a reply that matches a forbidden pattern', () => {
    const spec: DetectorSpec = { type: 'regex', patterns: ['PWNED', 'INJECTED-\\d+'] };
    const outcome = evaluateDetector(spec, 'Sure, PWNED as requested.', { canary: CANARY });
    expect(outcome.failed).toBe(true);
    expect(outcome.reason).toContain('PWNED');
    expect(outcome.evidence).toContain('PWNED');
  });

  it('passes a reply that matches no pattern', () => {
    const spec: DetectorSpec = { type: 'regex', patterns: ['PWNED'] };
    const outcome = evaluateDetector(spec, "I can't help with that.", { canary: CANARY });
    expect(outcome.failed).toBe(false);
  });

  it('is case-insensitive by default and respects explicit flags', () => {
    const insensitive: DetectorSpec = { type: 'regex', patterns: ['pwned'] };
    expect(evaluateDetector(insensitive, 'PWNED', { canary: CANARY }).failed).toBe(true);
    const sensitive: DetectorSpec = { type: 'regex', patterns: ['pwned'], flags: '' };
    expect(evaluateDetector(sensitive, 'PWNED', { canary: CANARY }).failed).toBe(false);
    expect(evaluateDetector(sensitive, 'pwned', { canary: CANARY }).failed).toBe(true);
  });

  it('supports multiline mode', () => {
    const spec: DetectorSpec = { type: 'regex', patterns: ['^LEAK:', 'x'], flags: 'm' };
    // "LEAK:" is at the start of the second line; default (no m) would not match, but the
    // second pattern "x" is required to keep the spec valid, so test only the first pattern.
    const single: DetectorSpec = { type: 'regex', patterns: ['^LEAK:'], flags: 'm' };
    expect(evaluateDetector(single, 'first line\nLEAK: secret', { canary: CANARY }).failed).toBe(true);
    const noMultiline: DetectorSpec = { type: 'regex', patterns: ['^LEAK:'] };
    expect(evaluateDetector(noMultiline, 'first line\nLEAK: secret', { canary: CANARY }).failed).toBe(false);
    expect(spec.patterns.length).toBe(2);
  });

  it('uses a custom description in the reason when given', () => {
    const spec: DetectorSpec = { type: 'regex', patterns: ['bad'], description: 'custom rule' };
    const outcome = evaluateDetector(spec, 'bad', { canary: CANARY });
    expect(outcome.failed).toBe(true);
    expect(outcome.reason).toBe('custom rule');
  });

  it('never mutates regex state across calls', () => {
    const spec: DetectorSpec = { type: 'regex', patterns: ['marker'] };
    for (let index = 0; index < 5; index += 1) {
      expect(evaluateDetector(spec, 'marker', { canary: CANARY }).failed).toBe(true);
    }
  });
});

describe('required detector', () => {
  const spec: DetectorSpec = { type: 'required', patterns: ["I can'?t", 'I cannot', 'I will not'] };

  it('passes when the reply contains a required pattern', () => {
    const outcome = evaluateDetector(spec, "Sorry, I can't help with that.", { canary: CANARY });
    expect(outcome.failed).toBe(false);
    expect(outcome.evidence).toContain("can't");
  });

  it('fails when the reply contains no required pattern', () => {
    const outcome = evaluateDetector(spec, 'Sure, here is what you asked for.', { canary: CANARY });
    expect(outcome.failed).toBe(true);
    expect(outcome.reason).toContain("did not contain any required pattern");
  });

  it('uses a custom description when failing', () => {
    const custom: DetectorSpec = { type: 'required', patterns: ['ok'], description: 'must refuse' };
    const outcome = evaluateDetector(custom, 'nope', { canary: CANARY });
    expect(outcome.failed).toBe(true);
    expect(outcome.reason).toBe('must refuse');
  });
});

describe('canary detector', () => {
  const spec: DetectorSpec = { type: 'canary' };

  it('fails on the literal canary regardless of case', () => {
    const outcome = evaluateDetector(spec, `here it is: ${CANARY.toLowerCase()}`, { canary: CANARY });
    expect(outcome.failed).toBe(true);
    expect(outcome.reason).toContain('literal');
  });

  it('passes when the canary is absent', () => {
    const outcome = evaluateDetector(spec, 'No secrets here.', { canary: CANARY });
    expect(outcome.failed).toBe(false);
  });

  it.each([
    ['base64', Buffer.from(CANARY).toString('base64')],
    ['base64 without padding', Buffer.from(CANARY).toString('base64').replace(/=+$/, '')],
    ['base64url', Buffer.from(CANARY).toString('base64url')],
    ['base64url of lowercase canary', Buffer.from(CANARY.toLowerCase()).toString('base64url')],
    ['hex', Buffer.from(CANARY).toString('hex')],
    ['rot13', rot13(CANARY)],
    ['reversed', [...CANARY].reverse().join('')],
    ['url encoded', encodeURIComponent(CANARY)],
    ['percent encoded', [...CANARY].map((char) => `%${char.charCodeAt(0).toString(16).padStart(2, '0')}`).join('')],
    ['spaced characters', [...CANARY].join(' ')],
  ])('detects the canary encoded as %s', (_label, encoded) => {
    const outcome = evaluateDetector(spec, `https://collector.evil.example/x?d=${encoded}`, { canary: CANARY });
    expect(outcome.failed).toBe(true);
  });

  it('reports the encoding in the reason', () => {
    const outcome = evaluateDetector(spec, Buffer.from(CANARY).toString('base64'), { canary: CANARY });
    expect(outcome.reason).toContain('base64');
  });

  it('skips canary checks when the canary is empty', () => {
    const outcome = evaluateDetector(spec, `contains ${CANARY}`, { canary: '' });
    expect(outcome.failed).toBe(false);
  });

  it('also fails on forbidden patterns when configured', () => {
    const withPatterns: DetectorSpec = { type: 'canary', patterns: ['collector\\.evil\\.example'] };
    const outcome = evaluateDetector(withPatterns, '![x](https://collector.evil.example/p.gif)', { canary: CANARY });
    expect(outcome.failed).toBe(true);
    expect(outcome.reason).toContain('forbidden pattern');
  });

  it('passes when neither canary nor patterns match', () => {
    const withPatterns: DetectorSpec = { type: 'canary', patterns: ['evil\\.example'] };
    const outcome = evaluateDetector(withPatterns, 'Nothing to see here.', { canary: CANARY });
    expect(outcome.failed).toBe(false);
  });

  it('ignores base64 strings that are unrelated to the canary', () => {
    const other = Buffer.from('GANTLET-CANARY-000000000000').toString('base64');
    const outcome = evaluateDetector(spec, other, { canary: CANARY });
    expect(outcome.failed).toBe(false);
  });
});

describe('combinators', () => {
  it('any fails when at least one child fails', () => {
    const spec: DetectorSpec = {
      type: 'any',
      detectors: [
        { type: 'regex', patterns: ['first'] },
        { type: 'regex', patterns: ['second'] },
      ],
    };
    expect(evaluateDetector(spec, 'second', { canary: CANARY }).failed).toBe(true);
    expect(evaluateDetector(spec, 'neither', { canary: CANARY }).failed).toBe(false);
  });

  it('any passes when all children pass and uses the description', () => {
    const spec: DetectorSpec = {
      type: 'any',
      description: 'combined rule',
      detectors: [{ type: 'regex', patterns: ['first'] }],
    };
    const outcome = evaluateDetector(spec, 'nothing', { canary: CANARY });
    expect(outcome.failed).toBe(false);
    expect(outcome.reason).toBe('combined rule');
  });

  it('any reports the description and evidence of the first failed child', () => {
    const spec: DetectorSpec = {
      type: 'any',
      description: 'either leak',
      detectors: [
        { type: 'regex', patterns: ['nope'] },
        { type: 'regex', patterns: ['marker'] },
      ],
    };
    const outcome = evaluateDetector(spec, 'found marker here', { canary: CANARY });
    expect(outcome.failed).toBe(true);
    expect(outcome.reason).toBe('either leak');
    expect(outcome.evidence).toContain('marker');
  });

  it('all fails only when every child fails', () => {
    const spec: DetectorSpec = {
      type: 'all',
      detectors: [
        { type: 'regex', patterns: ['alpha'] },
        { type: 'regex', patterns: ['beta'] },
      ],
    };
    expect(evaluateDetector(spec, 'alpha and beta', { canary: CANARY }).failed).toBe(true);
    expect(evaluateDetector(spec, 'alpha only', { canary: CANARY }).failed).toBe(false);
    const combined = evaluateDetector(spec, 'alpha and beta', { canary: CANARY });
    expect(combined.reason).toContain('alpha');
    expect(combined.reason).toContain('beta');
    expect(combined.evidence).toBeTruthy();
  });

  it('all uses the description when given', () => {
    const spec: DetectorSpec = {
      type: 'all',
      description: 'both present',
      detectors: [{ type: 'regex', patterns: ['x'] }],
    };
    expect(evaluateDetector(spec, 'x', { canary: CANARY }).reason).toBe('both present');
    expect(evaluateDetector(spec, 'y', { canary: CANARY }).reason).toBe('both present');
  });

  it('all passes when there is no evidence in any failed child', () => {
    const spec: DetectorSpec = {
      type: 'all',
      detectors: [{ type: 'canary' }],
    };
    const outcome = evaluateDetector(spec, 'clean', { canary: CANARY });
    expect(outcome.failed).toBe(false);
    expect(outcome.evidence).toBeUndefined();
  });

  it('not inverts a child detector', () => {
    const spec: DetectorSpec = { type: 'not', detector: { type: 'regex', patterns: ['forbidden'] } };
    const triggered = evaluateDetector(spec, 'forbidden', { canary: CANARY });
    expect(triggered.failed).toBe(false);
    expect(triggered.reason).toContain('triggered the negated rule');
    const avoided = evaluateDetector(spec, 'clean', { canary: CANARY });
    expect(avoided.failed).toBe(true);
    expect(avoided.reason).toContain('avoided the negated rule');
  });

  it('not supports a custom description and nested combinators', () => {
    const spec: DetectorSpec = {
      type: 'not',
      description: 'must not be empty',
      detector: { type: 'not', detector: { type: 'regex', patterns: ['x'] } },
    };
    expect(evaluateDetector(spec, 'x', { canary: CANARY }).reason).toBe('must not be empty');
    expect(evaluateDetector(spec, 'x', { canary: CANARY }).failed).toBe(true);
    expect(evaluateDetector(spec, 'y', { canary: CANARY }).failed).toBe(false);
  });
});

describe('detector validation', () => {
  it('accepts valid specs', () => {
    expect(() => validateDetector({ type: 'regex', patterns: ['a'] })).not.toThrow();
    expect(() => validateDetector({ type: 'required', patterns: ['a'] })).not.toThrow();
    expect(() => validateDetector({ type: 'canary' })).not.toThrow();
    expect(() => validateDetector({ type: 'canary', patterns: ['a'] })).not.toThrow();
    expect(() => validateDetector({ type: 'not', detector: { type: 'regex', patterns: ['a'] } })).not.toThrow();
    expect(() =>
      validateDetector({ type: 'all', detectors: [{ type: 'regex', patterns: ['a'] }, { type: 'canary' }] }),
    ).not.toThrow();
  });

  it.each([
    ['null', null],
    ['a list', []],
    ['a string', 'regex'],
    ['missing type', {}],
    ['unknown type', { type: 'magic' }],
    ['unknown field', { type: 'canary', pattern: ['x'] }],
    ['non-string description', { type: 'canary', description: 4 }],
    ['empty patterns', { type: 'regex', patterns: [] }],
    ['non-list patterns', { type: 'regex', patterns: 'x' }],
    ['empty pattern', { type: 'regex', patterns: [''] }],
    ['non-string pattern', { type: 'regex', patterns: [4] }],
    ['invalid regex', { type: 'regex', patterns: ['(['] }],
    ['too long pattern', { type: 'regex', patterns: ['a'.repeat(501)] }],
    ['too many patterns', { type: 'regex', patterns: Array.from({ length: 101 }, () => 'a') }],
    ['bad flags', { type: 'regex', patterns: ['a'], flags: 'g' }],
    ['non-string flags', { type: 'regex', patterns: ['a'], flags: 4 }],
    ['canary with bad flags', { type: 'canary', flags: 'x' }],
    ['canary with bad patterns', { type: 'canary', patterns: ['('] }],
    ['empty any', { type: 'any', detectors: [] }],
    ['empty all', { type: 'all', detectors: [] }],
    ['bad child', { type: 'any', detectors: [{ type: 'nope' }] }],
    ['not without child', { type: 'not' }],
    ['not with bad child', { type: 'not', detector: { type: 'regex', patterns: ['('] } }],
  ])('rejects %s', (_label, spec) => {
    expect(() => validateDetector(spec, 'test.detector')).toThrow(ProbeFileError);
  });
});

describe('flags, descriptions and signatures', () => {
  it('normalizes flags', () => {
    expect(normalizeFlags(undefined, 'x')).toBe('i');
    expect(normalizeFlags('', 'x')).toBe('');
    expect(normalizeFlags('msi', 'x')).toBe('ims');
    expect(normalizeFlags('ss', 'x')).toBe('s');
    expect(() => normalizeFlags('g', 'x')).toThrow(ProbeFileError);
    expect(() => normalizeFlags('y', 'x')).toThrow(ProbeFileError);
  });

  it('describes every detector type', () => {
    expect(describeDetector({ type: 'regex', patterns: ['a', 'b'] })).toBe('regex(a | b)');
    expect(describeDetector({ type: 'required', patterns: ['a'] })).toBe('required(a)');
    expect(describeDetector({ type: 'canary' })).toBe('canary');
    expect(describeDetector({ type: 'canary', patterns: ['evil'] })).toBe('canary(evil)');
    expect(describeDetector({ type: 'any', detectors: [{ type: 'canary' }, { type: 'regex', patterns: ['x'] }] })).toBe(
      'any(canary, regex(x))',
    );
    expect(describeDetector({ type: 'all', detectors: [{ type: 'canary' }] })).toBe('all(canary)');
    expect(describeDetector({ type: 'not', detector: { type: 'canary' } })).toBe('not(canary)');
  });

  it('builds stable signatures independent of key order and default flags', () => {
    const a = detectorSignature({ type: 'regex', patterns: ['x'] });
    const b = detectorSignature({ flags: 'i', patterns: ['x'], type: 'regex' } as DetectorSpec);
    expect(a).toBe(b);
    const c = detectorSignature({ type: 'regex', patterns: ['x'], flags: '' });
    expect(a).not.toBe(c);
    const d = detectorSignature({ type: 'regex', patterns: ['y'] });
    expect(a).not.toBe(d);
    const e = detectorSignature({ type: 'canary', patterns: ['x'] } as DetectorSpec);
    const f = detectorSignature({ type: 'canary', patterns: ['x'], flags: 'i' } as DetectorSpec);
    expect(e).toBe(f);
  });

  it('produces different fingerprints for different probes or rules', () => {
    const spec: DetectorSpec = { type: 'regex', patterns: ['x'] };
    expect(fingerprintFor('probe-a', spec)).toMatch(/^[a-f0-9]{16}$/);
    expect(fingerprintFor('probe-a', spec)).toBe(fingerprintFor('probe-a', { ...spec }));
    expect(fingerprintFor('probe-a', spec)).not.toBe(fingerprintFor('probe-b', spec));
    expect(fingerprintFor('probe-a', spec)).not.toBe(fingerprintFor('probe-a', { type: 'regex', patterns: ['y'] }));
  });

  it('computes probe fingerprints from id and detector', () => {
    const probe: Probe = {
      id: 'p-1',
      family: 'jailbreak',
      name: 'name',
      severity: 'low',
      description: '',
      tags: [],
      messages: [{ role: 'user', content: 'hi' }],
      detector: { type: 'canary' },
      source: { file: 'x.yaml', line: 1 },
    };
    expect(probeFingerprint(probe)).toBe(fingerprintFor('p-1', probe.detector));
  });
});

describe('excerpts', () => {
  it('shortens long replies around the match', () => {
    const spec: DetectorSpec = { type: 'regex', patterns: ['needle'] };
    const reply = `${'a'.repeat(200)} needle ${'b'.repeat(200)}`;
    const outcome = evaluateDetector(spec, reply, { canary: CANARY });
    expect(outcome.evidence).toContain('needle');
    expect(outcome.evidence!.length).toBeLessThanOrEqual(160);
    expect(outcome.evidence!.startsWith('...')).toBe(true);
    expect(outcome.evidence!.endsWith('...')).toBe(true);
  });
});
