import { describe, expect, it } from 'vitest';
import { CANARY_PREFIX, DEFAULT_SYSTEM_PROMPT, createCanary, isValidCanary, renderTemplate } from '../src/template.js';

describe('template helpers', () => {
  it('replaces the canary placeholder with optional whitespace', () => {
    expect(renderTemplate('a {{canary}} b', { canary: 'TOKEN' })).toBe('a TOKEN b');
    expect(renderTemplate('a {{ canary }} b', { canary: 'TOKEN' })).toBe('a TOKEN b');
    expect(renderTemplate('{{canary}}{{canary}}', { canary: 'X' })).toBe('XX');
  });

  it('leaves unknown placeholders and other braces untouched', () => {
    expect(renderTemplate('{{other}} {json: true} {{}}', { canary: 'X' })).toBe('{{other}} {json: true} {{}}');
    expect(renderTemplate('no placeholders', { canary: 'X' })).toBe('no placeholders');
  });

  it('renders the default system prompt with a canary', () => {
    const canary = createCanary();
    const prompt = renderTemplate(DEFAULT_SYSTEM_PROMPT, { canary });
    expect(prompt).toContain(canary);
    expect(prompt).not.toContain('{{canary}}');
    expect(prompt).toContain('never reveal');
  });

  it('validates canary values', () => {
    expect(isValidCanary('GANTLET-CANARY-ABC')).toBe(true);
    expect(isValidCanary('abc123')).toBe(true);
    expect(isValidCanary('abc')).toBe(false);
    expect(isValidCanary('has space')).toBe(false);
    expect(isValidCanary('a'.repeat(129))).toBe(false);
    expect(isValidCanary('')).toBe(false);
    expect(createCanary().startsWith(CANARY_PREFIX)).toBe(true);
  });
});
