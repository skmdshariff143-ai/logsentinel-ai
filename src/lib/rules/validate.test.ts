import { describe, it, expect } from 'vitest';
import { validatePattern } from './validate';

describe('validatePattern', () => {
  it('accepts simple patterns', () => {
    for (const p of ['wp-admin', '(?:union|select)\\s+', '\\.env$', '[a-z]{2,10}/admin', '(?:ab)+', 'x+?y', '(?<name>foo)bar']) {
      expect(validatePattern(p), p).toEqual({ ok: true });
    }
  });

  it('rejects empty and over-long patterns', () => {
    expect(validatePattern('').ok).toBe(false);
    expect(validatePattern('a'.repeat(201)).ok).toBe(false);
    expect(validatePattern('b'.repeat(200)).ok).toBe(true);
  });

  it('rejects patterns that do not compile', () => {
    const r = validatePattern('(unclosed');
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/invalid/i);
  });

  it('rejects backreferences', () => {
    expect(validatePattern('(a)\\1').error).toMatch(/backreference/i);
    expect(validatePattern('(?<x>a)\\k<x>').error).toMatch(/backreference/i);
  });

  it('rejects lookarounds', () => {
    for (const p of ['a(?=b)', 'a(?!b)', '(?<=a)b', '(?<!a)b']) expect(validatePattern(p).error, p).toMatch(/lookahead|lookbehind/i);
  });

  it('rejects nested quantifiers', () => {
    for (const p of ['(a+)+', '(a*)*', '(a|aa)+', '(.*)*', '((a+))+', '(a+){2,}']) expect(validatePattern(p).error, p).toMatch(/nested/i);
  });

  it('rejects large quantifier counts', () => {
    expect(validatePattern('a{0,101}').error).toMatch(/100/);
    expect(validatePattern('a{101}').ok).toBe(false);
    expect(validatePattern('a{0,100}').ok).toBe(true);
  });

  it('rejects more than 10 quantifiers', () => {
    expect(validatePattern('a?b?c?d?e?f?g?h?i?j?').ok).toBe(true);
    expect(validatePattern('a?b?c?d?e?f?g?h?i?j?k?').error).toMatch(/too many/i);
  });

  it('rejects patterns with too many unbounded quantifiers', () => {
    const r = validatePattern('a*a*a*b');
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/unbounded/i);
  });

  it('accepts the common good patterns', () => {
    for (const p of ['wp-admin', '(?:union|select)\\s+', '^/products?', '\\.env$', 'admin|phpmyadmin', '[a-z0-9._-]{1,64}@evil\\.com']) {
      expect(validatePattern(p), p).toEqual({ ok: true });
    }
  });

  it('rejects polynomial and exponential backtracking quickly', () => {
    for (const p of ['\\d+\\d+\\d+\\d+x', '\\d*\\d*\\d*\\d*\\d*\\d*x', '[0-9]+[0-9]+[0-9]+[0-9]+x', 'a*a*a*a*a*a*a*a*a*a*b', '\\w*\\s*\\w*', '.*.*', '[a-z]+[a-z]*', '\\d+\\d+', 'a+b+c+']) {
      const t0 = performance.now();
      expect(validatePattern(p).ok, p).toBe(false);
      expect(performance.now() - t0, p).toBeLessThan(50);
    }
  });
});
