import { describe, it, expect } from 'vitest';
import { inspect } from '..';
import { analyzeUrl, extractUrls, levenshtein, registrable } from '../url';

const titles = (u: string) => analyzeUrl(u).map((f) => f.title);

describe('url signals', () => {
  it('registrable handles multi-part suffixes', () => {
    expect(registrable('a.b.example.co.uk').reg).toBe('example.co.uk');
    expect(registrable('www.sbi.co.in').label).toBe('sbi');
    expect(registrable('x.example.com').reg).toBe('example.com');
  });
  it('bounded levenshtein', () => {
    expect(levenshtein('paypal', 'paypa1', 2)).toBe(1);
    expect(levenshtein('abcdef', 'uvwxyz', 2)).toBeGreaterThan(2);
  });
  it('flags brand decoy in subdomain as high', () => {
    const f = analyzeUrl('https://paypal.com.evil.top/signin');
    expect(f.some((x) => x.severity === 'high' && x.title.includes('decoy'))).toBe(true);
  });
  it('flags confusable/lookalike registrable domains', () => {
    expect(titles('https://paypa1.com/')).toContain('Look-alike of a well-known brand');
    expect(titles('https://rnicrosoft.com/')).toContain('Look-alike of a well-known brand');
    expect(titles('https://g00gle.com/')).toContain('Look-alike of a well-known brand');
  });
  it('flags IP hosts including encoded forms', () => {
    expect(titles('http://192.168.4.4/login')).toContain('Raw IP address instead of a name');
    expect(titles('http://3232235777/')).toContain('Disguised IP address');
    expect(titles('http://0xC0A80101/')).toContain('Disguised IP address');
    expect(titles('http://0300.0250.0.1/')).toContain('Disguised IP address');
  });
  it('flags punycode and mixed scripts', () => {
    expect(titles('https://xn--pypal-4ve.com/')).toContain('Disguised international characters');
    expect(titles('https://раypal.com/')).toContain('Mixed alphabets in one word');
  });
  it('flags userinfo, tld, shortener, schemes, redirects, http login, subdomains', () => {
    expect(titles('http://paypal.com@evil.example/')).toContain('Fake "owner" before the @ sign');
    expect(titles('https://thing.xyz/')).toContain('Address ending often used in scams');
    expect(titles('https://bit.ly/abc')).toContain('Shortened link hides the destination');
    expect(titles('javascript:alert(1)')[0]).toMatch(/Unsafe link type/);
    expect(titles('data:text/html;base64,AAAA')[0]).toMatch(/Unsafe link type/);
    expect(titles('https://good.example/go?url=https://evil.example/x')).toContain('Link forwards you to another site');
    expect(titles('http://secure.example.net/login')).toContain('Login page without encryption');
    expect(titles('https://a.b.c.d.e.example.com/')).toContain('Unusually many address parts');
  });
  it('flags long encoded urls as low', () => {
    expect(analyzeUrl(`https://example.com/${'%41'.repeat(20)}`).some((f) => f.severity === 'low')).toBe(true);
  });
  it('never throws on garbage', () => {
    for (const s of ['', ':::', 'http://', 'http://[', '%%%', 'http://a b']) expect(() => analyzeUrl(s)).not.toThrow();
  });
  it('extractUrls is bounded and cleans punctuation', () => {
    expect(extractUrls('see (https://example.com/a), and www.example.org.')).toEqual(['https://example.com/a', 'www.example.org']);
    expect(extractUrls('http://a.example '.repeat(50)).length).toBeLessThanOrEqual(10);
  });
});

describe('benign urls stay Safe', () => {
  it.each([
    'https://nextjs.org/docs/app/building-your-application/routing',
    'https://www.google.com/search?q=weather+today',
    'https://github.com/vercel/next.js',
    'https://github.com/login',
    'https://en.wikipedia.org/wiki/Phishing',
    'https://www.bbc.co.uk/news/technology',
    'https://developer.mozilla.org/en-US/docs/Web/API/URL',
    'https://stackoverflow.com/questions/12345/how-to-x',
    'https://login.microsoftonline.com/common/oauth2/authorize',
    'https://mail.google.com/mail/u/0/#inbox',
    'https://support.apple.com/en-us/HT201994',
    'https://www.irs.gov/refunds',
    'example.com',
  ])('%s', (u) => {
    const r = inspect(u, 'url');
    expect(r.verdict).toBe('Safe');
    expect(r.threatCategory).toBe('Benign');
  });
});
