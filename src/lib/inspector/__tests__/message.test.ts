import { describe, it, expect } from 'vitest';
import { inspect } from '..';
import { analyzeMessage, hasPhoneNumber } from '../message';

const titles = (m: string) => analyzeMessage(m).map((f) => f.title);

describe('message signals', () => {
  it('phone number scan', () => {
    expect(hasPhoneNumber('call +1 (844) 555-0142 now')).toBeTruthy();
    expect(hasPhoneNumber('invoice 88213 is ready')).toBeNull();
  });
  it('urgency + gift card is high payment pressure', () => {
    const f = analyzeMessage('Final notice: your account is suspended. Pay with a gift card immediately.');
    expect(f.find((x) => x.title === 'Unusual payment request')?.severity).toBe('high');
    expect(titles('Final notice: suspended')).toContain('Pressure to act fast');
  });
  it('callback phishing needs phone plus call phrase', () => {
    expect(titles('To cancel this charge call our support at 1-800-555-0100')).toContain('Asks you to phone a number');
    expect(titles('Phone me on 1-800-555-0100 later')).not.toContain('Asks you to phone a number');
  });
  it('MFA code requests', () => {
    expect(analyzeMessage('Please reply with the verification code you received').find((f) => f.title === 'Mentions a one-time code')?.severity).toBe('high');
    expect(analyzeMessage('Your OTP is 123456. Do not share it with anyone.').find((f) => f.title === 'Mentions a one-time code')?.severity).toBe('low');
  });
  it('sender checks', () => {
    const t = titles('From: PayPal <service@paypa1-help.top>\nReply-To: x@gmail.com\n\nhello');
    expect(t).toContain('Replies go to a different address');
    expect(t).toContain('Sender name does not match sender address');
    expect(t.some((x) => x.startsWith('Sender: '))).toBe(true);
  });
  it('merges url flags and caps at 10 links', () => {
    expect(titles('Click https://paypal.com.evil.top/login')).toContain('Brand name used as a decoy in the address');
    const many = Array.from({ length: 30 }, (_, i) => `https://u${i}.xyz/`).join(' ');
    expect(analyzeMessage(many).length).toBeLessThan(10);
  });
  it('attachment lure and impersonation', () => {
    expect(titles('Your CEO sent the attached invoice.zip, open the attached file')).toEqual(expect.arrayContaining(['Risky attachment type', 'Claims to be from someone in authority']));
  });
});

describe('benign messages stay Safe', () => {
  it.each([
    'From: Acme Billing <billing@acme.com>\nReply-To: billing@acme.com\nSubject: Invoice 1042 for March\n\nHi Sam, your March invoice for $120 is attached. Thanks for your business.',
    'Calendar invite: Team sync, Tuesday 10:00-10:30. Join at https://meet.google.com/abc-defg-hij',
    'Hey! Watch this one https://www.youtube.com/watch?v=dQw4w9WgXcQ it is hilarious',
    'Lunch at noon? I will bring the documents we talked about.',
    'Here is the token for the test fixture: ' + 'QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo'.repeat(30),
  ])('%#', (m) => {
    const r = inspect(m, 'message');
    expect(r.verdict).toBe('Safe');
  });
});
