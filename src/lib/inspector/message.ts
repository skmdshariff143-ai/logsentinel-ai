import { flag, type Flag } from './types';
import { analyzeUrl, extractUrls, hostFlags, registrable, skeleton, BRANDS } from './url';

const URGENCY = [
  'suspended', 'within 24 hours', 'within 48 hours', 'final notice', 'immediately', 'account locked', 'account will be closed', 'unusual activity',
  'act now', 'expires today', 'urgent', 'last warning', 'immediate action', 'verify your account', 'limited time', 'will be terminated',
];
const PAYMENT_STRONG = ['wire transfer', 'bank details', 'new bank account', 'gift card', 'bitcoin', 'crypto payment', 'payroll update', 'itunes card'];
const PAYMENT_SOFT = ['invoice overdue', 'overdue invoice', 'payment overdue', 'unpaid invoice', 'refund pending', 'pending refund', 'outstanding balance'];
const CALL_PHRASES = ['call us', 'call our', 'our support', 'to cancel', 'call this number', 'contact support', 'toll free', 'toll-free', 'call immediately', 'helpdesk number'];
const MFA_PHRASES = ['share the code', 'verification code', 'one-time password', 'one time password', 'security code', 'authentication code', '2fa code', 'passcode'];
const MFA_ASK = ['share', 'send', 'reply', 'tell', 'provide', 'forward', 'read', 'enter', 'give'];
const MFA_SAFE = ['do not share', "don't share", 'never share', 'not share this', 'do not give'];
const CRED_PHRASES = ['login to confirm', 'log in to confirm', 'sign in to confirm', 'confirm your password', 'enter your password', 'send your password', 'verify your password', 'confirm your identity', 'update your payment', 'confirm your login'];
const IMPERSONATE = ['ceo', 'boss', 'it support', 'help desk', 'helpdesk', 'hr department', 'human resources', 'it department', 'security team', 'chief executive'];
const ATTACH_CTX = ['attached', 'attachment', 'download the', 'open the file', 'open the attached'];
const ATTACH_EXT = ['.html', '.htm', '.zip', '.iso', '.exe', '.docm', '.xlsm', '.scr', '.lnk', '.vbs', '.img'];
const FREEMAIL = new Set(['gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'proton.me', 'protonmail.com', 'aol.com', 'mail.com', 'gmx.com', 'yandex.com']);

const DELIVERY_LURE = ['package is held', 'parcel is held', 'held at customs', 'customs fee', 'delivery fee', 'redelivery fee', 'reschedule delivery', 'failed delivery attempt', 'unpaid shipping', 'small fee', 'update your address to receive'];
const URL_RISK = ['Shortened link hides the destination', 'Address ending often used in scams', 'Look-alike of a well-known brand', 'Famous brand name on an unusual ending', 'Brand name inside a different domain', 'Brand name used as a decoy in the address'];

const hits = (lower: string, list: string[]) => list.filter((p) => lower.includes(p));

/** Bounded single pass: does the text contain a 10-15 digit phone-like run (digits plus - . ( ) space +)? */
export function hasPhoneNumber(s: string): string | null {
  let digits = 0;
  let start = -1;
  let end = 0;
  const done = () => digits >= 10 && digits <= 15;
  for (let i = 0; i <= s.length; i++) {
    const c = i < s.length ? s.charCodeAt(i) : 0;
    const isDigit = c >= 48 && c <= 57;
    if (isDigit) {
      if (start < 0) start = i;
      digits++;
      end = i + 1;
    } else if (!(c === 45 || c === 46 || c === 40 || c === 41 || c === 32 || c === 43) || i === s.length) {
      if (done()) return s.slice(Math.max(0, start - 1), end).trim();
      digits = 0;
      start = -1;
    }
  }
  return null;
}

function emailParts(line: string): { domain: string; display: string } | null {
  const at = line.indexOf('@');
  if (at < 0) return null;
  let e = at + 1;
  while (e < line.length && /[a-z0-9.-]/i.test(line[e])) e++;
  const domain = line.slice(at + 1, e).toLowerCase().replace(/\.$/, '');
  if (!domain.includes('.')) return null;
  const lt = line.indexOf('<');
  const display = lt > 0 ? line.slice(line.indexOf(':') + 1, lt).replace(/["']/g, '').trim().toLowerCase() : '';
  return { domain, display };
}

function senderFlags(text: string): Flag[] {
  const out: Flag[] = [];
  let from: ReturnType<typeof emailParts> = null;
  let reply: ReturnType<typeof emailParts> = null;
  for (const line of text.split('\n', 60)) {
    const l = line.trim();
    const low = l.slice(0, 9).toLowerCase();
    if (!from && low.startsWith('from:')) from = emailParts(l);
    else if (!reply && low.startsWith('reply-to:')) reply = emailParts(l);
  }
  if (!from) return out;
  if (reply && registrable(reply.domain).reg !== registrable(from.domain).reg) {
    out.push(flag('Phishing Message', 'high', 'Replies go to a different address', `From ${from.domain}, replies go to ${reply.domain}`, FREEMAIL.has(reply.domain) ? 'The sender looks like a company, but your reply would land in a free personal mailbox. That is a classic scam setup.' : 'Your reply would go to a different organisation than the one that appears to have written to you.'));
  }
  for (const f of hostFlags(from.domain)) {
    if (f.severity !== 'low' && f.title !== 'Address ending often used in scams') out.push({ ...f, title: `Sender: ${f.title}`, cat: 'Phishing Message' });
  }
  const fromLabel = registrable(from.domain).label;
  const words = from.display.split(/[^a-z0-9]+/, 20).map(skeleton);
  const brand = BRANDS.find((b) => b !== 'gov' && words.includes(skeleton(b)));
  if (brand && fromLabel !== brand) {
    out.push(flag('Phishing Message', 'high', 'Sender name does not match sender address', `${from.display} <${from.domain}>`, `The name says "${brand}" but the email really comes from "${from.domain}".`));
  }
  return out;
}

export function analyzeMessage(text: string): Flag[] {
  const lower = text.toLowerCase();
  const out: Flag[] = [];

  const urgent = hits(lower, URGENCY);
  if (urgent.length) out.push(flag('Phishing Message', urgent.length > 1 ? 'medium' : 'low', 'Pressure to act fast', urgent.join(', '), 'Scammers rush you so you do not stop to think or check. Real companies give you time.'));

  const strong = hits(lower, PAYMENT_STRONG);
  const soft = hits(lower, PAYMENT_SOFT);
  if (strong.length || soft.length) {
    out.push(flag('Invoice / Payment Fraud', strong.length && urgent.length ? 'high' : 'medium', 'Unusual payment request', [...strong, ...soft].join(', '), 'Requests for gift cards, wire transfers, crypto or changed bank details are how invoice and payment scams get money.'));
  }

  const delivery = hits(lower, DELIVERY_LURE);
  if (delivery.length) out.push(flag('Delivery / Customs Fee Scam', 'medium', 'Fake delivery or customs fee', delivery.join(', '), 'Couriers do not ask for small fees through a link in a message. Scammers use a "held parcel" story to collect card details.'));

  const phone = hasPhoneNumber(text);
  const callHits = hits(lower, CALL_PHRASES);
  if (phone && callHits.length) out.push(flag('Callback Phishing', 'high', 'Asks you to phone a number', `${callHits[0]} ... ${phone}`, 'Scammers put a phone number in the message so a fake "agent" can talk you into paying or sharing access. The number is not one you can trust.'));

  const mfa = hits(lower, MFA_PHRASES);
  const otpWord = lower.split(/[^a-z0-9]+/, 4000).includes('otp');
  if (mfa.length || otpWord) {
    const asked = !hits(lower, MFA_SAFE).length && MFA_ASK.some((v) => lower.includes(v));
    out.push(flag('MFA Code Theft', asked ? 'high' : 'low', 'Mentions a one-time code', mfa[0] ?? 'OTP', asked ? 'Anyone asking you to hand over a login code is trying to break into your account. Codes are for you alone.' : 'The message mentions a login code. Never pass one on to anyone.'));
  }

  const cred = hits(lower, CRED_PHRASES);
  if (cred.length) out.push(flag('Credential Phishing URL', 'medium', 'Asks for your login details', cred[0], 'Legitimate services do not ask you to confirm your password through a message.'));

  const who = hits(lower, IMPERSONATE);
  if (who.length) out.push(flag('Phishing Message', strong.length || soft.length ? 'medium' : 'low', 'Claims to be from someone in authority', who[0], 'Pretending to be a boss or IT staff is a common way to make people follow unusual orders.'));

  const ext = ATTACH_EXT.filter((e) => lower.includes(e));
  if (ext.length && hits(lower, ATTACH_CTX).length) out.push(flag('Phishing Message', 'medium', 'Risky attachment type', ext.join(', '), 'These file types can hide programs or fake login pages. Do not open them unless you expected them.'));

  out.push(...senderFlags(text));

  const seen = new Set(out.map((f) => f.title));
  const urls = extractUrls(text, 10);
  let badLink = false;
  for (const url of urls) {
    for (const f of analyzeUrl(url)) {
      if (URL_RISK.includes(f.title)) badLink = true;
      if (seen.has(f.title)) continue;
      seen.add(f.title);
      out.push(f);
    }
  }
  const ask = strong.length || soft.length || delivery.length || cred.length || urgent.length;
  if (urls.length && ask) {
    out.push(flag(delivery.length ? 'Delivery / Customs Fee Scam' : strong.length || soft.length ? 'Invoice / Payment Fraud' : cred.length ? 'Credential Phishing URL' : 'Phishing Message', badLink ? 'high' : 'medium', 'Link combined with a payment, login or urgency request', urls[0], 'A message that pushes you to act and also contains a link is the standard shape of a phishing scam.', badLink ? 70 : 45));
  }
  return out;
}
