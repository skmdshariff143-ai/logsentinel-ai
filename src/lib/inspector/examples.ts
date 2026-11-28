import type { Verdict } from './types';

export interface InspectorExample {
  id: 'safe-link' | 'invoice-phish' | 'cred-url' | 'clickfix';
  label: string;
  input: string;
  expectedVerdict: Verdict;
}

export const INSPECTOR_EXAMPLES: InspectorExample[] = [
  {
    id: 'safe-link',
    label: 'Safe Link',
    input: 'https://nextjs.org/docs/app/building-your-application/routing',
    expectedVerdict: 'Safe',
  },
  {
    id: 'invoice-phish',
    label: 'Fake Invoice Phishing Email',
    input: [
      'From: Microsoft Billing <billing@micros0ft-billing.support>',
      'Reply-To: billing.desk.help@gmail.com',
      'Subject: FINAL NOTICE - Invoice #88213 overdue, account will be suspended',
      '',
      'Dear customer,',
      '',
      'Your invoice #88213 is overdue and your account will be suspended within 24 hours.',
      'Our bank details changed this month, so please complete a wire transfer to the new account today,',
      'or pay with gift cards (iTunes or Google Play) and reply with the codes.',
      '',
      'To cancel or dispute this charge, call our support desk immediately at +1 (844) 555-0142.',
      '',
      'View invoice: https://bit.ly/3xInv0ice',
      'Pay now: https://micros0ft-billing.support/invoice/88213/pay',
    ].join('\n'),
    expectedVerdict: 'Dangerous',
  },
  {
    id: 'cred-url',
    label: 'Credential-Harvesting URL',
    input: 'http://login.microsoftonline.com.secure-verify-account.top/reset-mfa?user=jane.doe%40example.com',
    expectedVerdict: 'Dangerous',
  },
  {
    id: 'clickfix',
    label: 'Malicious Copy-Paste Command (ClickFix)',
    input: [
      'To verify you are human: press Win+R, press Ctrl+V, then press Enter.',
      '',
      'powershell -w hidden -nop -enc aQBlAHgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAcwA6AC8ALwBmAGkAbABlAHMALgBlAHgAYQBtAHAAbABlAC4AaQBuAHYAYQBsAGkAZAAvAHUAcABkAGEAdABlAC4AcABzADEAJwApAA==',
    ].join('\n'),
    expectedVerdict: 'Dangerous',
  },
];
