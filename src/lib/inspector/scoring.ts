import type { Category, DetectedMode, Flag, InspectResult, RedFlag, Verdict } from './types';

const WEIGHT = { high: 45, medium: 17, low: 6 } as const;
const DECAY = 0.8;
const PRIORITY: Category[] = [
  'ClickFix Malicious Command', 'Destructive Command', 'MFA Code Theft', 'Invoice / Payment Fraud', 'Callback Phishing',
  'Credential Phishing URL', 'Delivery / Customs Fee Scam', 'Malicious Command', 'Suspicious Link', 'Phishing Message',
];

const weightOf = (f: Flag) => f.w ?? WEIGHT[f.severity];

export function scoreFlags(flags: Flag[]): number {
  const ws = flags.map(weightOf).sort((a, b) => b - a);
  const total = ws.reduce((sum, w, i) => sum + w * DECAY ** i, 0);
  return Math.min(100, Math.round(total));
}

export const verdictFor = (score: number): Verdict => (score >= 70 ? 'Dangerous' : score >= 30 ? 'Suspicious' : 'Safe');

type Advice = { now: string[]; next: string[] };
const REPORT = 'Report it to your IT or security team.';
const CHANGE_PW = 'If you already entered your password, change it now and turn on multi-factor sign-in.';
const ADVICE: Record<Category | 'Benign', Advice> = {
  'Credential Phishing URL': {
    now: ['Do not click the link or enter any details on that page.', 'Close the page if it is already open.', CHANGE_PW, REPORT],
    next: ['Type the website address yourself or use a bookmark instead of links in messages.', 'Check the address bar for the real site name before signing in.', 'Use a password manager: it will not fill in a fake site.'],
  },
  'Suspicious Link': {
    now: ['Do not click the link until you know where it goes.', 'Ask the sender through a different channel if they really sent it.', REPORT],
    next: ['Hover over links to see the real address first.', 'Be wary of shortened links from people you do not expect to hear from.'],
  },
  'Phishing Message': {
    now: ['Do not reply, click links or open attachments.', 'Verify through an official phone number or app you already trust.', REPORT, CHANGE_PW],
    next: ['Pause on messages that rush you or ask for money or codes.', 'Contact the company using details from its official website.'],
  },
  'Invoice / Payment Fraud': {
    now: ['Do not pay or change any bank details.', 'Verify the request through an official phone number or app you already trust, not the one in the message.', 'Do not buy gift cards or send codes.', REPORT, 'If you already paid, contact your bank immediately.'],
    next: ['Always confirm changed bank details by phone with a known contact.', 'Check that the sender address matches the real company domain.', 'Require a second person to approve unusual payments.'],
  },
  'Callback Phishing': {
    now: ['Do not call the number in the message.', 'Verify via an official phone number or app you already trust.', 'Never give remote access or card details to a caller.', REPORT],
    next: ['Look up support numbers on the company website, not in messages.', 'Treat any "call us to cancel" message as a red flag.'],
  },
  'MFA Code Theft': {
    now: ['Do not share the code with anyone, for any reason.', 'Verify via an official phone number or app you already trust.', CHANGE_PW, REPORT],
    next: ['Login codes are for you only: no real support agent will ask for one.', 'Turn on app-based or hardware sign-in where you can.'],
  },
  'ClickFix Malicious Command': {
    now: ["Don't run this command and do not paste it anywhere.", 'Close the web page that told you to do this.', 'If you already ran it, disconnect from the network and call your IT team right away.', REPORT, CHANGE_PW],
    next: ['No real website needs you to paste commands to prove you are human.', 'Never paste something you do not understand into Run, Terminal or PowerShell.'],
  },
  'Delivery / Customs Fee Scam': {
    now: ['Do not click the link or pay any fee.', "Check the parcel in the courier's official app or website, typed in yourself.", 'If you already paid or entered card details, call your bank to block the card.', REPORT],
    next: ['Real couriers rarely ask for small fees by text or email.', 'Track parcels only from the shop or courier you used.'],
  },
  'Malicious Command': {
    now: ["Don't run this command.", 'Ask someone you trust to review where it came from.', 'If you already ran it, disconnect from the network and tell your IT team.', REPORT],
    next: ['Only run commands from the official documentation of a tool you chose.', 'Download scripts first and read them before running.'],
  },
  'Destructive Command': {
    now: ["Don't run this command: it can erase your data.", 'Ask a trusted technical person to explain it first.', 'If you already ran it, stop using the computer and restore from backup.', REPORT],
    next: ['Keep regular backups of important files.', 'Never run delete or format commands you did not write yourself.'],
  },
  Benign: {
    now: ['Our checks found nothing alarming, so this looks fine.', 'Stay cautious: no tool can be 100% sure.', 'If anything still feels off, check with the sender using a contact you already trust.'],
    next: ['Keep checking unexpected links and messages before acting.', 'Keep your software and passwords up to date.'],
  },
};

function strongest(flags: Flag[]): Category | 'Benign' {
  let best: Flag | undefined;
  for (const f of flags) {
    const w = weightOf(f);
    if (!best || w > weightOf(best) || (w === weightOf(best) && PRIORITY.indexOf(f.cat) < PRIORITY.indexOf(best.cat))) best = f;
  }
  return best ? best.cat : 'Benign';
}

export function buildResult(mode: DetectedMode, flags: Flag[]): Omit<InspectResult, 'latencyMs'> {
  const riskScore = scoreFlags(flags);
  const verdict = verdictFor(riskScore);
  const category = verdict === 'Safe' ? 'Benign' : strongest(flags);
  const advice = ADVICE[category];
  const extra = verdict === 'Safe' ? [] : [...new Set(flags.flatMap((f) => (f.now ? [f.now] : [])))];
  const redFlags: RedFlag[] = [...flags]
    .sort((a, b) => weightOf(b) - weightOf(a))
    .map(({ title, evidence, plainEnglishWhy, severity }) => ({ title, evidence, plainEnglishWhy, severity }));
  return { mode, verdict, riskScore, threatCategory: category, redFlags, whatToDoNow: [...extra, ...advice.now], howToPreventNextTime: [...advice.next], engine: 'offline' };
}
