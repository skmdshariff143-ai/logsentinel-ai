import { clip, flag, type Flag } from './types';
import { analyzeUrl, extractUrls } from './url';

const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'iex', 'invoke-expression', 'python', 'python3', 'perl', 'powershell', 'pwsh', 'node', 'ruby']);
const FETCHERS = ['curl', 'wget', 'iwr', 'irm', 'invoke-webrequest', 'invoke-restmethod', 'downloadstring', 'webclient', 'bitstransfer'];
const LURES = ['press win+r', 'win + r', 'win+r', 'windows key + r', 'ctrl+v', 'ctrl + v', 'verify you are human', 'i am not a robot', "i'm not a robot", 'paste this'];
const REMOTE_TARGETS = ['http://', 'https://', 'ftp://', '\\\\'];
const DESTRUCTIVE_TARGETS = new Set(['/', '/*', '~', '~/', '~/*', '*', '$home', '$home/', '--no-preserve-root', 'c:\\', 'c:\\*']);

const VENDOR_HOSTS = new Set(['get.docker.com', 'sh.rustup.rs', 'install.python-poetry.org', 'deb.nodesource.com', 'brew.sh', 'bun.sh', 'deno.land', 'get.pnpm.io', 'astral.sh']);
const VENDOR_NOW = "Only run installer scripts you got from the vendor's official docs, and read the script first.";

/** Pipe-to-shell weight: vendor installer hosts are Suspicious, anything else Dangerous. */
function pipeRisk(src: string): { w: number; now?: string } {
  const urls = extractUrls(src, 5);
  const vendor =
    urls.length > 0 &&
    urls.every((u) => {
      try {
        const x = new URL(u);
        return x.protocol === 'https:' && (VENDOR_HOSTS.has(x.hostname) || (x.hostname === 'raw.githubusercontent.com' && x.pathname.toLowerCase().startsWith('/homebrew/')));
      } catch {
        return false;
      }
    });
  return vendor ? { w: 40, now: VENDOR_NOW } : { w: 70 };
}

const base = (t: string) => {
  const s = t.slice(Math.max(t.lastIndexOf('/'), t.lastIndexOf('\\')) + 1).replace(/^['"]|['"]$/g, '');
  return s.endsWith('.exe') ? s.slice(0, -4) : s;
};

/** Whole-word presence test without regex. */
function hasWord(s: string, w: string): boolean {
  let i = s.indexOf(w);
  while (i >= 0) {
    const before = i === 0 ? '' : s[i - 1];
    const after = s[i + w.length] ?? '';
    if (!/[a-z0-9_-]/.test(before) && !/[a-z0-9_]/.test(after)) return true;
    i = s.indexOf(w, i + 1);
  }
  return false;
}

function decodeEncoded(tok: string): string | null {
  const b64 = tok.replace(/^['"]|['"]$/g, '').slice(0, 5464); // about 4 KB once decoded
  if (b64.length < 8) return null;
  const txt = Buffer.from(b64, 'base64').subarray(0, 4096).toString('utf16le');
  let ok = 0;
  for (let i = 0; i < txt.length; i++) {
    const c = txt.charCodeAt(i);
    if ((c >= 32 && c < 127) || c === 10 || c === 13 || c === 9) ok++;
  }
  return txt.length >= 4 && ok / txt.length >= 0.9 ? txt : null;
}

const isEncFlag = (t: string) => {
  if (!t.startsWith('-') && !t.startsWith('/')) return false;
  const r = t.slice(1);
  return r === 'ec' || (r.length >= 1 && 'encodedcommand'.startsWith(r) && r[0] === 'e');
};

export function analyzeCommand(text: string, depth = 0): Flag[] {
  const lower = text.toLowerCase();
  const toks = text.split(/\s+/, 2000).filter(Boolean);
  const lt = toks.map((t) => t.toLowerCase());
  const out: Flag[] = [];
  const add = (f: Flag) => out.push(f);
  const bases = lt.map(base);
  const has = (b: string) => bases.includes(b);
  const hasPs = has('powershell') || has('pwsh');
  const fetches = FETCHERS.some((f) => hasWord(lower, f));
  const remote = REMOTE_TARGETS.some((r) => lower.includes(r));
  let execFlag = false;
  const exec = (f: Flag) => {
    execFlag = true;
    add(f);
  };

  // pipe to shell / download-and-run
  const parts = lower.split('|', 60);
  for (let i = 0; i + 1 < parts.length; i++) {
    const left = parts[i];
    const rt = parts[i + 1].trim().split(/\s+/, 3);
    const first = base(rt[0] === 'sudo' ? rt[1] ?? '' : rt[0] ?? '');
    if (!SHELLS.has(first)) continue;
    if (FETCHERS.some((f) => hasWord(left, f))) exec(flag('Malicious Command', 'high', 'Downloads code and runs it immediately', clip(`${left.trim().slice(-60)} | ${first}`), 'The command fetches a program from the internet and starts it without letting you look at it first.', pipeRisk(left).w, pipeRisk(left).now));
    else if (hasWord(left, 'base64') && (left.includes(' -d') || left.includes('--decode') || left.includes('-decode'))) exec(flag('Malicious Command', 'high', 'Hidden command decoded and run', clip(`${left.trim().slice(0, 60)} | ${first}`), 'The real instructions are scrambled so you cannot read them, then run straight away.'));
  }
  if ((hasWord(lower, 'iex') || hasWord(lower, 'invoke-expression')) && fetches && !out.some((f) => f.title.startsWith('Downloads code'))) {
    exec(flag('Malicious Command', 'high', 'Downloads code and runs it immediately', clip(lower.slice(0, 100)), 'The command fetches a program from the internet and starts it without letting you look at it first.', pipeRisk(lower).w, pipeRisk(lower).now));
  }

  // PowerShell encoded command
  if (hasPs) {
    for (let i = 0; i + 1 < lt.length; i++) {
      if (!isEncFlag(lt[i])) continue;
      exec(flag('Malicious Command', 'high', 'Hidden (encoded) PowerShell command', clip(toks[i + 1], 80), 'The real instructions are scrambled so you cannot read them. Legitimate instructions are never hidden like this.', 55));
      const decoded = depth === 0 ? decodeEncoded(toks[i + 1]) : null;
      if (decoded) {
        add(flag('Malicious Command', 'medium', 'Decoded preview of the hidden command', `Decoded: ${clip(decoded, 160)}`, 'This is what the scrambled text actually says.'));
        for (const f of analyzeCommand(decoded, depth + 1)) if (!out.some((o) => o.title === f.title)) add(f);
      }
      break;
    }
    let hidden = false;
    let bypass = false;
    for (let i = 0; i < lt.length; i++) {
      const t = lt[i];
      const next = (lt[i + 1] ?? '').replace(/^['"]|['"]$/g, '');
      if (t === '-nop' || t === '-noprofile' || ((t === '-w' || t === '-windowstyle') && next === 'hidden')) hidden = true;
      if ((t === '-ep' || t === '-executionpolicy' || t === '-exec') && next === 'bypass') bypass = true;
    }
    if (hidden || bypass) add(flag('Malicious Command', 'medium', 'Hides itself or skips safety checks', [hidden && 'hidden window / no profile', bypass && 'execution policy bypass'].filter(Boolean).join(', '), 'These options make the program run out of sight and ignore Windows protections.'));
  }

  const lolbin = (name: string, cond: boolean, title: string, why: string) => {
    if (has(name) && cond) exec(flag('Malicious Command', 'high', title, clip(lower.slice(lower.indexOf(name), lower.indexOf(name) + 100)), why));
  };
  lolbin('mshta', remote || lower.includes('vbscript:') || lower.includes('javascript:'), 'Runs a remote script through a Windows helper', 'A trusted Windows tool is being used to run a script from the internet, a common way to slip past antivirus.');
  lolbin('certutil', lower.includes('-urlcache') || lower.includes('-decode'), 'Uses a certificate tool to download or unpack files', 'This Windows tool is not meant for downloads. Attackers use it to fetch and unpack malware.');
  lolbin('bitsadmin', lower.includes('/transfer'), 'Uses a background transfer tool to download', 'Attackers use this built-in Windows tool to quietly download malware.');
  lolbin('rundll32', remote || lower.includes('javascript:') || lower.includes('scrobj'), 'Runs remote code through a Windows helper', 'A built-in Windows tool is being used to run code from the internet.');
  lolbin('regsvr32', remote || lower.includes('scrobj'), 'Runs remote code through a Windows helper', 'A built-in Windows tool is being used to run code from the internet.');
  lolbin('wscript', remote, 'Runs a remote script', 'A script from another computer would run on yours.');
  lolbin('cscript', remote, 'Runs a remote script', 'A script from another computer would run on yours.');

  // destructive
  const ri = bases.indexOf('rm');
  if (ri >= 0) {
    const args = lt.slice(ri + 1, ri + 8);
    const flags = args.filter((a) => a.startsWith('-'));
    const rec = flags.some((a) => a.includes('r') || a === '--recursive');
    const force = flags.some((a) => a.includes('f') || a === '--force');
    if (rec && force && args.some((a) => DESTRUCTIVE_TARGETS.has(a))) add(flag('Destructive Command', 'high', 'Deletes everything', clip(lower.slice(lower.indexOf('rm'), lower.indexOf('rm') + 40)), 'This wipes entire folders or the whole computer, and it cannot be undone.', 80));
  }
  if (has('del') && lower.includes('/s') && lower.includes('/q')) add(flag('Destructive Command', 'high', 'Deletes files without asking', clip(lower, 80), 'This removes files silently, including everything inside folders.', 80));
  if (has('remove-item') && lower.includes('-recurse') && lower.includes('-force') && (lower.includes('c:\\ ') || lower.endsWith('c:\\') || lower.includes('c:\\*'))) add(flag('Destructive Command', 'high', 'Deletes everything', clip(lower, 80), 'This wipes entire folders or the whole computer, and it cannot be undone.', 80));
  if ((has('format') && lower.includes(':')) || bases.some((b) => b === 'mkfs' || b.startsWith('mkfs.'))) add(flag('Destructive Command', 'high', 'Erases a disk', clip(lower, 80), 'Formatting a drive erases everything stored on it.', 80));
  if (has('dd') && lower.includes('of=/dev/')) add(flag('Destructive Command', 'high', 'Overwrites a disk', clip(lower, 80), 'This writes directly over a storage device and destroys its data.', 80));
  if (lower.split(/\s+/).join('').includes(':(){:|:&};:')) add(flag('Destructive Command', 'high', 'Fork bomb', clip(lower, 40), 'This freezes the computer by endlessly starting copies of itself.', 80));

  // persistence
  if (has('crontab') && (fetches || lower.includes('* * *') || lower.includes('echo'))) add(flag('Malicious Command', 'medium', 'Schedules itself to run again', 'crontab', 'It installs a repeating job so the program keeps coming back.'));
  if (has('schtasks') && lower.includes('/create')) add(flag('Malicious Command', 'medium', 'Schedules itself to run again', 'schtasks /create', 'It installs a repeating job so the program keeps coming back.'));
  if (has('reg') && lower.includes(' add ') && lower.includes('\\run')) add(flag('Malicious Command', 'medium', 'Starts itself every time you log in', 'reg add ...\\Run', 'It edits Windows settings so the program launches on every start-up.'));
  if (has('launchctl') && (lower.includes('library/launch') || lower.includes('bootstrap'))) add(flag('Malicious Command', 'medium', 'Starts itself every time you log in', 'launchctl', 'It registers a program to launch on every start-up.'));
  if (has('systemctl') && lower.includes(' enable') && lower.includes('/tmp')) add(flag('Malicious Command', 'medium', 'Starts itself every time you log in', 'systemctl enable', 'It registers a program from a temporary folder to launch on every start-up.'));

  // defender tampering
  if ((hasWord(lower, 'set-mppreference') && lower.includes('-disable')) || (hasWord(lower, 'add-mppreference') && lower.includes('-exclusion'))) exec(flag('Malicious Command', 'high', 'Switches off or blinds antivirus', clip(lower, 80), 'Attackers turn off or bypass Windows Defender before installing malware.'));

  // chmod + tmp
  if (lower.includes('chmod +x') && (lower.includes('/tmp') || lower.includes('/dev/shm'))) add(flag('Malicious Command', fetches ? 'high' : 'medium', 'Makes a temporary file runnable', clip(lower.slice(lower.indexOf('chmod'), lower.indexOf('chmod') + 60)), 'Downloaded files in temporary folders are made executable so they can be started, a standard malware step.'));
  if (has('sudo') && fetches && remote) add(flag('Malicious Command', 'medium', 'Runs a remote script with full control', 'sudo + download', 'Administrator rights let a downloaded script change anything on the computer.'));

  // links used by the command
  if (fetches || execFlag) {
    const seen = new Set(out.map((f) => f.title));
    for (const u of extractUrls(text, 5)) {
      for (const f of analyzeUrl(u)) {
        if (f.severity === 'low' || seen.has(f.title)) continue;
        seen.add(f.title);
        add({ ...f, cat: 'Malicious Command' });
      }
    }
    if (!execFlag && out.length === 0) add(flag('Malicious Command', 'low', 'Downloads a file', clip(lower, 80), 'Downloading is normal, but only open or run files from sites you trust.'));
  }

  const lure = LURES.filter((l) => lower.includes(l));
  if (lure.length) add(flag('ClickFix Malicious Command', execFlag || out.length > 0 ? 'high' : 'low', 'Tricks you into pasting a command', lure.join(', '), 'Fake "verify you are human" pages tell you to paste a command yourself. That command infects your computer.', 75));
  return out;
}
