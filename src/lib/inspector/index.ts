import { analyzeCommand } from './command';
import { analyzeMessage } from './message';
import { buildResult } from './scoring';
import { MAX_INPUT, type DetectedMode, type Flag, type InspectMode, type InspectResult } from './types';
import { analyzeUrl } from './url';

export { INSPECTOR_EXAMPLES } from './examples';
export type * from './types';

const STRONG = new Set(['curl', 'wget', 'powershell', 'pwsh', 'cmd', 'mshta', 'certutil', 'bitsadmin', 'rundll32', 'regsvr32', 'wscript', 'cscript', 'bash', 'sh', 'zsh', 'iwr', 'irm', 'iex', 'invoke-webrequest', 'invoke-expression', 'chmod', 'mkfs', 'crontab', 'schtasks', 'launchctl', 'systemctl', 'set-mppreference', 'add-mppreference', 'base64']);
const WEAK = new Set(['git', 'docker', 'npm', 'npx', 'pip', 'pip3', 'ls', 'cd', 'sudo', 'rm', 'del', 'python', 'python3', 'node', 'dd', 'reg', 'kubectl', 'yarn', 'pnpm', 'cat', 'echo']);
const VERBS = new Set(['install', 'i', 'run', 'clone', 'pull', 'push', 'build', 'ps', 'exec', 'status', 'init', 'commit', 'checkout', 'compose', 'ci', 'test', 'uninstall', 'add', 'update', 'remove', 'apply', 'get']);
const SCHEMES = ['javascript:', 'data:', 'file:', 'vbscript:'];

const baseName = (t: string) => {
  const s = t.slice(Math.max(t.lastIndexOf('/'), t.lastIndexOf('\\')) + 1);
  return s.endsWith('.exe') ? s.slice(0, -4) : s;
};

function looksLikeCommand(text: string): boolean {
  const lower = text.toLowerCase();
  if (lower.includes('| sh') || lower.includes('| bash') || lower.includes('| iex') || lower.includes('-encodedcommand') || lower.includes(' -enc ')) return true;
  for (const raw of lower.split('\n', 30)) {
    let line = raw.trim();
    for (const p of ['ps>', 'ps ', '$ ', '> ', '# ', '%']) if (line.startsWith(p)) line = line.slice(p.length).trim();
    const t = line.split(/\s+/, 4);
    if (t.length < 2) continue;
    const bin = baseName(t[0]);
    if (STRONG.has(bin)) return true;
    if (WEAK.has(bin)) {
      const a = t[1];
      if (bin === 'sudo' || VERBS.has(a) || /^[-/~.$]/.test(a) || a.startsWith('http')) return true;
    }
  }
  return false;
}

function looksLikeUrl(text: string): boolean {
  const t = text.trim();
  if (!t || t.length > 2048 || /\s/.test(t)) return false;
  const l = t.toLowerCase();
  if (SCHEMES.some((s) => l.startsWith(s)) || l.includes('://')) return true;
  return !t.includes('@') && t.indexOf('.') > 0 && t.indexOf('.') < t.length - 1;
}

export function detectMode(text: string): DetectedMode {
  if (looksLikeCommand(text)) return 'command';
  return looksLikeUrl(text) ? 'url' : 'message';
}

/** Offline, deterministic, never throws and never touches the network. */
export function inspect(input: string, mode: InspectMode = 'auto'): InspectResult {
  const t0 = performance.now();
  const text = String(input ?? '').slice(0, MAX_INPUT);
  const detected: DetectedMode = mode === 'auto' ? detectMode(text) : mode;
  let flags: Flag[];
  try {
    flags = detected === 'url' ? analyzeUrl(text) : detected === 'command' ? analyzeCommand(text) : analyzeMessage(text);
  } catch {
    flags = [];
  }
  return { ...buildResult(detected, flags), latencyMs: Math.round((performance.now() - t0) * 100) / 100 };
}
