export interface PatternCheck {
  ok: boolean;
  error?: string;
}

const MAX_LEN = 200;
const MAX_BRACE = 100;
const MAX_QUANTIFIERS = 10;
const MAX_UNBOUNDED = 2;
const GUARD_MS = 2;
const GUARD_SIZES = [8, 16, 24];
const GUARD_CHARS = ["a", "0", " ", "/", "."];

const bad = (error: string): PatternCheck => ({ ok: false, error });

/** Static checks that reject the regex features behind catastrophic backtracking. */
function scan(p: string): PatternCheck {
  const groups: { quant: boolean; alt: boolean }[] = [];
  let quantifiers = 0;
  let prevQuant = false;
  let unbounded = 0;
  let chain = false; // an unbounded atom was seen with only optional atoms since
  let adjacent = false;
  let cur: { opt: boolean; unb: boolean } | null = null;
  const fin = () => {
    if (cur?.unb) {
      adjacent ||= chain;
      chain = true;
    } else if (cur && !cur.opt) chain = false;
    cur = null;
  };
  const atom = () => {
    fin();
    cur = { opt: false, unb: false };
  };
  const quant = (unb: boolean, opt: boolean) => {
    if (!cur) return;
    if (unb && !cur.unb) unbounded++;
    cur.unb ||= unb;
    cur.opt ||= opt;
  };
  for (let i = 0; i < p.length; i++) {
    const c = p[i];
    let isQuant = false;
    if (c === "\\") {
      const n = p[i + 1];
      if (n && /[1-9]/.test(n)) return bad("Backreferences (\\1, \\2, ...) are not allowed.");
      if (n === "k" && p[i + 2] === "<") return bad("Named backreferences (\\k<name>) are not allowed.");
      atom();
      i++;
    } else if (c === "[") {
      atom();
      for (i++; i < p.length && p[i] !== "]"; i++) if (p[i] === "\\") i++;
    } else if (c === "(") {
      if (p[i + 1] === "?" && (p[i + 2] === "=" || p[i + 2] === "!" || (p[i + 2] === "<" && (p[i + 3] === "=" || p[i + 3] === "!")))) {
        return bad("Lookahead and lookbehind groups are not allowed.");
      }
      fin();
      groups.push({ quant: false, alt: false });
      if (p[i + 1] === "?") i++; // skip the '?' of (?: and (?<name>
    } else if (c === "|") {
      fin();
      chain = false;
      const g = groups[groups.length - 1];
      if (g) g.alt = true;
    } else if (c === ")") {
      fin();
      cur = { opt: false, unb: false };
      const g = groups.pop();
      let quantified = false;
      const n = p[i + 1];
      if (n === "*" || n === "+") quantified = true;
      else if (n === "{") {
        const m = /^\{(\d+)(?:,(\d*))?\}/.exec(p.slice(i + 1));
        if (m) quantified = m[2] === "" || Number(m[2] ?? m[1]) > 1;
      }
      if (g && quantified && (g.quant || g.alt)) {
        return bad("Nested quantifiers such as (a+)+ or (a|aa)* can freeze the browser and are not allowed.");
      }
      const parent = groups[groups.length - 1];
      if (parent && g) {
        parent.quant ||= g.quant || quantified;
        parent.alt ||= g.alt;
      }
    } else if (c === "*" || c === "+" || c === "?") {
      isQuant = !prevQuant; // a '?' right after a quantifier only makes it lazy
      if (isQuant) {
        quant(c !== "?", c !== "+");
        quantifiers++;
        const g = groups[groups.length - 1];
        if (g) g.quant = true;
      }
    } else if (c === "{") {
      const m = /^\{(\d+)(?:,(\d*))?\}/.exec(p.slice(i));
      if (m) {
        if (Number(m[1]) > MAX_BRACE || Number(m[2] || 0) > MAX_BRACE) return bad(`Quantifier counts above ${MAX_BRACE} are not allowed.`);
        quantifiers++;
        quant(m[2] === "", m[1] === "0");
        isQuant = true;
        const g = groups[groups.length - 1];
        if (g) g.quant = true;
        i += m[0].length - 1;
      } else atom();
    } else atom();
    prevQuant = isQuant;
  }
  fin();
  if (unbounded > MAX_UNBOUNDED) return bad(`Too many unbounded quantifiers (*, +, {n,}); the limit is ${MAX_UNBOUNDED}.`);
  if (adjacent) return bad("Adjacent unbounded repeats such as \\d+\\d+ or .*.* can freeze the browser and are not allowed.");
  if (quantifiers > MAX_QUANTIFIERS) return bad(`Too many quantifiers (${quantifiers}); the limit is ${MAX_QUANTIFIERS}.`);
  return { ok: true };
}

// shortcut: a running regex cannot be interrupted, so probe small inputs only; move rules to a worker if they ever need hard timeouts
function timingGuard(re: RegExp): PatternCheck {
  for (const ch of GUARD_CHARS) {
    for (const n of GUARD_SIZES) {
      const input = ch.repeat(n) + "!";
      const t0 = performance.now();
      re.test(input);
      if (performance.now() - t0 > GUARD_MS) return bad(`Pattern is too slow on adversarial input (over ${GUARD_MS} ms). Simplify it.`);
    }
  }
  return { ok: true };
}

export function validatePattern(p: string, flags: "i" | "" = ""): PatternCheck {
  if (p.length < 1 || p.length > MAX_LEN) return bad(`Pattern must be 1 to ${MAX_LEN} characters.`);
  let re: RegExp;
  try {
    re = new RegExp(p, flags);
  } catch (e) {
    return bad(`Invalid regular expression: ${e instanceof Error ? e.message : "syntax error"}`);
  }
  const s = scan(p);
  return s.ok ? timingGuard(re) : s;
}
