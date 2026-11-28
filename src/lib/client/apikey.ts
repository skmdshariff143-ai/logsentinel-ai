// The optional LLM key lives only in sessionStorage and is sent only to /api/playbook.
const K = "logsentinel.llmkey";
const EVT = "logsentinel:key";

export function getApiKey(): string {
  try {
    return sessionStorage.getItem(K) ?? "";
  } catch {
    return "";
  }
}

export function setApiKey(v: string) {
  try {
    if (v) sessionStorage.setItem(K, v);
    else sessionStorage.removeItem(K);
  } catch {
    /* storage unavailable */
  }
  window.dispatchEvent(new Event(EVT));
}

export function subscribeKey(cb: () => void) {
  window.addEventListener(EVT, cb);
  return () => window.removeEventListener(EVT, cb);
}
