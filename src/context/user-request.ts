import { createHash } from "node:crypto";
import type { UserRequestContext } from "../types.js";

export const USER_CONTEXT_CHARS_DEFAULT = 800;
const USER_CONTEXT_CHARS_MIN = 120;
const USER_CONTEXT_CHARS_MAX = 1200;
const OVERSIZED_SINGLE_CHARS = 32000;
const OVERSIZED_TOTAL_CHARS = 64000;
const USER_CONTEXT_WITHHELD_NOTE = "[user request context withheld: input exceeded safe redaction limits]";
export function clampUserContextChars(value: number): number {
  if (!Number.isFinite(value))
    return USER_CONTEXT_CHARS_DEFAULT;
  return Math.min(USER_CONTEXT_CHARS_MAX, Math.max(USER_CONTEXT_CHARS_MIN, Math.floor(value)));
}
const USER_LINE_PREFIX = "user: ";
function formattedBlockLength(messages: string[]): number {
  return messages.reduce((n: number, m: string) => n + USER_LINE_PREFIX.length + m.length, 0) + Math.max(0, messages.length - 1);
}
const CONTROL_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g;
const PEM_CLOSED_RE = /-----BEGIN ([A-Z0-9 ]+)-----[\s\S]*?-----END \1-----/g;
const PEM_UNCLOSED_RE = /-----BEGIN [A-Z0-9 ]+-----[\s\S]*$/g;
const URL_CREDENTIALS_RE = /\b([a-z][a-z0-9+.-]*:\/\/)[^\s/@:]+:[^\s@/]+@/gi;
const BEARER_RE = /\b((?:bearer|basic)\s+)[A-Za-z0-9._~+/-]{12,}=*/gi;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9._+/-]{8,}/g;
const PROVIDER_TOKEN_RE = /\b(?:sk|pk|rk|ghp|gho|ghu|ghs|ghr|github_pat|xox[baprs]|glpat|hf|dckr_pat|AKIA|ASIA)[-_A-Za-z0-9]{12,}\b/g;
const SECRET_ASSIGNMENT_RE = /(["']?\b(?:[a-z0-9]*(?:secret|token|pass(?:word|wd)?|pwd|api[_-]?key|access[_-]?key(?:[_-]?id)?|client[_-]?secret|client[_-]?key(?:-data)?|private[_-]?key(?:-data)?|credentials?|authorization|auth[_-]?header))\b["']?\s*[:=]\s*)(?:"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|(?!\[REDACTED)(?!(?:bearer|basic)\s)[^\s"',}\]]{2,})/gi;
const LONG_BLOB_RE = /(?<![A-Za-z0-9+/=])(?:[A-Za-z0-9+/]{24,}={1,2}|(?=[A-Za-z0-9]{40,})(?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{40,})(?![A-Za-z0-9+/=])/g;
function redactUserRequestText(text: string): string {
  if (typeof text !== "string" || text === "")
    return text;
  let out = text.replace(CONTROL_RE, "");
  out = out.replace(PEM_CLOSED_RE, "[REDACTED PEM]");
  out = out.replace(PEM_UNCLOSED_RE, "[REDACTED PEM]");
  out = out.replace(URL_CREDENTIALS_RE, "$1[REDACTED]@");
  out = out.replace(BEARER_RE, "$1[REDACTED]");
  out = out.replace(JWT_RE, "[REDACTED JWT]");
  out = out.replace(PROVIDER_TOKEN_RE, "[REDACTED TOKEN]");
  out = out.replace(SECRET_ASSIGNMENT_RE, "$1[REDACTED]");
  out = out.replace(LONG_BLOB_RE, "[REDACTED]");
  return out;
}
export function formatUserRequestContext(ctx: UserRequestContext | undefined, maxChars: number = USER_CONTEXT_CHARS_DEFAULT) {
  const cap = clampUserContextChars(maxChars);
  const msgs = (Array.isArray(ctx?.messages) ? ctx.messages : []).filter((m) => typeof m === "string" && m.trim() !== "");
  if (msgs.length === 0)
    return "";
  const total = msgs.reduce((n, m) => n + m.length, 0);
  if (total > OVERSIZED_TOTAL_CHARS || msgs.some((m) => m.length > OVERSIZED_SINGLE_CHARS)) {
    return USER_CONTEXT_WITHHELD_NOTE;
  }
  const lines = msgs.map((m) => `user: ${redactUserRequestText(m)}`);
  const joined = lines.join(`
`);
  if (joined.length <= cap)
    return joined;
  const kept = [];
  let budget = cap - 1;
  for (let i = lines.length - 1;i >= 0; i--) {
    const cost = lines[i].length + (kept.length > 0 ? 1 : 0);
    if (cost > budget)
      break;
    kept.unshift(lines[i]);
    budget -= cost;
  }
  if (kept.length === 0)
    return "…" + lines[lines.length - 1].slice(0, cap - 1);
  return "…" + kept.join(`
`);
}
export function isCompleteUserRequestContext(ctx: UserRequestContext | undefined, maxChars: number = USER_CONTEXT_CHARS_DEFAULT) {
  if (!ctx || typeof ctx !== "object" || !Array.isArray(ctx.messages))
    return false;
  if (ctx.truncated)
    return false;
  const block = formatUserRequestContext(ctx, maxChars);
  if (block === "" || block === USER_CONTEXT_WITHHELD_NOTE)
    return false;
  if (block.startsWith("…"))
    return false;
  return true;
}
export function userRequestIntentKey(ctx: UserRequestContext | undefined): string {
  const redacted = (ctx?.messages ?? []).map((m) => typeof m === "string" ? redactUserRequestText(m) : "");
  const canonical = JSON.stringify({ v: 1, messages: redacted, truncated: ctx?.truncated === true });
  return createHash("sha256").update(canonical).digest("hex").slice(0, 32);
}
const CAUSAL_MAX_WALK_ITEMS = 64;
const CAUSAL_MAX_USER_MESSAGES = 2;
const TERMINAL_FINISHES = new Set(["stop", "length", "content-filter", "error"]);
/** One entry of a session's transcript, reduced to what the causal walk needs. */
export interface CausalMessage {
  type: string;
  messageID?: string;
  text?: string;
  synthetic?: boolean;
  finish?: string;
  hasToolCalls?: boolean;
}
export function extractCausalUserRequest(messages: CausalMessage[], opts?: { anchorMessageID?: string; maxChars?: number }): UserRequestContext | undefined {
  const anchor = typeof opts?.anchorMessageID === "string" ? opts.anchorMessageID.trim() : "";
  if (!anchor || !Array.isArray(messages))
    return;
  let anchorIdx = -1;
  for (let i2 = 0;i2 < messages.length; i2++) {
    const m = messages[i2];
    if (m && m.messageID === anchor) {
      if (anchorIdx !== -1 || m.type !== "assistant")
        return;
      anchorIdx = i2;
    }
  }
  if (anchorIdx === -1)
    return;
  const collected = [];
  let boundary = false;
  let i = anchorIdx - 1;
  for (let budget = CAUSAL_MAX_WALK_ITEMS;i >= 0 && budget > 0; i--, budget--) {
    const m = messages[i];
    if (!m)
      continue;
    if (m.synthetic === true || m.type === "synthetic" || m.type === "compaction" || m.type === "idle") {
      boundary = true;
      break;
    }
    if (m.type === "assistant") {
      const completed = TERMINAL_FINISHES.has(String(m.finish)) || m.hasToolCalls === false;
      if (completed) {
        boundary = true;
        break;
      }
      if (m.finish !== "tool-calls" && m.hasToolCalls !== true)
        return;
      continue;
    }
    if (m.type !== "user")
      continue;
    if (typeof m.text === "string" && m.text.trim() !== "")
      collected.unshift(m.text);
  }
  if (!boundary && i >= 0)
    return;
  if (collected.length === 0)
    return;
  return finish(collected);
  function finish(raw: string[]): UserRequestContext | undefined {
    const total = raw.reduce((n, m) => n + m.length, 0);
    if (total > OVERSIZED_TOTAL_CHARS || raw.some((m) => m.length > OVERSIZED_SINGLE_CHARS)) {
      return;
    }
    let kept = raw;
    let truncated = false;
    if (kept.length > CAUSAL_MAX_USER_MESSAGES) {
      kept = kept.slice(kept.length - CAUSAL_MAX_USER_MESSAGES);
      truncated = true;
    }
    const cap = clampUserContextChars(opts?.maxChars ?? USER_CONTEXT_CHARS_DEFAULT);
    const redacted = kept.map(redactUserRequestText);
    while (redacted.length > 1 && formattedBlockLength(redacted) > cap) {
      redacted.shift();
      truncated = true;
    }
    if (formattedBlockLength(redacted) > cap) {
      redacted[0] = redacted[0].slice(0, cap - USER_LINE_PREFIX.length);
      truncated = true;
    }
    return truncated ? { messages: redacted, truncated: true } : { messages: redacted };
  }
}
