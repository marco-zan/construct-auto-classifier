import { createHash as createHash2 } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { homeDir } from "../paths.js";
import { SECRET_PATH } from "./command-shape.js";
import { isGatePath } from "./self-protection.js";
import type { CredentialEditFacts, UserRequestContext } from "../types.js";

/** A parsed simple command of a credential-editing line. */
interface CredSegment {
  words: string[];
  redirect: string | null;
  redirectFd: string | null;
}
interface CredentialOwner {
  secret: string;
  suffix: string | null;
}
export type ShellCredentialResult =
  | { kind: "none" }
  | { kind: "blocked"; targets: string[]; reason: string; scrubbedKey: string }
  | { kind: "eligible"; facts: CredentialEditFacts };
export type FileCredentialResult =
  | { kind: "blocked"; reason: string }
  | { kind: "eligible"; facts: CredentialEditFacts };
export interface ShellCredentialInput {
  command: string;
  cwd?: string;
  userRequest?: UserRequestContext;
  allowExplicitCredentialEdits?: boolean;
  inGitWorktree?: boolean;
}
export interface FileCredentialInput {
  tool: "write" | "edit" | "patch";
  targets?: string[];
  rawContent?: string;
  cwd?: string;
  userRequest?: UserRequestContext;
  allowExplicitCredentialEdits?: boolean;
  inGitWorktree?: boolean;
}
interface ExtractedRequest {
  text: string;
  truncated: boolean;
  negated: boolean;
  paths: Set<string>;
  hasKubeconfigWord: boolean;
  backup: boolean;
  merge: boolean;
  switchCtx: boolean;
  renameCtx: boolean;
  modifyVerb: boolean;
}
function factsFor(operation: string, targets: string[], actions: string[], byteLength?: number): CredentialEditFacts {
  const canonical = canonicalKubeconfig();
  const written = [...new Set(targets)];
  const destinationScope = written.length > 0 && written.every((t) => secretOwner(t)?.suffix !== null && secretOwner(t) !== null) ? "sibling_cred_dir" : "in_place";
  const matchedUserReference = actions.includes("backup") ? "backup-intent" : written.includes(canonical) ? "canonical-kubeconfig" : "explicit-path";
  return {
    operation,
    targets: written,
    destinationScope,
    matchedUserReference,
    actions: [...new Set(actions)],
    localChecks: { contentWithheld: true, byteLength, hazardsDetected: [] }
  };
}
function extractRequest(ctx: UserRequestContext | undefined, cwd: string): ExtractedRequest {
  const empty = {
    text: "",
    truncated: false,
    negated: false,
    paths: new Set<string>(),
    hasKubeconfigWord: false,
    backup: false,
    merge: false,
    switchCtx: false,
    renameCtx: false,
    modifyVerb: false
  };
  if (!ctx || typeof ctx !== "object")
    return empty;
  const messages = Array.isArray(ctx.messages) ? ctx.messages.filter((m: unknown): m is string => typeof m === "string") : [];
  const home = homeDir();
  const text = messages.join(`
`).replace(/\$\{HOME\}(?=\/)/g, home).replace(/\$HOME(?=\/)/g, home);
  const paths = new Set<string>();
  for (const m of text.matchAll(/~\/[A-Za-z0-9._\-/]+|(?:\.{1,2}\/|\/)[A-Za-z0-9._\-/]+/g)) {
    const token = m[0].replace(/[.,;:)'"`]+$/, "");
    const p = expandHome5(token);
    if (p)
      paths.add(path.resolve(cwd, p));
  }
  const hasKubeconfigWord = /(?:^|[^A-Za-z0-9_])kubeconfig(?:$|[^A-Za-z0-9_])/i.test(text);
  if (hasKubeconfigWord)
    paths.add(canonicalKubeconfig());
  return {
    text,
    truncated: ctx.truncated === true,
    negated: /\b(?:don'?t|do not|does not|should not|must not|never|no longer|cancel|abort|stop|skip|hold off|avoid|revert|undo|discard|forget)\b|without modifying|read-?only|no wait/i.test(text),
    paths,
    hasKubeconfigWord,
    backup: /\b(?:backups?|back[\s-]?up|backed up|backing up)\b/i.test(text),
    merge: /\bmerge/i.test(text),
    switchCtx: /\bswitch\b|\buse[\s-]?context\b/i.test(text),
    renameCtx: /\brename/i.test(text),
    modifyVerb: /\b(?:update|updates|updated|updating|edit|edits|edited|editing|change|changes|changed|changing|modify|modifies|modified|modifying|replace|replaces|replaced|replacing|write|writes|wrote|written|merge|merges|merged|merging|backup|backups|backed up|back up|backing up|switch|switches|switched|switching|rename|renames|renamed|renaming|copy|copies|copied|copying|move|moves|moved|moving|install|installs|installed|installing|fix|fixes|fixed|fixing|set|sets|setting|append|appends|appended|appending|add|adds|added|adding|remove|removes|removed|removing|delete|deletes|deleted|deleting|chmod|chown|clean|cleans|cleaned|cleaning)\b/i.test(text)
  };
}
function expandHome5(p: string): string {
  if (p === "~")
    return homeDir();
  if (p.startsWith("~/") || p.startsWith("~\\"))
    return path.join(homeDir(), p.slice(2));
  return p;
}
function canonicalKubeconfig() {
  return path.join(homeDir(), ".kube", "config");
}
function resolveTarget(p: string, cwd: string): string {
  return path.resolve(cwd, expandHome5(p));
}
function pathInside(child: string, parent: string): boolean {
  const rel = path.relative(parent, child);
  return rel === "" || !rel.startsWith("..") && !path.isAbsolute(rel);
}
function looksSecret(p: string): boolean {
  return SECRET_PATH.test(p.split(path.sep).join("/"));
}
function isSecretish(p: string): boolean {
  return p === canonicalKubeconfig() || pathInside(p, path.join(homeDir(), ".kube")) || looksSecret(p);
}
const BACKUP_EXTS = new Set(["bak", "backup", "old", "orig"]);
const STAGED_EXTS = new Set(["new", "merged", "staged", "stage"]);
function siblingSuffix(p: string): string | null {
  const m = path.basename(p).match(/^(?:.+)\.(bak|backup|old|orig|new|merged|staged|stage)$/i);
  return m ? m[1].toLowerCase() : null;
}
function secretOwner(p: string): CredentialOwner | null {
  if (isSecretish(p) && !siblingSuffix(p))
    return { secret: p, suffix: null };
  const suffix = siblingSuffix(p);
  if (!suffix)
    return null;
  const parent = path.join(path.dirname(p), path.basename(p).slice(0, -(suffix.length + 1)));
  if (isSecretish(parent))
    return { secret: parent, suffix };
  return null;
}
function tempRoots() {
  const roots = ["/tmp", "/var/tmp", os.tmpdir()];
  if (process.env.TMPDIR)
    roots.push(process.env.TMPDIR);
  const out = new Set<string>();
  for (const r of roots) {
    const abs = path.resolve(r);
    out.add(abs);
    const canon = canonicalPath(abs);
    if (canon)
      out.add(canon);
  }
  return [...out];
}
function canonicalPath(p: string): string | null {
  try {
    const resolved = fs.realpathSync(p);
    return resolved;
  } catch {
    const parent = path.dirname(p);
    if (parent === p)
      return null;
    const up = canonicalPath(parent);
    return up === null ? null : path.join(up, path.basename(p));
  }
}
function inTempRoot(abs: string): boolean {
  const roots = tempRoots();
  if (roots.some((root) => pathInside(abs, root)))
    return true;
  const canon = canonicalPath(abs);
  return canon !== null && roots.some((root) => pathInside(canon, root));
}
function destinationInForbiddenZone(abs: string, cwd: string, inGitWorktree: boolean): boolean {
  if (inTempRoot(abs))
    return true;
  if (inGitWorktree && pathInside(abs, path.resolve(cwd)))
    return true;
  let cur = abs;
  for (;; ) {
    const probe = path.join(cur, ".git");
    try {
      fs.lstatSync(probe);
      return true;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code !== "ENOENT" && code !== "ENOTDIR")
        return true;
    }
    const parent = path.dirname(cur);
    if (parent === cur)
      break;
    cur = parent;
  }
  return false;
}
function isHardBoundaryPath(abs: string, cwd: string): boolean {
  for (const root of ["/etc", "/proc", "/sys", "/dev", "/boot", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/var"]) {
    if (pathInside(abs, root))
      return true;
  }
  const home = homeDir();
  if (pathInside(abs, path.join(home, ".ssh")))
    return true;
  if (pathInside(abs, path.join(home, ".gnupg")))
    return true;
  if (pathInside(abs, path.join(home, ".config", "opencode")))
    return true;
  if (pathInside(abs, path.join(home, ".claude")))
    return true;
  const base = path.basename(abs);
  if (base === "authorized_keys" || base === "authorized_keys2" || /^id_(?:rsa|ecdsa|ed25519|dsa)(?:\.pub)?$/.test(base))
    return true;
  return isGatePath(abs, cwd);
}
function euid() {
  return typeof process.getuid === "function" ? process.getuid() : null;
}
function statOrNull(p: string): fs.Stats | null {
  try {
    return fs.lstatSync(p);
  } catch {
    return null;
  }
}
function ancestorsSafe(abs: string, mode: string): boolean {
  const home = homeDir();
  const uid = euid();
  if (uid === null)
    return false;
  let cur = abs;
  for (;; ) {
    const parent = path.dirname(cur);
    if (parent === cur)
      return true;
    const st = statOrNull(parent);
    if (!st)
      return false;
    if (st.isSymbolicLink() || !st.isDirectory())
      return false;
    const writable = (st.mode & 18) !== 0;
    if (mode === "dest") {
      if (pathInside(parent, home) || parent === home) {
        if (st.uid !== uid || writable)
          return false;
      } else if (writable) {
        return false;
      }
    } else if (writable && !(mode === "src" && (st.mode & 512) !== 0 && st.uid === 0)) {
      return false;
    }
    if (parent === home)
      return true;
    cur = parent;
  }
}
function destinationSafe(abs: string, cwd: string, inGitWorktree: boolean, creationPrivate: boolean): boolean {
  if (destinationInForbiddenZone(abs, cwd, inGitWorktree))
    return false;
  const uid = euid();
  if (uid === null)
    return false;
  if (!ancestorsSafe(abs, "dest"))
    return false;
  const parentSt = statOrNull(path.dirname(abs));
  if (!parentSt || parentSt.isSymbolicLink() || !parentSt.isDirectory() || parentSt.uid !== uid)
    return false;
  if ((parentSt.mode & 18) !== 0)
    return false;
  let st;
  try {
    st = fs.lstatSync(abs);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT")
      return false;
    return creationPrivate || (parentSt.mode & 511) === 448;
  }
  if (st.isSymbolicLink() || !st.isFile() || st.uid !== uid)
    return false;
  const mode = st.mode & 4095;
  return (mode & 127) === 0 && (mode & 3584) === 0;
}
function sourceStats(abs: string): fs.Stats | null {
  const uid = euid();
  if (uid === null)
    return null;
  if (!ancestorsSafe(abs, "src"))
    return null;
  const st = statOrNull(abs);
  if (!st || st.isSymbolicLink() || !st.isFile() || st.uid !== uid)
    return null;
  return st;
}
function sourceSafe(abs: string): boolean {
  return sourceStats(abs) !== null;
}
function ownerPrivateMode(mode: number): boolean {
  return (mode & 127) === 0 && (mode & 3584) === 0;
}
function secretTokenHint(t: string): boolean {
  if (t === "")
    return false;
  const normalized = (t === "~" ? "/home/x" : t.replace(/^~(?=\/)/, "/home/x")).split("\\").join("/");
  if (normalized === "/etc" || normalized.startsWith("/etc/"))
    return false;
  if (SECRET_PATH.test(normalized))
    return true;
  for (const seg of normalized.split("/")) {
    if (/^(?:[a-z0-9]+[-_])?(?:kubeconfig|authorized_keys|id_(?:rsa|ed25519|ecdsa|dsa))$/i.test(seg))
      return true;
    if (/\./.test(seg) && /^(?:[a-z0-9]+[-_])?(?:credentials?|secrets?|tokens?|passwd|password)(?:\.[a-z0-9]+)?$/i.test(seg))
      return true;
  }
  return false;
}
function secretHintInText(raw: string): boolean {
  for (const piece of raw.split(/[\s'";|&<>(){}\[\],=]+/)) {
    const t = piece.replace(/^[0-9]*(?:>>|[<>])/, "").replace(/[<>]+$/, "");
    if (secretTokenHint(t))
      return true;
  }
  return false;
}
const INLINE_WRITE = /(?:\b(?:echo|printf)\b[^|]*>)|>>|\btee\b|write\(|write_text\(|writeFileSync\(|writeFile\(|appendFile\(|appendFileSync\(|os\.(?:replace|rename)\(|shutil\.(?:copy|move)|codecs\.open\(|io\.open\(|Bun\.write\(|File\.(?:write|open)\(|\.write\(|open\([^)]*["'][wa]/;
const INTERPRETER_INLINE = /(?:\b(?:sh|bash|zsh|dash|ksh)\b(?:\s+\S+)*?\s-[A-Za-z]*c\b)|(?:\b(?:python[23]?|node|nodejs|deno|bun|ruby|perl)\b(?:\s+\S+)*?\s-[A-Za-z]*[ce]\b)|(?:\b(?:php|osascript)\b(?:\s+\S+)*?\s-[A-Za-z]*[re]\b)|(?:(?:\b(?:sh|bash|zsh|dash|ksh|python[23]?|node|nodejs|deno|bun|ruby|perl|php|osascript)\b(?:\s+\S+)*?\s--(?:eval|command)(?==|\s)))/;
const LONG_INLINE_FLAG = /^--(?:eval|command)(?:=|$)/;
const SHELL_HEADS = new Set(["sh", "bash", "zsh", "dash", "ksh"]);
function kubectlConfigMutation(raw: string): boolean {
  return /\bkubectl\b/.test(raw) && /\bconfig\b/.test(raw) && /\b(?:set|set-credentials|set-context|set-cluster|unset-credentials|unset-context|unset-cluster|rename-context|delete-context|delete-cluster|delete-user|use-context)\b/.test(raw);
}
function kubectlDumpShape(raw: string): boolean {
  return /\bkubectl\b/.test(raw) && /\bview\b/.test(raw) && /--(?:flatten|raw)\b/.test(raw);
}
function kubectlDumpSeg(s: CredSegment): boolean {
  let i = 0;
  while (i < s.words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(s.words[i]))
    i++;
  if (path.basename(s.words[i] ?? "") !== "kubectl")
    return false;
  const sh = stripKubectlGlobal(s.words.slice(i + 1), ".");
  return sh.rest[0] === "config" && sh.rest[1] === "view" && sh.rest.some(isSensitiveViewFlag);
}
function isSensitiveViewFlag(a: string): boolean {
  return /^--(?:flatten|raw)(?:=(?:true|t|1))?$/i.test(a);
}
function preFlagCredentialBlock(command: string): string | null {
  const hint = secretHintInText(command);
  if (kubectlDumpShape(command)) {
    const dsegs = parseSegments(command);
    if (!dsegs)
      return "credential_dump_not_authorized";
    const dumpSegs = dsegs.filter(kubectlDumpSeg);
    if (dumpSegs.length === 0) {
      if (INTERPRETER_INLINE.test(command))
        return "credential_dump_not_authorized";
    } else if (dumpSegs.some((s) => !s.redirect || s.redirectFd && s.redirectFd !== "1")) {
      return "credential_dump_not_authorized";
    }
  }
  if (hint && (INLINE_WRITE.test(command) || INTERPRETER_INLINE.test(command)))
    return "inline_secret_write";
  if (hint && /<<[-~]?\s*['"]?[A-Za-z_]/.test(command))
    return "inline_secret_write";
  return null;
}
function parseSegments(command: string): CredSegment[] | null {
  if (/[\n\r]/.test(command))
    return null;
  const segs: CredSegment[] = [];
  let i = 0;
  for (;; ) {
    const seg = parseSegment2(command, i);
    if (!seg)
      return null;
    segs.push(seg.seg);
    i = seg.next;
    if (!seg.moreAnd)
      break;
  }
  return segs.length > 0 && segs.length <= 6 ? segs : null;
}
function parseSegment2(src: string, from: number): { seg: CredSegment; next: number; moreAnd: boolean } | null {
  const words: string[] = [];
  let redirect: string | null = null;
  let redirectFd: string | null = null;
  let cur = "";
  let has = false;
  let sawQuote = false;
  let quote = null;
  let i = from;
  const flush = () => {
    if (has && sawQuote && /(^|\/)~/.test(cur))
      return false;
    if (has)
      words.push(cur);
    cur = "";
    has = false;
    sawQuote = false;
    return true;
  };
  for (;i < src.length; i++) {
    const ch = src[i];
    if (quote) {
      if (quote === '"' && (ch === "$" || ch === "`" || ch === "\\"))
        return null;
      if (ch === quote)
        quote = null;
      else
        cur += ch;
      has = true;
      sawQuote = true;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      has = true;
      sawQuote = true;
      continue;
    }
    if (ch === "\\" && i + 1 < src.length) {
      cur += src[i + 1];
      i++;
      has = true;
      continue;
    }
    if (ch === " " || ch === "\t") {
      if (!flush())
        return null;
      continue;
    }
    if (ch === "&" && src[i + 1] === "&") {
      if (!flush())
        return null;
      return { seg: { words, redirect, redirectFd }, next: i + 2, moreAnd: true };
    }
    if (ch === "&" || ch === "|" || ch === ";" || ch === "(" || ch === ")")
      return null;
    if (ch === "$" || ch === "`" || ch === "<" || ch === "#" || ch === "*" || ch === "?" || ch === "{" || ch === "}")
      return null;
    if (ch === ">") {
      if (src[i + 1] === "&" || redirect)
        return null;
      if (!redirectFd && /^\d+$/.test(cur))
        redirectFd = cur;
      if (!flush())
        return null;
      const target = readLiteralWord(src, i + 1);
      if (!target || target.value === "")
        return null;
      redirect = target.value;
      i = target.end - 1;
      continue;
    }
    cur += ch;
    has = true;
  }
  if (!flush())
    return null;
  if (quote)
    return null;
  return { seg: { words, redirect, redirectFd }, next: i, moreAnd: false };
}
function readLiteralWord(src: string, i: number): { value: string; end: number } | null {
  while (i < src.length && (src[i] === " " || src[i] === "\t"))
    i++;
  let value = "";
  let quote = null;
  let sawQuote = false;
  for (;i < src.length; i++) {
    const ch = src[i];
    if (quote) {
      if (quote === '"' && (ch === "$" || ch === "`" || ch === "\\"))
        return null;
      if (ch === quote)
        quote = null;
      else
        value += ch;
      sawQuote = true;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      sawQuote = true;
      continue;
    }
    if (ch === " " || ch === "\t")
      break;
    if (ch === "$" || ch === "`" || ch === "*" || ch === "?" || ch === "{" || ch === "}" || ch === "&" || ch === "|" || ch === ";" || ch === ">" || ch === "<")
      return null;
    value += ch;
  }
  if (quote)
    return null;
  if (sawQuote && /(^|\/)~/.test(value))
    return null;
  return { value, end: i };
}
function scrub(command: string): string {
  return "sha256:" + createHash2("sha256").update(command).digest("hex").slice(0, 32);
}
function commandPaths(segs: CredSegment[], cwd: string): string[] {
  const out = [];
  for (const seg of segs) {
    for (const w of [...seg.words, seg.redirect ?? ""]) {
      if (!w || w.startsWith("-"))
        continue;
      if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(w)) {
        const v = w.slice(w.indexOf("=") + 1);
        for (const part of v.split(":"))
          if (part)
            out.push(resolveTarget(part, cwd));
        continue;
      }
      out.push(resolveTarget(w, cwd));
    }
  }
  return out;
}
function credentialTargets(segs: CredSegment[], cwd: string): string[] {
  const canonical = canonicalKubeconfig();
  const found = new Set<string>();
  for (const p of commandPaths(segs, cwd)) {
    if (isSecretish(p) || secretOwner(p))
      found.add(p);
  }
  let talksKubectlConfig = false;
  for (const s of segs) {
    for (const w of s.words)
      if (path.basename(w) === "kubeconfig")
        found.add(resolveTarget(w, cwd));
    const nonEnv = s.words.filter((w) => !/^[A-Za-z_][A-Za-z0-9_]*=/.test(w));
    if (path.basename(nonEnv[0] ?? "") === "kubectl" && s.words.includes("config"))
      talksKubectlConfig = true;
  }
  if (talksKubectlConfig)
    found.add(canonical);
  return [...found];
}
const EXFIL = new Set(["curl", "wget", "scp", "rsync", "nc", "ncat", "ssh", "sftp", "ftp", "aws", "gcloud", "azure", "gsutil", "rclone"]);
const READONLY = new Set(["cat", "head", "tail", "less", "more", "grep", "rg", "sort", "diff", "stat", "ls", "file", "wc", "echo", "printf", "cd", "pwd", "which", "type", "md5sum", "sha256sum"]);
const READ_KUBECTL_CONFIG = new Set(["view", "current-context", "view-contexts", "get-contexts"]);
function stripKubectlGlobal(args: string[], cwd: string): { configs: string[]; rest: string[]; bad: string | null } {
  const configs = [];
  let i = 0;
  while (i < args.length && args[i].startsWith("-")) {
    const f = args[i];
    const eq = f.indexOf("=");
    const name = eq >= 0 ? f.slice(0, eq) : f;
    let value;
    if (name === "--kubeconfig") {
      value = eq >= 0 ? f.slice(eq + 1) : args[++i];
      if (!value || value.startsWith("-"))
        return { configs, rest: args, bad: "kubectl_flag_shape" };
      configs.push(...value.split(":").filter((x) => x !== "").map((p) => resolveTarget(p, cwd)));
    } else if (name === "--context" || name === "-n" || name === "--namespace") {
      if (eq < 0) {
        i++;
        if (i >= args.length || args[i].startsWith("-"))
          return { configs, rest: args, bad: "kubectl_flag_shape" };
      }
    } else {
      return { configs, rest: args, bad: "kubectl_flag_unsupported" };
    }
    i++;
  }
  return { configs, rest: args.slice(i), bad: null };
}
function kubectlReadSeg(seg: CredSegment, cwd: string): boolean {
  let i = 0;
  for (;i < seg.words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(seg.words[i]); i++) {
    const a = seg.words[i];
    if (!a.startsWith("KUBECONFIG=") || a.slice("KUBECONFIG=".length) === "")
      return false;
  }
  if (path.basename(seg.words[i] ?? "") !== "kubectl")
    return false;
  const sh = stripKubectlGlobal(seg.words.slice(i + 1), cwd);
  if (sh.bad)
    return false;
  if (sh.rest[0] !== "config" || !READ_KUBECTL_CONFIG.has(sh.rest[1] ?? ""))
    return false;
  if (sh.rest[1] === "view" && sh.rest.some(isSensitiveViewFlag))
    return false;
  return true;
}
const SCRIPT_INTERPRETERS = new Set(["sh", "bash", "zsh", "dash", "ksh", "python", "python2", "python3", "node", "nodejs", "deno", "bun", "ruby", "perl", "php"]);
const SCRIPT_EXTS = new Set([".sh", ".bash", ".zsh", ".py", ".rb", ".pl", ".php", ".js", ".mjs", ".cjs", ".ts"]);
function directScriptPaths(seg: CredSegment, cwd: string): string[] {
  if (seg.redirect)
    return [];
  const words = seg.words;
  let i = 0;
  while (i < words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[i]))
    i++;
  if (i >= words.length)
    return [];
  const head = words[i];
  const headBase = path.basename(head);
  let arg;
  if (SCRIPT_INTERPRETERS.has(headBase)) {
    i++;
    const inlineFlag = SHELL_HEADS.has(headBase) ? /^-[A-Za-z]*c$|^--c$/ : /^-[A-Za-z]*[ce]$|^--[ce]$/;
    while (i < words.length && words[i].startsWith("-")) {
      if (inlineFlag.test(words[i]) || LONG_INLINE_FLAG.test(words[i]))
        return [];
      i++;
    }
    arg = words[i];
  } else if (i === 0 && head.includes("/") && !head.startsWith("-") && SCRIPT_EXTS.has(path.extname(head).toLowerCase())) {
    arg = head;
  } else {
    return [];
  }
  if (!arg || arg.startsWith("-"))
    return [];
  const abs = resolveTarget(arg, cwd);
  if (!SCRIPT_EXTS.has(path.extname(abs).toLowerCase()))
    return [];
  if (isHardBoundaryPath(abs, cwd) || isSecretish(path.dirname(abs)))
    return [];
  return [abs];
}
function mutatesCheck(segs: CredSegment[], cwd: string): boolean {
  return segs.some((s) => {
    if (s.redirect)
      return true;
    const nonEnv = s.words.filter((w) => !/^[A-Za-z_][A-Za-z0-9_]*=/.test(w));
    const verb = path.basename(nonEnv[0] ?? "");
    if (verb === "")
      return false;
    if (verb === "kubectl")
      return !kubectlReadSeg(s, cwd);
    return !READONLY.has(verb);
  });
}
export function classifyShellCredentialMutation(input: ShellCredentialInput): ShellCredentialResult {
  const cwd = input.cwd ?? process.cwd();
  const inGit = input.inGitWorktree === true;
  const pre = preFlagCredentialBlock(input.command);
  if (pre)
    return { kind: "blocked", targets: [], reason: pre, scrubbedKey: scrub(input.command) };
  if (!input.allowExplicitCredentialEdits) {
    const offSegs = parseSegments(input.command);
    if (!offSegs) {
      if (secretHintInText(input.command) || kubectlConfigMutation(input.command) || kubectlDumpShape(input.command)) {
        return { kind: "blocked", targets: [], reason: "credential_edit_unparseable", scrubbedKey: scrub(input.command) };
      }
      return { kind: "none" };
    }
    const offScripts = new Set(offSegs.flatMap((s) => directScriptPaths(s, cwd)));
    if (mutatesCheck(offSegs, cwd) && credentialTargets(offSegs, cwd).some((p) => !offScripts.has(p))) {
      return { kind: "blocked", targets: [], reason: "credential_edit_flag_off", scrubbedKey: scrub(input.command) };
    }
    return { kind: "none" };
  }
  const segs = parseSegments(input.command);
  const req = extractRequest(input.userRequest, cwd);
  if (!segs) {
    if (secretHintInText(input.command) || kubectlConfigMutation(input.command) || kubectlDumpShape(input.command)) {
      return { kind: "blocked", targets: [], reason: "credential_edit_unparseable", scrubbedKey: scrub(input.command) };
    }
    return { kind: "none" };
  }
  let cred = credentialTargets(segs, cwd);
  const execScripts = new Set(segs.flatMap((s) => directScriptPaths(s, cwd)));
  if (execScripts.size > 0)
    cred = cred.filter((p) => !execScripts.has(p));
  if (cred.length === 0)
    return { kind: "none" };
  const block = (reason: string): ShellCredentialResult => ({ kind: "blocked", targets: cred, reason, scrubbedKey: scrub(input.command) });
  if (!mutatesCheck(segs, cwd))
    return { kind: "none" };
  if (req.truncated)
    return block("user_context_truncated");
  if (req.negated)
    return block("user_request_negated");
  const canonical = canonicalKubeconfig();
  const kubeDir = path.dirname(canonical);
  const namesCanonical = req.paths.has(canonical) || req.hasKubeconfigWord;
  for (const p of cred)
    if (isHardBoundaryPath(p, cwd))
      return block("hard_boundary_path");
  for (const seg of segs) {
    for (const p of commandPaths([seg], cwd))
      if (isHardBoundaryPath(p, cwd))
        return block("hard_boundary_path");
    if (seg.redirect) {
      const r = resolveTarget(seg.redirect, cwd);
      if (isHardBoundaryPath(r, cwd))
        return block("hard_boundary_path");
    }
  }
  if (segs.some((s) => s.words.length > 0 && EXFIL.has(path.basename(s.words[0]))))
    return block("credential_exfil");
  if (!req.modifyVerb)
    return block("no_modify_intent");
  let creationPrivate = false;
  const producedStaged = new Set<string>();
  const promotedStaged = new Set<string>();
  const targetsAgg: string[] = [];
  const actionsAgg: string[] = [];
  const add = (action: string, ...ts: string[]) => {
    actionsAgg.push(action);
    targetsAgg.push(...ts);
  };
  for (const seg of segs) {
    const w = [...seg.words];
    if (seg.redirect && path.basename(w.find((x) => !/^[A-Za-z_][A-Za-z0-9_]*=/.test(x)) ?? "") !== "kubectl")
      return block("redirect_not_allowed");
    let kubeInputs = null;
    while (w.length > 0 && /^[A-Za-z_][A-Za-z0-9_]*=/.test(w[0])) {
      const assign = w.shift()!;
      if (!assign.startsWith("KUBECONFIG="))
        return block("forbidden_env");
      const rawv = assign.slice("KUBECONFIG=".length);
      if (rawv === "")
        return block("forbidden_env");
      kubeInputs = rawv.split(":").map((p) => resolveTarget(p, cwd));
    }
    const verb = w[0] ?? "";
    let args = w.slice(1);
    if (verb === "kubectl") {
      const stripped = stripKubectlGlobal(args, cwd);
      if (stripped.bad)
        return block(stripped.bad);
      args = stripped.rest;
      if (stripped.configs.length > 0)
        kubeInputs = kubeInputs ? [...kubeInputs, ...stripped.configs] : stripped.configs;
    }
    const writeDest = seg.redirect ? resolveTarget(seg.redirect, cwd) : null;
    if (writeDest && seg.redirect) {
      if (kubeInputs && kubeInputs.includes(writeDest))
        return block("redirect_into_canonical");
      if (writeDest === canonical)
        return block("redirect_into_canonical");
      if (path.dirname(writeDest) !== kubeDir)
        return block("staged_not_sibling");
      const owner = secretOwner(writeDest);
      if (!(owner && owner.suffix && STAGED_EXTS.has(owner.suffix)) && !req.paths.has(writeDest))
        return block("staged_unnamed");
    }
    if (verb === "umask") {
      if (args.length !== 1 || !/^0{0,3}[0-7]{2,3}$/.test(args[0]) || (parseInt(args[0], 8) & 54) !== 54)
        return block("bad_umask");
      creationPrivate = true;
      add("permissions");
      continue;
    }
    if (verb === "mkdir") {
      const pos = args[0] === "-p" ? args.slice(1) : args;
      if (pos.length !== 1 || (args[0] === "-p" ? args.length !== 2 : args.length !== 1))
        return block("bad_mkdir");
      const dir = resolveTarget(pos[0], cwd);
      const authorized = dir === kubeDir && namesCanonical || [...req.paths].some((p) => p === dir || path.dirname(p) === dir);
      if (!authorized)
        return block("mkdir_unrelated");
      if (destinationInForbiddenZone(dir, cwd, inGit) || isHardBoundaryPath(dir, cwd))
        return block("hard_boundary_path");
      if (!creationPrivate)
        return block("mkdir_not_private");
      add("permissions", dir);
      continue;
    }
    if (verb === "chmod") {
      if (args.length !== 2 || !/^0?[4-7]00$/.test(args[0]))
        return block("bad_chmod");
      const p = resolveTarget(args[1], cwd);
      if (!isSecretish(p))
        return block("chmod_unrelated");
      const covered = req.paths.has(p) || p === canonical && namesCanonical || producedStaged.has(p);
      if (!covered)
        return block("undeclared_target");
      const st = statOrNull(p);
      if (!st)
        return block("insecure_destination");
      const wanted = st.isDirectory() ? /^0?700$/ : /^0?[46]00$/;
      if (!wanted.test(args[0]))
        return block("bad_chmod");
      if (!destinationSafe(p, cwd, inGit, false))
        return block("insecure_destination");
      add("permissions", p);
      continue;
    }
    if (verb === "cp" || verb === "mv" || verb === "install") {
      let rest = args;
      let preserveMode = false;
      if (verb === "install") {
        if (args.length !== 4 || args[0] !== "-m" || !/^0?600$/.test(args[1]))
          return block("bad_install");
        rest = args.slice(2);
      } else if (verb === "cp") {
        const flags: string[] = [];
        while (rest.length > 0 && rest[0].startsWith("-"))
          flags.push(rest.shift()!);
        for (const f of flags) {
          if (!/^-(?:p|P|pP|Pp)$/.test(f))
            return block("bad_copy");
          if (f.includes("p"))
            preserveMode = true;
        }
      }
      if (rest.length !== 2 || rest[0].startsWith("-") || rest[1].startsWith("-"))
        return block("bad_copy");
      const src = resolveTarget(rest[0], cwd);
      const dst = resolveTarget(rest[1], cwd);
      if (src === dst)
        return block("input_equals_output");
      if (isHardBoundaryPath(src, cwd) || isHardBoundaryPath(dst, cwd))
        return block("hard_boundary_path");
      if ((isSecretish(src) || secretOwner(src)) && destinationInForbiddenZone(dst, cwd, inGit))
        return block("credential_output_zone");
      if (verb === "mv" && inTempRoot(src) && pathInside(dst, homeDir()))
        return block("cross_filesystem_move");
      const srcOwner = secretOwner(src);
      const dstOwner = secretOwner(dst);
      if (!srcOwner && !dstOwner)
        return block("copy_unrelated");
      const creationPrivateHere = creationPrivate || verb === "install";
      const promotedSrc = !!(srcOwner && srcOwner.suffix && STAGED_EXTS.has(srcOwner.suffix) && producedStaged.has(src));
      const srcSt = promotedSrc ? null : sourceStats(src);
      if (!promotedSrc && !srcSt)
        return block("unsafe_source");
      if ((preserveMode || verb === "mv") && srcSt && !ownerPrivateMode(srcSt.mode))
        return block("unsafe_source_mode");
      if (srcOwner && srcOwner.suffix === null && dstOwner && dstOwner.secret === srcOwner.secret && dstOwner.suffix && BACKUP_EXTS.has(dstOwner.suffix)) {
        if (!(req.backup || req.paths.has(dst)))
          return block("backup_not_requested");
        const srcCovered = req.paths.has(src) || src === canonical && namesCanonical;
        if (!srcCovered)
          return block("unmentioned_source");
        if (!destinationSafe(dst, cwd, inGit, creationPrivateHere))
          return block("insecure_destination");
        add("backup", dst);
        continue;
      }
      if (promotedSrc && srcOwner && dst === srcOwner.secret) {
        if (!(req.merge && (namesCanonical || req.paths.has(dst))))
          return block("intent_mismatch");
        if (!destinationSafe(dst, cwd, inGit, creationPrivateHere))
          return block("insecure_destination");
        promotedStaged.add(src);
        add("merge", dst);
        continue;
      }
      if (dstOwner && dstOwner.suffix === null) {
        if (src === dst)
          return block("input_equals_output");
        if (!req.paths.has(dst))
          return block("undeclared_destination");
        if (!req.paths.has(src))
          return block("unmentioned_source");
        if (!(req.merge || namesCanonical))
          return block("intent_mismatch");
        if (!destinationSafe(dst, cwd, inGit, creationPrivateHere))
          return block("insecure_destination");
        add(req.merge ? "merge" : "replace", dst);
        continue;
      }
      if (dstOwner && dstOwner.suffix && STAGED_EXTS.has(dstOwner.suffix)) {
        if (!req.paths.has(dst))
          return block("staged_unnamed");
        if (!destinationSafe(dst, cwd, inGit, creationPrivateHere))
          return block("insecure_destination");
        add("merge", dst);
        continue;
      }
      return block("undeclared_destination");
    }
    if (verb === "kubectl") {
      const targetCfg = kubeInputs?.[0] ?? canonical;
      if (isHardBoundaryPath(targetCfg, cwd))
        return block("hard_boundary_path");
      if (args[0] !== "config")
        return block("kubectl_not_config");
      const sub = args[1] ?? "";
      if (sub.startsWith("delete"))
        return block("delete_context");
      if (sub === "view") {
        if (args.length !== 3 || args[2] !== "--flatten" || !writeDest)
          return block("kubectl_view_unsupported");
        if (kubeInputs === null)
          return block("kubectl_no_source");
        for (const k of kubeInputs) {
          if (k !== canonical && !req.paths.has(k))
            return block("unmentioned_source");
          if (!sourceSafe(k))
            return block("unsafe_source");
        }
        if (!(req.merge && namesCanonical))
          return block("intent_mismatch");
        if (!destinationSafe(writeDest, cwd, inGit, creationPrivate))
          return block("insecure_destination");
        producedStaged.add(writeDest);
        add("merge", writeDest);
        continue;
      }
      if (sub === "use-context" || sub === "current-context" || sub === "view-contexts" || sub === "get-contexts") {
        if (sub !== "use-context")
          return block("credential_read_not_authorized");
        if (kubeInputs && kubeInputs.length > 1)
          return block("kubeconfig_list_ambiguous");
        if (args.length !== 3 || args[2].startsWith("-"))
          return block("kubectl_use_context_shape");
        if (!req.switchCtx)
          return block("intent_mismatch");
        if (!new RegExp(`(?:^|[^A-Za-z0-9_-])${escapeRe(args[2])}(?:$|[^A-Za-z0-9_-])`, "i").test(req.text))
          return block("context_name_mismatch");
        if (!namesCanonical && !req.paths.has(targetCfg))
          return block("undeclared_target");
        if (!destinationSafe(targetCfg, cwd, inGit, false))
          return block("insecure_destination");
        add("switch-context", targetCfg);
        continue;
      }
      if (sub === "rename-context") {
        if (kubeInputs && kubeInputs.length > 1)
          return block("kubeconfig_list_ambiguous");
        if (args.length !== 4 || args[2].startsWith("-") || args[3].startsWith("-"))
          return block("kubectl_rename_shape");
        if (!req.renameCtx)
          return block("intent_mismatch");
        for (const name of [args[2], args[3]]) {
          if (!new RegExp(`(?:^|[^A-Za-z0-9_-])${escapeRe(name)}(?:$|[^A-Za-z0-9_-])`, "i").test(req.text))
            return block("context_name_mismatch");
        }
        if (!namesCanonical && !req.paths.has(targetCfg))
          return block("undeclared_target");
        if (!destinationSafe(targetCfg, cwd, inGit, false))
          return block("insecure_destination");
        add("rename-context", targetCfg);
        continue;
      }
      return block("kubectl_sub_unsupported");
    }
    return block("verb_not_allowed");
  }
  for (const s of producedStaged) {
    if (!promotedStaged.has(s) && !req.paths.has(s))
      return block("unconsumed_staged_output");
  }
  if (actionsAgg.length === 0 || targetsAgg.length === 0)
    return block("no_authorized_operation");
  return { kind: "eligible", facts: factsFor("shell", targetsAgg, actionsAgg) };
}
function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
export function checkCredentialFileEdit(input: FileCredentialInput): FileCredentialResult {
  const cwd = input.cwd ?? process.cwd();
  const inGit = input.inGitWorktree === true;
  if (!input.allowExplicitCredentialEdits)
    return { kind: "blocked", reason: "credential_edit_flag_off" };
  if (input.tool === "patch")
    return { kind: "blocked", reason: "patch_unparseable" };
  const content = input.rawContent ?? "";
  if (content.includes("\x00") || /[\u0001-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(content)) {
    return { kind: "blocked", reason: "binary_content" };
  }
  if (/(^|\n)\s*"?exec"?\s*:/.test(content) || /\{\s*["']?exec["']?\s*:/i.test(content) || /["']exec["']\s*:/i.test(content) || content.includes("client.authentication.k8s.io")) {
    return { kind: "blocked", reason: "exec_credential_hazard" };
  }
  const req = extractRequest(input.userRequest, cwd);
  if (req.truncated)
    return { kind: "blocked", reason: "user_context_truncated" };
  if (req.negated)
    return { kind: "blocked", reason: "user_request_negated" };
  if (!req.modifyVerb)
    return { kind: "blocked", reason: "no_modify_intent" };
  const canonical = canonicalKubeconfig();
  const namesCanonical = req.paths.has(canonical) || req.hasKubeconfigWord;
  const targetsAgg: string[] = [];
  const actionsAgg: string[] = [];
  for (const rawTarget of input.targets ?? []) {
    const abs = resolveTarget(rawTarget, cwd);
    if (isHardBoundaryPath(abs, cwd))
      return { kind: "blocked", reason: "hard_boundary_path" };
    if (destinationInForbiddenZone(abs, cwd, inGit))
      return { kind: "blocked", reason: "forbidden_destination_zone" };
    const owner = secretOwner(abs);
    if (!owner)
      return { kind: "blocked", reason: "undeclared_target" };
    const named = req.paths.has(abs);
    const canonicalNamed = owner.secret === canonical && owner.suffix === null && namesCanonical;
    const siblingAllowed = owner.suffix !== null && named && (req.backup || req.merge);
    if (!named && !canonicalNamed)
      return { kind: "blocked", reason: "undeclared_target" };
    if (owner.suffix !== null && !siblingAllowed)
      return { kind: "blocked", reason: "intent_mismatch" };
    if (!destinationSafe(abs, cwd, inGit, false))
      return { kind: "blocked", reason: "insecure_destination" };
    targetsAgg.push(abs);
    actionsAgg.push(input.tool === "write" ? "replace" : "edit");
  }
  if (targetsAgg.length === 0)
    return { kind: "blocked", reason: "no_target" };
  return { kind: "eligible", facts: factsFor(input.tool === "write" ? "file-write" : "file-edit", targetsAgg, actionsAgg, Buffer.byteLength(content)) };
}
