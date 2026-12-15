import path from "node:path";
import type { Segment } from "./command-shape.js";
import { homeDir } from "../paths.js";
import { SECRET_PATH, effectiveCommand, normalizeVerb, scanRedirects, splitWords } from "./command-shape.js";
import { expandVars, walkSegments } from "./uploads.js";
import { resolveRealPath } from "./workspace.js";
import { isGateDataPath } from "./self-protection.js";
const CONTENT_DUMPERS = new Set([
  "cat",
  "tac",
  "head",
  "tail",
  "less",
  "more",
  "bat",
  "base64",
  "base32",
  "xxd",
  "hexdump",
  "od",
  "strings"
]);
const CREDENTIAL_BASENAME = /^(?:[a-z0-9]+[-_])?(?:kubeconfig|authorized_keys2?|id_(?:rsa|ed25519|ecdsa|dsa))$/i;
const CREDENTIAL_DOTTED = /^(?:[a-z0-9]+[-_])?(?:credentials?|secrets?|tokens?|passwd|password)\.(?:jsonc?|ya?ml|toml|env|txt|ini|cfg)$/i;
const WINDOWS_STYLE = /^[A-Za-z]:[\\/]|^\\\\|^\.\.?\\.*\\/;
function unescapePosix(p: string): string {
  return p.includes("\\") && !WINDOWS_STYLE.test(p) ? p.replace(/\\(.)/g, "$1") : p;
}
function expandHome6(p: string): string {
  if (p === "~")
    return homeDir();
  if (p.startsWith("~/") || p.startsWith("~\\"))
    return homeDir() + p.slice(1);
  return p;
}
function secretPathMatch(p: string): boolean {
  return SECRET_PATH.test(p.split("\\").join("/"));
}
function credentialBasename(p: string): boolean {
  const base = p.split("\\").join("/").split("/").pop() ?? "";
  return CREDENTIAL_BASENAME.test(base) || base.includes(".") && CREDENTIAL_DOTTED.test(base);
}
function pathForms(candidate: string, segCwd: string | undefined, followLinks: boolean, vars: Map<string, string>): string[] {
  const out = new Set([candidate, unescapePosix(candidate)]);
  const withVars = expandVars(candidate, vars);
  if (withVars !== undefined) {
    out.add(withVars);
    out.add(unescapePosix(withVars));
  }
  const cwds = new Set<string>();
  if (segCwd !== undefined) {
    cwds.add(segCwd);
    cwds.add(unescapePosix(segCwd));
  }
  for (const form of [...out]) {
    const expanded = expandHome6(form);
    if (expanded !== form)
      out.add(expanded);
    for (const dir of cwds) {
      const abs = path.isAbsolute(expanded) ? expanded : path.resolve(dir, expanded);
      out.add(abs);
      if (followLinks) {
        try {
          out.add(resolveRealPath(abs));
        } catch {}
      }
    }
  }
  return [...out];
}
function looksCredential(candidate: string, segCwd: string | undefined, followLinks: boolean, vars: Map<string, string>): boolean {
  const cwd = segCwd === undefined ? undefined : unescapePosix(segCwd);
  return pathForms(candidate, segCwd, followLinks, vars).some((f) => secretPathMatch(f) || credentialBasename(f) || isGateDataPath(f, cwd));
}
const NO_VARS = new Map<string, string>();
function withoutRedirects(seg: Segment): Segment {
  let text = seg.text;
  for (const r of scanRedirects(seg.text)) {
    if (r.kind === "unparsed" && r.target === "" && /^[&|;]$/.test(r.op))
      continue;
    text = text.slice(0, r.start) + " ".repeat(r.end - r.start) + text.slice(r.end);
  }
  return text === seg.text ? seg : { ...seg, text, words: splitWords(text) };
}
function readRedirectTargets(seg: Segment): string[] {
  return scanRedirects(seg.text).filter((r) => r.target !== "" && (r.kind === "read" || /<>$/.test(r.op))).map((r) => r.target);
}
function wrapperCwd(seg: Segment, args: string[], from: string | undefined, vars: Map<string, string>): string | undefined {
  const words = seg.words;
  const prefix = words.slice(0, Math.max(0, words.length - args.length - 1));
  let cwd = from;
  let wrapper = "";
  for (let i = 0;i < prefix.length; i++) {
    const w = prefix[i];
    const name = normalizeVerb(w);
    if (name === "env" || name === "sudo") {
      wrapper = name;
      continue;
    }
    let value;
    if (w.startsWith("--chdir="))
      value = w.slice("--chdir=".length);
    else if (w === "--chdir" || wrapper === "env" && w === "-C" || wrapper === "sudo" && w === "-D")
      value = prefix[++i];
    else if (wrapper === "env" && /^-C./.test(w) || wrapper === "sudo" && /^-D./.test(w))
      value = w.slice(2);
    else
      continue;
    if (!(wrapper === "env" || wrapper === "sudo"))
      continue;
    if (value === undefined)
      return;
    const expanded = expandVars(unescapePosix(value), vars);
    if (expanded === undefined || /[$`]/.test(expanded))
      return;
    const home = expandHome6(expanded);
    if (path.isAbsolute(home))
      cwd = home;
    else if (cwd === undefined)
      return;
    else
      cwd = path.resolve(cwd, home);
  }
  return cwd;
}
function detectsDirectDump(command: string, cwd: string): boolean {
  let walked;
  try {
    walked = walkSegments(command, cwd);
  } catch {
    return false;
  }
  for (const { seg, cwd: segCwd, vars } of walked) {
    const bare = withoutRedirects(seg);
    const eff = effectiveCommand(bare);
    if (!CONTENT_DUMPERS.has(eff.verb))
      continue;
    const opCwd = wrapperCwd(bare, eff.args, segCwd, vars);
    for (const a of eff.args) {
      if (a !== "" && !a.startsWith("-") && looksCredential(a, opCwd, true, vars))
        return true;
    }
    for (const t of readRedirectTargets(seg)) {
      if (looksCredential(t, segCwd, true, vars))
        return true;
    }
  }
  return false;
}
const TEXT_PIECE_SPLIT = /[\s"'`;|&<>(){}\[\],=$]+/;
function cleanPiece(piece: string): string {
  return piece.replace(/^[0-9]*(?:>>|<<|[<>|&])+/, "").replace(/[<>|&,;:'"]+$/, "");
}
function hasVisibleSecretReference(command: string, cwd: string): boolean {
  const rawSeen = new Set<string>();
  for (const raw of command.split(TEXT_PIECE_SPLIT)) {
    const p = cleanPiece(raw);
    if (!p || p.startsWith("-") || rawSeen.has(p))
      continue;
    rawSeen.add(p);
    if (looksCredential(p, cwd, true, NO_VARS))
      return true;
  }
  try {
    for (const { seg, cwd: segCwd, vars } of walkSegments(command, cwd)) {
      const bare = withoutRedirects(seg);
      const eff = effectiveCommand(bare);
      const opCwd = wrapperCwd(bare, eff.args, segCwd, vars);
      const tokens = [...seg.words, ...scanRedirects(seg.text).filter((r) => r.target !== "").map((r) => r.target)];
      for (const token of tokens) {
        const p = cleanPiece(token);
        if (!p || p.startsWith("-"))
          continue;
        if (looksCredential(p, segCwd, true, vars) || opCwd !== segCwd && looksCredential(p, opCwd, true, vars))
          return true;
      }
    }
  } catch {}
  return false;
}
export function assessShellSecretRead(command: string, cwd?: string): { directDump: boolean; visibleSecretReference: boolean } {
  if (typeof command !== "string" || command.trim() === "") {
    return { directDump: false, visibleSecretReference: false };
  }
  const dir = typeof cwd === "string" && cwd !== "" ? cwd : process.cwd();
  return {
    directDump: detectsDirectDump(command, dir),
    visibleSecretReference: hasVisibleSecretReference(command, dir)
  };
}
