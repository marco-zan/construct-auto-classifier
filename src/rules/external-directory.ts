/**
 * Deterministic handling of OpenCode `external_directory` permission requests
 * (a tool touching a path outside the session's workspace). The host sends the
 * directory as a glob pattern in `resources`, e.g. `/home/u/other/*`.
 *
 * Nothing here asks a model. It only (a) turns the resources into concrete
 * directories, or refuses when they are not plain "directory (+ trailing
 * /* or /**)" patterns, and (b) names the floor below which a directory is
 * never auto-granted whatever a model would say: the classifier's own files
 * (or a directory that CONTAINS them), and credential/secret locations.
 */
import path from "node:path";
import { expandHome, isWithinRoot, resolveRealPath, rootForms, targetLocations, targetSpellings } from "./workspace.js";
import { gateLocations, isGateDataPath, isGatePath, isSecretSearchScope, searchScopeCovers } from "./self-protection.js";

const MAX_DIRS = 8;
const MAX_LEN = 1024;
const GLOB_CHARS = /[*?\[\]{}!]/;

/**
 * The absolute directories a request's resources name, or null when any
 * resource is not a plain absolute directory (optionally ending `/*` or
 * `/**`): relative, containing other glob syntax, empty, overlong, or too
 * many. Null means "do not auto-classify" -- the native prompt decides.
 */
export function externalDirectoryTargets(resources: unknown): string[] | null {
  if (!Array.isArray(resources) || resources.length === 0 || resources.length > MAX_DIRS) return null;
  const out: string[] = [];
  for (const r of resources) {
    if (typeof r !== "string") return null;
    let s = r.trim();
    if (!s || s.length > MAX_LEN || s.includes("\0") || /[\r\n]/.test(s)) return null;
    s = s.replace(/(?:[\/\\]\*{1,2})+$/, "");
    if (s === "") s = path.sep;
    if (GLOB_CHARS.test(s)) return null;
    const expanded = expandHome(s);
    if (!path.isAbsolute(expanded)) return null;
    const dir = path.resolve(expanded);
    if (!out.includes(dir)) out.push(dir);
  }
  return out;
}

/** Why `dir` must never be auto-granted, or null when no deterministic floor applies. */
export function externalDirectoryRefusal(dir: string, cwd?: string): string | null {
  if (isGatePath(dir, cwd) || isGateDataPath(dir, cwd)) return "the directory holds the safety classifier's own files";
  // A directory that CONTAINS a gate location (its config dir, plugin, cache, state, code, config files).
  const locations = targetLocations(dir, cwd);
  for (const place of gateLocations()) {
    if (!path.isAbsolute(place)) continue;
    const real = resolveRealPath(place);
    if (locations.some((loc) => rootForms(loc).some((f) => isWithinRoot(real, f) || isWithinRoot(place, f)))) {
      return "the directory contains the safety classifier's own files";
    }
  }
  if (targetSpellings(dir, cwd).some(isSecretSearchScope)) return "the directory is a credential location";
  const covers = searchScopeCovers(dir, cwd);
  if (covers) return `the directory contains ${covers}`;
  return null;
}
