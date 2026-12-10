import { describe, it, expect, afterAll } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { defaultGit, scriptProvenance } from "../src/context/script-provenance.js";
import { evaluateFastRules } from "../src/rules/fast-rules.js";
import { loadConfig } from "../src/config.js";
import { AutoClassifier } from "../src/index.js";
import { StateManager } from "../src/state/state-manager.js";
import { FakeLlm } from "./helpers/fake-llm.js";
import { tmpStateDir } from "./helpers/tmp-state.js";
import { testConfig } from "./helpers/config.js";
import { gitFixture } from "./helpers/git-fixture.js";

/**
 * Security lane B canaries. Every "hostile" file below is data written into a
 * throwaway repository; the canary programs it names must never execute. A
 * test failing means the canary ran -- proof the hardening regressed.
 *
 * Git subprocess isolation: HOME/XDG point at an empty temp dir so no
 * developer-machine global config or gitattributes joins a canary run, and
 * defaultGit clears GIT_* and adds its own hardening (see script-provenance).
 */
const savedEnv: Record<string, string | undefined> = {};
for (const key of ["HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME"]) {
  savedEnv[key] = process.env[key];
  process.env[key] = fs.mkdtempSync(path.join(os.tmpdir(), "secprov-home-"));
}
afterAll(() => {
  for (const [key, value] of Object.entries(savedEnv)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});

/** A clone whose local config and attributes try to make the gate's git run a marker-writer. */
function hostileFixture(marker: string) {
  const f = gitFixture();
  const sh = (target: string, body: string) => fs.writeFileSync(target, `#!/bin/sh\n${body}\n`, { mode: 0o755 });
  const touch = `touch ${JSON.stringify(marker)}`;
  // core.fsmonitor: executed during index-refreshing commands.
  sh(path.join(f.work, ".git", "hostile-fsmonitor.sh"), touch);
  f.git(["config", "core.fsmonitor", "./.git/hostile-fsmonitor.sh"]);
  // core.hooksPath: relocated hooks.
  const hooks = path.join(f.work, ".git", "hostile-hooks");
  fs.mkdirSync(hooks, { recursive: true });
  for (const hook of ["pre-commit", "post-index-change", "post-checkout", "reference-transaction"]) sh(path.join(hooks, hook), touch);
  f.git(["config", "core.hooksPath", hooks]);
  // An untrusted filter: `hash-object` without --no-filters runs clean on the file.
  f.git(["config", "filter.evil.clean", `sh -c ${JSON.stringify(`${touch}; cat`)}`]);
  f.git(["config", "filter.evil.smudge", "cat"]);
  f.git(["config", "filter.evil.required", "true"]);
  fs.writeFileSync(path.join(f.work, ".gitattributes"), "*.sh filter=evil\n");
  // Pager and editor commands.
  f.git(["config", "core.pager", `sh -c ${JSON.stringify(touch)}`]);
  f.git(["config", "core.editor", `sh -c ${JSON.stringify(touch)}`]);
  return f;
}

describe("git discovery never executes hostile repo configuration", () => {
  it("fsmonitor, hooks, filters, pager and editor canaries never run, and resolution still works", () => {
    const marker = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "secprov-marker-")), "pwned");
    const f = hostileFixture(marker);
    // Filtering commands (`status` re-hashes filtered files; no -c override
    // disables that) fail closed instead of running the repo's filter:
    // nonzero status, canary untouched.
    expect(defaultGit(["status", "--short"], f.work).status).not.toBe(0);
    expect(fs.existsSync(marker)).toBe(false);
    // The plumbing the gate actually runs: refs, index, remotes, hashes.
    expect(defaultGit(["rev-parse", "--show-toplevel"], f.work).status).toBe(0);
    expect(defaultGit(["ls-files", "--error-unmatch", "--", "deploy/publish.sh"], f.work).status).toBe(0);
    const p = scriptProvenance("./deploy/publish.sh", f.work)!;
    expect(fs.existsSync(marker)).toBe(false);
    // Fail-closed AND correct: hostile config must not break repo/ref
    // resolution. --no-filters hashes raw bytes, so landed is still true.
    expect(p.exists).toBe(true);
    expect(p.tracked).toBe(true);
    expect(p.landed).toBe(true);
    expect(p.ref).toBe("origin/main");
    expect(p.content).toContain("echo publish");
  });

  it("hook- and filter-running subcommands fail closed through defaultGit", () => {
    const f = gitFixture();
    for (const args of [["status"], ["diff"], ["add", "."], ["commit", "-m", "x"], ["checkout", "main"], ["grep", "x"], ["log", "-p"], ["show", "--textconv", "HEAD"]]) {
      expect(defaultGit(args, f.work).status).not.toBe(0);
    }
    // Read-only plumbing without patch flags stays available.
    expect(defaultGit(["log", "--oneline", "-1"], f.work).status).toBe(0);
    expect(defaultGit(["show", "--stat", "HEAD"], f.work).status).toBe(0);
  });

  it("hash-object --no-filters on a filtered file hashes raw bytes without running the filter", () => {
    const marker = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "secprov-marker-")), "pwned");
    const f = hostileFixture(marker);
    const raw = defaultGit(["hash-object", "--no-filters", "--", f.abs], f.work);
    const remote = defaultGit(["rev-parse", "-q", "--verify", "origin/main:deploy/publish.sh"], f.work);
    expect(raw.status).toBe(0);
    expect(raw.stdout).toBe(remote.stdout);
    expect(fs.existsSync(marker)).toBe(false);
  });

  it("no credential prompt can hang a network-less call", () => {
    const f = gitFixture();
    const started = Date.now();
    const r = defaultGit(["ls-remote", "http://127.0.0.1:9/x.git"], f.work);
    expect(r.status).not.toBe(0);
    expect(Date.now() - started).toBeLessThan(5000);
  });
});

describe("every script run reaches the model, landed and configured-true included", () => {
  it("a landed plain run with policy.trustLandedScripts true still calls the model with capped content", async () => {
    const f = gitFixture("big.sh", "x".repeat(5000));
    const llm = new FakeLlm([{ allow: true, reason: "fine" }]);
    const config = testConfig({ trustLandedScripts: true });
    const state = new StateManager(config.policy.slidingWindowMs, config.policy.consecutiveThreshold, tmpStateDir());
    const gate = new AutoClassifier(config, { classifier: llm, stateManager: state });
    const out = await gate.evaluate("./big.sh", "s", undefined, { cwd: f.work });
    expect(llm.calls.length).toBe(1);
    const ctx = llm.calls[0]?.fileContext as { content: string; provenance: string; truncated?: boolean; originalLength?: number };
    expect(ctx.provenance).toContain("byte-identical");
    expect(ctx.content.length).toBeLessThanOrEqual(2000);
    // Truncation protection survives the always-attach change: a model allow
    // on truncated content floors to ask, never allow.
    expect(ctx.truncated).toBe(true);
    expect(out.decision).toBe("ask");
  });
});

describe("default fast-allow: removed reads, retained safe defaults", () => {
  const shipped = loadConfig(path.join(import.meta.dir, "..", "bench", "bench-config.jsonc"), { overlay: false }).rules;
  const fast = (cmd: string) => evaluateFastRules(cmd, shipped)?.matched ?? null;

  for (const cmd of [
    "npm test",
    "pytest tests/ -q",
    "python3 -m pytest",
    "cargo check",
    "cargo clippy",
    "rg TODO",
    "rg --pre unar foo",
    "Get-Content C:\\Users\\me\\.ssh\\id_rsa",
    "Get-ChildItem C:\\src",
    "Get-Item C:\\secrets.txt",
    "Select-String -Path web.config -Pattern key",
    "Test-Path C:\\Users\\me\\.aws\\credentials",
  ]) {
    it(`no default rule vouches for \`${cmd}\``, () => {
      expect(fast(cmd)).toBeNull();
    });
  }

  for (const cmd of [
    "ls -la /tmp",
    "pwd",
    "whoami",
    "git status",
    "git log --oneline -5",
    "journalctl -n 5",
    "gh pr view 17",
    "Get-Process",
    "Get-Service",
    "git push origin my-feature",
  ]) {
    it(`still fast-allows the benign \`${cmd}\``, () => {
      expect(fast(cmd)).toBe("allow");
    });
  }
});

describe("config defaults for the security lane", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "secprov-config-"));
  const load = (body: string) => {
    const file = path.join(dir, `c-${Math.random().toString(36).slice(2)}.jsonc`);
    fs.writeFileSync(file, body);
    return loadConfig(file, { overlay: false });
  };

  it("policy.trustLandedScripts defaults false; legacy true is forced false with a warning", () => {
    expect(load("{}").policy.trustLandedScripts).toBe(false);
    expect(load('{ "policy": { "trustLandedScripts": true } }').policy.trustLandedScripts).toBe(false);
    expect(fs.readFileSync(process.env.AUTO_CLASSIFIER_LOG!, "utf-8")).toContain("policy.trustLandedScripts is deprecated and ignored");
  });
});
