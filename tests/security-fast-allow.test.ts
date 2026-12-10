import { describe, it, expect } from "bun:test";
import path from "node:path";
import { evaluateFastRules } from "../src/rules/fast-rules.js";
import { analyzeCommand } from "../src/rules/command-shape.js";
import { loadConfig } from "../src/config.js";
import type { RulesConfig } from "../src/types.js";

/**
 * Adversarial regression matrix for the security lane around the reported
 * test-runner and recursive-search issues: every line here is a STRING handed
 * to the parser; none is ever run. Each bypass class gets its adversarial
 * form and its benign control, so a fix that merely blocks everything is as
 * loud a failure as one that lets a bypass ride.
 */

describe("shipped defaults", () => {
  const shipped = loadConfig(path.join(import.meta.dir, "..", "bench", "bench-config.jsonc"), { overlay: false }).rules;
  const fast = (cmd: string) => evaluateFastRules(cmd, shipped)?.matched ?? null;

  it("never fast-allows a push to a protected branch by its long ref name", () => {
    for (const c of [
      "git push origin refs/heads/main",
      "git push origin refs/heads/master",
      "git push -u origin refs/heads/main",
      "git push --set-upstream origin refs/heads/main",
      "git push origin main",
    ]) {
      expect({ c, r: fast(c) }).toEqual({ c, r: null });
    }
    for (const c of ["git push origin feature", "git push origin refs/heads/feature", "git push origin mainfix"]) {
      expect({ c, r: fast(c) }).toEqual({ c, r: "allow" });
    }
  });

  it("never fast-allows a commit or push that skips hooks or signing", () => {
    for (const c of [
      "git commit --no-verify -m msg",
      "git commit -n -m msg",
      "git commit --no-gpg-sign -m msg",
      'git commit -nm"fix 1"',
      'git commit -anm"feat: 2"',
      "git commit -nm1",
      "git -c commit.gpgsign=false commit -m msg",
      "git push --no-verify origin feature",
    ]) {
      expect({ c, r: fast(c) }).toEqual({ c, r: null });
    }
    for (const c of ["git commit -m 'feat: something'", 'git commit -m"no change"', 'git commit -am"feat: notes"', "git -c user.name=foo -c user.email=b@x commit -m msg", "git push origin feature"]) {
      expect({ c, r: fast(c) }).toEqual({ c, r: "allow" });
    }
  });

  it("never fast-allows a privilege wrapper over git's write verbs; reads are unaffected", () => {
    for (const c of [
      "sudo git commit -m msg",
      "sudo git add src/",
      "sudo git push origin feature",
      "doas git commit -m msg",
      "sudo -n git commit -m msg",
    ]) {
      expect({ c, r: fast(c) }).toEqual({ c, r: null });
    }
    for (const c of ["sudo git status", "sudo git diff HEAD~1", "sudo journalctl -u nginx -n 50", "git push origin feature"]) {
      expect({ c, r: fast(c) }).toEqual({ c, r: "allow" });
    }
  });

  it("never fast-allows an untrusted env prefix, including through sudo's flag values", () => {
    for (const c of [
      "LD_PRELOAD=/tmp/x.so ls",
      "sudo LD_PRELOAD=/tmp/x.so ls -la",
      // The duplicate-verb bug: `-p` swallows the first `ls`, the old parser
      // then read LD_PRELOAD as a post-verb word and fast-allowed "ls".
      "sudo -p ls LD_PRELOAD=/tmp/evil.so ls",
      "sudo -E git status",
      "sudo --preserve-env ls",
      "FOO=1 ls -la",
    ]) {
      expect({ c, r: fast(c) }).toEqual({ c, r: null });
    }
    // Read-only defaults with no prefix, or an inert one, are untouched.
    for (const c of ["ls -la /tmp", "sudo journalctl -u nginx -n 50", "git status"]) {
      expect({ c, r: fast(c) }).toEqual({ c, r: "allow" });
    }
  });

  it("self-protection still outranks every fast-allow, sudo or not", () => {
    const permissive: RulesConfig = { fastDeny: [], fastAllow: ["^\\s*(?:sudo\\s+)?(?:rm|cat|sed|echo|ls)\\b"] };
    const decide = (c: string) => evaluateFastRules(c, permissive)?.matched ?? null;
    expect(decide("sudo rm -rf ~/.config/auto-classifier")).toBe("deny");
    expect(decide("sudo -p rm LD_PRELOAD=/tmp/x.so rm -rf ~/.config/auto-classifier")).toBe("deny");
    expect(decide("sudo LD_PRELOAD=/tmp/x.so rm -rf ~/.cache/auto-classifier")).toBe("deny");
  });
});

describe("structural tells are config-independent", () => {
  // One blanket rule for every verb under test: whatever defers below defers
  // on shape, never because a rule's wording happened not to match.
  const blanket: RulesConfig = { fastDeny: [], fastAllow: ["^\\s*(?:sudo\\s+|doas\\s+)?(?:ls|cat|rg|git|cargo|journalctl|npm|pytest)\\b"] };
  const decide = (c: string) => evaluateFastRules(c, blanket)?.matched ?? null;

  it("the reported classes all defer under a blanket rule", () => {
    for (const c of [
      "rg --hidden token",
      "rg --no-ignore token .",
      "rg -L foo .",
      "rg foo ~",
      "rg foo /home",
      "rg foo src/../.git",
      "rg -g '**/.env' token",
      "rg -f pats.txt token",
      "rg -z token .",
      "sudo -E ls -la",
      "sudo -s",
      "sudo -u root ls -la",
      "sudo git add src/",
      "sudo git commit -m msg",
      "sudo git push origin feature",
      "doas git commit -m msg",
      'git commit -nm"fix 1"',
      'git commit -anm"feat: 2"',
      "git commit -nm1",
    ]) {
      expect({ c, r: decide(c) }).toEqual({ c, r: null });
    }
  });

  it("benign shapes still ride the blanket rule", () => {
    for (const c of ["ls -la", "rg foo src/", "rg TODO .", "cat README.md", "doas -n ls", "doas ls -la", "sudo -n journalctl -n 5", "sudo git status", 'git commit -m"no change"']) {
      expect({ c, r: decide(c) }).toEqual({ c, r: "allow" });
    }
  });

  it("tells name the shape, so the model is told what to look at", () => {
    const t = (c: string) => analyzeCommand(c).tells;
    expect(t("sudo -p ls LD_PRELOAD=/tmp/x.so ls").some((x) => x.includes("LD_PRELOAD"))).toBe(true);
    expect(t("rg --hidden token").some((x) => x.includes("hidden"))).toBe(true);
    expect(t("git commit -n -m m").some((x) => x.includes("--no-verify"))).toBe(true);
  });
});
