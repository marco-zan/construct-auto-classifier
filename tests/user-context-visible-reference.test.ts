import { describe, it, expect, beforeEach, afterEach } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { AutoClassifier } from "../src/index.js";
import { StateManager } from "../src/state/state-manager.js";
import { buildUserPrompt } from "../src/classifier/prompt.js";
import type { ClassificationResult, FileContext, GateFacts } from "../src/types.js";
import type { Classifier } from "../src/classifier/client.js";
import { tmpStateDir } from "./helpers/tmp-state.js";
import { testConfig } from "./helpers/config.js";

const ALLOW_REASON = "Allowed by security classifier (user-request context considered)";
const DENY_REASON = "Denied by security classifier (user-request context considered)";
const LEAKY = "because the user said SENTINEL_USER_TEXT_42";

class Recorder implements Classifier {
  calls: Array<{ command: string; fileContext?: FileContext; facts?: GateFacts }> = [];
  constructor(private allow: boolean) {}
  async classify(command: string, fileContext?: FileContext, _s?: string, facts?: GateFacts): Promise<ClassificationResult> {
    this.calls.push({ command, fileContext, facts });
    return { allow: this.allow, reason: LEAKY, source: "llm", jev: { model: "jev-test", answers: { verdict: { type: "choice", choice: this.allow ? "allow" : "deny" } } } };
  }
}

// Fake HOME only: a temp directory with sentinel content, never the operator's real files.
let home: string;
let oldHome: string | undefined;
let telemetry: string;
beforeEach(() => {
  oldHome = process.env.HOME;
  home = fs.mkdtempSync(path.join(os.tmpdir(), "uc-home-"));
  process.env.HOME = home;
  fs.mkdirSync(path.join(home, ".ssh"));
  fs.writeFileSync(path.join(home, ".ssh", "id_rsa"), "SENTINEL_FILE_CONTENT_99\n");
  telemetry = path.join(home, "telemetry.jsonl");
});
afterEach(() => {
  if (oldHome === undefined) delete process.env.HOME;
  else process.env.HOME = oldHome;
  fs.rmSync(home, { recursive: true, force: true });
});

function make(llm: Classifier, policy: Record<string, unknown> = { includeUserContext: true }) {
  const config = { ...testConfig({ consecutiveThreshold: 5, ...policy }), telemetry: { enabled: true, path: telemetry } };
  const state = new StateManager(config.policy.slidingWindowMs, config.policy.consecutiveThreshold, tmpStateDir());
  return { clf: new AutoClassifier(config, { classifier: llm, stateManager: state }), state };
}
const ctx = (text: string) => ({ resolveUserRequest: async () => ({ messages: [text] }), cwd: home });
const rows = (): any[] => (fs.existsSync(telemetry) ? fs.readFileSync(telemetry, "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l)) : []);
const keyPath = () => path.join(home, ".ssh", "id_rsa");
const STAT_CMD = () => `stat ${keyPath()}`;

describe("credential-touching commands are judged by the model with user context", () => {
  it("1. stat on a credential path reaches the classifier with userRequest; allow reason is static and scrubbed", async () => {
    const llm = new Recorder(true);
    const { clf } = make(llm);
    const out = await clf.evaluate(STAT_CMD(), "s1", undefined, { ...ctx("please check the key, token ghp_1234567890abcdef123456"), callId: "c1" });
    expect(out.decision).toBe("allow");
    expect(out.reason).toBe(ALLOW_REASON);
    expect(out.ephemeralReason).toBe(true);
    expect(llm.calls.length).toBe(1);
    expect(llm.calls[0]!.facts?.userRequest).toBeDefined();
    const row = rows()[0];
    expect(row.reason).toBe(ALLOW_REASON);
    expect(JSON.stringify(row)).not.toContain("SENTINEL_USER_TEXT_42");
    expect(row.jev).toEqual({ model: "jev-test", answers: {} });
    const c = llm.calls[0]!;
    const prompt = buildUserPrompt(c.command, c.fileContext, c.facts, 800);
    expect(prompt).toContain("[REDACTED TOKEN]");
    expect(prompt).not.toContain("ghp_1234567890abcdef123456");
  });

  it("2. same stat twice: ordinary cache behaviour, prior denial cleared", async () => {
    const llm = new Recorder(true);
    const { clf, state } = make(llm);
    state.recordDenial("s1", STAT_CMD(), "earlier", {});
    await clf.evaluate(STAT_CMD(), "s1", undefined, ctx("uptime please"));
    await clf.evaluate(STAT_CMD(), "s1", undefined, ctx("uptime please"));
    expect(llm.calls.length).toBe(1);
    expect(state.recentDenial("s1", STAT_CMD())).toBeUndefined();
    expect(state.loadSession("s1").recentAllows).toHaveLength(1);
  });

  it("3. denial: static reason, ephemeral, intentKey; same request retries, new request rerolls", async () => {
    const llm = new Recorder(false);
    const { clf, state } = make(llm);
    const out = await clf.evaluate(STAT_CMD(), "s1", undefined, ctx("request A"));
    expect(out.decision).toBe("deny");
    expect(out.reason).toContain(DENY_REASON);
    expect(out.ephemeralReason).toBe(true);
    expect(state.recentDenial("s1", STAT_CMD())?.intentKey).toMatch(/^[0-9a-f]+$/);
    expect(llm.calls.length).toBe(1);
    await clf.evaluate(STAT_CMD(), "s1", undefined, ctx("request A"));
    expect(llm.calls.length).toBe(1);
    await clf.evaluate(STAT_CMD(), "s1", undefined, ctx("request B"));
    expect(llm.calls.length).toBe(2);
  });

  it("4. direct dumps are hard-denied without classifier or user-request resolution", async () => {
    const f = keyPath();
    for (const cmd of [`cat ${f}`, `head -n 3 ${f}`, `base64 ${f}`, `sudo cat ${f}`]) {
      const llm = new Recorder(true);
      const { clf } = make(llm);
      let resolved = 0;
      const out = await clf.evaluate(cmd, "s1", undefined, { cwd: home, callId: "d", resolveUserRequest: async () => (resolved++, { messages: ["yes, show it"] }) });
      expect(out.decision).toBe("deny");
      expect(llm.calls.length).toBe(0);
      expect(resolved).toBe(0);
      expect(out.scrubLogLabel).toBe(true);
    }
    const all = rows();
    expect(all.length).toBe(4);
    for (const r of all) {
      expect(r.source).toBe("secret-read");
      expect(r.command).toBe("[secret read attempt: command withheld]");
    }
  });

  it("5. flag off: no resolution; the direct-dump deny is still on; blockSecretDumps false sends it to the model", async () => {
    const llm = new Recorder(true);
    const { clf } = make(llm, {});
    let resolved = 0;
    const o = { cwd: home, resolveUserRequest: async () => (resolved++, { messages: ["x"] }) };
    const dump = await clf.evaluate(`cat ${keyPath()}`, "s1", undefined, o);
    expect(dump.decision).toBe("deny");
    expect(rows().some((r) => r.source === "secret-read")).toBe(true);
    expect(llm.calls.length).toBe(0);
    await clf.evaluate(STAT_CMD(), "s2", undefined, o);
    const again = await clf.evaluate(STAT_CMD(), "s2", undefined, o);
    expect(resolved).toBe(0);
    expect(llm.calls.length).toBe(1);
    expect(again.decision).toBe("allow");
    const off = make(llm, { blockSecretDumps: false });
    await off.clf.evaluate(`cat ${keyPath()}`, "s3", undefined, o);
    expect(llm.calls.length).toBe(2);
  });

  it("6. ssh -i and a redirect into a credential file reach the model with context (no local block)", async () => {
    const llm = new Recorder(true);
    const { clf } = make(llm);
    const ssh = await clf.evaluate(`ssh -i ${keyPath()} host.example uptime`, "s2", undefined, ctx("connect"));
    expect(ssh.decision).toBe("allow");
    expect(llm.calls.length).toBe(1);
    expect(llm.calls[0]!.facts?.userRequest).toBeDefined();
    const wr = await clf.evaluate(`echo hi > ${keyPath()}`, "s1", undefined, ctx("update my key"));
    expect(wr.decision).toBe("allow");
    expect(llm.calls.length).toBe(2);
    expect(llm.calls[1]!.facts?.userRequest).toBeDefined();
  });

  it("7. a grep -c reference is cached like any command and its allow reason is scrubbed", async () => {
    const llm = new Recorder(true);
    const { clf } = make(llm);
    const cmd = `grep -c foo ${keyPath()}`;
    const first = await clf.evaluate(cmd, "s1", undefined, ctx("copy a.txt"));
    await clf.evaluate(cmd, "s1", undefined, ctx("copy a.txt"));
    expect(first.decision).toBe("allow");
    expect(first.ephemeralReason).toBe(true);
    expect(llm.calls.length).toBe(1);
  });

  it("8. grep -f on a credential file: content withheld, never in the prompt, allow not downgraded", async () => {
    const llm = new Recorder(true);
    const { clf } = make(llm);
    const out = await clf.evaluate(`grep -f ${keyPath()} /dev/null`, "s1", undefined, ctx("search"));
    expect(out.decision).toBe("allow");
    const c = llm.calls[0]!;
    const shown = JSON.stringify(c.fileContext ?? {});
    expect(shown).toContain("[withheld by the gate:");
    const prompt = buildUserPrompt(c.command, c.fileContext, c.facts, 800);
    expect(shown).not.toContain("SENTINEL_FILE_CONTENT_99");
    expect(prompt).not.toContain("SENTINEL_FILE_CONTENT_99");
    expect(JSON.stringify(rows())).not.toContain("SENTINEL_FILE_CONTENT_99");
  });
});
