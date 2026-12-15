import { describe, it, expect, mock, afterEach } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

// mock.module is process-wide in bun, so the replacement delegates to the real
// implementation unless `failing` is set, which makes other test files immune.
const real = await import("../src/rules/secret-read.js");
let failing = false;
mock.module("../src/rules/secret-read.js", () => ({
  ...real,
  assessShellSecretRead: (command: string, cwd?: string) => {
    if (failing) throw new Error("boom");
    return real.assessShellSecretRead(command, cwd);
  },
}));

const { AutoClassifier } = await import("../src/index.js");
const { StateManager } = await import("../src/state/state-manager.js");
const { tmpStateDir } = await import("./helpers/tmp-state.js");
const { testConfig } = await import("./helpers/config.js");

afterEach(() => {
  failing = false;
});

describe("secret-read helper failure fails safe", () => {
  it("falls back to visibleSecretReference: judged with context, never cached, static reason", async () => {
    failing = true;
    let calls = 0;
    const llm = { classify: async () => (calls++, { allow: true, reason: "because SENTINEL_USER_TEXT_42", source: "llm" as const }) };
    const config = testConfig({ includeUserContext: true });
    const state = new StateManager(config.policy.slidingWindowMs, config.policy.consecutiveThreshold, tmpStateDir());
    const clf = new AutoClassifier(config, { classifier: llm as any, stateManager: state });
    const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "uc-fail-"));
    const o = { cwd, resolveUserRequest: async () => ({ messages: ["list the directory please"] }) };
    const first = await clf.evaluate("echo hello", "s1", undefined, o);
    const second = await clf.evaluate("echo hello", "s1", undefined, o);
    expect(first.decision).toBe("allow");
    expect(first.reason).toBe("Allowed by security classifier (user-request context considered)");
    expect(first.ephemeralReason).toBe(true);
    expect(second.decision).toBe("allow");
    expect(calls).toBe(2);
    expect(state.loadSession("s1").recentAllows).toHaveLength(0);
    fs.rmSync(cwd, { recursive: true, force: true });
  });
});
