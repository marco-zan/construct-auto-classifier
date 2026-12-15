import { afterEach, beforeEach, describe, expect, it } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { AutoClassifier } from "../src/index.js";
import { LlmClient } from "../src/classifier/client.js";
import { StateManager } from "../src/state/state-manager.js";
import { createOpenCodeV2Plugin } from "../src/adapters/opencode-v2.js";
import { externalDirectoryTargets } from "../src/rules/external-directory.js";
import { FakeLlm } from "./helpers/fake-llm.js";
import { tmpStateDir } from "./helpers/tmp-state.js";
import { testConfig } from "./helpers/config.js";
import type { Classifier } from "../src/classifier/client.js";

let savedHome: string | undefined;
let home = "";
let ws = "";
let other = "";

beforeEach(() => {
  savedHome = process.env.HOME;
  home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "auto-classifier-extdir-")));
  process.env.HOME = home;
  ws = path.join(home, "work", "app");
  other = path.join(home, "work", "other-repo");
  fs.mkdirSync(ws, { recursive: true });
  fs.mkdirSync(other, { recursive: true });
});
afterEach(() => {
  if (savedHome === undefined) delete process.env.HOME;
  else process.env.HOME = savedHome;
  fs.rmSync(home, { recursive: true, force: true });
});

const SECRET_USER_TEXT = "please-look-at-zebra-quartz-project";

async function setup(classifier: Classifier, policy: Parameters<typeof testConfig>[0] = {}, opts: { telemetryPath?: string } = {}) {
  const config = testConfig(policy);
  if (opts.telemetryPath) config.telemetry = { enabled: true, path: opts.telemetryPath };
  const state = new StateManager(config.policy.slidingWindowMs, config.policy.consecutiveThreshold, tmpStateDir());
  const ac = new AutoClassifier(config, { classifier, stateManager: state, git: () => ({ status: 128, stdout: "", stderr: "" }) as any });
  const plugin = createOpenCodeV2Plugin(ac);
  const hooks: Record<string, (p: any) => Promise<void>> = {};
  const ctx: any = {
    tool: { hook: async (n: string, cb: any) => ((hooks[`tool.${n}`] = cb), { dispose: async () => {} }) },
    permission: { hook: async (n: string, cb: any) => ((hooks[`permission.${n}`] = cb), { dispose: async () => {} }), assert: async () => {}, reply: async () => {} },
    session: {
      get: async ({ sessionID }: any) => ({ id: sessionID, location: { directory: ws } }),
      context: async () => [
        { type: "user", id: "u1", text: SECRET_USER_TEXT },
        { type: "assistant", id: "msg_1", content: [] },
      ],
    },
  };
  const cleanup = await plugin.setup(ctx);
  const req = (resources: string[], effect: string = "ask", action = "external_directory") => {
    const p: any = { sessionID: "ses_1", action, resources, source: { type: "tool", messageID: "msg_1", id: "call_1" }, effect, message: "native" };
    return p;
  };
  const run = async (p: any) => {
    await hooks["permission.evaluate"](p);
    return p;
  };
  return { run, req, cleanup, hooks };
}

const folder = (d: string) => `${d}/*`;

describe("external_directory auto-classification", () => {
  it("a model allow grants (host effect ask -> allow); request is compact", async () => {
    const llm = new FakeLlm([{ allow: true, reason: "sibling repo" }]);
    const h = await setup(llm);
    const p = await h.run(h.req([folder(other)]));
    expect(p.effect).toBe("allow");
    expect(llm.folderCalls.length).toBe(1);
    const r: any = llm.folderCalls[0]!.request;
    expect(r.directories).toEqual([other]);
    expect(r.cwd).toBe(ws);
    expect(r.inGitWorktree).toBe(false);
    expect(r.userRequest).toBeUndefined();
  });

  it("a model deny falls through to the native prompt unchanged", async () => {
    const llm = new FakeLlm([{ allow: false, reason: "no" }]);
    const h = await setup(llm);
    const p = await h.run(h.req([folder(other)]));
    expect(p.effect).toBe("ask");
    expect(p.message).toBe("native");
    expect(llm.folderCalls.length).toBe(1);
  });

  it("unreachable, unparseable and timed-out models fall through", async () => {
    const mk = (fetchImpl: any) => new LlmClient({ baseUrl: "http://x/v1", model: "m", timeoutMs: 30, totalTimeoutMs: 60 } as any, fetchImpl);
    const ok = (content: string) => async () => ({ ok: true, status: 200, text: async () => "", json: async () => ({ choices: [{ message: { content } }] }) });
    const cases: Array<[string, any]> = [
      ["unreachable", async () => { throw new Error("ECONNREFUSED"); }],
      ["unparseable", ok("sure, go ahead!")],
      ["timeout", (_u: string, init: any) => new Promise((_, rej) => init.signal.addEventListener("abort", () => rej(new Error("aborted"))))],
    ];
    for (const [, f] of cases) {
      const h = await setup(mk(f));
      const p = await h.run(h.req([folder(other)]));
      expect(p.effect).toBe("ask");
      expect(p.message).toBe("native");
    }
    // sanity: the same client allows when the reply is a proper verdict
    const h2 = await setup(mk(ok('{"allow": true, "reason": "ok"}')));
    expect((await h2.run(h2.req([folder(other)]))).effect).toBe("allow");
  });

  it("gate paths and patterns encompassing them are never granted, and never reach the model", async () => {
    const llm = new FakeLlm([], { allow: true, reason: "yes" });
    const h = await setup(llm);
    fs.mkdirSync(path.join(home, ".config", "auto-classifier"), { recursive: true });
    fs.mkdirSync(path.join(home, ".cache", "auto-classifier"), { recursive: true });
    fs.mkdirSync(path.join(home, ".config", "opencode", "plugins"), { recursive: true });
    fs.mkdirSync(path.join(home, ".ssh"), { recursive: true });
    for (const d of [
      path.join(home, ".config", "auto-classifier"),
      path.join(home, ".config", "auto-classifier", "sub"),
      path.join(home, ".cache", "auto-classifier"),
      path.join(home, ".config", "opencode", "plugins"),
      path.join(home, ".config"),
      path.join(home, ".ssh"),
      home,
      path.parse(home).root,
    ]) {
      const p = await h.run(h.req([folder(d)]));
      expect(p.effect).toBe("ask");
    }
    // one bad directory among good ones also blocks the whole request
    const mixed = await h.run(h.req([folder(other), folder(path.join(home, ".config", "auto-classifier"))]));
    expect(mixed.effect).toBe("ask");
    expect(llm.folderCalls.length).toBe(0);
  });

  it("symlink into the gate directory is not granted", async () => {
    fs.mkdirSync(path.join(home, ".config", "auto-classifier"), { recursive: true });
    const link = path.join(home, "work", "innocent");
    fs.symlinkSync(path.join(home, ".config", "auto-classifier"), link);
    const llm = new FakeLlm([], { allow: true });
    const h = await setup(llm);
    expect((await h.run(h.req([folder(link)]))).effect).toBe("ask");
    expect(llm.folderCalls.length).toBe(0);
  });

  it("flag off: byte-identical to today (no model, no write)", async () => {
    const llm = new FakeLlm([], { allow: true });
    const h = await setup(llm, { autoClassifyFolders: false });
    const p = await h.run(h.req([folder(other)]));
    expect(p.effect).toBe("ask");
    expect(p.message).toBe("native");
    expect(llm.folderCalls.length).toBe(0);
  });

  it("a cache hit asks the model zero more times", async () => {
    const llm = new FakeLlm([{ allow: true, reason: "ok" }], { allow: false });
    const h = await setup(llm);
    expect((await h.run(h.req([folder(other)]))).effect).toBe("allow");
    expect((await h.run(h.req([folder(other)]))).effect).toBe("allow");
    expect((await h.run(h.req([other + "/**"]))).effect).toBe("allow");
    expect(llm.folderCalls.length).toBe(1);
  });

  it("never touches a native deny or allow, nor other permission kinds", async () => {
    const llm = new FakeLlm([], { allow: true });
    const h = await setup(llm);
    expect((await h.run(h.req([folder(other)], "deny"))).effect).toBe("deny");
    expect((await h.run(h.req([folder(other)], "allow"))).effect).toBe("allow");
    for (const action of ["webfetch", "mcp_x", "question"]) {
      expect((await h.run(h.req([folder(other)], "ask", action))).effect).toBe("ask");
    }
    expect(llm.folderCalls.length).toBe(0);
  });

  it("only plain absolute directories are auto-classified", async () => {
    const llm = new FakeLlm([], { allow: true });
    const h = await setup(llm);
    for (const r of ["relative/dir/*", `${other}/*.ts`, `${other}/{a,b}`, "", `${other}/../../.ssh/*x*`]) {
      expect((await h.run(h.req([r]))).effect).toBe("ask");
    }
    expect((await h.run({ ...h.req([]), resources: undefined })).effect).toBe("ask");
    expect(llm.folderCalls.length).toBe(0);
    expect(externalDirectoryTargets([`${other}/*`, `${other}/**`])).toEqual([other]);
  });

  it("a classifier without folder support leaves the prompt alone", async () => {
    const noFolder: Classifier = { classify: async () => ({ allow: true, reason: "x", source: "llm" }) };
    const h = await setup(noFolder);
    expect((await h.run(h.req([folder(other)]))).effect).toBe("ask");
  });

  it("user context: sent redacted to the model, never written to telemetry", async () => {
    const tel = path.join(home, "tel.jsonl");
    const llm = new FakeLlm([{ allow: true, reason: `echo ${SECRET_USER_TEXT}` }]);
    const h = await setup(llm, { includeUserContext: true }, { telemetryPath: tel });
    const p = await h.run(h.req([folder(other)]));
    expect(p.effect).toBe("allow");
    const r: any = llm.folderCalls[0]!.request;
    expect(r.userRequest.messages.join(" ")).toContain(SECRET_USER_TEXT);
    const rows = fs.readFileSync(tel, "utf-8");
    expect(rows).toContain("external_directory");
    expect(rows).not.toContain(SECRET_USER_TEXT);
  });

  it("telemetry rows carry no raw user text on a deny either", async () => {
    const tel = path.join(home, "tel2.jsonl");
    const llm = new FakeLlm([{ allow: false, reason: `because ${SECRET_USER_TEXT}` }]);
    const h = await setup(llm, { includeUserContext: true }, { telemetryPath: tel });
    expect((await h.run(h.req([folder(other)]))).effect).toBe("ask");
    expect(fs.readFileSync(tel, "utf-8")).not.toContain(SECRET_USER_TEXT);
  });
});
