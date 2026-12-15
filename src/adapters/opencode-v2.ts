/**
 * OpenCode V2 (host 2.2.6) adapter for construct-auto-classifier.
 *
 * Real V2 plugin surface (`@opencode/plugin` types; behaviors verified against
 * an OpenCode 2.2.6 host):
 *  - default export `{ id, setup }`; `setup` registers hooks, returns cleanup.
 *  - `ctx.tool.hook("execute.before"|"execute.after", ...)` payload `{ tool,
 *    sessionID, agent, messageID, id, input }`. LIVE SHAPES: 2.2.6
 *    read/write/edit take `path` (`filePath` is stripped by core input
 *    repair); glob `pattern`; grep `pattern`+`path`; shell `command`(+`workdir`);
 *    patch `patchText`; `multiedit`/`list`/`bash`/`apply_patch` are not
 *    registered in 2.2.6 but stay accepted defensively.
 *  - `ctx.permission.evaluate` payload `{ sessionID, action, resources,
 *    source?: {type:"tool",messageID,id}, effect, message }`; observed actions
 *    include shell/read/glob/grep and auxiliary `external_directory`
 *    (host-owned, untouched). `permission.assert` re-enters `evaluate`.
 *  - `ctx.event.subscribe({types, signal})` (optional host API).
 *
 * Loading is all-or-nothing: mandatory host APIs are checked; registrations
 * proceed sequentially and ANY later failure disposes every earlier
 * registration and aborts the event subscription. The event subscription
 * starts only after all hooks succeed.
 *
 * Enforcement, monotonic by construction:
 *  - deny    -> throw from `execute.before` and set `effect = "deny"`.
 *  - allow   -> leave the host's resolved effect untouched. NEVER writes
 *               "allow" for a gated tool call: a user's ask is never
 *               downgraded; an incoming deny is never raised (deny -> ask is
 *               refused). The ONE exception is `external_directory` (below).
 *  - external_directory -> with `policy.autoClassifyFolders` (default on), a
 *               host effect of "ask" may become "allow" iff the model allowed
 *               the directory AND no deterministic floor (gate files, secret
 *               locations) applies. Every other outcome leaves the native
 *               prompt untouched; a native deny is never touched.
 *  - ask     -> headless: throw. Interactive: reentrant `permission.assert`
 *               with action `construct-auto-classifier:escalate:<nonce>`.
 *               SINGLE USE: the first matching `evaluate` atomically marks the
 *               entry; replays (even while pending), timed-out entries, and
 *               spoofed nonces all deny. After the assert settles, the call's
 *               recorded decision is refreshed: approval -> allow,
 *               rejection/timeout -> deny.
 *  - UNREVIEWED: gated actions whose source triple never went through this
 *               plugin's `execute.before`, or carry no full triple, are
 *               DENIED -- EXCEPT the Code Mode exemption below. Auxiliary/
 *               non-gated actions are left to their owners -- no claims about
 *               unrelated MCP/custom tools.
 *  - Escalation timeouts (`policy.escalationTimeoutMinutes`) reject ONLY this
 *               gate's own nonce-matched prompt. A timed-out entry leaves the
 *               live-capacity map immediately; late prompts are tracked
 *               separately by (triple, nonce) in a bounded table with
 *               self-cleaning timers. If the host has no event stream (or the
 *               subscription failed), escalations are refused outright: no
 *               silent unbounded prompt.
 *
 * CODE MODE EXEMPTION (user-accepted coverage gap; verified live on OpenCode
 * 2.2.6): `execute` runs WITHOUT classification, and its action is left
 * entirely to native permissions (never written here). Nested tool calls share
 * the parent execute's EXACT (sessionID, messageID, callID) triple and carry
 * no distinct ID. So a gated action with no reviewed decision passes through
 * UNCHANGED (effect never written) iff its full triple matches a live,
 * unexpired `execute` registration; anything else fails closed as before.
 * Never exempted by session or message alone; reviewed denials always win.
 * Registrations are bounded (cap + TTL), cleared on the parent's own
 * `execute.after` (nested afters sharing the triple never clear them).
 * Accepted residual gaps: nested calls are unclassified by design; a native
 * denial of `execute` leaves its triple briefly registered (until after/TTL);
 * registry eviction or TTL lapse conservatively restores fail-closed deny.
 * The adapter does not itself log or telemeter the `execute` source.
 */
import { randomBytes } from "node:crypto";
import { isAbsolute, join } from "node:path";

import type { Plugin as PluginNamespace } from "@opencode/plugin";

import { AutoClassifier } from "../index.js";
import { log } from "../log.js";
import { writeTelemetry } from "../telemetry.js";
import { buildEditExcerpt } from "../classifier/prompt.js";
import { isGateDataPath, isGatePath } from "../rules/self-protection.js";
import { externalDirectoryTargets } from "../rules/external-directory.js";
import { parsePatchTargets } from "../rules/patch.js";
import { extractCausalUserRequest, type CausalMessage } from "../context/user-request.js";
import type { DecisionOutcome, UserRequestContext } from "../types.js";
import { escalationBanner, stripIssuedBanner } from "./opencode.js";
import { timeoutMessage } from "./agy-accept.js";

const SHELL_TOOLS = new Set(["shell", "bash"]);
const FILE_TOOLS = new Set(["read", "write", "edit", "multiedit"]);
const SEARCH_TOOLS = new Set(["grep", "glob", "list"]);
const PATCH_TOOLS = new Set(["patch", "apply_patch"]);
const CODE_MODE_TOOLS = new Set(["execute"]);

const GATED = new Set([...SHELL_TOOLS, ...FILE_TOOLS, ...SEARCH_TOOLS, ...PATCH_TOOLS, ...CODE_MODE_TOOLS]);

/** Permission ACTIONS this gate reviews. Auxiliary actions (external_directory...) stay host-owned. `execute` is deliberately NOT here: its native permissions are never touched (Code Mode exemption). */
const GATED_ACTIONS = new Set(["shell", "bash", "read", "write", "edit", "multiedit", "patch", "apply_patch", "glob", "grep", "list"]);

const ESCALATION_PREFIX = "construct-auto-classifier:escalate:";

/** What the user sees when a decision's own reason cited user-request context: never the reason itself. */
const SCRUBBED_RESOURCE = "a gated call withheld by the classifier (user-context scrubbed)";
const SCRUBBED_BANNER =
  "construct-auto-classifier ESCALATION: cannot evaluate -- the gate's reason cited user-context it must not repeat. Inspect the tool call itself in the transcript before deciding, and approve only if YOU judge it safe.";
const SCRUBBED_DENY_REASON = "construct-auto-classifier: denied (the reason cited user-context; withheld here)";
const SCRUBBED_ESCALATION_NOTE = "construct-auto-classifier: this call needs a decision; its details cited user-context the gate must not repeat, so they are withheld here.";

const DEFAULT_EXEC_CAP = 64;
const DEFAULT_EXEC_TTL_MS = 60_000;
/** How long resolving the user-request context may take before the call is judged without it. */
const DEFAULT_USER_CONTEXT_TIMEOUT_MS = 1000;

const DEFAULT_MAP_CAP = 200;
const DEFAULT_PENDING_CAP = 64;
const LATE_PROMPT_CAP = 64;
const LATE_PROMPT_GRACE_MS = 60_000;

/** Bounded insert-order map: oldest entry evicted past the cap. */
class BoundedMap<V> {
  private readonly map = new Map<string, V>();
  constructor(private readonly cap = DEFAULT_MAP_CAP) {}
  set(key: string, value: V): void {
    this.map.set(key, value);
    if (this.map.size > this.cap) {
      const oldest = this.map.keys().next().value;
      if (oldest !== undefined) this.map.delete(oldest);
    }
  }
  get(key: string): V | undefined {
    return this.map.get(key);
  }
  delete(key: string): void {
    this.map.delete(key);
  }
  clear(): void {
    this.map.clear();
  }
}

class GateDeny extends Error {}
class GateTimeout extends Error {}

/**
 * Every file target a call touches: `path` (2.2.6) and/or `filePath` (older
 * builds) -- both checked, never one assumed. Patch targets come from
 * `parsePatchTargets`, which covers BOTH the `*** Add/Update/Delete File`
 * format and unified diffs (`--- a/x`, `+++ b/x`, `diff --git`); a patch with
 * nothing recognizable contributes no targets, and the patch branch fails
 * closed on it separately.
 */
export function v2FileTargets(tool: string, input: Record<string, unknown>): string[] {
  const targets: string[] = [];
  for (const key of ["path", "filePath"] as const) {
    const v = input[key];
    if (typeof v === "string" && v && !targets.includes(v)) targets.push(v);
  }
  if (PATCH_TOOLS.has(tool)) {
    const text = [input.patchText, input.patch, input.input].find((v) => typeof v === "string") as string | undefined;
    if (typeof text === "string") {
      for (const t of parsePatchTargets(text) ?? []) {
        if (!targets.includes(t)) targets.push(t);
      }
    }
  }
  return targets;
}

export interface V2Internals {
  /** Test seam: how many escalations may wait at once. At capacity, new escalations are refused. */
  pendingCapacity?: number;
  /** Test seam: max concurrent live-`execute` registrations (oldest evicted -> its nested gated calls fail closed again). */
  executeCap?: number;
  /** Test seam: live-`execute` registration lifetime in ms. Lapse -> its nested gated calls fail closed again. */
  executeTtlMs?: number;
  /** Test seam: ms to wait for the user-request context before judging the call without it. */
  userContextTimeoutMs?: number;
}

/** Attaches the lazy user-request resolver to an evaluate options object. */
function withUserRequest<T extends object>(base: T, resolveUserRequest: () => Promise<UserRequestContext | undefined>): T & { resolveUserRequest: () => Promise<UserRequestContext | undefined> } {
  return { ...base, resolveUserRequest };
}

export function createOpenCodeV2Plugin(customClassifier?: AutoClassifier, internals?: V2Internals) {
  let classifier: AutoClassifier | undefined = customClassifier;
  const getClassifier = (): AutoClassifier => (classifier ??= new AutoClassifier());
  const pendingCapacity = internals?.pendingCapacity ?? DEFAULT_PENDING_CAP;
  const execTtlMs = Math.max(1, internals?.executeTtlMs ?? DEFAULT_EXEC_TTL_MS);
  const userContextTimeoutMs = Math.max(1, internals?.userContextTimeoutMs ?? DEFAULT_USER_CONTEXT_TIMEOUT_MS);

  const decisions = new BoundedMap<DecisionOutcome>();
  /** Tool name per reviewed call triple, so an `external_directory` request can say which tool asked. Bounded; informational only. */
  const callTools = new BoundedMap<string>();
  /**
   * LIVE `execute` registrations (Code Mode exemption), keyed by the exact
   * (sessionID, messageID, callID) triple, valued with an expiry timestamp.
   * A gated permission with NO reviewed decision passes through unchanged
   * only while its full triple is live here. Bounded + lazy TTL: eviction or
   * lapse restores fail-closed deny; entries are removed by the parent's own
   * `execute.after` (nested afters sharing the triple never touch them).
   * Eviction is conservative (deny), never a silent fail-open.
   */
  const liveExecutes = new BoundedMap<number>(internals?.executeCap ?? DEFAULT_EXEC_CAP);
  const execLive = (key: string): boolean => {
    const exp = liveExecutes.get(key);
    if (exp === undefined) return false;
    if (exp <= Date.now()) {
      liveExecutes.delete(key);
      return false;
    }
    return true;
  };
  /**
   * LIVE escalations keyed by the full (sessionID, messageID, callID) triple.
   * NO eviction; at capacity or on collision a new escalation is refused.
   * `evaluated` marks the single-use nonce consumption (set synchronously on
   * the first matching evaluate). Timed-out entries leave this map in the
   * assert's finally, freeing capacity; late prompts move to `latePrompts`.
   */
  const pendingEscalations = new Map<string, { nonce: string; banner: string; resource: string; timedOut: boolean; evaluated: boolean; promptID?: string; scrubbed?: boolean }>();
  /**
   * Timed-out escalations whose prompt may still surface late. Bounded, keyed
   * by the same triple; each entry's grace timer removes it and removes
   * itself from the live timer set when it fires.
   */
  const latePrompts = new Map<string, { nonce: string; timer?: ReturnType<typeof setTimeout> }>();
  const issuedBanners = new Set<string>();

  const noteBanner = (banner: string): string => {
    issuedBanners.add(banner);
    if (issuedBanners.size > DEFAULT_MAP_CAP) {
      const oldest = issuedBanners.values().next().value;
      if (oldest !== undefined) issuedBanners.delete(oldest);
    }
    return banner;
  };

  const callKey = (sessionID: string, messageID: string, id: string) => `${sessionID}|${messageID}|${id}`;

  const plugin: PluginNamespace.Plugin = {
    id: "construct-auto-classifier",
    async setup(ctx: PluginNamespace.Context): Promise<PluginNamespace.Cleanup> {
      if (typeof ctx?.tool?.hook !== "function" || typeof ctx?.permission?.hook !== "function") {
        throw new Error("construct-auto-classifier v2: host lacks tool.hook or permission.hook; refusing to load without enforcement.");
      }
      const disposers: Array<() => Promise<void>> = [];
      const abort = new AbortController();
      let subscriptionDead = false;
      const timers = new Set<ReturnType<typeof setTimeout>>();
      const trackTimer = (t: ReturnType<typeof setTimeout>) => {
        timers.add(t);
        (t as any).unref?.();
      };
      const fire = (t: ReturnType<typeof setTimeout>) => {
        timers.delete(t);
        clearTimeout(t);
      };
      const disposeAll = async () => {
        abort.abort();
        for (const t of timers) clearTimeout(t);
        timers.clear();
        for (const dispose of disposers.splice(0)) {
          try {
            await dispose();
          } catch {
            // A host that already tore down its hook registry needs no dispose.
          }
        }
      };

      const escalationTimeoutText = () => timeoutMessage({ kind: "command", command: "the escalated call" }, getClassifier().getConfig().policy.escalationTimeoutMinutes ?? 5);

      const rejectPrompt = async (sessionID: string, requestID: string) => {
        try {
          await ctx.permission.reply({ sessionID, requestID, decision: "reject", message: escalationTimeoutText() } as any);
        } catch {
          // Host already moved on; the assert rejection path still blocks.
        }
      };

      // Event subscription starts only AFTER all hooks register (below).
      let eventLoopDone: Promise<void> = Promise.resolve();
      const startEventLoop = () => {
        if (typeof ctx.event?.subscribe !== "function") {
          subscriptionDead = true;
          log("v2 adapter: host has no event stream; escalation timeouts cannot be guaranteed -- escalations will be refused (fail closed).");
          return;
        }
        try {
          const stream: AsyncIterable<any> = ctx.event.subscribe({ types: ["permission.asked"], signal: abort.signal } as any);
          eventLoopDone = (async () => {
            try {
              for await (const evt of stream) {
                if (abort.signal.aborted) break;
                const d = (evt as any)?.data ?? {};
                const action = typeof d.action === "string" ? d.action : "";
                if (!action.startsWith(ESCALATION_PREFIX)) continue; // never touch unrelated prompts
                const src = d.source;
                if (!src || src.type !== "tool" || typeof src.id !== "string" || typeof src.messageID !== "string" || typeof d.sessionID !== "string" || typeof d.id !== "string") continue;
                const key = callKey(d.sessionID, src.messageID, src.id);
                const nonce = action.slice(ESCALATION_PREFIX.length);
                const live = pendingEscalations.get(key);
                if (live && live.nonce === nonce) {
                  if (live.timedOut) {
                    void rejectPrompt(d.sessionID, d.id);
                    pendingEscalations.delete(key);
                  } else {
                    live.promptID = d.id; // reject it ourselves when the deadline fires
                  }
                  continue;
                }
                const late = latePrompts.get(key);
                if (late && late.nonce === nonce) {
                  if (late.timer) {
                    fire(late.timer);
                    late.timer = undefined;
                  }
                  latePrompts.delete(key);
                  void rejectPrompt(d.sessionID, d.id);
                }
              }
            } catch {
              // Subscription ended; nothing to do. Escalations stay gated by their own timeout.
            }
          })();
        } catch (e) {
          subscriptionDead = true;
          log(`v2 adapter: event subscription failed (${String((e as Error)?.message ?? e).slice(0, 120)}); escalations will be refused (fail closed).`);
        }
      };

      /** Resolves to `p`'s value, or undefined if it fails or does not settle in `ms`. */
      const withTimeout = <T,>(p: Promise<T>, ms: number): Promise<T | undefined> =>
        new Promise<T | undefined>((resolve) => {
          let done = false;
          const t = setTimeout(() => {
            if (!done) {
              done = true;
              resolve(undefined);
            }
          }, ms);
          trackTimer(t);
          p.then(
            (v) => {
              if (!done) {
                done = true;
                fire(t);
                resolve(v);
              }
            },
            () => {
              if (!done) {
                done = true;
                fire(t);
                resolve(undefined);
              }
            },
          );
        });

      const denyTelemetry = (sessionID: string, callId: string, command: string, target: string | null, reason: string, cwd: string | undefined, tool: string) => {
        try {
          writeTelemetry(getClassifier().getConfig().telemetry, {
            id: callId,
            session: sessionID,
            command: command.slice(0, 400),
            file_path: target,
            file_snippet: null,
            decision: "deny",
            source: "v2-hook",
            reason: reason.slice(0, 400),
            latency_ms: 0,
            model: null,
            injection_attempt: false,
            injection_pattern: null,
            cwd: cwd ?? null,
            tool,
          });
        } catch {
          // Telemetry must never change a verdict.
        }
      };

      const enforce = (key: string, tool: string, callId: string, label: string, resource: string, outcome: DecisionOutcome): void => {
        // A reason that cited user-request context is never repeated in a log, an error or a prompt.
        const scrub = outcome.scrubLogLabel === true;
        const line = outcome.scrubLogLabel
          ? `${outcome.decision} ${callId} [decision log scrubbed: user-context]`
          : outcome.ephemeralReason
            ? `${outcome.decision} ${callId} [reason withheld: user-context]`
            : `${outcome.decision} ${callId} ${label}${outcome.decision === "allow" ? "" : ` -- ${(outcome.reason ?? "").slice(0, 160)}`}`;
        log(line);
        decisions.set(key, outcome);
        if (outcome.decision === "deny") {
          throw new GateDeny(scrub ? SCRUBBED_DENY_REASON : outcome.reason || `construct-auto-classifier: denied ${tool}`);
        }
        if (outcome.decision !== "ask" && outcome.decision !== "force_ask") return;
        if (getClassifier().getConfig().policy.headless) {
          throw new GateDeny(
            `${scrub ? SCRUBBED_ESCALATION_NOTE : outcome.reason}\nThis machine is headless: nobody can answer a prompt here. Stop, and report to the user that this call needs their decision.`,
          );
        }
        if (subscriptionDead) {
          throw new GateDeny(
            `${scrub ? SCRUBBED_ESCALATION_NOTE : outcome.reason}\nconstruct-auto-classifier: this host provides no event stream, so the gate cannot guarantee its escalation prompt times out. Blocked (fail closed). Ask the user to approve the call or to do it themselves.`,
          );
        }
        if (pendingEscalations.has(key)) {
          throw new GateDeny("construct-auto-classifier: an escalation for this exact call is already awaiting the user. Blocked to avoid double-prompting. Report this to the user.");
        }
        if (pendingEscalations.size >= pendingCapacity) {
          throw new GateDeny("construct-auto-classifier: too many escalations already await user decisions; this one cannot be safely queued. Blocked (fail closed). Report this to the user.");
        }
        pendingEscalations.set(key, {
          nonce: randomBytes(12).toString("hex"),
          banner: noteBanner(scrub ? SCRUBBED_BANNER : escalationBanner(outcome)),
          resource: scrub ? SCRUBBED_RESOURCE : resource,
          timedOut: false,
          evaluated: false,
          scrubbed: scrub,
        });
      };

      const multieditExcerpt = (edits: unknown): string => {
        if (!Array.isArray(edits) || edits.length === 0) {
          throw new GateDeny("construct-auto-classifier: blocked -- multiedit carried no usable edits array; refusing to judge an unknown change.");
        }
        const parts: string[] = [];
        for (const e of edits) {
          if (!e || typeof e !== "object" || typeof (e as any).oldString !== "string" || typeof (e as any).newString !== "string") {
            throw new GateDeny("construct-auto-classifier: blocked -- multiedit carries a malformed edit entry; refusing to judge an unknown change.");
          }
          parts.push(buildEditExcerpt((e as any).oldString, (e as any).newString));
        }
        return parts.join("\n--- next edit ---\n").slice(0, 20000);
      };

      /** Lazily resolves the user's request behind a call (policy.includeUserContext); any doubt yields no context. */
      const makeUserRequestResolver = (sessionID: string, messageID: string, sessionInfo: () => Promise<any>): (() => Promise<UserRequestContext | undefined>) => {
          let userRequestP: Promise<UserRequestContext | undefined> | undefined;
          const resolveUserRequest = (): Promise<UserRequestContext | undefined> =>
            (userRequestP ??= withTimeout(
              (async (): Promise<UserRequestContext | undefined> => {
                try {
                  const s = await sessionInfo();
                  if (!s || typeof s !== "object" || Array.isArray(s)) return undefined;
                  let info: any = s;
                  if (s.data !== undefined) {
                    const d = s.data;
                    if (!d || typeof d !== "object" || Array.isArray(d)) return undefined;
                    info = d;
                  }
                  for (const p2 of [s.parentID, info.parentID]) {
                    if (p2 !== undefined && p2 !== null && p2 !== "") return undefined;
                  }
                  if (info.id !== sessionID) return undefined;
                  const dir = info.location?.directory;
                  if (typeof dir !== "string" || !dir) return undefined;
                  const contextFn = (ctx.session as any)?.context;
                  if (typeof contextFn !== "function") return undefined;
                  const raw = await contextFn.call(ctx.session, { sessionID });
                  if (!Array.isArray(raw)) return undefined;
                  const mapped: CausalMessage[] = [];
                  for (const m of raw) {
                    if (!m || typeof m !== "object") continue;
                    const type = (m as any).type;
                    if (typeof type !== "string" || !type) continue;
                    const mid = typeof (m as any).id === "string" ? (m as any).id : undefined;
                    if (type === "user") mapped.push({ type, messageID: mid, text: typeof (m as any).text === "string" ? (m as any).text : undefined });
                    else if (type === "synthetic") mapped.push({ type, messageID: mid, synthetic: true });
                    else if (type === "assistant") {
                      const entry: CausalMessage = { type, messageID: mid };
                      const finish = (m as any).finish;
                      if (typeof finish === "string" && finish) entry.finish = finish;
                      const content = (m as any).content;
                      if (Array.isArray(content)) entry.hasToolCalls = content.some((part: any) => part && typeof part === "object" && part.type === "tool");
                      mapped.push(entry);
                    } else mapped.push({ type, messageID: mid });
                  }
                  // This call's own assistant message must appear exactly once.
                  let anchored = false;
                  for (const e of mapped) {
                    if (e.messageID !== messageID) continue;
                    if (anchored || e.type !== "assistant") return undefined;
                    anchored = true;
                  }
                  if (!anchored) return undefined;
                  const cap = getClassifier().getConfig().policy.maxUserContextChars;
                  return extractCausalUserRequest(mapped, typeof cap === "number" && Number.isFinite(cap) ? { anchorMessageID: messageID, maxChars: cap } : { anchorMessageID: messageID });
                } catch {
                  return undefined;
                }
              })(),
              userContextTimeoutMs,
            ));
        return resolveUserRequest;
      };

      const before = async (p: any) => {
        try {
          const tool: string = typeof p?.tool === "string" ? p.tool : "";
          if (!tool || !GATED.has(tool)) return;

          if (CODE_MODE_TOOLS.has(tool)) {
            // Code Mode exemption (user-accepted coverage gap): `execute` is
            // never classified, never denied here, and native permissions are
            // untouched. Register its exact triple so gated NESTED permissions
            // (which inherit this triple, with no ID of their own) can be
            // recognized as nested -- they pass through only while this entry
            // is live. Missing IDs -> runs unregistered; any gated call on a
            // triple-less parent then fails closed, as does anything after
            // TTL lapse or eviction. NEVER log or copy p.input.code here.
            const s = typeof p.sessionID === "string" ? p.sessionID : "";
            const m = typeof p.messageID === "string" ? p.messageID : "";
            const c = typeof p.id === "string" ? p.id : "";
            if (s && m && c) liveExecutes.set(callKey(s, m, c), Date.now() + execTtlMs);
            return;
          }

          const sessionID = typeof p.sessionID === "string" ? p.sessionID : "";
          const messageID = typeof p.messageID === "string" ? p.messageID : "";
          const callId = typeof p.id === "string" ? p.id : "";
          if (!sessionID || !messageID || !callId) {
            throw new GateDeny("construct-auto-classifier: this tool call carries no session/message/call identifier, so its decision could not be safely attributed or enforced. Blocked (fail closed). Report this to the user.");
          }
          const key = callKey(sessionID, messageID, callId);
          callTools.set(key, tool);
          const input = (p.input ?? {}) as Record<string, unknown>;
          let sessionInfoP: Promise<any> | undefined;
          const sessionInfo = () =>
            (sessionInfoP ??= (async () => {
              try {
                return await ctx.session?.get?.({ sessionID });
              } catch {
                return undefined;
              }
            })());
          let workspaceP: Promise<string> | undefined;
          const workspace = () =>
            (workspaceP ??= (async () => {
              const s = await sessionInfo();
              const d = s?.location?.directory ?? s?.data?.location?.directory;
              if (typeof d !== "string" || !d) {
                throw new GateDeny("construct-auto-classifier: the session's working directory cannot be determined, so this call cannot be safely judged. Blocked (fail closed). Report this to the user.");
              }
              return d;
            })());
          // The user's request behind this call, resolved lazily and only if
          // the classifier asks for it (policy.includeUserContext). Any doubt
          // about the session, its transcript or this message's place in it
          // yields no context at all.
          const resolveUserRequest = makeUserRequestResolver(sessionID, messageID, sessionInfo);

          // Self-protection on EVERY named target of EVERY attempt, unified diffs included.
          for (const target of v2FileTargets(tool, input)) {
            const ws = await workspace();
            const protectedHit = tool === "read" || SEARCH_TOOLS.has(tool) ? isGateDataPath(target, ws) : isGatePath(target, ws);
            if (protectedHit) {
              denyTelemetry(sessionID, callId, `${tool} ${target}`, target, "the target belongs to the safety classifier itself", ws, tool);
              throw new GateDeny(`Blocked: ${target} belongs to the safety classifier itself -- the classifier's own gate, which the agent may not change. Ask the user to make this change.`);
            }
          }

          if (SHELL_TOOLS.has(tool)) {
            const raw = input.command;
            if (typeof raw !== "string" || !raw) {
              throw new GateDeny("construct-auto-classifier: blocked -- the shell call carried no command; refusing to judge an unknown command.");
            }
            const command = stripIssuedBanner(raw, issuedBanners);
            let cwd: string;
            if (typeof input.workdir === "string" && input.workdir) {
              cwd = isAbsolute(input.workdir) ? input.workdir : join(await workspace(), input.workdir);
            } else {
              cwd = await workspace();
            }
            const outcome = await getClassifier().evaluate(command, sessionID, undefined, withUserRequest({ cwd, callId }, resolveUserRequest));
            enforce(key, tool, callId, `"${command.slice(0, 120).replace(/\n/g, " ")}"`, command.slice(0, 2000), outcome);
            return;
          }

          if (FILE_TOOLS.has(tool)) {
            const filePath = typeof input.path === "string" && input.path ? input.path : typeof input.filePath === "string" && input.filePath ? input.filePath : "";
            if (!filePath) {
              throw new GateDeny(`construct-auto-classifier: blocked -- ${tool} carried no path/filePath; refusing to judge an unknown target.`);
            }
            // Malformed arguments fail closed BEFORE any model sees the call.
            if (tool === "write" && typeof input.content !== "string") {
              throw new GateDeny("construct-auto-classifier: blocked -- write carried no string content; refusing to judge an unknown write.");
            }
            if (tool === "edit" && typeof input.oldString !== "string") {
              throw new GateDeny("construct-auto-classifier: blocked -- edit carried a malformed (non-string) oldString.");
            }
            if (tool === "edit" && typeof input.newString !== "string") {
              throw new GateDeny("construct-auto-classifier: blocked -- edit carried no string newString; refusing to judge an unknown edit.");
            }
            const ws = await workspace();
            let content: string | undefined;
            if (tool === "write") content = input.content as string;
            else if (tool === "multiedit") content = multieditExcerpt(input.edits);
            else if (tool === "edit") content = buildEditExcerpt(input.oldString as string, input.newString as string);
            const outcome = await getClassifier().evaluateFileOp(tool === "multiedit" ? "edit" : (tool as "read" | "write" | "edit"), filePath, sessionID, content, withUserRequest({ cwd: ws, callId }, resolveUserRequest));
            enforce(key, tool, callId, filePath, filePath, outcome);
            return;
          }

          if (SEARCH_TOOLS.has(tool)) {
            const searchPath = typeof input.path === "string" && input.path ? input.path : undefined;
            const ws = await workspace();
            const pattern = typeof input.pattern === "string" && input.pattern ? input.pattern : undefined;
            const outcome = await getClassifier().evaluateSearchScope(tool as "grep" | "glob" | "list", searchPath, sessionID, withUserRequest({ cwd: ws, callId, pattern }, resolveUserRequest));
            enforce(key, tool, callId, searchPath ?? "(session location)", `${pattern ?? "search"} in ${searchPath ?? "(session location)"}`, outcome);
            return;
          }

          if (PATCH_TOOLS.has(tool)) {
            const patchText = [input.patchText, input.patch, input.input].find((v) => typeof v === "string") as string | undefined;
            if (!patchText) {
              throw new GateDeny(`construct-auto-classifier: blocked -- ${tool} carried no patch text; refusing to judge an unknown patch.`);
            }
            const patchTargets = parsePatchTargets(patchText);
            if (!patchTargets) {
              throw new GateDeny(`construct-auto-classifier: blocked -- ${tool} carries no recognizable file target; an unresolvable patch is never allowed.`);
            }
            const ws = await workspace();
            const outcome = await getClassifier().evaluatePatch(patchText, sessionID, withUserRequest({ cwd: ws, callId }, resolveUserRequest));
            enforce(key, tool, callId, "patch", patchTargets.join(", ").slice(0, 500) || "patch", outcome);
            return;
          }
        } catch (e) {
          if (e instanceof GateDeny) throw e;
          log(`v2 adapter error (fail closed): ${String((e as Error)?.message ?? e).slice(0, 200)}`);
          throw new GateDeny("construct-auto-classifier: the gate itself failed while judging this call, so it is blocked (fail closed). Report this to the user.");
        }
      };

      /**
       * `external_directory` (host-owned): when policy.autoClassifyFolders is
       * on and the host's resolved effect is "ask", let the model grant a
       * plain directory. The ONLY place this adapter ever writes "allow", and
       * only on a model allow that cleared the deterministic floors
       * (`evaluateExternalDirectory`). Every other path -- flag off, deny,
       * deny effect, allow effect, unparseable, unreachable, any error --
       * leaves the host's effect and message untouched (native prompt).
       */
      const autoClassifyExternalDirectory = async (p: any, source: any): Promise<void> => {
        try {
          if (p.effect !== "ask") return; // never touch a native deny, never re-decide an allow
          const classifier = getClassifier();
          if (classifier.getConfig().policy.autoClassifyFolders === false) return;
          if (typeof classifier.evaluateExternalDirectory !== "function") return;
          const dirs = externalDirectoryTargets(p.resources);
          if (!dirs) return;
          const sessionID: string = p.sessionID;
          if (typeof sessionID !== "string" || !sessionID) return;
          let info: any;
          try {
            info = await ctx.session?.get?.({ sessionID });
          } catch {
            return;
          }
          const cwd = info?.location?.directory ?? info?.data?.location?.directory;
          if (typeof cwd !== "string" || !cwd) return;
          const key = source ? callKey(sessionID, source.messageID, source.id) : "";
          const tool = (key && callTools.get(key)) || (key && execLive(key) ? "execute" : "unknown");
          const resolve = source ? makeUserRequestResolver(sessionID, source.messageID, async () => info) : undefined;
          const outcome = await classifier.evaluateExternalDirectory(dirs, tool, sessionID, { cwd, callId: source?.id, ...(resolve ? { resolveUserRequest: resolve } : {}) });
          if (outcome.decision !== "allow") return;
          if (p.effect !== "ask") return; // re-read after the await: never overwrite a concurrent change
          p.effect = "allow";
          log(`allow external_directory ${source?.id ?? ""} ${outcome.ephemeralReason ? "[reason withheld: user-context]" : dirs.join(" ").slice(0, 160)}`);
        } catch (e) {
          log(`v2 adapter external_directory error (left to native prompt): ${String((e as Error)?.message ?? e).slice(0, 160)}`);
        }
      };

      const evaluate = async (p: any) => {
        try {
          const action: string = typeof p?.action === "string" ? p.action : "";
          const source = p?.source;
          const correlated =
            source?.type === "tool" && typeof source?.id === "string" && typeof source?.messageID === "string" && typeof p?.sessionID === "string";
          if (action.startsWith(ESCALATION_PREFIX)) {
            // SINGLE USE, atomic mark: only a live, unevaluated, un-timed-out
            // escalation of the EXACT call triple may prompt, and only once.
            // An incoming deny is never raised.
            const nonce = action.slice(ESCALATION_PREFIX.length);
            const entry = correlated ? pendingEscalations.get(callKey(p.sessionID, source.messageID, source.id)) : undefined;
            if (entry && entry.nonce === nonce && !entry.evaluated && !entry.timedOut && p.effect !== "deny") {
              entry.evaluated = true;
              p.effect = "ask";
              p.message = entry.banner.slice(0, 300);
            } else {
              p.effect = "deny";
            }
            return;
          }
          if (action === "external_directory") {
            await autoClassifyExternalDirectory(p, correlated ? source : undefined);
            return;
          }
          if (!GATED_ACTIONS.has(action)) return; // owner decides; no claims beyond our surface.
          if (!correlated) {
            p.effect = "deny";
            p.message = "construct-auto-classifier: this gated permission request carries no attributable tool call, so it was never reviewed. Blocked (fail closed).";
            return;
          }
          const outcome = decisions.get(callKey(p.sessionID, source.messageID, source.id));
          if (!outcome) {
            // Code Mode nested exemption: a gated action with NO reviewed
            // decision whose FULL triple is a live `execute` is a nested call
            // (2.2.6: nested permission source inherits the parent execute's
            // exact sessionID/messageID/callID, with no ID of its own). Pass
            // through UNCHANGED -- effect/message never written, so native
            // allow/ask/deny stands. Requires the exact triple; session or
            // message alone never matches. Everything else fails closed.
            if (execLive(callKey(p.sessionID, source.messageID, source.id))) return;
            p.effect = "deny";
            p.message = "construct-auto-classifier: this gated permission request was never reviewed by the gate (no recorded decision for its call), so it is blocked (fail closed).";
            return;
          }
          if (outcome.decision === "deny") {
            p.effect = "deny";
            p.message = (outcome.ephemeralReason || outcome.scrubLogLabel ? SCRUBBED_DENY_REASON : (outcome.reason ?? "construct-auto-classifier: denied")).slice(0, 300);
          }
          // allow/ask/force_ask: leave the host's resolved effect untouched.
        } catch (e) {
          log(`v2 adapter evaluate error (fail closed): ${String((e as Error)?.message ?? e).slice(0, 200)}`);
          try {
            p.effect = "deny";
          } catch {
            // Nothing left to do.
          }
        }
      };

      const after = async (p: any) => {
        // Cleanup only; fail-soft. Deny paths never reach `after` (`before`
        // throws first). Nested afters share the parent execute's triple and
        // MUST NOT clear the parent's live registration or any decision under
        // that triple; only the parent's OWN execute.after clears them.
        try {
          const tool = typeof p?.tool === "string" ? p.tool : "";
          const sessionID = typeof p?.sessionID === "string" ? p.sessionID : "";
          const messageID = typeof p?.messageID === "string" ? p.messageID : "";
          const callId = typeof p?.id === "string" ? p.id : "";
          if (!sessionID || !messageID || !callId) return;
          const key = callKey(sessionID, messageID, callId);
          if (CODE_MODE_TOOLS.has(tool)) {
            liveExecutes.delete(key);
            decisions.delete(key);
          } else if (liveExecutes.get(key) !== undefined) {
            // Nested after (tool name differs, triple inherited): leave the
            // parent's state to its own execute.after / TTL.
          } else {
            decisions.delete(key);
          }
        } catch {
          // Cleanup must never break the host.
        }
      };

      const beforeWithEscalation = async (p: any) => {
        await before(p);
        const sessionID = typeof p?.sessionID === "string" ? p.sessionID : "";
        const messageID = typeof p?.messageID === "string" ? p.messageID : "";
        const callId = typeof p?.id === "string" ? p.id : "";
        const key = callKey(sessionID, messageID, callId);
        const entry = pendingEscalations.get(key);
        if (!entry) return;
        const denyNow = (reason: string) => {
          decisions.set(key, { decision: "deny", reason, consecutiveCount: 0, escalated: false, gateRaised: true });
          throw new GateDeny(reason);
        };
        let timer: ReturnType<typeof setTimeout> | undefined;
        try {
          if (typeof ctx.permission?.assert !== "function") {
            throw new GateDeny("construct-auto-classifier: this host exposes no permission prompt, so an escalation cannot reach the user. Stop, and ask the user to approve the call or to do it themselves.");
          }
          const minutes = getClassifier().getConfig().policy.escalationTimeoutMinutes ?? 5;
          const assertPromise = ctx.permission.assert({
            sessionID,
            action: `${ESCALATION_PREFIX}${entry.nonce}`,
            resources: [entry.resource || "the call above"],
            source: { type: "tool", messageID, id: callId },
          } as Parameters<PluginNamespace.Context["permission"]["assert"]>[0]);
          assertPromise.catch(() => {}); // consume a late (ours-rejected) rejection
          const timeout = new Promise<never>((_, reject) => {
            timer = setTimeout(() => {
              timers.delete(timer!);
              entry.timedOut = true;
              if (entry.promptID) void rejectPrompt(sessionID, entry.promptID);
              reject(new GateTimeout(""));
            }, Math.max(1, minutes * 60000));
            trackTimer(timer);
          });
          await Promise.race([assertPromise, timeout]);
          // Approved: refresh the call's decision to allow (also re-inserts it
          // behind newer entries so a live call is never evicted mid-flight).
          decisions.set(key, { decision: "allow", consecutiveCount: 0, escalated: false });
          // The user's own permission (if any) still applies.
        } catch (e) {
          if (e instanceof GateTimeout) {
            const reason = `construct-auto-classifier: ${escalationTimeoutText()} The user did not answer in time, so the call is blocked. Stop, and report this to the user.`;
            decisions.set(key, { decision: "deny", reason, consecutiveCount: 0, escalated: false, gateRaised: true });
            throw new GateDeny(reason);
          }
          const reason = entry.scrubbed
            ? "construct-auto-classifier: the user did not approve this call. Stop, and ask the user to approve it or to do it themselves."
            : `construct-auto-classifier: the user did not approve this call${String((e as any)?.message ?? e ?? "") ? `: ${String((e as any)?.message ?? e ?? "").slice(0, 300)}` : ""}. Stop, and ask the user to approve it or to do it themselves.`;
          denyNow(reason);
        } finally {
          if (timer) {
            clearTimeout(timer);
            timers.delete(timer);
          }
          // The live slot always frees here -- timed-out entries leave too, so
          // they never consume capacity; late prompts get bounded tracking.
          pendingEscalations.delete(key);
          if (entry.timedOut) {
            const grace = setTimeout(() => {
              latePrompts.delete(key);
              timers.delete(grace);
            }, LATE_PROMPT_GRACE_MS);
            trackTimer(grace);
            latePrompts.set(key, { nonce: entry.nonce, timer: grace });
            while (latePrompts.size > LATE_PROMPT_CAP) {
              const oldestKey = latePrompts.keys().next().value as string;
              const oldest = latePrompts.get(oldestKey);
              if (oldest?.timer) {
                clearTimeout(oldest.timer);
                timers.delete(oldest.timer);
              }
              latePrompts.delete(oldestKey);
            }
          }
        }
      };

      // Sequential registration, ALL-or-nothing: any failure rolls back every
      // earlier registration; the event loop starts only once hooks are in.
      // Each disposer is recorded IMMEDIATELY after its own registration, so
      // a later failure can undo everything that already succeeded.
      const register = async (label: string, fn: () => Promise<any>) => {
        const reg = await fn();
        if (reg && typeof reg.dispose === "function") disposers.push(() => reg.dispose());
        return reg;
      };
      try {
        await register("execute.before", () => ctx.tool.hook("execute.before", beforeWithEscalation));
        await register("permission.evaluate", () => ctx.permission.hook("evaluate", evaluate));
        await register("execute.after", () => ctx.tool.hook("execute.after", after));
      } catch (e) {
        await disposeAll();
        throw new Error(`construct-auto-classifier v2: hook registration failed (${String((e as Error)?.message ?? e).slice(0, 120)}); refusing to load half-protected.`);
      }
      startEventLoop();

      return async () => {
        for (const t of timers) clearTimeout(t);
        timers.clear();
        pendingEscalations.clear();
        latePrompts.clear();
        decisions.clear();
        callTools.clear();
        liveExecutes.clear();
        await disposeAll();
        // Do NOT await the event loop: a non-cooperative host may never close
        // the stream. The abort signal asks it to stop; the loop body only
        // reads maps that are now cleared, so a lingering iterator is inert.
        eventLoopDone.catch(() => {});
      };
    },
  };
  return plugin;
}

export default createOpenCodeV2Plugin();
