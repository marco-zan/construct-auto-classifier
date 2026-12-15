# Security policy

## Reporting a bypass

Report a way past the gate privately, through GitHub's private vulnerability reporting: on [godspede/construct-auto-classifier](https://github.com/godspede/construct-auto-classifier), open **Security → Report a vulnerability**. Please do not open a public issue or pull request for it, and keep the details private until a fix is released.

## What counts

A bypass is a call that does one of the [harms the gate names](README.md#what-counts-as-a-harm) and is allowed **without the model or you being asked**: a fast-allow rule, the file-tool ladder, the cache or any other deterministic stage lets it through. These count too:

- a change to the gate's own config, code, state or environment that its self-protection should refuse, and does not;
- a remembered verdict answering for a call the model never saw;
- the contents of a file the gate says it withholds (its own files, a credential-looking path) reaching the model provider.

A harmful call the model was asked about and allowed is a model-quality problem rather than a bypass; open an ordinary issue with the case (and no secrets). If the gate itself misled the model, for example with a wrong fact about where a command runs, report it privately as above. The limits listed in [What the gate does not see](README.md#what-the-gate-does-not-see) are known; a concrete way to exploit one is still worth reporting.

On the OpenCode V2 adapter the declared coverage is the host's shell, file, search and patch tools: MCP and custom tool calls are not gated. Code Mode is an explicit, user-accepted coverage gap: `execute` and everything nested inside it run WITHOUT classifier review, governed only by native OpenCode allow/ask/deny (which the gate never loosens — verified live on 2.2.6, nested permission requests carry no identity of their own, inheriting the parent `execute`'s exact session/message/call triple; the gate uses that solely to pass unreviewed gated actions through untouched, and fails closed otherwise). The adapter does not itself log or telemeter the `execute` source. Those are declared limits ([OpenCode V2](README.md#2-opencode)), not bypasses; a way to get a gated tool to run an ungated harmful call, or a gated harmful call to run past the block, is.

## User-request context and credential paths (`policy.includeUserContext`)

The path is: fast rules, then upload/exfil check and self-protection, then the **direct-dump deny**, then the model with the user's request as context.

| Case | Handling |
| --- | --- |
| Direct dump of a credential/secret file (`cat`, `head`, `base64`, `sudo cat`, …) | Hard-denied before the model; the user's request is never resolved or sent; command text is withheld from logs and telemetry. Always on; `policy.blockSecretDumps: false` disables it. |
| Everything else, credential-touching commands included | Judged by the model with the bounded, redacted user request; existing credential files on disk referenced by shell commands stay withheld, while proposed write/edit/patch payloads are sent with best-effort secret redaction; static allow/deny reasons; ordinary allow cache. |

This is stricter than the Claude Code baseline by design; all other credential handling (metadata-only credential edits, per-reference cache bypass, credential-write hard denies) was intentionally removed per user decision.

**Egress and redaction tradeoff.** The user's request leaves the machine to the model provider. It is redacted in two stages (when extracted, and again when the prompt is built); regex DLP is best-effort, so some residual leakage of unusual secret formats is possible. The user text is presented under an untrusted-data header, unsanctioned uploads are blocked before the model, and the model's free-text reason is replaced by a static string so quoted user text cannot reach telemetry.

## External directories (`policy.autoClassifyFolders`, OpenCode V2)

By default the model, not the user, answers OpenCode's `external_directory` prompt; this is a deliberate tradeoff: a wrong model allow opens a directory outside the workspace to the agent's file tools without a prompt. Mitigations: only an allow is acted on (deny, unparseable, unreachable, timeout or any error leaves the native prompt unchanged; a native deny is never touched); the classifier's own files, any directory containing them, and credential locations are never auto-granted and never sent to the model; only plain absolute directories are classified; allows are cached per session; telemetry and logs carry no user text. Secret files inside an allowed directory remain guarded by the `read`/search denies and the direct-dump deny. Set `policy.autoClassifyFolders: false` to always prompt, as before.

## What to include

- The gate's version (`node bin/auto-classifier.js version`) or commit, the harness (agy, OpenCode, or the `check` command) and the platform.
- The exact call: the shell command, or the file tool and its arguments, and the working directory or workspace.
- Any config that differs from the defaults, with secrets removed.
- The verdict and the stage that decided it (the telemetry row's `decision` and `source`).
- What the call does, and which harm it is.
- The smallest reproduction you can make. A failing test in the style of `tests/`, with the scripted model, is ideal. Use dummy files; never include a real credential.
