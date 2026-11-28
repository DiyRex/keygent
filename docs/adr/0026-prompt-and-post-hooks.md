# ADR 0026 — Prompt and post hooks, and every observer behind keygent

- **Status:** accepted
- **Date:** 2026-11-29
- **Verified against:** Claude Code **2.1.332**, real `claude -p` runs (a throwaway hook, then keygent's own hooks
  installed by `integrate claude` into a test root, with the user's settings excluded by `--setting-sources`); hooks docs
  matcher rules fetched 2026-11-29

## Context

On the owner's machine, lean-ctx's `observe` hook runs on every prompt and every tool output, and its `read-dedup`
caches Read output (spike 07). Until now keygent hooked only Bash `PreToolUse`. So a secret pasted into a prompt, or
printed by a tool keygent didn't run (for example a Read of a plaintext `.env`), reached the model and every observer
raw (ADR 0002 "problem 2").

SPEC §5.10.1 planned `updatedToolOutput` built to each built-in tool's exact schema, with golden tests per version,
because Claude Code silently ignores a mismatched shape.

## Verified (2.1.332)

| Run | Result |
|---|---|
| PostToolUse `updatedToolOutput` for **Read**, with the same JSON and only the content string changed | the model replied `the token is <redacted>` |
| The same for **Bash** | the model replied `token=<redacted>` |
| `tool_response` shapes | Bash `{stdout, stderr, interrupted, isImage, noOutputExpected}`; Read `{type, file{filePath, content, numLines, startLine, totalLines}}` |
| UserPromptSubmit `decision: block` + `suppressOriginalPrompt` | blocked; the model never ran |
| **keygent's own hooks**, Read of a file holding a vault canary | the model replied `SVC_KEY=‹keygent:svc/key›` |
| **keygent's own hooks**, canary pasted into a prompt | blocked with keygent's message |
| Both session transcripts afterwards | **the canary is absent** (Claude Code stored the redacted Read output and never wrote the blocked prompt) |
| Matchers (docs) | `*`, `""` or absent = all; only letters, digits, `_ - , \|` and spaces = exact names; anything else is a JavaScript regex |

## Decision

- **`keygent hook post`** (PostToolUse `*`, `onFailure: continue`). Every string inside `tool_response` goes through the
  broker's `Redact` (vault values plus the generic detectors). If anything changed, `updatedToolOutput` is the same JSON
  with only those strings replaced. That is the tool's own shape by construction, so it needs **no per-tool schema or
  golden table**, and it works for tools keygent has never seen, MCP tools included.
- **`keygent hook prompt`** (UserPromptSubmit, `onFailure: block`, SPEC §5.10.1). On a hit the prompt is blocked with
  `suppressOriginalPrompt`, and the chained hooks are not called. A prompt starting with `!!` is the human's explicit
  override.
- **Sealed or no broker:** a redactor holding **no vault values** runs the generic detectors locally, so pasted provider
  keys are still caught. If the broker answered once in a hook run and a later request fails, that text is
  **withheld** (fail closed), never passed through with the generic detectors only. This was found in testing: one
  request per connection had silently degraded after the first string.
- **Chaining (ADR 0002, generalized).** `integrate claude` moves co-installed plain command hooks behind keygent for
  all three events, each at its original index for `--remove`:
  - PreToolUse: Bash-only groups;
  - UserPromptSubmit: all groups;
  - PostToolUse: match-all (`*`, empty, `.*`) or exact-name groups. keygent evaluates the matcher with Claude Code's
    rules, and any other regex group stays parallel and is counted in the warning.

  Chained post hooks get the **redacted** payload. keygent's replacement wins, and a chained replacement is used only
  when keygent changed nothing, after being redacted again. Only the documented common fields pass through.
- **Exact round trip.** A user file with an empty event list (`"PostToolUse": []`) is recorded with `--keep-empty` on
  keygent's entry, so `--remove` puts the empty list back.

## Consequences

- lean-ctx's `observe` (prompts and output) and `read-dedup` now only ever see what the model may see.
- SPEC §5.10.1's per-tool golden schemas are replaced by shape-preserving redaction (SPEC §17 row 183).
- Latency (release build, unsealed, macOS): `hook post` on 4 KB output p95 20.1 ms, `hook prompt` 16.6 ms, `hook pre` 6.7 ms
  (budget 30 ms). This was measured before dropping a probe connection, so it's slightly faster now.
- **Still open** (spike 07, next):
  - a read-deny PreToolUse hook (`.env`, vault, transcripts) with lean-ctx's `redirect` chained behind it;
  - MCP file and shell tools;
  - marking a handle `exposed` when its value shows up in a prompt or output (needs an audited broker write);
  - `Stop`/`PreCompact`/`Session*` observers, which keygent doesn't hook. They receive the transcript path, and in
    these runs the transcript held only redacted text.
- **Residuals.**
  - A value transformed beyond the redactor's encodings passes (THREATS known gap).
  - The generic detectors can block a harmless example key in a prompt, and `!!` overrides that.
  - The prompt hook fails closed, so a missing keygent binary blocks prompts until `keygent integrate claude --remove`
    (documented in the README).
