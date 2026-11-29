# Spike 07 — lean-ctx: patterns for keygent, and where the two collide (2026-11-29)

lean-ctx 3.11.0 (`/opt/homebrew/bin/lean-ctx`), Claude Code 2.1.332, the owner's machine. Read-only: `--help` output
and the hooks in `~/.claude/settings.json` (read, never written). lean-ctx's GitHub source was **not** read, so
anything about its internals below is inferred from its behaviour and help text and is marked that way.

## What lean-ctx hooks (verified, `~/.claude/settings.json`)

| Event | Matcher | Command |
|---|---|---|
| PreToolUse | `Bash\|bash` | `lean-ctx hook rewrite`: wraps the command as `lean-ctx -c '…'`, returns `allow` |
| PreToolUse | `Read\|Grep\|Glob\|…` (14 names) | `lean-ctx hook redirect` |
| PostToolUse | `.*` | `lean-ctx hook observe` (sees **every tool output**) |
| PostToolUse | `Read` | `lean-ctx hook read-dedup` (a cache of file reads) |
| UserPromptSubmit, SessionStart, SessionEnd, Stop, PreCompact | `.*` | `lean-ctx hook observe` (sees **every prompt**) |

Help text (verified): `LEAN_CTX_DISABLED=1` bypasses everything, `LEAN_CTX_RAW=1` passes output through, and the help
also lists `lean-ctx raw "cmd"`, `doctor` and `uninstall`.

## What keygent takes from it

| Pattern | lean-ctx | keygent | Status |
|---|---|---|---|
| Rewrite by wrapping, never by editing the command | `lean-ctx -c '<cmd>'` | `keygent run --grant <id>`: the command text lives in the broker, not argv | done (S2) |
| Composing with other rewriters | — | keygent goes first and chains Bash rewriters behind it; lean-ctx then wraps `keygent run …`, so it only ever compresses output that is **already redacted** by the broker | done (ADR 0002) |
| Zero-token happy path | compresses output | emits nothing on success; one `keygent:` line otherwise | done |
| `doctor` / `uninstall` that are explicit and reversible | `doctor`, `uninstall` | `integrate claude --remove` restores byte for byte; `doctor --json` and `uninstall --dry-run` to follow lean-ctx's shape | later (Phase 3) |
| Escape-hatch env vars | `LEAN_CTX_DISABLED`, `LEAN_CTX_RAW` | **don't adopt**: an env switch the agent can set would turn keygent off (THREATS row "environment switch") | rejected |
| Caching or deduplicating outputs | `read-dedup`, archives (inferred) | **don't adopt** for keygent: cached redacted output goes stale when a value rotates or a redaction fix lands | rejected |
| Output compression | many read modes, `-c` compression | not keygent's job; lean-ctx does it **after** keygent's redaction thanks to the chain | n/a |

## Where they collide (priority order)

1. **Done (ADR 0026):** `observe` on prompts and tool output and `read-dedup` now run behind `hook prompt`/`hook post`.
   **`observe` sees every prompt and tool output** (verified). keygent redacts `keygent run` output in the broker
   before it ever reaches Claude Code, so that output is safe. Still exposed: a value pasted into a prompt, or a value
   in output that keygent didn't produce (for example `Read` of a plaintext `.env`). **Action:** finish the Phase 3
   `prompt` and `post` hooks and chain `observe` behind them, so lean-ctx only ever sees blocked or redacted payloads
   (ADR 0002, problem 2). Top Phase 3 item.
2. **Done (ADR 0027):** `redirect` chains behind `hook read` (its rewrites are checked again); `read-dedup` sees only
   redacted output (ADR 0026). **`redirect` and `read-dedup` on file reads** (verified matchers). A third-party read hook running in parallel with
   keygent's planned `.env`/vault read-deny could cache a file's content first. **Action:** the Phase 3 read-deny hook
   chains read-matcher groups exactly like the Bash chain. `integrate` already moves only Bash-only groups today.
3. **Arguments covered (ADR 0027):** `hook read` checks every path-like string of `mcp__*` calls. **MCP tools** (`ctx_read`, `ctx_shell`, …) are tool calls named `mcp__lean-ctx__*`. They pass through PreToolUse,
   but not under the `Bash` or `Read` matchers. **Action:** extend keygent's read-deny matcher to MCP file and shell
   tools, and check whether Claude Code's sandbox file deny applies to MCP server processes (spike). The vault itself
   is ciphertext, so the exposure is plaintext `.env` files (`keygent import --delete` removes them).
4. **Co-installed tools can be reconfigured by the agent** (`lean-ctx security secrets off`, `yolo`, per its help
   text). No keygent property may assume lean-ctx stays hardened (ADR 0003, same OS user). Its own secret redaction
   is a convenience layer, not something keygent relies on.
