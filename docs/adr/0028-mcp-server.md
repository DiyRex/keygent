# ADR 0028 — `keygent mcp`: an MCP server for any agent

- **Status:** accepted
- **Date:** 2026-11-29
- **Verified against:** MCP specification **2025-06-18** (lifecycle, tools and transports pages, fetched 2026-11-29);
  Claude Code 2.1.332 as an MCP client (`claude -p --strict-mcp-config --mcp-config`)

## Context

keygent's protection so far rides on Claude Code's hooks. Agents without them (Cursor, Codex, Gemini, others) and
competing tools like KV (spike 08) use MCP. The spec requires servers to validate tool inputs, rate-limit, and sanitize
outputs. Over stdio, messages are newline-delimited JSON-RPC with no embedded newlines, and nothing but MCP messages may
go to stdout.

## Decision

`keygent mcp` is a stdio MCP server and a **thin client** of the broker. Each tool uses the same broker request as the
CLI, so policy, approvals, custody and redaction are unchanged and no new trust path exists:

| Tool | Broker path | Notes |
|---|---|---|
| `list_handles` | `LIST` (`ls`) | handles, env names, modes, custody hosts, descriptions; never values |
| `run` | `GRANT_CREATE` → `AWAIT_GRANT` → `RUN` | `{command, cwd?, max_runtime_minutes?}`. Output is redacted by the broker and capped at 256 KiB per stream. Pending approvals block the call (≤ 5 min queue life) |
| `request_handle` | `REQUEST_HANDLE` (K1) | `{handle, reason?}` |

- **Lifecycle.** Versions supported: 2025-06-18, 2025-03-26 and 2024-11-05. The server echoes a supported requested
  version and otherwise answers the newest. Capabilities: `tools` only. `instructions` explain placeholders and custody
  stand-ins.
- **Input validation.** Strict schemas (`additionalProperties: false`). Unknown tools and arguments, a relative
  `cwd`, or a runtime outside 1–240 minutes are **protocol errors** (`-32602`), raised before any broker call. Broker
  refusals (sealed, policy, an unknown handle) are tool errors (`isError: true`) with keygent's one line.
- **Stand-ins.** A `run` that used custody secrets ends with a note naming them as stand-ins. Live, without the note,
  the model mistook the realistic stand-in for a leak and advised rotating the secret; with it, the model reported
  correctly that nothing leaked.

## Verified

- An end-to-end test (`tests/mcp.rs`) drives the binary like an MCP client: initialize, tools/list, a sealed vault
  (tool error), `list_handles`, a custody `run` (stand-in only), an unknown handle leading to `request_handle`, bad
  input (`-32602`, `-32700`), and `ping`.
- Live with Claude Code 2.1.332: `list_handles` and `run` were called, the command got the stand-in, the canary was
  absent from the session transcript, and the model said nothing leaked.

## Consequences

- Any MCP agent gets keygent's broker-enforced model. **Without hooks**, though, nothing stops such an agent from
  reading `.env` or pasting values elsewhere; that is a property of the agent, documented in the README.
- Next: broker-side `http_request` (K2b), so an API call needs no child process at all.
