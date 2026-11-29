# ADR 0030 — Third-party MCP servers under keygent (`mcp-wrap`)

- **Status:** accepted
- **Date:** 2026-11-29
- **Verified against:** an end-to-end test (`tests/mcp.rs`) with a stdio MCP server (spec 2025-06-18) that returns
  its secret in a tool result

## Context

Many MCP servers need an API key, and MCP configs usually put it in plain text (`"env": {"API_KEY": "…"}`). The
agent can read that file, and the server can echo the key into a tool result that goes straight into the model's
context. KV has no answer for this (spike 08, K4).

## Decision

`keygent mcp-wrap [--max-runtime 4h] -- '<server command with {{keygent:<handle>}}>'` replaces the server's command in
the MCP config. It is a normal `run` grant with a long-lived, two-way stream:

- **Approval.** The command is bound and approved exactly like `keygent run`: allow rules, a human approval
  (native prompt or `keygent approve`), and the script hash when the server is a script in the project. While the
  grant is pending, `mcp-wrap` prints the one-line waiting message to stderr, which MCP clients show in their logs.
- **Stdin relay.** A new request frame `RunStdin` (61) starts the grant with the child's stdin piped. The client
  sends `Stdin` (46) frames with the MCP client's requests and `StdinEof` (47) when its own stdin closes; the broker
  writes them to the child and closes the child's stdin on EOF or on any write error. Plain `Run` (and `capture`)
  keep stdin at `/dev/null`.
- **Output.** Everything the server prints goes through the session redactor, as for any run. Each chunk is flushed
  at once, so request/response round trips never stall. A server that returns its key shows `‹keygent:<handle>›`.
- **Runtime.** Defaults to 4 h, the broker's maximum for a grant; the MCP client restarts the server after that.
- **Custody.** A custody handle gives the server a stand-in plus `KEYGENT_PROXY_URL`. It works when the server's base
  URL or proxy setting can point at that URL; otherwise use a non-custody handle (the real value in the server's env,
  output redacted) until C2 (transparent proxying) lands.

## Security (T1 / T2)

- T1 (a careless or prompt-injected agent): the key is no longer in the MCP config, and what the server returns is
  redacted before the agent reads it.
- T2 (a hostile agent as the same OS user): unchanged from `run`. The child holds the real value for non-custody
  handles; the approval binds the server command and script hash; the stdin frames carry only what the MCP client
  sends and cannot change the approved command.
- The relayed stdin is never logged or audited (SPEC: never log commands or prompts).

## Consequences

- One broker run thread pair per wrapped server for its lifetime.
- Transformed echoes (base64, reversed) are the same residual as for any run (THREATS known gaps).
