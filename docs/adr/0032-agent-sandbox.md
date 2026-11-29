# ADR 0032 — keygent inside an agent's OS sandbox

- **Status:** accepted
- **Date:** 2026-11-29
- **Verified against:**
  - Claude Code 2.1.332 on macOS 26 with `sandbox.enabled: true` and `allowUnsandboxedCommands: false`, live;
  - docs: `code.claude.com/docs/en/sandboxing` and `settings-reference` (`sandbox.network.allowUnixSockets`);
  - `sandbox-exec` (`tests/sandbox.rs`).

## Context

Claude Code can run Bash commands in an OS sandbox (Seatbelt on macOS, bubblewrap on Linux). Hooks and MCP servers
run outside it. Before this ADR, a sandboxed `keygent run --grant <id>` failed safely, with nothing leaked, at
three points:

1. **The socket.** On macOS, connecting to the broker socket needs the path listed in
   `sandbox.network.allowUnixSockets`.
2. **The runtime dir.** keygent's own `Read(//<run dir>/**)` deny rule is applied to sandboxed commands as well, so
   `broker.lock` was unreadable.
3. **Process info.** `proc_pidpath` and `proc_pidinfo` on another process return `EPERM`, so the client couldn't check
   the broker's start time or executable.

**The real problem:** the broker spawns children itself, outside any sandbox. With those three fixed, a custody
command (no approval) or an allow-rule command would run with no sandbox, no prompt and full network access. That is
a sandbox escape the human never agreed to.

## Decision

- **Connectivity:**
  - `integrate claude` no longer adds a Read deny for the runtime dir. It holds only the socket and `broker.lock`
    (PID, start time, exe path), which `ps` already shows.
  - On macOS, `integrate claude` adds the broker socket to `sandbox.network.allowUnixSockets`. It is recorded as
    `--added-socket` (plus `--created-*`), so `--remove` takes out exactly that.
  - On Linux the only setting is `allowAllUnixSockets` (all sockets), so keygent adds nothing.
- **Client verification:** an `EPERM` from the start-time or exe lookup is accepted on macOS (the Linux `EACCES` case
  already was). What remains: same uid, and the peer is the PID recorded in a lock that is held right now. A forged
  lock is a same-user (T2) attack, which is not a boundary (ADR 0003). An `EPERM` on the socket, lock or runtime dir
  now reports `keygent: the agent's sandbox blocks keygent — ask the user to run 'keygent integrate claude'` (79)
  instead of `file error`.
- **The broker decides about the escape:**
  - **Detection:** at `AwaitGrant` and at `Run`, the broker checks the peer PID. On macOS it uses
    `sandbox_check(pid, NULL, 0)`. On Linux it compares the peer's mount, user, network and PID namespaces with its
    own; a different or unreadable namespace counts as sandboxed.
  - **Requeue:** for a sandboxed peer, a grant that **no human approved** goes back to `Pending`. That covers custody,
    allow rules and remembered approvals. It is audited as `grant … "decision":"sandboxed"`, and the normal approval
    paths take over (native prompt, `keygent approve`).
  - **Refusal:** a client that calls `Run` without waiting first gets
    `keygent: a sandboxed command needs approval — ask the user to run 'keygent approve'` (77).
  - **The flag:** grants carry `human: bool`, set only by `approve_pending`, the human-approval path.

## Security

- **T1** (prompt-injected agent in a sandbox): it can't use keygent to run something unsandboxed without a human
  seeing the broker-rendered command. The sandbox is observed by the broker from the peer PID, not claimed by the
  client.
- **T2:** a same-user process outside the sandbox never was sandboxed, so nothing changes. A process inside it can't
  make the broker see a non-sandboxed peer for its own connection.
- **Residuals:**
  - `http_request` and `db_query` still go from the broker to hosts and databases the human approved, whatever the
    sandbox's network list says. That is egress the human opted into per handle.
  - MCP tools (`keygent mcp`) run outside the sandbox by Claude Code's design.

## Consequences

- With the sandbox on, custody and allow-rule runs ask the human once per command (an approval covers that grant).
- Linux detection is implemented but not yet checked live against Claude Code's bubblewrap sandbox. It fails toward
  asking, never toward skipping an approval.
