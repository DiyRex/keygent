# ADR 0027 — Keep the agent's file tools away from secret files

- **Status:** accepted
- **Date:** 2026-11-29
- **Verified against:** Claude Code **2.1.332** (real `claude -p` runs with the settings `integrate claude` writes, user
  settings excluded); docs `/en/sandboxing` and `/en/settings` fetched 2026-11-29

## Context

`.env` files, the vault, Claude Code's own transcripts and prompt history, and SSH/AWS credentials can be read by the
agent's file tools (Read, Grep, MCP tools). SPEC §5.10.1 planned a PreToolUse deny hook backed by `permissions.deny`.
Spike 07 added lean-ctx's `redirect` hook on the same tools, and its MCP tools.

## Verified

| Check | Result |
|---|---|
| Tool inputs (captured) | Read `{file_path}` (absolute), Grep `{pattern, path?, glob?, output_mode?}`, Glob `{pattern, path?}` |
| Grep without a deny rule | **searches `.env`** (`.env:1:ZQXMARK=1` came back) |
| `permissions.deny` `Read(**/.env)` | blocks the Read tool, **and Grep results no longer include `.env`** |
| Settings `integrate` writes, live | `.env` denied (rule); a **symlink** `innocent.txt → .env` denied by keygent's hook; project Grep returned only the non-secret file; no settings warnings (every rule parsed, a path with a space included) |
| Sandbox (docs) | `Read(…)` deny rules are merged into the sandbox, so they apply to Bash when `sandbox.enabled`. Hooks and MCP servers run outside the sandbox. `denyRead` doesn't affect the Read tool |

## Decision

1. **`integrate claude` adds deny rules** (only those not already present), and records each one in `hook read`'s args
   (`--added-deny`, plus `--created-deny`/`--created-permissions`). `--remove` takes out exactly those. The rules cover:
   - `.env` files: `**/.env`, `.local`, `.*.local`, `.development`, `.production`, `.staging`, `.test`;
   - `~/.claude/projects/**` and `~/.claude/history.jsonl`;
   - `~/.ssh/id_*` and `~/.aws/credentials`;
   - keygent's data and runtime dirs.

   Templates (`.env.example`, `.sample`, `.template`) stay readable. Claude Code enforces these rules itself, in every
   permission mode.
2. **`keygent hook read`** (PreToolUse, matcher `^(Read|Grep|Glob|NotebookRead|<chained names>)$|^mcp__`) adds what
   name rules can't:
   - **resolved paths:** `~`, relative, `..` and **symlinks**;
   - **MCP tools:** every path-like string in the input, including inside a shell command;
   - a one-line reason that says the path *leads to* a protected file, plus the next step.

   A refusal means chained hooks don't run.
3. **Chaining.** Exact-name groups made only of read-tool names chain behind `hook read`, which is lean-ctx's
   `redirect` group, with its own tool names added to keygent's matcher. A rewrite they return is **checked again**,
   so a redirect can't point a read at a protected file.
4. **Two keygent entries on one event** (`pre` and `read` on PreToolUse) are merged in one pass over the user's list,
   so the restore indices stay exact. An earlier per-entry pass put lean-ctx back one slot off; a unit test caught it.

## Consequences

- **T1/T2.** The file tools are covered by Claude Code's own rules (**T2** against the tools) plus the hook. Bash
  (`cat .env`) gets around file-tool rules unless Claude Code's **sandbox** is on, which applies the same rules to
  Bash. `post` still redacts vault values and key shapes from Bash output either way.
- **Not done here:**
  - enabling the sandbox from `integrate` (`--sandbox`), because `keygent run` is itself a Bash command and must still
    reach the broker's socket from inside the sandbox, which needs a live check;
  - a `doctor` report of the sandbox state.
- MCP servers read files directly, outside any hook or sandbox. keygent only judges the arguments of their tool calls.
