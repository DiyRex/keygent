# Spike 08 — KV (`kv`) compared with keygent (2026-11-29)

**Source:** KV's public README, mirrored at https://github.com/chalakabuthsara/key-vault-for-llm (the repo
`Kv-Secrets-2/kv-secrets` is private: "not the source of truth"), and search snippets. KV's code was **not** read and no
KV binary was run, so every KV fact below is as its README states it.

## What KV is

A local, single-user credential broker for AI agents, in Rust (Apache-2.0 or MIT). A daemon holds the unlocked vault
(XChaCha20-Poly1305, Argon2id from a passphrase, memory locked best effort). Agents reach it **only through MCP**, with
these tools:
- `list_handles`, `status`;
- `http_request`, `exec`, `db_query`, `db_connect`;
- `request_handle`, `request_share`, `send_share`, `receive_share`;
- `list_servers`, `list_server_tools`, `call_server_tool`, `stop_server`.

**Handle types:** `http` (token + base URL), `login` (user + password), `env` (variables, optionally starting an MCP
server), `postgres`/`redis` (connection URLs), `file` (≤ 1 MiB).

**Policy per handle:**
- mode `auto`/`ask`/`deny`;
- allowed hosts and methods (http, login);
- allowed programs (`--cmd`);
- a read-only flag for databases;
- a 15-minute grant TTL.

**Approvals:** in `kv tui` or a `kv tray` app (macOS/Windows).

**Output:** values are shown as `[kv:<handle>]` (raw, base64, hex, URL and JSON-escaped forms), capped at 256 KiB.

**Audit:** `audit.jsonl` without values, rotated at 10 MiB, kept 90 days.

**Other:**
- macOS, Linux and Windows.
- Sharing between users or machines by codes.
- Stated non-goals: not a sandbox; no isolation for MCP servers it starts; no external vaults.

## Where KV is weaker (keygent already covers these)

| KV gap (from its README) | keygent |
|---|---|
| **MCP only, no hooks.** Nothing stops the agent from `cat .env`, reading the vault with Read/Grep, or pasting a value into chat; other tools' output isn't scrubbed | Hooks on Bash, prompts, every tool output and file reads; deny rules; observers chained behind (ADR 0026, 0027) |
| `exec` finds bare program names on `PATH` (skipping relative entries) | Allow rules pin absolute path + SHA-256, exec without a shell, client env ignored (ADR 0007) |
| A grant is a 15-minute allowance per handle: any call in that window | An approval binds the exact command, cwd, program and script hashes; `--remember` only for the same grant key |
| Approvals in a TUI or tray window (KV itself lists window automation as a risk) | Native OS prompt raised by the broker (Touch ID), the passphrase proof, Linux dialog with session words (ADR 0024, 0025) |
| `env` and `exec` hand the **real** value to the child | **Custody**: the child gets a format-preserving dummy; the broker's proxy adds the real value only for approved hosts (ADR 0022) |
| Values over 4096 bytes refused; whole vault limited by the scrubber (~256 KiB) | Redactor up to 8 MiB of patterns |
| MCP servers started with secrets in their env, no isolation | Not offered (custody-run MCP servers are a candidate, below) |

## Where keygent is behind (to cover)

| KV feature | Value | keygent today | Plan |
|---|---|---|---|
| **`request_handle`** (**done: K1**, SPEC row 185): the agent asks the human to create a missing secret | High UX: no dead end when a handle doesn't exist | error `no secret named …` | **K1** `keygent request <handle> [--for "<why>"]` (agent-safe): queues a request the human sees in `pending` and the native prompt; the human runs `keygent add`. No value ever goes through the agent |
| **MCP server** (**done: K2a**, ADR 0028) (works with Cursor, Codex, Gemini…, not just Claude Code) | High reach | README lists `mcp` as optional; Claude Code hooks only | **K2** `keygent mcp` (stdio): `list_handles`, `run` (a grant, broker-run, redacted), `http_request` (through the custody proxy, host-bound), `request_handle`. The same broker checks, so no new trust path |
| **Broker-side HTTP** (**done: K2b**, ADR 0029) without a child process | Strongest form of custody: nothing to read from a child's env | custody proxy (a child process with a dummy) | Part of **K2** (`http_request` uses the existing proxy code in the broker) |
| **Database tools** (`db_query`, read-only flag) | Common need; today a DB URL is a non-custody secret needing approval | approval + env injection | **K3** later: Postgres/Redis wire clients in the broker add size (budget check first, ADR 0023) — Postgres built (K3a, [ADR 0031](../adr/0031-broker-side-db-queries.md)): +33 KB, opt-in `--db read`, server-enforced read-only; Redis built (K3b): read-command allowlist, `rediss://` verified |
| **Running MCP servers with secrets** | Many MCP servers need an API key | none | **K4** `keygent mcp-wrap <handle>… -- <server>`: start the server under custody (dummy + proxy) instead of a real key in its env — built as `mcp-wrap -- '<server>'` ([ADR 0030](../adr/0030-mcp-wrap.md)): approved run, stdin relayed, output redacted; custody where the server's URL can point at the proxy |
| `login` type (user + password) | Basic auth APIs | custody swaps Basic auth already (C1); no paired type | Cover with a handle pair + docs; no new type unless needed |
| Sharing between people or machines | Teams | none | Later (needs a design: encrypted export to a recipient key) |
| Tray app | Convenient approvals | native prompts; web console planned (S4) | Not adopted (size, and window automation is a weaker channel than the OS prompt) |
| Audit rotation (10 MiB / 90 days) | Bounded disk | append-only chain; rotation planned | Audit v2 (ADR 0018) |
| Windows | Reach | planned | Windows platform layer (ADR 0025 plan) |

## Recommended order

**K1** (small, closes the "missing handle" dead end), then **K2** (MCP: every agent, plus broker-side HTTP), then
**K4**, then **K3**. All four keep keygent's model: values only in the broker, approvals observed by the broker, and
output redacted before any agent sees it.
