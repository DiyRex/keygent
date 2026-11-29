# ADR 0033 — `keygent doctor` (v1: read-only checks)

- **Status:** accepted
- **Date:** 2026-11-29
- **Verified against:** `code.claude.com/docs/en/managed-settings` and `/settings` (2026-11-29), and Claude Code
  2.1.332 for the hook layout. Managed settings files live in `/Library/Application Support/ClaudeCode/` (macOS),
  `/etc/claude-code/` (Linux and WSL) and `C:\Program Files\ClaudeCode\` (Windows), as `managed-settings.json` plus
  `managed-settings.d/*.json` merged in alphabetical order. `disableAllHooks` and `allowManagedHooksOnly` stop user
  hooks.

## Context

Many keygent messages say "run 'keygent doctor'", but it didn't exist. SPEC §7 lists its checks.

## Decision

v1 is **read-only**: numbered checks, each ok, warn or FAIL. It exits 1 on any FAIL. The checks:

- **Install:** binary path and version; vault present.
- **Permissions:** data, state and runtime dirs are owner-only (0700, your uid).
- **Broker** (when unsealed):
  - reachable and on the same version;
  - hardening (no dumps, not attachable), and `mlockall` on Linux;
  - audit chain verifies (`AuditVerify`);
  - exposed handles, as a count.
- **Claude Code:**
  - each hook entry (`pre`, `read`, `prompt`, `post`) is present and its launcher exists;
  - other hooks run unchained beside keygent's;
  - the `permissions.deny` backstop is present;
  - if the sandbox is on, the broker socket is allowed (ADR 0032).
- **Managed settings:** `disableAllHooks` or `allowManagedHooksOnly` set to `true` makes it FAIL. MDM profiles and
  server-managed settings are not read; the output says so.
- **Disk encryption:** FileVault on macOS (`fdesetup status`, no root needed); an active dm-crypt device on Linux.

**Paste-safe:** the output never has values, handle names, commands or prompts. Exposure is a count. `--report` adds
a version and OS header.

## Consequences

- Repairs (stale hook paths, re-integration) stay manual for now; every failing line names the command that fixes it.
- Not yet covered (SPEC §7): binary signature, network or sync filesystem for the vault, a live PostToolUse
  self-test, and Windows.
