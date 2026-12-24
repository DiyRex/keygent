# Roadmap (SPEC v6)

> **Windows deferred** (owner decision 2026-11-16, [ADR 0010](adr/0010-windows-verification-deferred.md)): macOS + Linux now, Windows compile-checked until a host is available.

Every phase ends with tests **on Linux, macOS and Windows**, the leak suite, and the binary size and idle RSS reported. **Then stop for review.**

## Phase 0 — Spikes & design (no product code)

- [x] Language → [ADR 0000](adr/0000-language.md)
- [x] Trust model + threat tiers → [ADR 0003](adr/0003-trust-model.md), [THREATS](THREATS.md)
- [x] Broker protocol → [ADR 0004](adr/0004-broker-protocol.md)
- [x] Web console → [ADR 0005](adr/0005-web-console.md)
- [x] Cross-platform → [ADR 0006](adr/0006-cross-platform.md), [PLATFORMS](PLATFORMS.md)
- [x] Approvals + pinned allow rules → [ADR 0007](adr/0007-approvals-and-policy.md)
- [x] Operations & lifecycle → [ADR 0008](adr/0008-operations.md), [ERRORS](ERRORS.md)
- [x] Two independent reviews → resolved in SPEC v4 (§17 v3→v4) and v5 (rows 51–74)
- [x] Hook contract (Claude Code 2.1.325) → [ADR 0001](adr/0001-hook-contract.md) — *verify* items confirmed in Phase 3
- [x] Agent env marker `CLAUDECODE=1`
- [x] lean-ctx 3.11 hook behavior + chain composer → [ADR 0002](adr/0002-lean-ctx-composition.md)
- [x] Diagrams → [diagrams/](diagrams/README.md)
- [x] Hooks page read in full; blocked-prompt and output-replacement semantics verified (SPEC v6 rows 75–78)
- [x] Data formats → [FORMATS](FORMATS.md); module/plaintext boundary (SPEC §4.2); native prompt APIs chosen (SPEC §4.3)
- [ ] Platform spike on all three OSes ([checklist](PLATFORMS.md#spike-checklist-phase-0)) — macOS + Linux container done ([spike 04](spikes/04-platform-unix.md), [ADR 0009](adr/0009-macos-session-sweep.md) proposed); Linux desktop VM, Windows, WebAuthn open; Touch ID from background ✓ ([spike 06](spikes/06-native-uv-macos.md))
- [ ] Dependency sizes (`windows-sys`, `libc`, `p256`, crypto set, JSON/TOML, EFF wordlist) → [DEPENDENCIES](DEPENDENCIES.md) — all measured ([spike 03](spikes/03-dep-sizes.md)) except `windows-sys` (needs Windows)
- [x] License: Apache-2.0 (owner decision, matching lean-ctx); weekly advisory workflow added; code signing deferred

## Phase 1 — Vault core

- [x] `Platform` skeleton: locations, network/sync-FS detection, secure files/dirs, atomic replace, `File::lock`, console input, canonical paths — macOS + Linux; Windows fails closed (ADR 0010)
- [x] Format v1: capped header, slot AAD, header MAC, index, independent entries, generation, `.prev`, migrations framework
- [x] KEK slots: passphrase (Argon2id m64/t3/p4) + recovery key; HKDF subkeys; keystore tripwire — file backend (ADR 0011 #1)
- [x] `init [--generate]`, `passwd`, `rekey` (new DEK), `recover`, `verify`, `backup`, `restore [--new-machine]`
- [x] Secrets: `add [--multiline | --from-file]`, `ls`, `rm`, `rename`, `rotate [--undo]`, `edit`, `import [--delete] [--overwrite]`, `reveal` (clipboard) — `--copy` needs a manual check
- [x] Module skeleton per SPEC §4.2 + preflight plaintext-boundary gate
- [x] Strength estimator, grammars, collisions, limits; disk-full safety
- [ ] Unit tests (SPEC §11) — 207 unit + 75 end-to-end pass on macOS and Linux (v0.2.0); Windows pending; first cargo-fuzz targets (hook JSON, TLV/frames, redactor) in `fuzz/` ([ADR 0037](adr/0037-library-split-and-fuzzing.md)), the rest of the SPEC §11 list pending

## Phase 2 — Broker + run

- [x] Unseal handoff, hardening, secret arena + zero-on-free allocator, logging
- [x] Endpoint: fixed paths, exclusive bind, `broker.lock` stale recovery, crash sweep, PDEATHSIG
- [ ] TLV protocol, mutual auth, session encryption, rate limits, reserved connections — *done: protocol, mutual auth, auth-failure + Redact limits, reserved pool; open: session encryption, 2 s auth deadline / 1 reserved per PID (ADR 0014 §8)*
- [x] Dual-clock timers, seal on wake
- [ ] Tokenizers (POSIX, PowerShell), placeholder rewrite, dialect rules — *POSIX + rewrite done (M3); PowerShell waits for Windows (ADR 0010)*
- [x] Allow rules (pin + `flags` allowlist), grants + grant key + **script binding** + `render_for_approval()`, `pending`/`approve`/`deny` — *ADR 0014, 0015*
- [x] Run: containment, pipes-only env, runtime/output caps + `--max-runtime` (≤ 4 h, in grant key), `\r` flush, redactor (old values kept after rotate) — *ADR 0014; LANG/TZ not yet passed*
- [x] Manifest trust, `capture`, audit chain (fail closed) — *ADR 0015; open: audit rotation, tripwire anchor, rekey epoch record, trust diff, global manifest*
- [x] Leak harness + T1/T2 cases — *`tests/leak.rs`: 28 broker-path cases + 9 scenarios, macOS + Linux; hook-path cases move to Phase 3*

## Phase 3 — Claude Code integration

- [ ] Hooks per ADR 0001 (capture real payloads for every *verify* item on 3 OSes); `onFailure` + `if` filter
- [x] PostToolUse `hook post` + UserPromptSubmit `hook prompt`: shape-preserving redaction instead of per-tool golden schemas, generic detectors when sealed, fail-closed withholding, observers chained behind keygent; verified live on 2.1.332 ([ADR 0026](adr/0026-prompt-and-post-hooks.md))
- [ ] `doctor` self-test of the installed hooks; mark a handle `exposed` when its value shows up in a prompt or output — *done: `doctor` v1 (ADR 0033) and exposure marking; open: hook self-test*
- [ ] Read deny for Claude Code transcripts/history; prompt-paste → exposed flow
- [ ] Chain composer (`--chain`, `integrate chain`), unchained-observer detection — Bash PreToolUse chain done (S2); prompt/post observers chained (ADR 0026); read hook + deny rules with lean-ctx `redirect` chained and MCP tools covered (ADR 0027); next: `integrate --sandbox` (verify `keygent run` inside the sandbox)
- [ ] Native approval prompts — macOS helper + FIFO queue done (S3, ADR 0024); Windows only if the Phase 0 per-request-text spike passed; desktop notification and the "approve in terminal or console" notice open
- [ ] Policy modes incl. permissive-mode handling, denylist
- [ ] `integrate claude`, `uninstall`, skill, `permissions.deny`, `doctor` + `--report`, `version` — *done: `integrate claude [--remove]`, `permissions.deny` (ADR 0027), `doctor --report`, `version`; open: `uninstall`, skill*
- [ ] Golden tests (hooks, ERRORS.md); full T1/T2 leak suite on all OSes
- [ ] *(ADR 0016, proposed)* Prempti coexistence (parallel PreToolUse observer, `doctor` detection, false-positive canaries); Prempti sensitive-path union + canonical matching; `policy export --format json|falco` (Cedar skipped, ADR 0020); staged rules (`enforcement = audit`); `audit --export ocsf|coding-agent`

## Phase 4 — Web console

- [x] Broker-launched `keygent __ui` (same binary, channel key), passkeys (enroll/login/per-action), approvals via `render_for_approval()`, management, native value windows (macOS), auto-lock, headless URL mode — v0.2.0 ([ADR 0034](adr/0034-web-console-build-and-native-value-dialogs.md)); open: Linux `pinentry` value windows, real-browser spike 09, Windows

## Strict vault (ADR 0036): fakes everywhere, real values only inside the broker

- [x] S0 strict switch: non-custody values never reach commands unless the human opts a handle in (`--plaintext-runs allow`) — v0.2.0
- [ ] S1 `HTTPS_PROXY` route + per-run CA (ADR 0022 C2)
- [ ] S2 SigV4 re-sign: AWS, S3, R2, Spaces, MinIO (C3)
- [ ] S3 OAuth token-request custody (C4)
- [ ] S4 database wire custody: Postgres (SCRAM upstream), Redis (`AUTH`) behind a local port with a dummy password
- [ ] S5 broker as `ssh-agent`: keys never leave, signing in the broker, one approval per (key, server host key)
- [ ] S6 GCP service-account custody: RS256 token exchange in the broker, dummy access token
- [ ] S7 kubeconfig custody: bearer swap, client-certificate upstream TLS in the broker

## Phase 5 — lean-ctx + distribution

- [ ] `integrate lean-ctx` (chain composer), allowlist + secret paths
- [ ] `install.sh` / `install.ps1` (cosign-verified), Homebrew tap, signed + notarized + Authenticode releases, third-party notices

## v1 Definition of Done (Phases 0–5)

See SPEC §14.

## Owner-requested tracks (2026-11-28, proposed — each lands as its own small PR, verified before the next)

**DO token slice** ("make a DO droplet" without the token in chat)
- [x] S1 ~~Tool binding~~ **dropped (owner decision 2026-11-28):** keygent stays tool-agnostic. The agent picks any tool and writes
  `{{keygent:<handle>}}` in its command; the broker shows the exact command and programs, the human approves, only that child gets the
  value. Allow rules stay an optional shortcut for repeated commands. Instead: `keygent ls` lists each handle's description so the
  agent can find it from the user's words
- [ ] C1–C5 **Dynamic credential custody** ([ADR 0022](adr/0022-credential-custody-multi-cloud.md)):
  - [x] C1a custody flag + format-preserving dummies · C1b proxy core (base-URL route, header swap, host checks, response
    redaction) · C1d wired into runs (no prompt for custody-only commands, `edit --allow-host`, egress audit, e2e with curl)
  - [x] C1c learned hosts: first use of a new host gets 403 + a queued "allow handle → host?" (`pending`/`approve`); retry works
  - [ ] C2 `HTTPS_PROXY` route + per-run CA · C3 SigV4 re-sign · C4 token-request custody · C5 Huawei/SharedKey re-sign
    (GCP deferred: RSA). Size budget: x86_64-musl has 45 KB left — decide before C2
- [ ] L1–L4 Approval leases for non-HTTP / `--no-custody` secrets ([ADR 0021](adr/0021-approval-leases.md))
- [x] S2 Claude Code `PreToolUse` hook — `hook pre` + `integrate claude [--remove]`, contract re-verified on 2.1.332 by real runs (ADR 0001), co-installed Bash rewriters (lean-ctx) chained behind keygent (ADR 0002); other Phase 3 hooks remain
- [x] S3 Native Touch ID approval on macOS — broker FIFO queue + `keygent __uv` helper (no crate, RSS budget), one prompt per 30 s, `channel: native` audit; covers custody first-use hosts now, command grants once bound ([ADR 0024](adr/0024-native-approval-macos.md), [spike 06](spikes/06-native-uv-macos.md))
- [x] S3b Native approval on Linux desktops: fingerprint (`fprintd`) else the keygent passphrase in a `pinentry` dialog (broker-fetched text, session words, proof-verified); Windows Hello planned with the Windows layer ([ADR 0025](adr/0025-native-approval-linux-windows.md))
- [x] K1 `keygent request` (agent asks for a missing handle; answered by `keygent add`, SPEC row 185)
- [x] K2a `keygent mcp` (stdio MCP server: list_handles, run, request_handle; verified with Claude Code as client, ADR 0028)
- [x] K2b broker-side `http_request` (one-shot custody proxy, approved hosts only, verified live against httpbin.org, ADR 0029)
- [x] K4 `keygent mcp-wrap`: third-party MCP servers with their secret, output redacted ([ADR 0030](adr/0030-mcp-wrap.md))
- [x] K3a broker-side Postgres queries: `edit --db read`, `keygent query`, MCP `db_query`; read-only transaction, SCRAM, verified TLS, +33 KB ([ADR 0031](adr/0031-broker-side-db-queries.md))
- [x] `keygent doctor` v1: read-only, paste-safe checks ([ADR 0033](adr/0033-doctor.md)); repairs later
- [x] Exposure (SPEC §6.4): hook hits mark handles exposed, `keygent exposed [--mark]`, rotate notice on runs
- [x] Claude Code sandbox: `keygent run` works inside it; runs from a sandboxed process need a human approval ([ADR 0032](adr/0032-agent-sandbox.md))
- [x] K3b broker-side Redis queries: same frame and opt-in, `redis://`/`rediss://`, 77-command read allowlist ([ADR 0031](adr/0031-broker-side-db-queries.md))
- [x] S4 Web console: loopback random port, passkeys (Touch ID), add/view/rotate in native windows (values never in the browser), approvals — v0.2.0, ADR 0034 (Windows Hello with the Windows layer)

**Env sets** ([ADR 0019](adr/0019-env-sets.md))
- [ ] Index `sets` table + `set add|rotate|edit|rm|ls`, dotenv paste entry, tier/aliases
- [ ] Manifest `[sets] use = […]`, one approval per set, prod tier never `allow`
- [ ] `run --env-file` private binding; leak tests (no value in project files, dotenv override)
- [ ] Skill text: alias resolution, ask on ambiguity, never pick prod

**Audit v2** ([ADR 0018](adr/0018-audit-log-v2.md))
- [ ] v2 records (observed vs reported fields, agent, tool) + encrypted `x` field
- [ ] `audit` filters/ranges, `audit stats --by …`, `--follow`, `--json`
- [ ] Segments: rotation (4 MiB / 30 d), DEFLATE, `segments.idx`; retention (400 d / 128 MiB, 90 d floor), prune checkpoint, archive dir
- [ ] `audit export|verify --archive`, `backup --with-audit`; alerts; console Audit page

**Release** ([ADR 0017](adr/0017-release-pipeline-and-updates.md))
- [x] GoReleaser config + manual-only `release.yml` (snapshot/release), formula generator — merged in #10, verified with a local snapshot
- [ ] Public tap `DiyRex/homebrew-tap` + `HOMEBREW_TAP_TOKEN` (owner)
- [ ] Windows targets once `src/platform` builds there

**Reviews feeding these** — [RustyVault comparison](research/rustyvault-comparison.md): revoke approved grants and `--remember`
entries on tightening edits; Shamir (recovery key only) in Phase 6. Cedar: skipped by owner decision ([ADR 0020](adr/0020-cedar-policy.md)).

## Later

- **Phase 6 — Hardening:** egress proxy (T3), screen-lock seal, passkey PRF unseal, user-presence slots, Shamir, MCP
  - *(ADR 0016, proposed)* egress = placeholder custody (mode R base-URL default, mode C name-constrained ephemeral CA opt-in), PDP/CDP split, host binding + SSRF guard, 403 + audit on mismatch; spikes first: TLS client size, CA env matrix; optional child confinement (Landlock/seccomp, Seatbelt, Job Object); DPoP ADR
- **Phase 7 — Ecosystem:** other agent adapters, external backends, winget/scoop
  - *(ADR 0016, proposed)* `SecretBackend` + OpenBao via pinned local `bao proxy` socket (AppRole secret in vault, wrapped bootstrap, per-run leases revoked at exit); `minted` handles (CB4A Model B); `import --sops`; OpenShell credential driver only as a separate binary after its own ADR
