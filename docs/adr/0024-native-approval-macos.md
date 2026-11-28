# ADR 0024 — Native approval on macOS: broker queue + `keygent __uv` helper

- **Status:** accepted
- **Date:** 2026-11-29
- **Verified against:** macOS 26 (Darwin 25.6.0), LocalAuthentication via the Objective-C runtime; measurements in
  [spike 06](../spikes/06-native-uv-macos.md)

## Context

SPEC §4.3 / ADR 0007 make a native user-verification (UV) prompt raised **by the broker** one of the three approval
channels, and name `objc2` for macOS. Phase 0 left open whether a windowless background process can raise
LocalAuthentication at all. Spike 06 found:

- **It can.** From a setsid process with an empty environment, the evaluation is live, and `invalidate` ends it with
  `LAErrorAppCancel` (-9), not `LAErrorNotInteractive`.
- **Binary size is negligible** with `objc2` (+1.3 KB), but loading Foundation puts a process at about 20 MB max RSS.
  Linking it would cost the broker 5–7 MB permanently, over its 5 MB idle budget (SPEC §4).

Also, SPEC §5.5.2 allows the native prompt **only for bound runs** (≤ 200 chars, no escapes, no changed config),
because a one-line dialog can't show what an unbound run will execute. Phase 2 ships no per-tool grammars, so every
ad-hoc command is unbound today (`grant.rs`).

## Options

1. **Prompt in the broker via `objc2`.** Simplest, but over the broker's RSS budget, and it adds three crates.
2. **Helper process `keygent __uv` with `dlopen`.** Short-lived, so the memory cost goes away with it. No new crate: it
   uses the same `dlopen` + `objc_msgSend` pattern as the clipboard code, plus a hand-built block literal. The broker
   trusts the answer only from its own child over the pipe it created.
3. **Relax "bound only"** so commands get Touch ID now. This would undo the critical review fixes (SPEC §17 rows 87,
   110). Rejected.

## Decision

Option 2.

- **Queue (`broker/native.rs`).** One worker thread takes pending grants first in, first out, and asks each one at most
  once. It skips requests the native prompt can't show: unbound runs, runs with scripts, and commands that are long or
  need escapes. Prompts are limited to one per 30 s (THREATS prompt fatigue, **T2**), and a request the human cancelled
  is not shown again in this session. An agent that re-queues it gets no new dialog; the terminal can still approve it.
- **Prompt text (`render_native`).** It's built from the grant and is plain ASCII by construction. It ends with the
  grant-key prefix `keygent pending` shows, and counts the other requests waiting.
- **Helper (`keygent __uv`).** It reads the reason on stdin and answers one byte on stdout: `y` verified, `n` (Cancel or
  failed), `u` (unavailable or withdrawn). The broker closes the helper's stdin to dismiss the dialog when the grant is
  decided elsewhere, expires, or the session seals. Nothing the helper says after that counts.
- **Decision path.** A `y` approves through the same audited path as `keygent approve` (`approve_pending`, now shared),
  with `"channel":"native"`. A `n` denies, audited. A `u` leaves the grant pending for the terminal or console.
- **What it covers today.** Custody first-use host approvals (ADR 0022 C1c: "let do/token be sent to
  https://api.example.test"). These are the routine prompts once secrets use custody. Command grants become eligible
  automatically once per-tool grammars mark them bound.
- **Elsewhere.** Linux has no native channel (SPEC §4.3). Windows waits for its spike. Test builds exercise the whole
  queue on every OS with a scripted helper (`<root>/test-uv`), so no test raises a real dialog.

## Consequences

- No new dependency. `objc2` stays out (DEPENDENCIES updated), and the broker's idle RSS is unchanged.
- **T2:** the agent can't answer the prompt (the pipe belongs to the broker), change its text (it's rendered from the
  grant), or get an approval from running `keygent __uv` itself (that answer reaches no broker). Replacing the keygent
  binary on disk stays the documented binary-replacement residual (ADR 0007, THREATS).
- Not automated: a real Touch ID success, which needs a human finger. The FFI's live-and-cancel path is verified (spike 06 §3).
- Follow-ups: the "approve in terminal or console" notice for requests the prompt can't show (SPEC §5.5.2), the
  `approval_channels` setting (FORMATS §4), and Windows (`UserConsentVerifier` spike).
