# Spike 06 — macOS native user verification from the broker (2026-11-29)

Closes the Phase 0 item "LocalAuthentication from a windowless background process" for macOS. Conclusions are in
[ADR 0024](../adr/0024-native-approval-macos.md).

**Machine:** macOS 26 (Darwin 25.6.0), Apple silicon, Touch ID enrolled. Rust stable, release profile (`opt-level = "z"`,
LTO, `panic = "abort"`, strip).

## 1. Can a broker-like process raise the prompt?

Probe: `objc2` 0.6 + `objc2-local-authentication` 0.3. It creates an `LAContext`, calls
`evaluatePolicy(.deviceOwnerAuthentication, localizedReason:reply:)`, and calls `invalidate` after 3 s if there is no
reply. It was started the way `unseal` starts the broker: `start_new_session=True` (setsid), `env={}`, stdin `/dev/null`,
no TTY.

| Observation | Result |
|---|---|
| `canEvaluatePolicy` | `true`, no error |
| Reply after `invalidate` | `ok=false`, code **-9** (`LAErrorAppCancel`): the evaluation was live and our cancel ended it |
| Failure mode we were looking for | `-1004` (`LAErrorNotInteractive`), not seen |

So the prompt is raised from a detached, windowless process. No GUI session attachment or bundle is needed.

## 2. Size and memory

| Build | Size |
|---|---|
| Baseline (std mpsc + println) | 302,736 B |
| With `objc2` + `objc2-foundation` + `objc2-local-authentication` | 304,048 B (**+1.3 KB**; the frameworks are dynamic) |

Binary size is not the constraint; memory is. Linking Foundation costs every keygent process about 5–7 MB RSS (already
measured for the clipboard code, `src/platform/macos.rs`), which is over the broker's 5 MB idle budget. Measured on the
shipped helper (`keygent __uv`, `dlopen` path, `/usr/bin/time -l`):

| Process | RSS |
|---|---|
| `keygent __uv` blocked on stdin, nothing loaded yet | 1,776 KiB |
| `keygent __uv` while the prompt is up | **20,578,304 B max RSS** (peak footprint 2.75 MB) |

So the prompt can't live in the broker. It runs in a short-lived helper (SPEC §4.3 already allowed this as the fallback).

## 3. The shipped helper (no crate)

`keygent __uv` loads `libobjc` and `LocalAuthentication.framework` with `dlopen`, sends the selectors through
`objc_msgSend` casts (the clipboard pattern), and passes a hand-built Clang block literal as the reply. We started it the
way the broker does (`env={}`, setsid):

- After 3 s, `select` showed no answer and the process was still running, so the dialog was live and waiting.
- Closing stdin → `u` within 0.21 s (`invalidate` → -9 → "unavailable").

A successful Touch ID approval needs a human finger and was not automated. The `y` path is covered end to end with the
test-profile helper, and the FFI's reply mapping is the same code path as the -9 reply above.
