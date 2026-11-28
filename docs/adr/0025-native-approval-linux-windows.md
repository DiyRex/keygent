# ADR 0025 — Native approval on Linux (fingerprint or passphrase dialog) and the Windows Hello plan

- **Status:** accepted (Linux built; Windows planned)
- **Date:** 2026-11-29
- **Verified against:** fprintd 1.94.2 `utils/verify.c` (Debian bookworm source), pinentry 1.2.1 Assuan replies
  (`pinentry-tty` driven over a pty, Debian bookworm); keygent's own end-to-end tests with protocol-faithful stand-ins

## Context

The owner asked for native approval on every OS: Windows Hello on Windows, and on Linux a fingerprint where one is
enrolled, otherwise a password. SPEC §4.3 said Linux has no native channel, because the system route (a polkit
action) needs a root-installed policy file, and keygent never needs root (SPEC §3.3).

On Linux, any dialog keygent can raise without root is drawn by a same-user process. That has two consequences
(**T2**):

1. A hostile agent can draw a look-alike dialog to phish whatever it asks for.
2. A real dialog's typed secret passes through a keygent process.

For the fallback the owner chose the **keygent passphrase**, not the OS login password. A phished login password
would compromise the whole account; the keygent passphrase is already what `keygent approve` asks for.

## Decision (Linux)

The same broker queue as macOS (ADR 0024): FIFO, one prompt per 30 s, bound-only, a cancelled request is not shown
again, and the dialog is withdrawn when the request is decided elsewhere. The `keygent __uv` helper then:

1. **Fingerprint.** If `/usr/bin/fprintd-verify` is trusted (below), it runs while a pinentry `CONFIRM` window shows
   the request with a single **Deny** button. Only exit 0 **and** the line `Verify result: verify-match (done)`
   count. Exit 1 alone covers no-match, no device and no enrolled finger alike. After three no-matches, or when
   there is no usable finger, the passphrase decides. The broker approves with `channel: native`, trusting this
   answer only from its own child (as with Touch ID).
2. **Passphrase.** A pinentry `GETPIN` dialog asks for the keygent passphrase (3 attempts; `SETERROR` on a wrong
   one). The helper opens the vault itself and sends the same `Approve` proof as `keygent approve`, with a new
   optional `CHANNEL` tag bound into the proof. **The broker verifies the proof**, so this path doesn't rely on
   trusting the helper. The passphrase never leaves the helper and is zeroized after use. The audit shows
   `channel: dialog`.

### Hardening (each item names its tier)

- **What the dialog shows (T2).** The helper never displays the text it is handed. It fetches the pending request
  from the broker by id, requires the grant key to match, and shows the broker's own `render_for_approval()` text.
  So an agent that runs `keygent __uv` itself with friendly text and a malicious request's id gets either nothing
  (it can't know the full grant key) or a dialog describing the real request. That request text is
  percent-encoded for Assuan (`%`, CR, LF, controls, non-ASCII), so agent-chosen text can't inject protocol
  commands.
- **Session words, against phishing (T2).** `unseal` picks two random EFF words (about 25 bits) and prints them
  only in the human's terminal. They travel in the unseal handoff to the broker, then over the helper's stdin, then
  over pinentry's stdin. They are never in argv, `ps`, any broker reply, `pending` or a log. Every genuine dialog
  shows them, and a dialog without them is fake.
- **Planted binaries (T2).** `pinentry` (GUI variants only: gnome3, qt, gtk-2, gtk, fltk) and `fprintd-verify` run
  only from fixed paths whose file and every parent directory are root-owned and not group- or other-writable.
  `PATH` is never consulted.
- **Environment (T2).** Only `DISPLAY`, `WAYLAND_DISPLAY`, `XAUTHORITY`, `XDG_RUNTIME_DIR` and
  `DBUS_SESSION_BUS_ADDRESS` pass, each shape-validated at unseal and again when the broker decodes the handoff.
  Everything else (for example `LD_PRELOAD`) is dropped.
- **Memory (T2).** The helper calls `harden_helper()` before reading anything: no core dumps, and
  `PR_SET_DUMPABLE 0`, which blocks same-user ptrace and `/proc/<pid>/mem`.
- **Where the dialog is drawn.** GNOME's `pinentry-gnome3` is drawn by the shell's system prompter; GTK pinentry
  grabs the keyboard on X11. A same-user window can still imitate the others, which is what the session words are
  for.
- **No desktop** (SSH, headless, no trusted pinentry): no dialog. The terminal and console still work.
- **No off switch.** There is deliberately no environment variable that disables keygent's hook or dialog (unlike
  `LEAN_CTX_DISABLED`), because the agent could set it.

## Decision (Windows, planned)

Windows Hello is built with the Windows platform layer (owner decision), not before. keygent has no Windows build
yet: IPC and process containment are Unix-only.

- **API.** `UserConsentVerifier.RequestVerificationForWindowAsync(hwnd, message)` shows our per-request text. It goes
  through minimal hand-written WinRT/COM bindings (no `windows` crate, SPEC §4.3), in the same `keygent __uv` helper
  pattern so the broker stays lean.
- **Fallback.** If that fails the spike (no per-call message, or it can't be raised from a windowless process),
  try a short-lived per-grant Passport key whose description is the rendered request, signing
  `H(grant_key ‖ nonce)`. That falls back to the terminal and console only.
- **The same protections carry over:** broker-fetched text, session words, a fixed system path for the helper, and
  approval through the broker's own path.
- **Verification needs a Windows host or a manually dispatched Windows CI run.** Nothing is claimed until then.

## Consequences

- Linux desktops get a one-touch (fingerprint) or one-passphrase approval without root. Nothing new is trusted for
  the passphrase path, because the broker verifies the proof.
- Residual (**T2**): a same-user agent can still draw a fake dialog. The session words make it detectable, and the
  keygent passphrase (not the login password) limits what a successful phish costs. A phished keygent passphrase
  still opens the vault: rotate with `keygent passwd` if you ever typed it into a dialog without the session words.
- Not automated: a real fingerprint touch or a real GUI pinentry on a desktop. The protocols are verified against
  the real tools' source and replies, and the tests use protocol-faithful stand-ins.
