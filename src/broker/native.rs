//! Native approval queue (SPEC §4.3 and §5.5.2 "Channels", ADR 0024). One worker thread takes pending grants
//! first in, first out, and for each one the native prompt may show, it spawns `keygent __uv` with broker-rendered
//! text (`render_native`). Only a verified answer from that child, over the pipe the broker created, approves (or
//! denies) the grant, through the same audited path as `keygent approve` with `channel: native`. No client can
//! assert an approval here (ADR 0007).
//!
//! - One prompt at a time, at most one per 30 s. While it is up, the worker checks every 200 ms that the grant is still pending, unchanged
//!   and inside its queue lifetime; otherwise it closes the helper's stdin, which dismisses the dialog.
//! - Each grant is asked at most once, and a request the human cancelled is not shown again this session. "Unavailable" (no Touch ID or password prompt possible, dismissed by the
//!   system) leaves it pending for `keygent approve`.
//! - Requests the prompt can't show (unbound runs, scripts, long or escaped commands) are never prompted: they need
//!   the terminal or console, which show everything (SPEC §5.5.2).
//! - The helper is a separate process so the frameworks behind the prompt never load into the broker (RSS budget).
//! - Linux (ADR 0025): fingerprint (`y`, trusted like Touch ID) or the keygent passphrase, which the helper turns
//!   into an `Approve` proof itself (`p`): that path is verified by the broker, not trusted.
//!
//! **T2** (same-user agent): it can't answer the prompt (the helper's pipe belongs to the broker) or change its text
//! (rendered from the grant). It can run `keygent __uv` itself, but that answer reaches no broker. Replacing the
//! keygent binary on disk is the documented binary-replacement residual (THREATS).

use super::grant::State as GState;
use super::{Shared, lock, log::Level, server};
use crate::crypto;
use crate::policy::render::{NativeRequest, render_native};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

/// Native prompts exist on macOS (Touch ID) and Linux desktops (fingerprint or passphrase dialog, ADR 0025); test
/// builds exercise the queue everywhere with scripted helpers.
pub const ENABLED: bool = cfg!(any(
    target_os = "macos",
    target_os = "linux",
    feature = "test-profile"
));

/// How long the helper gets to go away after its stdin closes, before it is killed.
const CANCEL_GRACE: Duration = Duration::from_secs(4);

/// At most one native prompt per 30 s (THREATS "prompt fatigue", **T2**): an agent that queues requests for many
/// hosts can't wear the human down with a stream of dialogs. Requests waiting meanwhile can still be approved in the
/// terminal or console at once. Shortened in test builds only.
const PROMPT_INTERVAL: Duration = if cfg!(feature = "test-profile") {
    Duration::from_secs(1)
} else {
    Duration::from_secs(30)
};

struct Ask {
    id: [u8; 16],
    key: [u8; 32],
    text: String,
}

pub fn spawn(shared: &Arc<Shared>) -> bool {
    // Linux needs the desktop session captured at unseal (no display, e.g. over SSH: terminal and console only)
    if !ENABLED
        || (cfg!(target_os = "linux")
            && !cfg!(feature = "test-profile")
            && shared.gui_env.is_empty())
    {
        return true;
    }
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let s = shared.clone();
    std::thread::Builder::new()
        .stack_size(super::THREAD_STACK)
        .spawn(move || worker(&s, &exe))
        .is_ok()
}

fn worker(shared: &Shared, exe: &PathBuf) {
    let mut asked: Vec<[u8; 16]> = Vec::new();
    // grant keys the human said no to: never shown again this session (an agent re-queueing the same request after
    // a Cancel would otherwise get a fresh prompt every interval); the terminal can still approve them
    let mut refused: Vec<[u8; 32]> = Vec::new();
    let mut last: Option<Instant> = None;
    loop {
        if let Some(wait) = last.and_then(|t| PROMPT_INTERVAL.checked_sub(t.elapsed())) {
            std::thread::sleep(wait);
        }
        match next(shared, &mut asked, &refused) {
            Some(ask) => {
                asked.push(ask.id);
                last = Some(Instant::now());
                if prompt(shared, exe, &ask) == Some(false) {
                    refused.push(ask.key);
                }
            }
            None => {
                // woken when a grant is created or decided; the timeout is a backstop
                let g = lock(&shared.state);
                drop(shared.decided.wait_timeout(g, Duration::from_secs(1)));
            }
        }
    }
}

/// The oldest pending grant not yet asked, if the native prompt can show it.
fn next(shared: &Shared, asked: &mut Vec<[u8; 16]>, refused: &[[u8; 32]]) -> Option<Ask> {
    let g = shared.lock_state()?;
    let st = g.as_ref()?;
    asked.retain(|id| st.grants.iter().any(|x| x.id == *id));
    let pending = st
        .grants
        .iter()
        .filter(|x| x.state == GState::Pending && !x.created.expired())
        .count();
    for x in &st.grants {
        if x.state != GState::Pending || x.created.expired() || asked.contains(&x.id) {
            continue;
        }
        // a request for a missing secret is answered by `keygent add`, not by a prompt
        if refused.contains(&x.key) || x.wanted.is_some() {
            asked.push(x.id);
            continue;
        }
        let others = pending.saturating_sub(1);
        let req = match (&x.host, x.handles.first()) {
            (Some(host), Some(handle)) => NativeRequest::Host { handle, host },
            (Some(_), None) => {
                asked.push(x.id);
                continue;
            }
            (None, _) if x.unbound || !x.scripts.is_empty() => {
                asked.push(x.id);
                continue;
            }
            (None, _) => NativeRequest::Command {
                handles: &x.handles,
                command: &x.command,
                cwd: x.cwd.to_str().unwrap_or("\u{fffd}"),
            },
        };
        match render_native(&req, &x.key, others) {
            Some(text) => {
                return Some(Ask {
                    id: x.id,
                    key: x.key,
                    text,
                });
            }
            None => asked.push(x.id),
        }
    }
    None
}

/// Still pending, unchanged and inside its queue lifetime (false once sealed).
fn still_open(shared: &Shared, ask: &Ask) -> bool {
    let Some(g) = shared.lock_state() else {
        return false;
    };
    g.as_ref().is_some_and(|st| {
        st.grants.iter().any(|x| {
            crypto::ct_eq(&x.id, &ask.id)
                && crypto::ct_eq(&x.key, &ask.key)
                && x.state == GState::Pending
                && !x.created.expired()
        })
    })
}

fn helper(shared: &Shared, exe: &PathBuf) -> std::io::Result<Child> {
    let mut c = Command::new(exe);
    c.arg("__uv")
        .env_clear()
        // validated at unseal and again at handoff decode (allowlisted keys only)
        .envs(shared.gui_env.iter().map(|(k, v)| (k, v)))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(feature = "test-profile")]
    if let Some(v) = std::env::var_os("KEYGENT_TEST_ROOT") {
        c.env("KEYGENT_TEST_ROOT", v);
    }
    c.spawn()
}

/// Raise one prompt. `Some(true)` approved, `Some(false)` denied by the human, `None` no decision.
fn prompt(shared: &Shared, exe: &PathBuf, ask: &Ask) -> Option<bool> {
    let Ok(mut child) = helper(shared, exe) else {
        shared.log.event(Level::Warn, "native_unavailable", None);
        return None;
    };
    let mut stdin = child.stdin.take();
    if let Some(w) = stdin.as_mut()
        && w.write_all(
            format!(
                "{}\n{}\n{}\n{}\n",
                ask.text,
                crypto::hex(&ask.id),
                crypto::hex(&ask.key),
                shared.words
            )
            .as_bytes(),
        )
        .is_err()
    {
        stdin = None;
    }
    let (tx, rx) = mpsc::channel();
    if let Some(mut out) = child.stdout.take() {
        let _ = std::thread::Builder::new()
            .stack_size(super::THREAD_STACK)
            .spawn(move || {
                let mut b = [0u8; 1];
                let r = match out.read(&mut b) {
                    Ok(1) => b[0],
                    _ => b'u',
                };
                let _ = tx.send(r);
            });
    }
    shared.log.event(Level::Info, "native_prompt", None);
    let mut deadline: Option<Instant> = None;
    let answer = loop {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(b) => break b,
            Err(mpsc::RecvTimeoutError::Disconnected) => break b'u',
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        if deadline.is_none() && !still_open(shared, ask) {
            // decided elsewhere, expired or sealing: closing stdin dismisses the dialog
            drop(stdin.take());
            deadline = Instant::now().checked_add(CANCEL_GRACE);
        }
        if deadline.is_some_and(|d| Instant::now() > d) {
            let _ = child.kill();
            break b'u';
        }
    };
    drop(stdin);
    let _ = child.wait();
    // an answer that arrives after we withdrew the request counts for nothing
    if deadline.is_some() {
        return None;
    }
    let decided = match answer {
        b'y' => server::with_state(shared, |st| {
            server::approve_pending(shared, st, &ask.id, &ask.key, false, "native").is_ok()
        })
        .unwrap_or(false),
        b'n' => server::with_state(shared, |st| {
            server::deny_pending(shared, st, &ask.id, "native");
            true
        })
        .unwrap_or(false),
        // the passphrase dialog's proof already went through `Approve` (verified there, `channel: dialog`)
        b'p' => return Some(true),
        _ => false,
    };
    if decided {
        shared.decided.notify_all();
    }
    let (event, outcome) = match (answer, decided) {
        (b'y', true) => ("native_approved", Some(true)),
        (b'n', true) => ("native_denied", Some(false)),
        _ => ("native_no_answer", None),
    };
    shared.log.event(Level::Info, event, None);
    outcome
}
