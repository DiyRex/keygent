//! `keygent __uv` (internal): the native approval helper the broker spawns for one prompt (SPEC §4.3, ADR 0024).
//!
//! stdin: the reason text, grant id, grant key and session words, one per line; the broker then keeps stdin open,
//! and closing it cancels the prompt. stdout: one byte, `y` (verified here: Touch ID or fingerprint), `p` (the
//! broker already approved from a passphrase proof, Linux), `n` (denied by the human) or `u` (no answer:
//! unavailable, or withdrawn by the broker). macOS: LocalAuthentication (ADR 0024). Linux: fprintd, else the keygent
//! passphrase in pinentry (ADR 0025). The broker trusts this only from its own child over the pipe it created; anyone else
//! running `keygent __uv` just gets a prompt whose answer goes nowhere. Runs in its own process so the frameworks
//! the prompt needs never load into the broker (idle RSS budget).

use crate::error::Result;
use crate::platform;
#[cfg(any(target_os = "macos", feature = "test-profile"))]
use crate::platform::Uv;
use std::io::{BufRead, Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

const MAX_LINE: u64 = 1024;

/// stdin, one item per line: the reason text, the grant id (hex), the grant key (hex), the session words.
pub fn helper() -> Result<()> {
    // before anything sensitive can be typed into this process (ADR 0025)
    let _ = platform::ipc::harden_helper();
    let mut stdin = std::io::stdin().lock();
    let mut lines = Vec::new();
    for _ in 0..4 {
        let mut line = Vec::new();
        stdin.by_ref().take(MAX_LINE).read_until(b'\n', &mut line)?;
        lines.push(String::from_utf8_lossy(&line).trim_end().to_owned());
    }
    drop(stdin);
    let closed = Arc::new(AtomicBool::new(false));
    let c = closed.clone();
    // EOF (or any read error) on stdin = the broker withdrew the request
    let _ = std::thread::Builder::new().spawn(move || {
        let mut sink = [0u8; 64];
        let mut input = std::io::stdin();
        while matches!(input.read(&mut sink), Ok(n) if n > 0) {}
        c.store(true, Ordering::SeqCst);
    });
    let get = |i: usize| lines.get(i).map(String::as_str).unwrap_or_default();
    let byte = if get(0).is_empty() {
        b'u'
    } else {
        decide(get(0), get(1), get(2), get(3), &closed)
    };
    let _ = std::io::stdout().write_all(&[byte]);
    Ok(())
}

/// `y` verified locally (Touch ID, fingerprint): the broker approves. `p` the broker already approved from a
/// passphrase proof. `n` denied by the human. `u` no decision.
fn decide(text: &str, id: &str, key: &str, words: &str, closed: &Arc<AtomicBool>) -> u8 {
    let cancelled = || closed.load(Ordering::SeqCst);
    #[cfg(feature = "test-profile")]
    if let Some(root) = std::env::var_os("KEYGENT_TEST_ROOT").map(std::path::PathBuf::from) {
        if root.join("test-uv").exists() {
            return byte(scripted(&root, text, &cancelled));
        }
        // macOS test builds never raise the real system dialog: no script means no decision. (Falling through put a
        // real Touch ID prompt on the developer's screen for a test broker that was gone seconds later.) Linux tests
        // drive the real path with stub `fprintd-verify`/`pinentry` binaries (`tests/dialog.rs`).
        #[cfg(target_os = "macos")]
        return b'u';
    }
    #[cfg(target_os = "linux")]
    {
        let _ = &cancelled;
        let (Some(id), Some(key)) = (unhex::<16>(id), unhex::<32>(key)) else {
            return b'u';
        };
        let req = super::uv_linux::Request {
            text,
            words,
            id,
            key,
        };
        match super::uv_linux::approve(&req, closed) {
            super::uv_linux::Outcome::Fingerprint => b'y',
            super::uv_linux::Outcome::Proved => b'p',
            super::uv_linux::Outcome::Denied => b'n',
            super::uv_linux::Outcome::Unavailable => b'u',
        }
    }
    #[cfg(target_os = "macos")]
    {
        let _ = (id, key, words);
        byte(platform::user_verify(text, &cancelled))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (text, id, key, words, &cancelled);
        b'u'
    }
}

#[cfg(any(target_os = "macos", feature = "test-profile"))]
fn byte(u: Uv) -> u8 {
    match u {
        Uv::Approved => b'y',
        Uv::Denied => b'n',
        Uv::Unavailable => b'u',
    }
}

#[cfg(target_os = "linux")]
fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let b = s.as_bytes();
    if b.len() != N.checked_mul(2)? {
        return None;
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        let hi = char::from(*b.get(i.checked_mul(2)?)?).to_digit(16)?;
        let lo = char::from(*b.get(i.checked_mul(2)?.checked_add(1)?)?).to_digit(16)?;
        *o = u8::try_from(hi.checked_mul(16)?.checked_add(lo)?).ok()?;
    }
    Some(out)
}

/// Test builds: the scripted answer in `<root>/test-uv` (`y`, `n` or `wait` = until cancelled, then `cancelled` is
/// recorded); the reason text is appended to `<root>/test-uv-seen`. Tests never raise a real dialog.
#[cfg(feature = "test-profile")]
fn scripted(root: &std::path::Path, reason: &str, cancelled: &dyn Fn() -> bool) -> Uv {
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(root.join("test-uv-seen"))
    {
        let _ = writeln!(f, "{reason}");
    }
    match std::fs::read_to_string(root.join("test-uv"))
        .as_deref()
        .map(str::trim)
    {
        Ok("y") => Uv::Approved,
        Ok("n") => Uv::Denied,
        Ok("wait") => {
            while !cancelled() {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .append(true)
                .open(root.join("test-uv-seen"))
            {
                let _ = writeln!(f, "cancelled");
            }
            Uv::Unavailable
        }
        _ => Uv::Unavailable,
    }
}
