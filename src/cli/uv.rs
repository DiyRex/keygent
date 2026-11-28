//! `keygent __uv` (internal): the native approval helper the broker spawns for one prompt (SPEC §4.3, ADR 0024).
//!
//! stdin: the reason text on its first line; the broker then keeps stdin open, and closing it cancels the prompt.
//! stdout: one byte, `y` (verified), `n` (cancelled or failed by the human) or `u` (no answer: unavailable, or
//! cancelled by the broker). The broker trusts this only from its own child over the pipe it created; anyone else
//! running `keygent __uv` just gets a prompt whose answer goes nowhere. Runs in its own process so the frameworks
//! the prompt needs never load into the broker (idle RSS budget).

use crate::error::Result;
use crate::platform::{self, Uv};
use std::io::{BufRead, Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

const MAX_REASON: u64 = 1024;

pub fn helper() -> Result<()> {
    let mut stdin = std::io::stdin().lock();
    let mut line = Vec::new();
    stdin
        .by_ref()
        .take(MAX_REASON)
        .read_until(b'\n', &mut line)?;
    let reason = String::from_utf8_lossy(&line).trim_end().to_owned();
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
    let cancelled = || closed.load(Ordering::SeqCst);
    let outcome = if reason.is_empty() {
        Uv::Unavailable
    } else {
        verify(&reason, &cancelled)
    };
    let byte = match outcome {
        Uv::Approved => b'y',
        Uv::Denied => b'n',
        Uv::Unavailable => b'u',
    };
    let _ = std::io::stdout().write_all(&[byte]);
    Ok(())
}

/// The real prompt, or under `test-profile` with `KEYGENT_TEST_ROOT` the scripted answer in `<root>/test-uv`
/// (`y`, `n` or `wait` = until cancelled, then `cancelled` is recorded); the reason text is appended to
/// `<root>/test-uv-seen`. Tests never raise
/// a real dialog.
fn verify(reason: &str, cancelled: &dyn Fn() -> bool) -> Uv {
    #[cfg(feature = "test-profile")]
    if let Some(root) = std::env::var_os("KEYGENT_TEST_ROOT") {
        let root = std::path::PathBuf::from(root);
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(root.join("test-uv-seen"))
        {
            let _ = writeln!(f, "{reason}");
        }
        return match std::fs::read_to_string(root.join("test-uv"))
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
        };
    }
    platform::user_verify(reason, cancelled)
}
