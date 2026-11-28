//! The Linux approval dialog (ADR 0025): fingerprint through `fprintd` when a finger is enrolled, otherwise the
//! keygent **passphrase** in a `pinentry` dialog. Runs only inside `keygent __uv`, which the broker spawns.
//!
//! Security properties (every claim names its tier, THREATS):
//! - **The passphrase never leaves this process.** It opens the vault here and becomes the same `proof_c` that
//!   `keygent approve` sends (`send_approval`); the broker verifies the proof, so it doesn't have to trust this
//!   helper for the passphrase path at all. The buffer is zeroized on drop. (**T2**: a same-user agent can't read it:
//!   the helper is non-dumpable and not attachable, `harden_helper`.)
//! - **Fingerprint** results come from `fprintd` (a root daemon on the system bus) through `fprintd-verify`; only
//!   exit 0 **and** `Verify result: verify-match (done)` count (fprintd 1.94.2 `utils/verify.c`: exit 1 covers
//!   no-match, no device and no enrolled finger alike). The broker trusts this answer from its own child only.
//! - **Planted binaries (T2):** `pinentry` and `fprintd-verify` run only from fixed system paths whose file and every
//!   parent directory are root-owned and not group/other-writable. `PATH` is never consulted; env is cleared except
//!   the validated desktop variables.
//! - **Phishing (T2):** a same-user agent can draw a look-alike dialog. Every genuine dialog shows the **session
//!   words** printed only in the human's terminal at unseal; the text travels over pinentry's stdin (Assuan), never
//!   argv, so `ps` can't reveal it. GNOME's pinentry is drawn by the system prompter; GTK pinentry grabs the keyboard.
//! - **A helper the agent starts itself (T2):** anyone can run `keygent __uv` and hand it text plus the id and key of
//!   a real pending request. So the dialog never shows the text it was handed: it fetches the request from the broker
//!   by id, checks the key, and shows the broker's own rendering (`render_for_approval`). Whoever started it, the
//!   dialog describes exactly the request the passphrase would approve, and only the broker knows the session words.
//! - **Injection:** that rendering escapes everything outside printable ASCII, and the text is percent-encoded for
//!   Assuan (`%`, CR, LF, controls), so agent-chosen command or host text can't add protocol commands.

use super::grants::send_approval;
use crate::crypto::Secret;
use crate::error::Error;
use crate::platform;
use crate::proto::msg::GRANT_ID_LEN;
use crate::vault::{self, Unlock, Vault};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;
use zeroize::Zeroizing;

/// GUI pinentries only: a terminal pinentry has no terminal here.
const PINENTRIES: [&str; 5] = [
    "/usr/bin/pinentry-gnome3",
    "/usr/bin/pinentry-qt",
    "/usr/bin/pinentry-gtk-2",
    "/usr/bin/pinentry-gtk",
    "/usr/bin/pinentry-fltk",
];
const FPRINTD_VERIFY: &str = "/usr/bin/fprintd-verify";
const MATCH: &str = "Verify result: verify-match (done)";
const NO_MATCH: &str = "Verify result: verify-no-match";
const ATTEMPTS: usize = 3;
const MAX_LINE: u64 = 4096;
/// Assuan "Operation cancelled" (the human pressed Deny/Cancel or closed the dialog).
const ERR_CANCELLED: &str = "ERR 83886179";

pub enum Outcome {
    /// fprintd matched an enrolled finger: the broker approves (`channel: native`).
    Fingerprint,
    /// The passphrase proof was accepted by the broker, which already approved the grant (`channel: dialog`).
    Proved,
    /// The human pressed Deny.
    Denied,
    /// No dialog possible, withdrawn by the broker, or the broker refused the proof (request changed or gone).
    Unavailable,
}

pub struct Request<'a> {
    /// Ignored for display (see the module doc): only a non-empty check.
    pub text: &'a str,
    pub words: &'a str,
    pub id: [u8; GRANT_ID_LEN],
    pub key: [u8; 32],
}

/// A file we may execute: canonical, regular, executable, and it and every parent dir root-owned and not
/// group/other-writable (a same-user process can't have planted or replaced it).
fn trusted(p: &Path) -> Option<PathBuf> {
    let c = std::fs::canonicalize(p).ok()?;
    let m = std::fs::metadata(&c).ok()?;
    if !m.is_file() || m.permissions().mode() & 0o111 == 0 {
        return None;
    }
    c.ancestors()
        .all(|a| {
            std::fs::metadata(a).is_ok_and(|m| m.uid() == 0 && m.permissions().mode() & 0o022 == 0)
        })
        .then_some(c)
}

struct Bins {
    pinentry: PathBuf,
    fprintd: Option<PathBuf>,
}

fn bins() -> Option<Bins> {
    // test builds only: scripted stand-ins under the test root (never in a release build)
    #[cfg(feature = "test-profile")]
    if let Some(root) = std::env::var_os("KEYGENT_TEST_ROOT").map(PathBuf::from) {
        let pinentry = root.join("test-pinentry");
        let fprintd = root.join("test-fprintd");
        return pinentry.exists().then(|| Bins {
            pinentry,
            fprintd: fprintd.exists().then_some(fprintd),
        });
    }
    Some(Bins {
        pinentry: PINENTRIES.iter().find_map(|p| trusted(Path::new(p)))?,
        fprintd: trusted(Path::new(FPRINTD_VERIFY)),
    })
}

/// Only the validated desktop variables (re-checked: this process got them from the broker).
fn gui_env() -> Vec<(String, String)> {
    platform::ipc::GUI_KEYS
        .iter()
        .filter_map(|k| std::env::var(k).ok().map(|v| ((*k).to_owned(), v)))
        .filter(|(k, v)| platform::ipc::gui_var_ok(k, v))
        .collect()
}

/// Percent-encode for an Assuan argument: `%`, CR, LF and every control byte (and non-ASCII, which the broker never
/// sends anyway). One logical line of text stays one protocol line.
fn assuan(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        if b == b'%' || !(0x20..0x7f).contains(&b) {
            o.push_str(&format!("%{b:02X}"));
        } else {
            o.push(char::from(b));
        }
    }
    o
}

fn unhex(h: u8) -> Option<u8> {
    char::from(h)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}

enum Reply {
    Ok(Option<Secret>),
    Err(String),
}

struct Pinentry {
    child: Arc<Mutex<Child>>,
    w: ChildStdin,
    r: Option<BufReader<ChildStdout>>,
}

impl Pinentry {
    fn start(path: &Path, env: &[(String, String)]) -> Option<Pinentry> {
        let mut c = Command::new(path);
        c.env_clear()
            .envs(env.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(feature = "test-profile")]
        if let Some(v) = std::env::var_os("KEYGENT_TEST_ROOT") {
            c.env("KEYGENT_TEST_ROOT", v);
        }
        let mut child = c.spawn().ok()?;
        let w = child.stdin.take()?;
        let r = BufReader::new(child.stdout.take()?);
        let mut p = Pinentry {
            child: Arc::new(Mutex::new(child)),
            w,
            r: Some(r),
        };
        match p.read_reply()? {
            Reply::Ok(_) => Some(p),
            Reply::Err(_) => None,
        }
    }

    /// Read lines up to `OK`/`ERR`, collecting `D` data (percent-decoded) into a zeroizing buffer.
    fn read_reply(&mut self) -> Option<Reply> {
        let r = self.r.as_mut()?;
        let mut data: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
        loop {
            let mut line: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
            if r.by_ref()
                .take(MAX_LINE)
                .read_until(b'\n', &mut line)
                .ok()?
                == 0
            {
                return None;
            }
            while matches!(line.last(), Some(b'\n' | b'\r')) {
                line.pop();
            }
            if line.starts_with(b"D ") {
                let mut i = 2;
                while let Some(&b) = line.get(i) {
                    if b == b'%' {
                        let v = unhex(*line.get(i.saturating_add(1))?)?
                            .checked_mul(16)?
                            .checked_add(unhex(*line.get(i.saturating_add(2))?)?)?;
                        data.push(v);
                        i = i.saturating_add(3);
                    } else {
                        data.push(b);
                        i = i.saturating_add(1);
                    }
                }
            } else if line.as_slice() == b"OK" || line.starts_with(b"OK ") {
                let pin = (!data.is_empty()).then(|| Secret::from_slice(&data));
                return Some(Reply::Ok(pin));
            } else if line.starts_with(b"ERR") {
                return Some(Reply::Err(String::from_utf8_lossy(&line).into_owned()));
            }
            // `S` status and `#` comment lines are ignored
        }
    }

    fn cmd(&mut self, line: &str) -> Option<Reply> {
        self.w.write_all(format!("{line}\n").as_bytes()).ok()?;
        self.w.flush().ok()?;
        self.read_reply()
    }

    fn set(&mut self, line: &str) -> Option<()> {
        matches!(self.cmd(line)?, Reply::Ok(_)).then_some(())
    }

    /// Kill the dialog when `stop` is set or the broker withdraws the request (our stdin closed).
    fn watch(&self, stop: Arc<AtomicBool>, cancelled: Arc<AtomicBool>) {
        let child = self.child.clone();
        let _ = std::thread::Builder::new().spawn(move || {
            loop {
                if stop.load(Ordering::SeqCst) || cancelled.load(Ordering::SeqCst) {
                    if let Ok(mut c) = child.lock() {
                        let _ = c.kill();
                        let _ = c.wait();
                    }
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
    }
}

/// The longest request text a dialog shows; anything longer is for the terminal (`keygent approve`).
const MAX_SHOWN: usize = 2000;

/// The broker's own rendering of the pending request with this id and key, or `None` (gone, changed, too long).
fn shown(req: &Request<'_>) -> Option<String> {
    let d = platform::dirs().ok()?;
    let g = super::grants::fetch_pending(&d)
        .ok()?
        .into_iter()
        .find(|g| crate::crypto::ct_eq(&g.id, &req.id) && crate::crypto::ct_eq(&g.key, &req.key))?;
    (g.rendered.len() <= MAX_SHOWN).then_some(g.rendered)
}

fn header(rendered: &str, words: &str) -> String {
    format!(
        "keygent approval: a request from your AI agent\n\n{}\nSession words: {words}\nThey were shown when you unsealed. If they differ, press Deny.",
        rendered.trim_end()
    )
}

/// Fingerprint first (if fprintd is usable and a finger is enrolled), then the passphrase dialog.
pub fn approve(req: &Request<'_>, cancelled: &Arc<AtomicBool>) -> Outcome {
    if req.words.is_empty() || req.text.is_empty() {
        return Outcome::Unavailable;
    }
    let Some(rendered) = shown(req) else {
        return Outcome::Unavailable;
    };
    let head = header(&rendered, req.words);
    let Some(b) = bins() else {
        return Outcome::Unavailable;
    };
    let env = gui_env();
    if env.is_empty() {
        return Outcome::Unavailable;
    }
    if let Some(fp) = &b.fprintd {
        // `None`: no enrolled finger, no device or three misses, so the passphrase decides
        if let Some(o) = fingerprint(&head, &b.pinentry, fp, &env, cancelled) {
            return o;
        }
    }
    passphrase(req, &head, &b.pinentry, &env, cancelled)
}

/// `None` = fingerprint not usable or not matched: fall back to the passphrase.
fn fingerprint(
    head: &str,
    pinentry: &Path,
    fprintd: &Path,
    env: &[(String, String)],
    cancelled: &Arc<AtomicBool>,
) -> Option<Outcome> {
    let mut p = Pinentry::start(pinentry, env)?;
    let stop = Arc::new(AtomicBool::new(false));
    p.watch(stop.clone(), cancelled.clone());
    p.set("SETTITLE keygent approval")?;
    p.set(&format!(
        "SETDESC {}",
        assuan(&format!(
            "{head}\n\nTouch the fingerprint reader to approve."
        ))
    ))?;
    p.set("SETOK _Deny")?;
    // the only button denies; the dialog stays up while fprintd waits for a finger
    p.w.write_all(b"CONFIRM\n").ok()?;
    p.w.flush().ok()?;
    let mut reader = p.r.take()?;
    let (tx, rx) = mpsc::channel();
    let _ = std::thread::Builder::new().spawn(move || {
        let mut line = String::new();
        let _ = reader.by_ref().take(MAX_LINE).read_line(&mut line);
        let _ = tx.send(line);
    });
    let outcome = (|| {
        for _ in 0..ATTEMPTS {
            let mut v = Command::new(fprintd)
                .env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .ok()?;
            let mut out = v.stdout.take()?;
            let (otx, orx) = mpsc::channel();
            let _ = std::thread::Builder::new().spawn(move || {
                let mut s = String::new();
                let _ = out.by_ref().take(64 * 1024).read_to_string(&mut s);
                let _ = otx.send(s);
            });
            loop {
                if cancelled.load(Ordering::SeqCst) {
                    let _ = v.kill();
                    let _ = v.wait();
                    return Some(Outcome::Unavailable);
                }
                // the Deny button (`OK`) or the window closed (`ERR`/EOF): both refuse
                if rx.try_recv().is_ok() {
                    let _ = v.kill();
                    let _ = v.wait();
                    return Some(Outcome::Denied);
                }
                if let Ok(Some(status)) = v.try_wait() {
                    let text = orx.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
                    if status.code() == Some(0) && text.lines().any(|l| l.trim() == MATCH) {
                        return Some(Outcome::Fingerprint);
                    }
                    if text.lines().any(|l| l.trim_start().starts_with(NO_MATCH)) {
                        break; // try again
                    }
                    return None; // no device / no enrolled finger: not usable
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        None
    })();
    stop.store(true, Ordering::SeqCst);
    outcome
}

fn passphrase(
    req: &Request<'_>,
    head: &str,
    pinentry: &Path,
    env: &[(String, String)],
    cancelled: &Arc<AtomicBool>,
) -> Outcome {
    let Some(mut p) = Pinentry::start(pinentry, env) else {
        return Outcome::Unavailable;
    };
    let stop = Arc::new(AtomicBool::new(false));
    p.watch(stop.clone(), cancelled.clone());
    let outcome = (|| {
        p.set("SETTITLE keygent approval")?;
        p.set(&format!(
            "SETDESC {}",
            assuan(&format!(
                "{head}\n\nEnter your keygent passphrase to approve (not your login password)."
            ))
        ))?;
        p.set("SETPROMPT keygent passphrase:")?;
        p.set("SETOK _Approve")?;
        p.set("SETCANCEL _Deny")?;
        let d = platform::dirs().ok()?;
        for attempt in 0..ATTEMPTS {
            if attempt > 0 {
                p.set("SETERROR Wrong passphrase")?;
            }
            let pin = match p.cmd("GETPIN")? {
                Reply::Ok(Some(pin)) => pin,
                Reply::Ok(None) => continue,
                Reply::Err(e) if e.starts_with(ERR_CANCELLED) => return Some(Outcome::Denied),
                Reply::Err(_) => return None,
            };
            match prove(&d, &pin, req) {
                Ok(()) => return Some(Outcome::Proved),
                Err(Error::WrongPassphrase) => {}
                Err(_) => return None,
            }
        }
        None
    })();
    stop.store(true, Ordering::SeqCst);
    outcome.unwrap_or(Outcome::Unavailable)
}

/// Open the vault with the typed passphrase and send the approval proof (the passphrase stays in this process).
fn prove(d: &platform::Dirs, pin: &Secret, req: &Request<'_>) -> crate::error::Result<()> {
    let v = {
        let l = vault::lock(d)?;
        Vault::open(d, &l, Unlock::Passphrase(pin))?
    };
    // a rolled-back vault needs the terminal's explicit confirmation (SPEC §5.2): never from a dialog
    if v.rolled_back {
        return Err(Error::RolledBack);
    }
    send_approval(d, v, &req.id, &req.key, false, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assuan_encoding_keeps_one_protocol_line() {
        assert_eq!(assuan("a 100% b\nGETPIN\r"), "a 100%25 b%0AGETPIN%0D");
        assert_eq!(assuan("caf\u{e9}"), "caf%C3%A9");
        assert!(!assuan("x\ny\u{7f}").bytes().any(|b| b < 0x20 || b == 0x7f));
    }

    #[test]
    fn untrusted_paths_are_refused() {
        // a user-owned file (like anything an agent could plant) never counts
        let t = std::env::temp_dir().join(format!("kg-trust-{}", std::process::id()));
        std::fs::write(&t, b"#!/bin/sh\n").ok();
        let _ = std::fs::set_permissions(&t, std::fs::Permissions::from_mode(0o755));
        assert!(trusted(&t).is_none());
        let _ = std::fs::remove_file(&t);
        assert!(trusted(Path::new("/nonexistent/pinentry")).is_none());
    }
}
