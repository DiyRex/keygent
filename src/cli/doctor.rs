//! `keygent doctor [--report]` (SPEC §7): numbered, read-only checks with ok / warn / FAIL. It never prints values,
//! handle names, commands or prompts, so its output is paste-safe; `--report` adds a version header for bug reports.
//! Exit 1 when any check fails.

use super::Args;
use super::client;
use crate::error::{Error, Result};
use crate::platform::{self, ipc};
use crate::proto::frame::ty;
use crate::proto::msg::{self, Class, StatusReply};
use crate::vault::Vault;
use std::io::Write;
use std::path::Path;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Level {
    Ok,
    Warn,
    Fail,
}

pub(super) type Checks = Vec<(Level, String)>;

fn dir_ok(out: &mut Checks, what: &str, p: &Path) {
    use std::os::unix::fs::MetadataExt;
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() && m.uid() == ipc::uid() && m.mode() & 0o077 == 0 => {
            out.push((Level::Ok, format!("{what} {} is owner-only", p.display())));
        }
        Ok(_) => out.push((
            Level::Fail,
            format!("{what} {} is not owner-only (0700, your uid)", p.display()),
        )),
        Err(_) => out.push((
            Level::Warn,
            format!("{what} {} does not exist yet", p.display()),
        )),
    }
}

fn broker(out: &mut Checks, d: &platform::Dirs) {
    let mut c = match client::connect(d, Class::Control) {
        Ok(c) => c,
        Err(Error::Sealed) => {
            out.push((Level::Ok, "broker: sealed (nothing in memory)".into()));
            return;
        }
        Err(Error::VersionMismatch) => {
            out.push((
                Level::Fail,
                "broker runs another keygent version — run 'keygent seal' then 'keygent unseal'"
                    .into(),
            ));
            return;
        }
        Err(e) => {
            out.push((Level::Fail, format!("broker: {e}")));
            return;
        }
    };
    match c
        .request(ty::STATUS, &[])
        .ok()
        .and_then(|f| StatusReply::decode(&f.payload).ok())
    {
        Some(s) => {
            out.push((
                Level::Ok,
                format!("broker: unsealed, same version, {} secret(s)", s.handles),
            ));
            out.push(if s.no_dumps {
                (
                    Level::Ok,
                    "broker hardening: no core dumps, not attachable".into(),
                )
            } else {
                (
                    Level::Warn,
                    "broker hardening PARTIAL: core dumps or attach could not be disabled".into(),
                )
            });
            if cfg!(target_os = "linux") && !s.mlockall {
                out.push((Level::Warn, "memory lock: mlockall refused (RLIMIT_MEMLOCK), secrets use the locked arena only".into()));
            }
        }
        None => out.push((Level::Fail, "broker: status request failed".into())),
    }
    // audit chain (the broker holds K_audit)
    match client::connect(d, Class::Run).and_then(|mut c| c.request(ty::AUDIT_VERIFY, &[])) {
        Ok(f) if f.ty == ty::AUDIT_OK => {
            out.push((Level::Ok, "audit log: HMAC chain verifies".into()))
        }
        Ok(_) | Err(_) => out.push((
            Level::Fail,
            "audit log: chain did NOT verify — run 'keygent audit --verify'".into(),
        )),
    }
    // exposed handles (count only: names stay out of a pasted report)
    if let Ok(f) = client::connect(d, Class::Run).and_then(|mut c| c.request(ty::LIST, &[]))
        && let Ok(entries) = msg::decode_list(&f.payload)
    {
        let n = entries.iter().filter(|e| e.exposed).count();
        out.push(if n == 0 {
            (Level::Ok, "no exposed secrets".into())
        } else {
            (
                Level::Warn,
                format!("{n} exposed secret(s) — 'keygent exposed' lists them; rotate each"),
            )
        });
    }
}

/// Claude Code managed settings that switch user hooks off (paths and keys verified 2026-11-29, ADR 0033).
fn managed(out: &mut Checks) {
    let dir = if cfg!(target_os = "macos") {
        "/Library/Application Support/ClaudeCode"
    } else {
        "/etc/claude-code"
    };
    let mut files = vec![Path::new(dir).join("managed-settings.json")];
    if let Ok(rd) = std::fs::read_dir(Path::new(dir).join("managed-settings.d")) {
        let mut more: Vec<_> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "json"))
            .collect();
        more.sort();
        files.extend(more);
    }
    let mut found = false;
    for f in files {
        let Ok(b) = std::fs::read(&f) else { continue };
        found = true;
        let Some(v) = crate::hook::json::parse(&b) else {
            out.push((
                Level::Warn,
                format!("managed settings {} is not valid JSON", f.display()),
            ));
            continue;
        };
        for key in ["disableAllHooks", "allowManagedHooksOnly"] {
            if v.get(key) == Some(&crate::hook::json::Value::Bool(true)) {
                out.push((
                    Level::Fail,
                    format!(
                        "managed settings set {key}: keygent's hooks don't run ({})",
                        f.display()
                    ),
                ));
            }
        }
    }
    if !found {
        out.push((
            Level::Ok,
            "no managed Claude Code settings file (MDM profiles not checked)".into(),
        ));
    }
}

fn disk_encryption(out: &mut Checks) {
    #[cfg(target_os = "macos")]
    {
        let on = std::process::Command::new("/usr/bin/fdesetup")
            .arg("status")
            .output()
            .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("FileVault is On"));
        out.push(if on {
            (Level::Ok, "disk encryption: FileVault on".into())
        } else {
            (
                Level::Warn,
                "disk encryption: FileVault off — swap and sleep images can hold memory".into(),
            )
        });
    }
    #[cfg(target_os = "linux")]
    {
        let crypt = std::fs::read_dir("/sys/block").ok().is_some_and(|rd| {
            rd.flatten().any(|e| {
                std::fs::read_to_string(e.path().join("dm/uuid"))
                    .is_ok_and(|u| u.starts_with("CRYPT-"))
            })
        });
        out.push(if crypt {
            (
                Level::Ok,
                "disk encryption: a dm-crypt (LUKS) device is active".into(),
            )
        } else {
            (
                Level::Warn,
                "disk encryption: no dm-crypt device found — swap and hibernation can hold memory"
                    .into(),
            )
        });
    }
}

pub fn doctor(a: Args) -> Result<()> {
    if !a.pos.is_empty() {
        return Err(Error::Usage("keygent doctor [--report]"));
    }
    let mut out: Checks = Vec::new();
    let exe = std::env::current_exe()?;
    out.push((
        Level::Ok,
        format!("binary: {} ({})", exe.display(), env!("CARGO_PKG_VERSION")),
    ));
    let d = platform::dirs()?;
    out.push(if Vault::exists(&d) {
        (Level::Ok, format!("vault: {}", d.data.display()))
    } else {
        (Level::Warn, "no vault yet — run 'keygent init'".into())
    });
    dir_ok(&mut out, "data dir", &d.data);
    dir_ok(&mut out, "state dir", &d.state);
    dir_ok(&mut out, "runtime dir", &d.run);
    broker(&mut out, &d);
    super::integrate::checks(&mut out);
    managed(&mut out);
    disk_encryption(&mut out);

    let mut text = String::new();
    if a.has("--report") {
        text.push_str(&format!(
            "keygent doctor report · keygent {} · {} {}\n",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS,
            std::env::consts::ARCH
        ));
    }
    for (i, (lvl, msg)) in out.iter().enumerate() {
        let tag = match lvl {
            Level::Ok => "ok  ",
            Level::Warn => "warn",
            Level::Fail => "FAIL",
        };
        text.push_str(&format!("{:>2} {tag} {msg}\n", i.saturating_add(1)));
    }
    let _ = std::io::stdout().write_all(text.as_bytes());
    if out.iter().any(|(l, _)| *l == Level::Fail) {
        return Err(Error::Exit(1));
    }
    Ok(())
}
