//! Runs asked for from inside an OS sandbox (ADR 0032). The broker spawns children outside any sandbox, so a run
//! requested by a sandboxed process needs a human approval even when its grant would otherwise be automatic
//! (custody, allow rules). macOS: `sandbox-exec` with an allow-everything profile is enough for `sandbox_check`.
#![cfg(all(feature = "test-profile", target_os = "macos"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "tests: a panic is the failure report"
)]

mod common;
use common::*;

use std::process::{Command, Stdio};

const CMD: &str = "T={{keygent:do/token}} sh -c 'echo len=${#T}'";

#[test]
fn a_sandboxed_custody_run_waits_for_a_human() {
    let root = Root::new();
    init(&root);
    let c = canary();
    assert_eq!(add(&root, "do/token", &c).0, 0); // custody: normally no approval
    assert_eq!(unseal(&root, &[]).0, 0);
    let proj = root.0.join("proj");
    std::fs::create_dir_all(proj.join(".git")).unwrap();

    // outside a sandbox: runs at once
    let (code, out, err) = run_in(&root, &proj, &["run", "--", CMD]).finish();
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, format!("len={}\n", c.len()));

    // inside one: the same grant goes back to the queue until a human approves it
    let mut sb = Command::new("/usr/bin/sandbox-exec");
    sb.args(["-p", "(version 1)(allow default)"])
        .arg(env!("CARGO_BIN_EXE_keygent"))
        .args(["run", "--", CMD])
        .current_dir(&proj)
        .env_clear()
        .env("KEYGENT_TEST_ROOT", &root.0)
        .env("KEYGENT_TEST_FAST_KDF", "1")
        .env("HOME", &root.0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let s = Session::start_cmd(sb);
    assert!(
        wait_until(|| run(&root, &["pending"], &[]).1.contains("do/token")),
        "the sandboxed run was not queued"
    );
    approve(&root);
    let (code, out, err) = s.finish();
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, format!("len={}\n", c.len()));
    let audit = std::fs::read_to_string(root.0.join("state/audit.jsonl")).unwrap();
    assert!(audit.contains(r#""decision":"sandboxed""#), "{audit}");
    assert_no_plaintext(&root, &c);
}
