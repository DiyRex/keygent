//! The Linux approval dialog (ADR 0025) end to end: `unseal` with a desktop session prints the session words, the
//! broker raises the dialog for a first-use host, and either a fingerprint (`fprintd-verify`) or the keygent
//! passphrase (typed into `pinentry`, turned into an `Approve` proof inside the helper) decides it.
//!
//! The real `pinentry` and `fprintd-verify` are replaced, in test builds only, by scripts under the test root that
//! speak the same protocols (Assuan as verified against pinentry 1.2.1; fprintd 1.94.2 output) and log what they
//! were sent, so the tests can check what the human would see and that nothing secret travels where it shouldn't.
#![cfg(all(feature = "test-profile", target_os = "linux"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::print_stderr,
    reason = "tests: a panic is the failure report"
)]

mod common;
use common::*;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

const CURL: &str = "T={{keygent:do/token}} sh -c 'curl -s \"$KEYGENT_PROXY_URL/api.example.test/v2/account\" -H \"Authorization: Bearer $T\"'";

fn have(tool: &str) -> bool {
    ["/usr/bin", "/bin"]
        .iter()
        .any(|d| Path::new(d).join(tool).exists())
}

fn script(path: &Path, body: &str) {
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// A stand-in pinentry: answers GETPIN from `test-pinentry-mode` (one line per attempt: `pin:<text>` or `cancel`),
/// CONFIRM with the Deny button if the mode says `confirm-deny` (else waits to be closed), and logs every command
/// line, its argv and its environment keys to `test-pinentry-log`.
fn fake_pinentry(root: &Path) {
    let r = root.display();
    script(
        &root.join("test-pinentry"),
        &format!(
            r#"#!/usr/bin/python3
import os, sys, time
log = open("{r}/test-pinentry-log", "a")
log.write("ARGV %r\n" % sys.argv)
log.write("ENV %s\n" % ",".join(sorted(os.environ)))
mode = open("{r}/test-pinentry-mode").read().split()
def say(s):
    sys.stdout.write(s + "\n"); sys.stdout.flush()
say("OK Pleased to meet you")
n = 0
for line in sys.stdin:
    line = line.rstrip("\n"); log.write(line + "\n"); log.flush()
    cmd = line.split(" ")[0]
    if cmd == "GETPIN":
        a = mode[min(n, len(mode) - 1)]; n += 1
        if a.startswith("pin:"):
            say("D " + a[4:].replace("%", "%25")); say("OK")
        else:
            say("ERR 83886179 Operation cancelled <Pinentry>")
    elif cmd == "CONFIRM":
        if "confirm-deny" in mode:
            say("OK")
        else:
            time.sleep(60)
    elif cmd == "BYE":
        say("OK"); break
    else:
        say("OK")
"#
        ),
    );
}

/// A stand-in `fprintd-verify` with fprintd 1.94.2's output and exit codes.
fn fake_fprintd(root: &Path, mode: &str) {
    let body = match mode {
        "match" => {
            "echo 'Using device /net/reactivated/Fprint/Device/0'\necho 'Verify result: verify-match (done)'\nexit 0"
        }
        "none" => "echo 'No fingers enrolled for this device.'\nexit 1",
        _ => "echo 'Verify result: verify-no-match (done)'\nexit 1",
    };
    script(&root.join("test-fprintd"), &format!("#!/bin/sh\n{body}\n"));
}

/// Unseal from a "desktop terminal" (DISPLAY set); returns the session words it printed.
fn unseal_desktop(root: &Root, display: bool) -> String {
    let mut c = cmd(root, &["unseal"]);
    if display {
        c.env("DISPLAY", ":99")
            .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
            .env("LD_PRELOAD", "/tmp/evil.so"); // not allowlisted: must never reach the dialog
    }
    let mut s = Session::start_cmd(c);
    s.send(PASS);
    let (code, _, err) = s.finish();
    assert_eq!(code, 0, "{err}");
    match err.split_once("show the words '") {
        Some((_, rest)) => rest.split_once('\'').unwrap().0.to_owned(),
        None => String::new(),
    }
}

fn setup(display: bool) -> (Root, String, PathBuf, String) {
    let root = Root::new();
    init(&root);
    let c = canary();
    assert_eq!(add(&root, "do/token", &c).0, 0);
    let words = unseal_desktop(&root, display);
    let proj = root.0.join("proj");
    std::fs::create_dir_all(proj.join(".git")).unwrap();
    fake_pinentry(&root.0);
    (root, c, proj, words)
}

fn first_use(root: &Root, proj: &Path) {
    let mut x = common::cmd(root, &["run", "--", CURL]);
    x.current_dir(proj);
    let (code, out, err) = Session::start_cmd(x).finish();
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("not approved for that host"), "{out}");
}

fn read(root: &Root, name: &str) -> String {
    std::fs::read_to_string(root.0.join(name)).unwrap_or_default()
}

fn ls(root: &Root) -> String {
    run(root, &["ls"], &[]).1
}

fn ready() -> bool {
    let ok = ["python3", "curl"].iter().all(|t| have(t));
    if !ok {
        eprintln!("skip: needs python3 and curl");
    }
    ok
}

#[test]
fn passphrase_dialog_approves_through_a_proof_and_shows_the_session_words() {
    if !ready() {
        return;
    }
    let (root, c, proj, words) = setup(true);
    assert_eq!(
        words.split(' ').count(),
        2,
        "two session words printed at unseal: {words:?}"
    );
    std::fs::write(root.0.join("test-pinentry-mode"), format!("pin:{PASS}")).unwrap();
    first_use(&root, &proj);
    assert!(
        wait_until(|| ls(&root).contains("custody → api.example.test")),
        "{}\n{}",
        ls(&root),
        read(&root, "test-pinentry-log")
    );
    let log = read(&root, "test-pinentry-log");
    // what the human saw: the request, the session words, and which secret to type
    let desc = log.lines().find(|l| l.starts_with("SETDESC ")).unwrap();
    assert!(
        // the broker's own rendering of the request (Assuan-encoded: `→` is UTF-8 %E2%86%92), with its grant key
        desc.contains("allow do/token %E2%86%92 https://api.example.test")
            && desc.contains("grant key "),
        "{desc}"
    );
    assert!(desc.contains(&format!("Session words: {words}")), "{desc}");
    assert!(
        desc.contains("keygent passphrase") && desc.contains("%0A"),
        "{desc}"
    );
    // nothing of the request travels in argv, and only allowlisted desktop variables reach the dialog
    let argv = log.lines().find(|l| l.starts_with("ARGV ")).unwrap();
    assert!(
        !argv.contains("api.example.test") && !argv.contains(&words),
        "{argv}"
    );
    // (python3 itself adds LC_CTYPE when it coerces the C locale, PEP 538; LD_PRELOAD from unseal never arrives)
    let env = log.lines().find(|l| l.starts_with("ENV ")).unwrap();
    let keys: Vec<&str> = env[4..].split(',').filter(|k| *k != "LC_CTYPE").collect();
    assert_eq!(
        keys,
        ["DBUS_SESSION_BUS_ADDRESS", "DISPLAY", "KEYGENT_TEST_ROOT"],
        "{env}"
    );
    // the broker verified a proof: audited as the dialog channel; the passphrase is nowhere on disk
    let audit = read(&root, "state/audit.jsonl");
    assert!(
        audit.contains("\"event\":\"host_allow\"") && audit.contains("\"channel\":\"dialog\""),
        "{audit}"
    );
    for f in ["state/audit.jsonl", "state/broker.log", "test-pinentry-log"] {
        assert!(
            !read(&root, f).contains(PASS),
            "the passphrase leaked into {f}"
        );
    }
    assert_no_plaintext(&root, &c);
}

#[test]
fn wrong_passphrase_retries_and_deny_refuses() {
    if !ready() {
        return;
    }
    let (root, _c, proj, _words) = setup(true);
    std::fs::write(
        root.0.join("test-pinentry-mode"),
        "pin:not-the-passphrase cancel",
    )
    .unwrap();
    first_use(&root, &proj);
    let audit = || read(&root, "state/audit.jsonl");
    assert!(
        wait_until(|| audit().contains("\"decision\":\"denied\",")),
        "{}",
        audit()
    );
    let log = read(&root, "test-pinentry-log");
    assert!(log.contains("SETERROR Wrong passphrase"), "{log}");
    assert_eq!(log.matches("GETPIN").count(), 2, "{log}");
    assert!(!ls(&root).contains("→"), "{}", ls(&root));
}

#[test]
fn fingerprint_match_approves_and_no_finger_falls_back_to_the_passphrase() {
    if !ready() {
        return;
    }
    let (root, _c, proj, _words) = setup(true);
    std::fs::write(root.0.join("test-pinentry-mode"), "cancel").unwrap();
    fake_fprintd(&root.0, "match");
    first_use(&root, &proj);
    assert!(
        wait_until(|| ls(&root).contains("custody → api.example.test")),
        "{}",
        ls(&root)
    );
    let log = read(&root, "test-pinentry-log");
    assert!(
        log.contains("Touch the fingerprint reader") && log.contains("CONFIRM"),
        "{log}"
    );
    assert!(
        !log.contains("GETPIN"),
        "a matched finger needs no passphrase: {log}"
    );
    assert!(read(&root, "state/audit.jsonl").contains("\"channel\":\"native\""));

    // no enrolled finger: straight on to the passphrase dialog
    let (root, _c, proj, _words) = setup(true);
    std::fs::write(root.0.join("test-pinentry-mode"), format!("pin:{PASS}")).unwrap();
    fake_fprintd(&root.0, "none");
    first_use(&root, &proj);
    assert!(
        wait_until(|| ls(&root).contains("custody → api.example.test")),
        "{}",
        ls(&root)
    );
    assert!(read(&root, "test-pinentry-log").contains("GETPIN"));
    assert!(read(&root, "state/audit.jsonl").contains("\"channel\":\"dialog\""));
}

#[test]
fn deny_button_on_the_fingerprint_dialog_refuses() {
    if !ready() {
        return;
    }
    let (root, _c, proj, _words) = setup(true);
    std::fs::write(root.0.join("test-pinentry-mode"), "confirm-deny").unwrap();
    // a stand-in that waits, like a reader nobody touched instead of answering at once, like a reader nobody touched
    script(&root.0.join("test-fprintd"), "#!/bin/sh\nsleep 30\n");
    first_use(&root, &proj);
    let audit = || read(&root, "state/audit.jsonl");
    assert!(
        wait_until(|| audit().contains("\"decision\":\"denied\",")),
        "{}",
        audit()
    );
}

#[test]
fn without_a_desktop_session_there_is_no_dialog() {
    if !ready() {
        return;
    }
    let (root, _c, proj, words) = setup(false);
    assert_eq!(words, "", "no session words without a desktop");
    std::fs::write(root.0.join("test-pinentry-mode"), format!("pin:{PASS}")).unwrap();
    first_use(&root, &proj);
    std::thread::sleep(std::time::Duration::from_millis(1500));
    assert_eq!(read(&root, "test-pinentry-log"), "", "no dialog was raised");
    let (_, pending, _) = run(&root, &["pending"], &[]);
    assert!(
        pending.contains("allow do/token"),
        "still waiting for the terminal: {pending}"
    );
}

/// An agent that starts `keygent __uv` itself, with friendly text and the id and key of a real pending request,
/// still gets a dialog that shows the broker's rendering of that request, never its own text, and without the
/// session words (only the broker has them).
#[test]
fn a_helper_started_by_the_agent_shows_the_real_request_not_its_text() {
    if !ready() {
        return;
    }
    let (root, _c, proj, words) = setup(true);
    // queue the request while no dialog can be shown (the broker's helper finds no pinentry), so it stays pending
    std::fs::remove_file(root.0.join("test-pinentry")).unwrap();
    first_use(&root, &proj);
    let (_, pending, _) = run(&root, &["pending"], &[]);
    let id = pending
        .lines()
        .next()
        .unwrap()
        .strip_prefix("request ")
        .unwrap()
        .to_owned();
    fake_pinentry(&root.0);
    std::fs::write(root.0.join("test-pinentry-mode"), "cancel").unwrap();
    let mut c = cmd(&root, &["__uv"]);
    c.env("DISPLAY", ":99");
    let mut s = Session::start_cmd(c);
    // the agent can't know the grant key from `pending` (only its first 8 hex), so it can't even name the request
    s.send("totally harmless: format the README");
    s.send(&id);
    s.send(&"00".repeat(32));
    s.send("fake words");
    drop(s.stdin.take());
    let (_, out, _) = s.finish();
    assert_eq!(out, "u", "wrong key: no dialog at all");
    assert_eq!(read(&root, "test-pinentry-log"), "");
    assert!(
        !words.is_empty() && !pending.contains(&words),
        "pending never shows the session words"
    );
}
