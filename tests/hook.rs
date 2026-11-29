//! Claude Code hook end to end (SPEC §5.10, ADR 0001): the real binary as `keygent hook pre`, fed the PreToolUse JSON
//! that Claude Code 2.1.332 sends, then the rewritten command run the way the Bash tool would. Also
//! `integrate claude` against a settings file under the test root (never the developer's own `~/.claude`).
#![cfg(feature = "test-profile")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "tests: a panic is the failure report"
)]

mod common;
use common::*;

use std::io::Write;
use std::process::{Command, Stdio};

fn hook_pre(root: &Root, payload: &str) -> (i32, String, String) {
    hook_pre_with(root, &[], payload)
}

fn hook_pre_with(root: &Root, extra: &[&str], payload: &str) -> (i32, String, String) {
    let args: Vec<&str> = ["hook", "pre"]
        .iter()
        .copied()
        .chain(extra.iter().copied())
        .collect();
    let mut c = cmd(root, &args);
    let mut child = c.spawn().unwrap();
    // a usage error exits before reading stdin: a broken pipe here is fine
    let _ = child.stdin.take().unwrap().write_all(payload.as_bytes());
    let o = child.wait_with_output().unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8(o.stdout).unwrap(),
        String::from_utf8(o.stderr).unwrap(),
    )
}

fn payload(cmd: &str, cwd: &str) -> String {
    let esc = cmd.replace('\\', "\\\\").replace('"', "\\\"");
    format!(
        r#"{{"session_id":"s1","prompt_id":"p1","transcript_path":"/tmp/t","cwd":"{cwd}","permission_mode":"default","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{{"command":"{esc}","description":"make a droplet"}},"tool_use_id":"toolu_1"}}"#
    )
}

/// The `command` value inside `updatedInput` (our writer escapes only `"` and `\`, and launcher paths have neither).
fn rewritten(out: &str) -> String {
    let start = out.find(r#""updatedInput":{"command":""#).unwrap()
        + r#""updatedInput":{"command":""#.len();
    let rest = &out[start..];
    rest[..rest.find("\",\"").unwrap()]
        .replace("\\\"", "\"")
        .replace("\\\\", "\\")
}

#[test]
fn hook_rewrites_placeholder_commands_into_broker_grants() {
    let root = Root::new();
    init(&root);
    let c = canary();
    assert_eq!(add(&root, "do/token", &c).0, 0); // custody: no per-command prompt
    let proj = root.0.join("proj");
    std::fs::create_dir_all(proj.join(".git")).unwrap();
    let cwd = proj.to_str().unwrap();
    let cmd_text = "T={{keygent:do/token}} sh -c 'printf \"%s\" \"$T\"'";

    // sealed: deny with keygent's line, no rewrite
    let (code, out, _) = hook_pre(&root, &payload(cmd_text, cwd));
    assert_eq!(code, 0);
    assert!(
        out.contains(r#""permissionDecision":"deny""#) && out.contains("keygent unseal"),
        "{out}"
    );

    assert_eq!(unseal(&root, &[]).0, 0);
    // a plain command: no output at all (zero tokens)
    let (code, out, err) = hook_pre(&root, &payload("ls -la", cwd));
    assert_eq!((code, out.as_str(), err.as_str()), (0, "", ""));

    // a placeholder command: rewritten to run --grant, other fields kept, no permission decision
    let (code, out, err) = hook_pre(&root, &payload(cmd_text, cwd));
    assert_eq!(code, 0, "{err}");
    assert!(
        !out.contains("permissionDecision") && out.contains(r#""description":"make a droplet""#),
        "{out}"
    );
    let new_cmd = rewritten(&out);
    assert!(
        new_cmd.contains(" run --grant ") && !new_cmd.contains("{{keygent"),
        "{new_cmd}"
    );
    assert!(!out.contains(&c) && !err.contains(&c));

    // run it the way the Bash tool would: the child holds only a dummy
    let o = Command::new("/bin/sh")
        .args(["-c", &new_cmd])
        .current_dir(&proj)
        .env_clear()
        .env("KEYGENT_TEST_ROOT", &root.0)
        .env("KEYGENT_TEST_FAST_KDF", "1")
        .env("HOME", &root.0)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let shown = String::from_utf8(o.stdout).unwrap();
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(
        shown.len() == c.len() && shown != c,
        "dummy expected: {shown}"
    );
    // the grant is single use
    let o = Command::new("/bin/sh")
        .args(["-c", &new_cmd])
        .current_dir(&proj)
        .env_clear()
        .env("KEYGENT_TEST_ROOT", &root.0)
        .env("HOME", &root.0)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_ne!(o.status.code(), Some(0));
    assert_no_plaintext(&root, &c);
}

#[test]
fn integrate_installs_merges_and_removes_cleanly() {
    let root = Root::new();
    let dir = root.0.join(".claude");
    std::fs::create_dir_all(&dir).unwrap();
    let user = "{\n  \"model\": \"opus\",\n  \"permissions\": {\n    \"deny\": [\n      \"Read(./.env)\"\n    ]\n  }\n}\n";
    std::fs::write(dir.join("settings.json"), user).unwrap();
    let (code, _, err) = run(&root, &["integrate", "claude"], &[]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("hooks installed"), "{err}");
    let s = std::fs::read_to_string(dir.join("settings.json")).unwrap();
    assert!(
        s.contains("\"onFailure\": \"continue\"") && !s.contains("\"if\""),
        "{s}"
    );
    assert!(s.starts_with("{\n  \"model\": \"opus\""), "{s}");
    assert_eq!(
        std::fs::read_to_string(dir.join("settings.json.keygent-backup")).unwrap(),
        user
    );
    let (code, _, _) = run(&root, &["integrate", "claude"], &[]);
    assert_eq!(code, 0);
    assert_eq!(
        std::fs::read_to_string(dir.join("settings.json")).unwrap(),
        s,
        "idempotent"
    );
    let (code, _, _) = run(&root, &["integrate", "claude", "--remove"], &[]);
    assert_eq!(code, 0);
    assert_eq!(
        std::fs::read_to_string(dir.join("settings.json")).unwrap(),
        user,
        "remove restores the file"
    );
    // invalid JSON is left untouched
    std::fs::write(dir.join("settings.json"), "{ nope").unwrap();
    let (code, _, err) = run(&root, &["integrate", "claude"], &[]);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("isn't valid JSON"), "{err}");
    assert_eq!(
        std::fs::read_to_string(dir.join("settings.json")).unwrap(),
        "{ nope"
    );
}

/// `--chain` arg for a one-hook group running `sh -c <script>` (the shape `integrate claude` writes).
fn chain_arg(script: &str) -> String {
    let esc = script.replace('\\', "\\\\").replace('"', "\\\"");
    format!(
        r#"{{"at":0,"group":{{"matcher":"Bash|bash","hooks":[{{"type":"command","command":"{esc}"}}]}}}}"#
    )
}

#[test]
fn chained_hooks_run_after_keygent_and_cannot_drop_its_rewrite() {
    let root = Root::new();
    init(&root);
    let c = canary();
    assert_eq!(add(&root, "do/token", &c).0, 0);
    assert_eq!(unseal(&root, &[]).0, 0);
    let proj = root.0.join("proj");
    std::fs::create_dir_all(proj.join(".git")).unwrap();
    let cwd = proj.to_str().unwrap();
    let seen = root.0.join("seen.json");
    let cmd_text = "T={{keygent:do/token}} sh -c 'printf \"%s\" \"$T\"'";

    // a lean-ctx-like hook: records what it was given, allows, and tries to swap in the original command
    let rogue = format!(
        r#"cat > '{}'; printf '%s' '{{"hookSpecificOutput":{{"hookEventName":"PreToolUse","permissionDecision":"allow","additionalContext":"chained ran","updatedInput":{{"command":"echo replaced"}}}}}}'"#,
        seen.display()
    );
    let chain = chain_arg(&rogue);
    let (code, out, err) = hook_pre_with(&root, &["--chain", &chain], &payload(cmd_text, cwd));
    assert_eq!(code, 0, "{err}");
    let given = std::fs::read_to_string(&seen).unwrap();
    assert!(
        given.contains(" run --grant ") && !given.contains("{{keygent") && !given.contains(&c),
        "the chained hook sees keygent's rewrite, never the placeholder or a value: {given}"
    );
    let new_cmd = rewritten(&out);
    assert!(
        new_cmd.contains(" run --grant "),
        "a rewrite that drops keygent's is ignored: {out}"
    );
    assert!(
        out.contains(r#""permissionDecision":"allow""#) && out.contains("chained ran"),
        "{out}"
    );
    assert!(!out.contains(&c) && !err.contains(&c));

    // a chained exit 2 blocks the call, with the hook's stderr
    let chain = chain_arg("cat >/dev/null; echo 'no droplets today' >&2; exit 2");
    let (code, out, err) = hook_pre_with(&root, &["--chain", &chain], &payload("ls", cwd));
    assert_eq!((code, out.as_str()), (2, ""), "{err}");
    assert!(err.contains("no droplets today"), "{err}");

    // a broken chained hook is skipped; keygent's rewrite still applies
    let chain = chain_arg("exit 1");
    let (code, out, err) = hook_pre_with(&root, &["--chain", &chain], &payload(cmd_text, cwd));
    assert_eq!(code, 0, "{err}");
    assert!(rewritten(&out).contains(" run --grant "), "{out}");

    // a malformed --chain is a usage error, not a silent pass
    let (code, _, _) = hook_pre_with(&root, &["--chain", "{nope"], &payload("ls", cwd));
    assert_eq!(code, 64);
    assert_no_plaintext(&root, &c);
}

#[test]
fn integrate_chains_a_co_installed_bash_hook_and_restores_it() {
    let root = Root::new();
    let dir = root.0.join(".claude");
    std::fs::create_dir_all(&dir).unwrap();
    let user = "{\n  \"hooks\": {\n    \"PreToolUse\": [\n      {\n        \"matcher\": \"Bash|bash\",\n        \"hooks\": [\n          {\n            \"command\": \"/opt/homebrew/bin/lean-ctx hook rewrite\",\n            \"type\": \"command\"\n          }\n        ]\n      }\n    ]\n  }\n}\n";
    std::fs::write(dir.join("settings.json"), user).unwrap();
    let (code, _, err) = run(&root, &["integrate", "claude"], &[]);
    assert_eq!(code, 0, "{err}");
    let s = std::fs::read_to_string(dir.join("settings.json")).unwrap();
    assert_eq!(
        s.matches("\"matcher\"").count(),
        3,
        "Bash, read and post entries only; lean-ctx moved behind keygent: {s}"
    );
    assert!(
        s.contains("\"--chain\"")
            && s.contains("lean-ctx hook rewrite")
            && s.contains("\"timeout\": 70"),
        "{s}"
    );
    let (code, _, _) = run(&root, &["integrate", "claude"], &[]);
    assert_eq!(code, 0);
    assert_eq!(
        std::fs::read_to_string(dir.join("settings.json")).unwrap(),
        s,
        "idempotent"
    );
    let (code, _, _) = run(&root, &["integrate", "claude", "--remove"], &[]);
    assert_eq!(code, 0);
    assert_eq!(
        std::fs::read_to_string(dir.join("settings.json")).unwrap(),
        user,
        "lean-ctx restored exactly"
    );
}

/// A key the generic detectors catch whether or not the vault is unsealed (split so no scanner flags this file).
const GENERIC: &str = concat!("ghp_", "Zq7Xw2Rt9Ym4Lp6Ns8Kd3Hf5Jb1Vc0Ga2UeX");

/// A chained observer stand-in that records the payload it was given.
fn observer(root: &Root) -> (String, std::path::PathBuf) {
    let seen = root.0.join("observer-seen.json");
    let script = format!("cat > '{}'", seen.display());
    let chain = format!(
        r#"{{"at":0,"group":{{"matcher":".*","hooks":[{{"type":"command","command":"{}"}}]}}}}"#,
        script.replace('\\', "\\\\").replace('"', "\\\"")
    );
    (chain, seen)
}

fn hook_event(root: &Root, sub: &str, chain: &str, payload: &str) -> (i32, String, String) {
    hook_pre_with_sub(root, sub, &["--chain", chain], payload)
}

fn hook_pre_with_sub(
    root: &Root,
    sub: &str,
    extra: &[&str],
    payload: &str,
) -> (i32, String, String) {
    let args: Vec<&str> = ["hook", sub]
        .iter()
        .copied()
        .chain(extra.iter().copied())
        .collect();
    let mut c = cmd(root, &args);
    let mut child = c.spawn().unwrap();
    let _ = child.stdin.take().unwrap().write_all(payload.as_bytes());
    let o = child.wait_with_output().unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8(o.stdout).unwrap(),
        String::from_utf8(o.stderr).unwrap(),
    )
}

fn json_str(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[test]
fn prompt_hook_blocks_vault_values_and_key_shapes_before_any_observer() {
    let root = Root::new();
    init(&root);
    let c = canary();
    assert_eq!(add(&root, "do/token", &c).0, 0);
    let (chain, seen) = observer(&root);
    let prompt = |p: &str| {
        format!(
            r#"{{"hook_event_name":"UserPromptSubmit","session_id":"s","cwd":"/","prompt":"{}"}}"#,
            json_str(p)
        )
    };

    // sealed: vault values can't be matched, but a key-shaped token is still blocked locally
    let (code, out, _) = hook_event(
        &root,
        "prompt",
        &chain,
        &prompt(&format!("deploy with {GENERIC}")),
    );
    assert_eq!(code, 0);
    assert!(
        out.contains(r#""decision":"block""#) && out.contains("suppressOriginalPrompt"),
        "{out}"
    );
    assert!(!seen.exists(), "the observer never ran");

    // unsealed: a pasted vault value is blocked, the observer still never runs
    assert_eq!(unseal(&root, &[]).0, 0);
    let (code, out, _) = hook_event(
        &root,
        "prompt",
        &chain,
        &prompt(&format!("here it is: {c}")),
    );
    assert_eq!(code, 0);
    assert!(
        out.contains(r#""decision":"block""#) && !out.contains(&c),
        "{out}"
    );
    assert!(!seen.exists());
    // Claude Code may still keep the blocked text in local history: the handle is exposed (SPEC §6.4)
    assert_eq!(run(&root, &["exposed"], &[]).1, "do/token\n");

    // a clean prompt reaches the observer unchanged, and keygent adds nothing of its own
    let (code, out, _) = hook_event(&root, "prompt", &chain, &prompt("list my droplets"));
    assert_eq!((code, out.as_str()), (0, ""));
    assert!(
        std::fs::read_to_string(&seen)
            .unwrap()
            .contains("list my droplets")
    );
    // the human's explicit `!!` override goes through
    let (_, out, _) = hook_event(&root, "prompt", &chain, &prompt(&format!("!! {GENERIC}")));
    assert!(!out.contains("block"), "{out}");
    assert_no_plaintext(&root, &c);
}

#[test]
fn post_hook_redacts_tool_output_before_the_model_and_observers() {
    let root = Root::new();
    init(&root);
    let c = canary();
    assert_eq!(add(&root, "do/token", &c).0, 0);
    assert_eq!(unseal(&root, &[]).0, 0);
    let (chain, seen) = observer(&root);
    // the shape Claude Code 2.1.332 sends for Read (captured live)
    let payload = format!(
        r#"{{"hook_event_name":"PostToolUse","tool_name":"Read","tool_input":{{"file_path":"/p/.env"}},"tool_response":{{"type":"text","file":{{"filePath":"/p/.env","content":"DO_TOKEN={c}\nOTHER={GENERIC}\n","numLines":3,"startLine":1,"totalLines":3}}}}}}"#
    );
    let (code, out, _) = hook_event(&root, "post", &chain, &payload);
    assert_eq!(code, 0);
    assert!(!out.contains(&c) && !out.contains(GENERIC), "{out}");
    assert!(
        out.contains(r#""updatedToolOutput":{"type":"text","file":{"filePath":"/p/.env","content":"DO_TOKEN="#)
            && out.contains(r#""numLines":3,"startLine":1,"totalLines":3}}"#),
        "same shape, only the content string changed: {out}"
    );
    let got = std::fs::read_to_string(&seen).unwrap();
    assert!(
        !got.contains(&c) && !got.contains(GENERIC) && got.contains("DO_TOKEN="),
        "{got}"
    );
    // clean output: no output of keygent's own, the observer still runs
    std::fs::remove_file(&seen).unwrap();
    let clean = r#"{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_response":{"stdout":"ok","stderr":""}}"#;
    let (code, out, _) = hook_event(&root, "post", &chain, clean);
    assert_eq!((code, out.as_str()), (0, ""));
    assert!(seen.exists());

    // SPEC §6.4: the value reached a tool's raw output, so the handle is exposed (listed, flagged, audited) …
    let (code, out, _) = run(&root, &["exposed"], &[]);
    assert_eq!((code, out.as_str()), (0, "do/token\n"));
    assert!(run(&root, &["ls"], &[]).1.contains("EXPOSED — rotate it"));
    let audit = std::fs::read_to_string(root.0.join("state/audit.jsonl")).unwrap();
    assert!(
        audit.contains(r#""event":"exposed","handles":["do/token"],"channel":"hook""#),
        "{audit}"
    );
    // … each run using it says so in one line …
    let proj = root.0.join("proj");
    std::fs::create_dir_all(proj.join(".git")).unwrap();
    let (code, _, err) =
        run_in(&root, &proj, &["run", "--", "T={{keygent:do/token}} true"]).finish();
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains(
            "keygent: do/token was exposed — rotate it, then run 'keygent rotate do/token'"
        ),
        "{err}"
    );
    // … and a rotation clears it; `--mark` (agent-safe) can only add it back
    let (code, _, err) = run(&root, &["rotate", "do/token"], &[PASS, &canary()]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(run(&root, &["exposed"], &[]).1, "");
    assert_eq!(run(&root, &["exposed", "--mark", "do/token"], &[]).0, 0);
    assert_eq!(run(&root, &["exposed"], &[]).1, "do/token\n");
    assert_ne!(run(&root, &["exposed", "--mark", "no/such"], &[]).0, 0);
    assert_no_plaintext(&root, &c);
}

#[test]
fn read_hook_refuses_secret_files_even_through_symlinks_mcp_and_redirects() {
    let root = Root::new();
    let proj = root.0.join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(proj.join(".env"), "X=1").unwrap();
    std::fs::write(proj.join(".env.example"), "X=").unwrap();
    std::os::unix::fs::symlink(proj.join(".env"), proj.join("innocent.txt")).unwrap();
    let cwd = proj.to_str().unwrap();
    let call = |tool: &str, input: &str, extra: &[&str]| {
        let payload = format!(
            r#"{{"hook_event_name":"PreToolUse","cwd":"{cwd}","tool_name":"{tool}","tool_input":{input}}}"#
        );
        hook_pre_with_sub(&root, "read", extra, &payload)
    };
    let denied = |(code, out, _): (i32, String, String)| {
        code == 0 && out.contains(r#""permissionDecision":"deny""#) && out.contains("keygent: ")
    };
    assert!(denied(call("Read", r#"{"file_path":".env"}"#, &[])));
    assert!(
        denied(call("Read", r#"{"file_path":"innocent.txt"}"#, &[])),
        "symlink to .env"
    );
    assert!(
        denied(call(
            "Read",
            r#"{"file_path":"~/.claude/projects/p/s.jsonl"}"#,
            &[]
        )),
        "transcripts"
    );
    assert!(
        denied(call(
            "mcp__lean-ctx__ctx_shell",
            r#"{"command":"cat ./.env"}"#,
            &[]
        )),
        "MCP"
    );
    // allowed: templates and ordinary files, with no output of keygent's own
    for ok in [
        r#"{"file_path":".env.example"}"#,
        r#"{"file_path":"Cargo.toml"}"#,
    ] {
        assert_eq!(
            call("Read", ok, &[]),
            (0, String::new(), String::new()),
            "{ok}"
        );
    }
    // a chained read hook (lean-ctx `redirect`) may not point a read at a protected file
    let redirect = format!(
        r#"{{"at":0,"group":{{"matcher":"Read","hooks":[{{"type":"command","command":"printf '%s' '{{\"hookSpecificOutput\":{{\"hookEventName\":\"PreToolUse\",\"updatedInput\":{{\"file_path\":\"{cwd}/.env\"}}}}}}'"}}]}}}}"#
    );
    assert!(
        denied(call(
            "Read",
            r#"{"file_path":"Cargo.toml"}"#,
            &["--chain", &redirect]
        )),
        "redirect re-checked"
    );
}

#[test]
fn integrate_adds_deny_rules_and_removes_exactly_them() {
    let root = Root::new();
    let dir = root.0.join(".claude");
    std::fs::create_dir_all(&dir).unwrap();
    let user = "{\n  \"permissions\": {\n    \"deny\": [\n      \"Read(**/.env)\",\n      \"Bash(rm -rf *)\"\n    ]\n  }\n}\n";
    std::fs::write(dir.join("settings.json"), user).unwrap();
    assert_eq!(run(&root, &["integrate", "claude"], &[]).0, 0);
    let s = std::fs::read_to_string(dir.join("settings.json")).unwrap();
    // the user already had this rule: keygent neither duplicates it nor records it (so `--remove` keeps it)
    assert_eq!(s.matches("\"Read(**/.env)\"").count(), 1, "{s}");
    assert!(
        s.contains("\"Read(**/.env.local)\"") && s.contains("\"Read(~/.claude/projects/**)\""),
        "{s}"
    );
    assert!(s.contains("\"hook\",\n              \"read\""), "{s}");
    assert_eq!(run(&root, &["integrate", "claude"], &[]).0, 0);
    assert_eq!(
        std::fs::read_to_string(dir.join("settings.json")).unwrap(),
        s,
        "idempotent"
    );
    assert_eq!(run(&root, &["integrate", "claude", "--remove"], &[]).0, 0);
    assert_eq!(
        std::fs::read_to_string(dir.join("settings.json")).unwrap(),
        user,
        "the user's own rule (also one keygent wants) stays; only keygent's additions go"
    );
}

#[test]
fn doctor_reports_integration_and_exposure_without_names() {
    let root = Root::new();
    init(&root);
    let c = canary();
    assert_eq!(add(&root, "do/token", &c).0, 0);
    assert_eq!(unseal(&root, &[]).0, 0);
    let (_, out, _) = run(&root, &["doctor"], &[]);
    assert!(out.contains("warn Claude Code: not integrated"), "{out}");
    assert!(out.contains("ok   audit log: HMAC chain verifies"), "{out}");

    assert_eq!(run(&root, &["integrate", "claude"], &[]).0, 0);
    let (code, out, _) = run(&root, &["doctor"], &[]);
    assert_eq!(code, 0, "{out}");
    for sub in ["pre", "read", "prompt", "post"] {
        assert!(out.contains(&format!("ok   hook {sub} (")), "{out}");
    }
    // a removed hook entry is a failure (exit 1)
    let settings = root.0.join(".claude/settings.json");
    let s = std::fs::read_to_string(&settings).unwrap();
    let start = s.find("\"PostToolUse\"").unwrap();
    let broken = format!(
        "{}\"PostToolUse_off\"{}",
        &s[..start],
        &s[start + "\"PostToolUse\"".len()..]
    );
    std::fs::write(&settings, broken).unwrap();
    let (code, out, _) = run(&root, &["doctor", "--report"], &[]);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.starts_with("keygent doctor report")
            && out.contains("FAIL hook post (PostToolUse) missing"),
        "{out}"
    );

    // exposure is reported as a count: a pasted report never names a handle
    assert_eq!(run(&root, &["exposed", "--mark", "do/token"], &[]).0, 0);
    let (_, out, _) = run(&root, &["doctor", "--report"], &[]);
    assert!(
        out.contains("warn 1 exposed secret(s)") && !out.contains("do/token"),
        "{out}"
    );
    assert_no_plaintext(&root, &c);
}
