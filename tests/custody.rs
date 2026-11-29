//! Credential custody end to end (ADR 0022, step C1d): a real HTTPS server stands in for an API. The child gets only a
//! dummy and `KEYGENT_PROXY_URL`; the broker's proxy sends the real value only to the approved host.
//!
//! Needs `openssl`, `python3` and `curl` on the machine (skipped with a note otherwise). Run with
//! `cargo test --features test-profile --test custody`.
#![cfg(feature = "test-profile")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::print_stderr,
    clippy::arithmetic_side_effects,
    reason = "tests: a panic is the failure report"
)]

mod common;
use common::*;

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

fn have(tool: &str) -> bool {
    ["/usr/bin", "/bin", "/opt/homebrew/bin", "/usr/local/bin"]
        .iter()
        .any(|d| Path::new(d).join(tool).exists())
}

/// A throwaway CA and a `localhost` leaf signed by it (outside the keygent root).
fn certs(dir: &Path) {
    let sh = format!(
        "cd '{}' && \
         openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 1 \
           -subj '/CN=keygent test CA' -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign' && \
         openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout leaf.key -out leaf.csr -subj '/CN=localhost' && \
         printf 'subjectAltName=DNS:localhost,DNS:api.example.test\\nextendedKeyUsage=serverAuth\\n' > ext && \
         openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out leaf.pem -days 1 -extfile ext",
        dir.display()
    );
    let ok = Command::new("/bin/sh")
        .args(["-c", &sh])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success();
    assert!(ok, "openssl failed");
}

const SERVER: &str = r#"
import http.server, ssl, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        a = self.headers.get('Authorization', '')
        with open(sys.argv[3], 'a') as f:
            f.write(self.path + ' ' + a + '\n')
        body = ('auth=' + a).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
srv = http.server.HTTPServer(('127.0.0.1', 0), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(sys.argv[1], sys.argv[2])
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
print(srv.server_address[1], flush=True)
srv.serve_forever()
"#;

/// The stand-in API: returns (process, port, path of its request log).
fn api(dir: &Path) -> (Child, u16, PathBuf) {
    let log = dir.join("seen.txt");
    let mut c = Command::new("python3")
        .args(["-c", SERVER])
        .arg(dir.join("leaf.pem"))
        .arg(dir.join("leaf.key"))
        .arg(&log)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(c.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    (c, line.trim().parse().unwrap(), log)
}

struct Killed(Child);
impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn custody_sends_the_value_only_to_the_approved_host() {
    if !["openssl", "python3", "curl"].iter().all(|t| have(t)) {
        eprintln!("skip: needs openssl, python3 and curl");
        return;
    }
    let side = Root::new(); // the "internet": certs and the API's request log, outside the keygent root
    certs(&side.0);
    let (server, port, seen) = api(&side.0);
    let _server = Killed(server);

    let root = Root::new();
    init(&root);
    let c = canary();
    assert_eq!(add(&root, "do/token", &c).0, 0);
    let (code, _, err) = run(
        &root,
        &["edit", "do/token", "--allow-host", "localhost"],
        &[PASS, "y"],
    );
    assert_eq!(code, 0, "{err}");
    let (_, out, _) = run(&root, &["unseal"], &[PASS]);
    assert!(out.is_empty());
    let (_, out, _) = run(&root, &["ls"], &[]);
    assert_eq!(out, "do/token  $DO_TOKEN  approve  custody → localhost\n");
    // test-profile only: the proxy dials this local server for any host, trusting only its CA
    std::fs::write(root.0.join("state/test-upstream"), port.to_string()).unwrap();
    std::fs::copy(
        side.0.join("ca.pem"),
        root.0.join("state/test-upstream-ca.pem"),
    )
    .unwrap();
    let proj = root.0.join("proj");
    std::fs::create_dir_all(proj.join(".git")).unwrap();

    // 1. no approval prompt; the child holds a dummy; the API receives the real value; the echo comes back redacted
    let cmd = "T={{keygent:do/token}} sh -c 'printf \"dummy=%s\\n\" \"$T\"; \
               curl -s \"$KEYGENT_PROXY_URL/localhost/v2/account\" -H \"Authorization: Bearer $T\"'";
    let (code, out, err) = Session::start_cmd({
        let mut x = common::cmd(&root, &["run", "--", cmd]);
        x.current_dir(&proj);
        x
    })
    .finish();
    assert_eq!(code, 0, "{err}");
    let dummy = out
        .lines()
        .next()
        .and_then(|l| l.strip_prefix("dummy="))
        .unwrap()
        .to_owned();
    assert_eq!(dummy.len(), c.len());
    assert_ne!(dummy, c);
    assert!(
        out.contains("auth=Bearer ‹keygent:do/token›"),
        "the API's echo of the value is redacted: {out}"
    );
    let log = std::fs::read_to_string(&seen).unwrap();
    assert_eq!(
        log,
        format!("/v2/account Bearer {c}\n"),
        "API got the value"
    );

    // 2. a tool that bypasses the proxy only ever sends the dummy
    let bypass = format!(
        "T={{{{keygent:do/token}}}} sh -c 'curl -sk https://localhost:{port}/direct -H \"Authorization: Bearer $T\"'"
    );
    let (code, _, err) = Session::start_cmd({
        let mut x = common::cmd(&root, &["run", "--", &bypass]);
        x.current_dir(&proj);
        x
    })
    .finish();
    assert_eq!(code, 0, "{err}");
    let log = std::fs::read_to_string(&seen).unwrap();
    let direct = log.lines().find(|l| l.starts_with("/direct")).unwrap();
    assert!(!direct.contains(&c), "bypass leaked the value: {direct}");

    // 3. every proxied request is audited (host, handle, count); no file under the root holds the value
    let audit = std::fs::read_to_string(root.0.join("state/audit.jsonl")).unwrap();
    assert!(
        audit.contains("\"event\":\"egress\"")
            && audit.contains("\"decision\":\"forwarded\"")
            && audit.contains("\"host\":\"localhost\"")
            && audit.contains("\"requests\":1"),
        "{audit}"
    );
    assert_no_plaintext(&root, &c);

    // 4. with the host removed, nothing is forwarded
    let (code, _, err) = run(
        &root,
        &["edit", "do/token", "--remove-host", "localhost"],
        &[PASS, "y"],
    );
    assert_eq!(code, 0, "{err}");
    let before = std::fs::read_to_string(&seen).unwrap();
    let (code, out, err) = Session::start_cmd({
        let mut x = common::cmd(&root, &["run", "--", cmd]);
        x.current_dir(&proj);
        x
    })
    .finish();
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("no host is approved"), "{out}");
    assert_eq!(std::fs::read_to_string(&seen).unwrap(), before);
}

/// PR #14 review fixes: a mixed command (custody + non-custody secret) needs approval and the custody secret still only
/// reaches the child as a dummy; a value with control bytes never uses custody.
#[test]
fn mixed_commands_need_approval_and_keep_dummies() {
    let root = Root::new();
    init(&root);
    let (c_custody, c_plain) = (canary(), canary());
    assert_eq!(add(&root, "do/token", &c_custody).0, 0);
    let (code, _, err) = run(
        &root,
        &["add", "db/pass", "--no-custody"],
        &[PASS, &c_plain],
    );
    assert_eq!(code, 0, "{err}");
    // a value with a carriage return defaults to no custody; forcing custody on is refused at run time
    let f = root.0.join("cr.txt");
    std::fs::write(&f, format!("{}\rX-Injected: 1", canary())).unwrap();
    let (code, _, err) = run(
        &root,
        &[
            "add",
            "cr/val",
            "--from-file",
            f.to_str().unwrap(),
            "--delete",
        ],
        &[PASS],
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(unseal(&root, &[]).0, 0);
    let (_, out, _) = run(&root, &["ls"], &[]);
    assert!(
        out.contains("cr/val  $CR_VAL  approve\n")
            && out.contains("do/token  $DO_TOKEN  approve  custody"),
        "{out}"
    );
    let proj = root.0.join("proj");
    std::fs::create_dir_all(proj.join(".git")).unwrap();

    let cmd = "T={{keygent:do/token}} P={{keygent:db/pass}} sh -c 'printf \"%s|%s\" \"$T\" \"$P\"'";
    let mut s = run_in(&root, &proj, &["run", "--", cmd]);
    s.expect(WAITING);
    approve(&root);
    let (code, out, err) = s.finish();
    assert_eq!(code, 0, "{err}");
    let (t, p) = out.split_once('|').unwrap();
    assert!(
        t.len() == c_custody.len() && t != c_custody,
        "custody secret stays a dummy: {out}"
    );
    assert_eq!(
        p, "‹keygent:db/pass›",
        "the approved plain secret is real (and redacted): {out}"
    );

    let (code, _, err) = run(&root, &["edit", "cr/val", "--custody", "on"], &[PASS, "y"]);
    assert_eq!(code, 0, "{err}");
    let s = run_in(&root, &proj, &["run", "--", "V={{keygent:cr/val}} true"]);
    let (code, _, err) = s.finish();
    assert_eq!(code, 77, "{err}");
    assert!(err.contains("has control bytes"), "{err}");
    assert_no_plaintext(&root, &c_custody);
    assert_no_plaintext(&root, &c_plain);
}

/// C1c: no host approved up front. The first call is refused with the next step, the broker queues
/// "allow do/token → host?", the human approves it with the passphrase, and the retry goes through.
#[test]
fn first_use_of_a_new_host_asks_the_human() {
    if !["openssl", "python3", "curl"].iter().all(|t| have(t)) {
        eprintln!("skip: needs openssl, python3 and curl");
        return;
    }
    let side = Root::new();
    certs(&side.0);
    let (server, port, seen) = api(&side.0);
    let _server = Killed(server);
    let root = Root::new();
    init(&root);
    let c = canary();
    assert_eq!(add(&root, "do/token", &c).0, 0);
    assert_eq!(unseal(&root, &[]).0, 0);
    std::fs::write(root.0.join("state/test-upstream"), port.to_string()).unwrap();
    std::fs::copy(
        side.0.join("ca.pem"),
        root.0.join("state/test-upstream-ca.pem"),
    )
    .unwrap();
    let proj = root.0.join("proj");
    std::fs::create_dir_all(proj.join(".git")).unwrap();
    let cmd = "T={{keygent:do/token}} sh -c 'curl -s \"$KEYGENT_PROXY_URL/api.example.test/v2/account\" -H \"Authorization: Bearer $T\"'";
    let go = || {
        let mut x = common::cmd(&root, &["run", "--", cmd]);
        x.current_dir(&proj);
        Session::start_cmd(x).finish()
    };
    // 1. refused, nothing sent, the next step named
    let (code, out, err) = go();
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("not approved for that host") && out.contains("keygent approve"),
        "{out}"
    );
    assert!(!seen.exists() || std::fs::read_to_string(&seen).unwrap().is_empty());
    // 2. the human sees exactly which secret and host
    let (_, pending, _) = run(&root, &["pending"], &[]);
    assert!(
        pending.contains("allow do/token → https://api.example.test"),
        "{pending}"
    );
    approve(&root);
    let (_, out, _) = run(&root, &["ls"], &[]);
    assert_eq!(
        out,
        "do/token  $DO_TOKEN  approve  custody → api.example.test\n"
    );
    // 3. the retry goes through with the real value; the approval is audited
    let (code, out, err) = go();
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("auth=Bearer ‹keygent:do/token›"), "{out}");
    assert_eq!(
        std::fs::read_to_string(&seen).unwrap(),
        format!("/v2/account Bearer {c}\n")
    );
    let audit = std::fs::read_to_string(root.0.join("state/audit.jsonl")).unwrap();
    assert!(
        audit.contains("\"event\":\"host_allow\"")
            && audit.contains("\"host\":\"api.example.test\""),
        "{audit}"
    );
    assert_no_plaintext(&root, &c);
}

// ---------------------------------------------------------------- native approval (SPEC §4.3, ADR 0024)
//
// Under `test-profile` the `keygent __uv` helper answers from `<root>/test-uv` (`y`, `n`, `wait`) and records the
// text it was asked to show (and `cancelled` when withdrawn) in `<root>/test-uv-seen`: no real dialog is raised.

/// A custody vault whose proxy points at the stand-in API, and the curl command that uses it.
fn host_setup(side: &Root, port: u16) -> (Root, String, PathBuf) {
    let root = Root::new();
    init(&root);
    let c = canary();
    assert_eq!(add(&root, "do/token", &c).0, 0);
    assert_eq!(unseal(&root, &[]).0, 0);
    std::fs::write(root.0.join("state/test-upstream"), port.to_string()).unwrap();
    std::fs::copy(
        side.0.join("ca.pem"),
        root.0.join("state/test-upstream-ca.pem"),
    )
    .unwrap();
    let proj = root.0.join("proj");
    std::fs::create_dir_all(proj.join(".git")).unwrap();
    (root, c, proj)
}

const CURL: &str = "T={{keygent:do/token}} sh -c 'curl -s \"$KEYGENT_PROXY_URL/api.example.test/v2/account\" -H \"Authorization: Bearer $T\"'";

fn go(root: &Root, proj: &Path) -> (i32, String, String) {
    let mut x = common::cmd(root, &["run", "--", CURL]);
    x.current_dir(proj);
    Session::start_cmd(x).finish()
}

fn uv_seen(root: &Root) -> String {
    std::fs::read_to_string(root.0.join("test-uv-seen")).unwrap_or_default()
}

fn ls(root: &Root) -> String {
    run(root, &["ls"], &[]).1
}

#[test]
fn native_prompt_approves_a_first_use_host_with_broker_text() {
    if !["openssl", "python3", "curl"].iter().all(|t| have(t)) {
        eprintln!("skip: needs openssl, python3 and curl");
        return;
    }
    let side = Root::new();
    certs(&side.0);
    let (server, port, seen) = api(&side.0);
    let _server = Killed(server);
    let (root, c, proj) = host_setup(&side, port);
    std::fs::write(root.0.join("test-uv"), "y").unwrap();
    let (code, out, err) = go(&root, &proj);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("not approved for that host"), "{out}");
    // the broker raised the prompt with its own text, and the verified answer stored the host
    assert!(
        wait_until(|| ls(&root).contains("custody → api.example.test")),
        "{}",
        ls(&root)
    );
    let text = uv_seen(&root);
    assert!(
        text.starts_with(
            "let do/token be sent to https://api.example.test by the custody proxy from now on  [grant "
        ),
        "{text}"
    );
    let (code, out, err) = go(&root, &proj);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("auth=Bearer ‹keygent:do/token›"), "{out}");
    assert_eq!(
        std::fs::read_to_string(&seen).unwrap(),
        format!("/v2/account Bearer {c}\n")
    );
    let audit = std::fs::read_to_string(root.0.join("state/audit.jsonl")).unwrap();
    assert!(
        audit.contains("\"event\":\"host_allow\"") && audit.contains("\"channel\":\"native\""),
        "{audit}"
    );
    assert!(!text.contains(&c));
    assert_no_plaintext(&root, &c);
}

#[test]
fn native_no_denies_and_a_terminal_decision_withdraws_the_prompt() {
    if !["openssl", "python3", "curl"].iter().all(|t| have(t)) {
        eprintln!("skip: needs openssl, python3 and curl");
        return;
    }
    let side = Root::new();
    certs(&side.0);
    let (server, port, _seen) = api(&side.0);
    let _server = Killed(server);
    let (root, _c, proj) = host_setup(&side, port);
    // "no" at the prompt: denied and audited, the host stays unapproved
    std::fs::write(root.0.join("test-uv"), "n").unwrap();
    let _ = go(&root, &proj);
    let audit = || std::fs::read_to_string(root.0.join("state/audit.jsonl")).unwrap();
    assert!(
        wait_until(|| audit().contains("\"decision\":\"denied\",")),
        "{}",
        audit()
    );
    assert!(!ls(&root).contains("→"), "{}", ls(&root));
    // the agent asks again: same request, so no new prompt (no prompt-fatigue loop after a Cancel)
    let before = uv_seen(&root);
    let _ = go(&root, &proj);
    std::thread::sleep(std::time::Duration::from_millis(1500));
    assert_eq!(
        uv_seen(&root),
        before,
        "a refused request is not shown again"
    );

    // the prompt is up ("wait") when the human approves in the terminal: the broker withdraws it (closes the
    // helper's stdin) and nothing it says afterwards counts. A different host is a different request.
    std::fs::write(root.0.join("test-uv"), "wait").unwrap();
    std::fs::remove_file(root.0.join("test-uv-seen")).unwrap();
    let _ = run(&root, &["deny", "--all"], &[]);
    let mut x = common::cmd(
        &root,
        &[
            "run",
            "--",
            &CURL.replace("api.example.test", "other.example.test"),
        ],
    );
    x.current_dir(&proj);
    let _ = Session::start_cmd(x).finish();
    assert!(
        wait_until(|| !uv_seen(&root).is_empty()),
        "prompt raised for the new host"
    );
    approve(&root);
    assert!(
        wait_until(|| uv_seen(&root).ends_with("cancelled\n")),
        "the broker closed the helper's stdin: {}",
        uv_seen(&root)
    );
    assert!(
        ls(&root).contains("custody → other.example.test"),
        "{}",
        ls(&root)
    );
    let a = audit();
    assert!(
        a.contains("\"channel\":\"terminal\"") && a.matches("\"channel\":\"native\"").count() == 1,
        "only the earlier deny came from the native prompt: {a}"
    );
}

#[test]
fn unbound_command_runs_are_never_prompted_natively() {
    let (root, _c, proj) = run_setup();
    std::fs::write(root.0.join("test-uv"), "y").unwrap();
    let mut s = run_in(
        &root,
        &proj,
        &["run", "--", "X={{keygent:svc/key}} printenv X"],
    );
    s.expect(WAITING);
    std::thread::sleep(std::time::Duration::from_millis(600));
    assert_eq!(
        uv_seen(&root),
        "",
        "unbound runs need the terminal, which shows everything"
    );
    approve(&root);
    let (code, out, err) = s.finish();
    assert_eq!((code, out.as_str()), (0, "‹keygent:svc/key›\n"), "{err}");
}

// ---------------------------------------------------------------- broker-side HTTP (K2b, ADR 0029)

/// One MCP `tools/call` to `keygent mcp` (initialize first), returning the JSON-RPC response line.
fn mcp_calls(root: &Root, cwd: &Path, calls: &[(&str, &str)]) -> Vec<String> {
    use std::io::Write;
    let mut c = common::cmd(root, &["mcp"]);
    c.current_dir(cwd).stderr(Stdio::null());
    let mut child = c.spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    writeln!(stdin, r#"{{"jsonrpc":"2.0","id":0,"method":"initialize","params":{{"protocolVersion":"2025-06-18"}}}}"#).unwrap();
    out.read_line(&mut line).unwrap();
    let mut replies = Vec::new();
    for (i, (name, args)) in calls.iter().enumerate() {
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":{},"method":"tools/call","params":{{"name":"{name}","arguments":{args}}}}}"#,
            i + 1
        )
        .unwrap();
        let mut r = String::new();
        out.read_line(&mut r).unwrap();
        replies.push(r);
    }
    drop(stdin);
    let _ = child.wait();
    replies
}

#[test]
fn broker_side_http_request_uses_the_value_only_for_approved_hosts() {
    if !["openssl", "python3"].iter().all(|t| have(t)) {
        eprintln!("skip: needs openssl and python3");
        return;
    }
    let side = Root::new();
    certs(&side.0);
    let (server, port, seen) = api(&side.0);
    let _server = Killed(server);
    let (root, c, proj) = host_setup(&side, port);
    let call = r#"{"url":"https://api.example.test/v2/account","headers":{"Authorization":"Bearer {{keygent:do/token}}"}}"#;
    // 1. a host nobody approved: refused, nothing sent, the human is asked
    let r = mcp_calls(&root, &proj, &[("http_request", call)]);
    assert!(
        r[0].contains("403") && r[0].contains("not approved for that host"),
        "{}",
        r[0]
    );
    assert!(!seen.exists() || std::fs::read_to_string(&seen).unwrap().is_empty());
    let (_, pending, _) = run(&root, &["pending"], &[]);
    assert!(
        pending.contains("allow do/token → https://api.example.test"),
        "{pending}"
    );
    approve(&root);
    // 2. approved: the API got the real value; the agent got the response with it redacted
    let r = mcp_calls(&root, &proj, &[("http_request", call)]);
    assert!(
        r[0].contains("200 OK") && r[0].contains("auth=Bearer ‹keygent:do/token›"),
        "{}",
        r[0]
    );
    // the result says what happened (live, without this the model read the redacted echo as "nothing was sent")
    assert!(
        r[0].contains("[keygent: sent to api.example.test with the real value of do/token"),
        "{}",
        r[0]
    );
    assert_eq!(
        std::fs::read_to_string(&seen).unwrap(),
        format!("/v2/account Bearer {c}\n")
    );
    assert!(!r[0].contains(&c));
    // 3. what the broker refuses before any network: secrets in the URL or body, non-https, header injection
    let r = mcp_calls(
        &root,
        &proj,
        &[
            (
                "http_request",
                r#"{"url":"https://api.example.test/?k={{keygent:do/token}}","headers":{"A":"{{keygent:do/token}}"}}"#,
            ),
            (
                "http_request",
                r#"{"url":"https://api.example.test/","headers":{"A":"{{keygent:do/token}}"},"body":"{{keygent:do/token}}"}"#,
            ),
            (
                "http_request",
                r#"{"url":"http://api.example.test/","headers":{"A":"{{keygent:do/token}}"}}"#,
            ),
            (
                "http_request",
                r#"{"url":"https://api.example.test/","headers":{"Host":"evil.example.net","A":"{{keygent:do/token}}"}}"#,
            ),
        ],
    );
    for x in &r {
        assert!(
            x.contains(r#""isError":true"#) && x.contains("http_request:"),
            "{x}"
        );
    }
    assert_eq!(
        std::fs::read_to_string(&seen).unwrap().lines().count(),
        1,
        "nothing else reached the API"
    );
    let audit = std::fs::read_to_string(root.0.join("state/audit.jsonl")).unwrap();
    assert!(
        audit.contains("\"event\":\"egress\"") && audit.contains("\"decision\":\"forwarded\""),
        "{audit}"
    );
    assert_no_plaintext(&root, &c);
}
