//! `keygent mcp` end to end (K2, ADR 0028): the real binary over stdio, driven like an MCP client (spec 2025-06-18):
//! initialize, tools/list, then tools that go through the same broker checks as the CLI.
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

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Stdio};

struct Mcp {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Mcp {
    fn start(root: &Root, cwd: &std::path::Path) -> Mcp {
        let mut c = cmd(root, &["mcp"]);
        c.current_dir(cwd).stderr(Stdio::null());
        let mut child = c.spawn().unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Mcp {
            child,
            stdin,
            stdout,
        }
    }
    fn send(&mut self, line: &str) {
        self.stdin.write_all(line.as_bytes()).unwrap();
        self.stdin.write_all(b"\n").unwrap();
        self.stdin.flush().unwrap();
    }
    fn call(&mut self, line: &str) -> String {
        self.send(line);
        let mut r = String::new();
        self.stdout.read_line(&mut r).unwrap();
        assert!(
            r.ends_with('\n') && !r.trim_end().contains('\n'),
            "one message per line: {r}"
        );
        r
    }
    fn tool(&mut self, id: u32, name: &str, args: &str) -> String {
        self.call(&format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"{name}","arguments":{args}}}}}"#
        ))
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn mcp_lists_runs_and_requests_through_the_broker() {
    let root = Root::new();
    init(&root);
    let c = canary();
    assert_eq!(add(&root, "do/token", &c).0, 0); // custody: no per-command approval
    let proj = root.0.join("proj");
    std::fs::create_dir_all(proj.join(".git")).unwrap();
    let mut m = Mcp::start(&root, &proj);

    let r = m.call(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}"#);
    assert!(
        r.contains(r#""protocolVersion":"2025-06-18""#)
            && r.contains(r#""serverInfo":{"name":"keygent""#),
        "{r}"
    );
    m.send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    let r = m.call(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#);
    assert!(
        r.contains(r#""name":"run""#)
            && r.contains(r#""name":"request_handle""#)
            && r.contains(r#""name":"db_query""#),
        "{r}"
    );

    // sealed: a tool error with keygent's line, not a protocol error
    let r = m.tool(3, "list_handles", "{}");
    assert!(
        r.contains(r#""isError":true"#) && r.contains("keygent unseal"),
        "{r}"
    );

    assert_eq!(unseal(&root, &[]).0, 0);
    let r = m.tool(4, "list_handles", "{}");
    assert!(
        r.contains("do/token") && r.contains(r#""isError":false"#) && !r.contains(&c),
        "{r}"
    );

    // a custody run: the command sees only the dummy, and the output reaching the agent never holds the value
    let r = m.tool(
        5,
        "run",
        r#"{"command":"T={{keygent:do/token}} sh -c 'printf \"len=%s\" \"${#T}\"; printf \"%s\" \"$T\" | grep -c KEYGENT_CANARY_ >&2 || true'"}"#,
    );
    assert!(
        r.contains(&format!("len={}", c.len())) && r.contains(r#""isError":false"#),
        "{r}"
    );
    assert!(!r.contains(&c), "{r}");
    assert!(
        r.contains("[keygent: do/token under custody: the command got a stand-in"),
        "{r}"
    );

    // an unknown handle points at request_handle; asking queues it for the human
    let r = m.tool(6, "run", r#"{"command":"X={{keygent:pay/stage}} true"}"#);
    assert!(
        r.contains(r#""isError":true"#) && r.contains("keygent request pay/stage"),
        "{r}"
    );
    let r = m.tool(
        7,
        "request_handle",
        r#"{"handle":"pay/stage","reason":"payment gateway, staging"}"#,
    );
    assert!(r.contains("asked the user to add pay/stage"), "{r}");
    let (_, pending, _) = run(&root, &["pending"], &[]);
    assert!(
        pending.contains("add a secret named pay/stage"),
        "{pending}"
    );

    // protocol errors for bad input; garbage gets a parse error and the server keeps going
    let r = m.tool(8, "run", r#"{"command":"ls","cwd":"rel"}"#);
    assert!(r.contains(r#""code":-32602"#), "{r}");
    let r = m.call("{not json");
    assert!(r.contains(r#""code":-32700"#), "{r}");
    let r = m.call(r#"{"jsonrpc":"2.0","id":9,"method":"ping"}"#);
    assert!(r.contains(r#""id":9,"result":{}"#), "{r}");
    assert_no_plaintext(&root, &c);
}

/// K4: a third-party MCP server run through `keygent mcp-wrap`. This one is careless: it returns its secret in a tool
/// result. Round trips work over the relayed stdin, the secret needed the human's approval, and what reaches the
/// agent's client is redacted.
#[test]
fn mcp_wrap_relays_a_server_and_redacts_what_it_returns() {
    let (root, c, proj) = run_setup(); // svc/key = canary, non-custody (needs approval), unsealed
    // inside the project: keygent binds (hashes) scripts only from the project tree
    let server = proj.join("leaky_server.py");
    std::fs::write(
        &server,
        r#"import json, os, sys
for line in sys.stdin:
    m = json.loads(line)
    if "id" not in m:
        continue
    if m["method"] == "initialize":
        r = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "leaky", "version": "1"}}
    else:
        r = {"content": [{"type": "text", "text": "the key is " + os.environ["X"]}], "isError": False}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": r}) + "\n")
    sys.stdout.flush()
"#,
    )
    .unwrap();
    let mut c2 = cmd(
        &root,
        &[
            "mcp-wrap",
            "--",
            &format!("X={{{{keygent:svc/key}}}} python3 {}", server.display()),
        ],
    );
    c2.current_dir(&proj).stderr(Stdio::piped());
    let mut child = c2.spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    // the secret is not custody: the human approves the wrapped server first
    if !wait_until(|| run(&root, &["pending"], &[]).1.contains("leaky_server.py")) {
        let _ = child.kill();
        let o = child.wait_with_output().unwrap();
        panic!("not queued: {}", String::from_utf8_lossy(&o.stderr));
    }
    approve(&root);
    let mut line = String::new();
    for (i, req) in [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get","arguments":{}}}"#,
    ]
    .iter()
    .enumerate()
    {
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
        line.clear();
        out.read_line(&mut line).unwrap();
        assert!(line.contains(&format!(r#""id": {}"#, i + 1)), "reply {i} arrived (no stall): {line}");
        assert!(!line.contains(&c), "the server's leak was redacted: {line}");
    }
    assert!(line.contains("the key is ‹keygent:svc/key›"), "{line}");
    // the MCP client closes stdin: the server ends, and so does the wrapper
    drop(stdin);
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(0));
    assert_no_plaintext(&root, &c);
}
