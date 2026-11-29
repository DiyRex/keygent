//! `keygent mcp` end to end (K2, ADR 0028): the real binary over stdio, driven like an MCP client (spec 2025-06-18):
//! initialize, tools/list, then tools that go through the same broker checks as the CLI.
#![cfg(feature = "test-profile")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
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
        r.contains(r#""name":"run""#) && r.contains(r#""name":"request_handle""#),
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
