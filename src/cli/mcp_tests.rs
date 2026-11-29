#![allow(clippy::unwrap_used, reason = "tests: a panic is the failure report")]
use super::*;

fn req(s: &str) -> Value {
    json::parse(s.as_bytes()).unwrap()
}

#[test]
fn initialize_negotiates_the_version_and_declares_tools() {
    let r = handle(&req(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#)).unwrap();
    let result = r.get("result").unwrap();
    assert_eq!(
        result.get("protocolVersion"),
        Some(&Value::str("2025-03-26"))
    );
    assert!(result.get("capabilities").unwrap().get("tools").is_some());
    // an unknown version gets the newest one this server speaks
    let r = handle(&req(r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}"#)).unwrap();
    assert_eq!(
        r.get("result").unwrap().get("protocolVersion"),
        Some(&Value::str(VERSIONS[0]))
    );
}

#[test]
fn notifications_get_no_reply_and_unknown_methods_an_error() {
    assert!(
        handle(&req(
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
        ))
        .is_none()
    );
    let r = handle(&req(
        r#"{"jsonrpc":"2.0","id":"a","method":"resources/list"}"#,
    ))
    .unwrap();
    assert_eq!(
        r.get("error").unwrap().get("code"),
        Some(&Value::Num("-32601".into()))
    );
    assert_eq!(r.get("id"), Some(&Value::str("a")), "string ids are echoed");
}

#[test]
fn tools_are_listed_with_strict_schemas() {
    let t = tools().compact();
    for name in ["list_handles", "run", "request_handle"] {
        assert!(t.contains(&format!(r#""name":"{name}""#)), "{t}");
    }
    assert!(
        t.contains(r#""additionalProperties":false"#) && t.contains(r#""required":["command"]"#)
    );
}

#[test]
fn bad_arguments_are_protocol_errors_never_broker_calls() {
    for (name, args) in [
        ("nope", r#"{}"#),
        ("run", r#"{}"#),
        ("run", r#"{"command":"ls","cwd":"relative/dir"}"#),
        ("run", r#"{"command":"ls","max_runtime_minutes":999}"#),
        ("run", r#"{"command":"ls","extra":1}"#),
        ("request_handle", r#"{"handle":1}"#),
    ] {
        let a = req(args);
        let e = call_tool(name, Some(&a)).unwrap_err();
        assert_eq!(e.0, -32602, "{name} {args}");
    }
}
