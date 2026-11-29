//! `keygent mcp`: a stdio MCP server (spec 2025-06-18, verified 2026-11-29) so any agent with MCP, not only Claude Code
//! with hooks, can use secrets without seeing them (K2, spike 08, ADR 0028).
//!
//! It is a thin client: every tool goes through the same broker requests as the CLI (`ls`, `run`, `request`), so
//! policy, approvals, custody and redaction stay in the broker. Nothing here holds a value (SPEC §4.2): `run` output
//! is redacted by the broker before it reaches this process. One JSON-RPC message per line; nothing but MCP messages on
//! stdout.
//!
//! **T2:** the agent can call these tools with any arguments, exactly as it can run `keygent run` from a shell; the
//! broker's checks are what hold. Tool results are agent-visible by design and carry no plaintext.

use super::grants::{await_decision, create_grant, request_handle, run_captured};
use crate::error::Error;
use crate::hook::json::{self, Value};
use crate::platform;
use crate::proto::msg::gstate;
use std::io::{BufRead, Write};

/// Protocol versions this server speaks (newest first); an unknown requested version gets the newest.
const VERSIONS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];
/// Per stream cap on a `run` result returned to the agent.
const RUN_CAP: usize = 256 * 1024;
const MAX_LINE: u64 = 1024 * 1024;

const INSTRUCTIONS: &str = "keygent keeps secret values out of your context. Call list_handles to see which secrets \
exist (names and descriptions, never values). To use one, call run with a shell command that names it as \
{{keygent:<handle>}} (or $ENV_NAME from list_handles): the value is injected into that command only, and its output \
comes back redacted. For an HTTPS API, http_request is better still: put {{keygent:<handle>}} in a header and no \
program ever holds the secret. For a Postgres or Redis database listed with db:read, db_query runs read-only queries the same way. Secrets listed as custody reach commands as realistic stand-ins of the same format (the real \
value is only added to requests to hosts the user approved), so a token-like value in run output is the stand-in, not \
a leak. If the secret you need isn't listed, call request_handle so the user can add it.";

fn obj(pairs: Vec<(&str, Value)>) -> Value {
    Value::Obj(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

fn schema(props: Vec<(&str, &str, &str)>, required: &[&str]) -> Value {
    obj(vec![
        ("type", Value::str("object")),
        (
            "properties",
            obj(props
                .into_iter()
                .map(|(name, ty, desc)| {
                    (
                        name,
                        obj(vec![
                            ("type", Value::str(ty)),
                            ("description", Value::str(desc)),
                        ]),
                    )
                })
                .collect()),
        ),
        (
            "required",
            Value::Arr(required.iter().map(|r| Value::str(r)).collect()),
        ),
        ("additionalProperties", Value::Bool(false)),
    ])
}

fn tools() -> Value {
    let tool = |name: &str, desc: &str, input: Value| {
        obj(vec![
            ("name", Value::str(name)),
            ("description", Value::str(desc)),
            ("inputSchema", input),
        ])
    };
    obj(vec![(
        "tools",
        Value::Arr(vec![
            tool(
                "list_handles",
                "List the secrets the user stored: handle, env name, mode, approved hosts and description. Never values.",
                schema(vec![], &[]),
            ),
            tool(
                "run",
                "Run a shell command that uses secrets as {{keygent:<handle>}} placeholders. The broker injects the \
                 values into this command only (after the user's approval when the secret needs one) and returns its \
                 output with every secret redacted.",
                schema(
                    vec![
                        (
                            "command",
                            "string",
                            "The shell command, with {{keygent:<handle>}} where a secret goes",
                        ),
                        (
                            "cwd",
                            "string",
                            "Absolute working directory (default: the server's)",
                        ),
                        (
                            "max_runtime_minutes",
                            "integer",
                            "Kill the command after this many minutes (default 30)",
                        ),
                    ],
                    &["command"],
                ),
            ),
            tool(
                "http_request",
                "Make an HTTPS API call with a secret, without any program holding it: put {{keygent:<handle>}} in a \
                 header (e.g. Authorization: Bearer {{keygent:stripe/test}}). keygent adds the value only for hosts \
                 the user approved for that secret (a new host is asked for once) and returns the response with \
                 secrets redacted. Secrets in the URL or body are refused.",
                obj(vec![
                    ("type", Value::str("object")),
                    (
                        "properties",
                        obj(vec![
                            (
                                "method",
                                obj(vec![
                                    ("type", Value::str("string")),
                                    (
                                        "description",
                                        Value::str(
                                            "GET (default), POST, PUT, PATCH, DELETE or HEAD",
                                        ),
                                    ),
                                ]),
                            ),
                            (
                                "url",
                                obj(vec![
                                    ("type", Value::str("string")),
                                    ("description", Value::str("https:// URL")),
                                ]),
                            ),
                            (
                                "headers",
                                obj(vec![
                                    ("type", Value::str("object")),
                                    (
                                        "additionalProperties",
                                        obj(vec![("type", Value::str("string"))]),
                                    ),
                                    (
                                        "description",
                                        Value::str(
                                            "Header name → value; secrets as {{keygent:<handle>}}",
                                        ),
                                    ),
                                ]),
                            ),
                            (
                                "body",
                                obj(vec![
                                    ("type", Value::str("string")),
                                    ("description", Value::str("Request body (no secrets)")),
                                ]),
                            ),
                        ]),
                    ),
                    (
                        "required",
                        Value::Arr(vec![Value::str("url"), Value::str("headers")]),
                    ),
                    ("additionalProperties", Value::Bool(false)),
                ]),
            ),
            tool(
                "db_query",
                "Run one read-only query against a database whose connection URL is the secret: SQL (SELECT, WITH, \
                 EXPLAIN, SHOW, TABLE or VALUES) for Postgres, or one read command (GET, HGETALL, SCAN, LRANGE…) \
                 for Redis. keygent connects itself, so neither you nor any program sees the credentials. Results \
                 come back with secrets redacted (max 500 rows or items). Only handles listed with db:read can be \
                 used.",
                schema(
                    vec![
                        (
                            "handle",
                            "string",
                            "The handle holding the postgres:// or redis:// URL",
                        ),
                        (
                            "query",
                            "string",
                            "One read-only SQL statement, or one Redis read command",
                        ),
                    ],
                    &["handle", "query"],
                ),
            ),
            tool(
                "request_handle",
                "Ask the user to add a secret that isn't listed yet. They add the value themselves; it never passes \
                 through you.",
                schema(
                    vec![
                        ("handle", "string", "The handle to create, e.g. stripe/test"),
                        ("reason", "string", "One line: what you need it for"),
                    ],
                    &["handle"],
                ),
            ),
        ]),
    )])
}

/// A tool result: one text block, `isError` for tool-level failures (MCP "tool execution errors").
fn text_result(text: String, is_error: bool) -> Value {
    obj(vec![
        (
            "content",
            Value::Arr(vec![obj(vec![
                ("type", Value::str("text")),
                ("text", Value::Str(text)),
            ])]),
        ),
        ("isError", Value::Bool(is_error)),
    ])
}

fn arg<'a>(args: Option<&'a Value>, k: &str) -> Option<&'a Value> {
    args.and_then(|a| a.get(k))
}

fn call_tool(name: &str, args: Option<&Value>) -> Result<Value, (i64, String)> {
    let bad = |m: &str| Err((-32602, m.to_owned()));
    // reject unknown arguments (schemas say additionalProperties: false)
    let allowed: &[&str] = match name {
        "list_handles" => &[],
        "run" => &["command", "cwd", "max_runtime_minutes"],
        "http_request" => &["method", "url", "headers", "body"],
        "db_query" => &["handle", "query"],
        "request_handle" => &["handle", "reason"],
        _ => return bad(&format!("Unknown tool: {name}")),
    };
    if let Some(Value::Obj(m)) = args
        && let Some((k, _)) = m.iter().find(|(k, _)| !allowed.contains(&k.as_str()))
    {
        return bad(&format!("Unknown argument: {k}"));
    }
    let d = match platform::dirs() {
        Ok(d) => d,
        Err(e) => return Ok(text_result(e.to_string(), true)),
    };
    let out = match name {
        "list_handles" => super::session::ls_text(&d).map(|t| {
            if t.is_empty() {
                "no secrets yet — call request_handle to ask the user for one".to_owned()
            } else {
                t
            }
        }),
        "run" => {
            let Some(command) = arg(args, "command").and_then(Value::as_str) else {
                return bad("run needs a string 'command'");
            };
            let cwd = match arg(args, "cwd") {
                None => std::env::current_dir()
                    .ok()
                    .and_then(|p| p.to_str().map(str::to_owned))
                    .unwrap_or_else(|| "/".into()),
                Some(Value::Str(c)) if c.starts_with('/') => c.clone(),
                Some(_) => return bad("run: 'cwd' must be an absolute path"),
            };
            let minutes = match arg(args, "max_runtime_minutes") {
                None => None,
                Some(Value::Num(n)) => match n.parse::<u64>() {
                    Ok(m) if (1..=240).contains(&m) => Some(m.saturating_mul(60)),
                    _ => return bad("run: 'max_runtime_minutes' must be 1–240"),
                },
                Some(_) => return bad("run: 'max_runtime_minutes' must be an integer"),
            };
            run_tool(&d, command, &cwd, minutes)
        }
        "http_request" => {
            // the broker validates everything (URL, headers, where secrets may go); here only the shape
            if !matches!(arg(args, "url"), Some(Value::Str(_)))
                || !matches!(arg(args, "headers"), Some(Value::Obj(_)))
            {
                return bad("http_request needs a string 'url' and an object 'headers'");
            }
            let req = args.map(Value::compact).unwrap_or_default();
            http_request(&d, &req)
        }
        "db_query" => {
            let (Some(h), Some(q)) = (
                arg(args, "handle").and_then(Value::as_str),
                arg(args, "query").and_then(Value::as_str),
            ) else {
                return bad("db_query needs a string 'handle' and a string 'query'");
            };
            return Ok(match super::grants::db_query(&d, h, q) {
                Ok((t, is_err)) => text_result(t, is_err),
                Err(e) => text_result(e.to_string(), true),
            });
        }
        "request_handle" => {
            let Some(h) = arg(args, "handle").and_then(Value::as_str) else {
                return bad("request_handle needs a string 'handle'");
            };
            let reason = match arg(args, "reason") {
                None => None,
                Some(Value::Str(r)) => Some(r.as_str()),
                Some(_) => return bad("request_handle: 'reason' must be a string"),
            };
            request_handle(&d, h, reason)
        }
        _ => return bad(&format!("Unknown tool: {name}")),
    };
    Ok(match out {
        Ok(t) => text_result(t, false),
        Err(Error::Exit(code)) => text_result(format!("exit {code}"), true),
        Err(e) => text_result(e.to_string(), true),
    })
}

fn http_request(d: &platform::Dirs, req: &str) -> crate::error::Result<String> {
    use crate::proto::frame::ty;
    use crate::proto::msg::{self, Class};
    let mut c = super::client::connect(d, Class::Run)?;
    c.no_read_timeout()?;
    let p = msg::encode_data(req.as_bytes(), None).map_err(|_| Error::TooLarge("1 MiB"))?;
    let f = c.request(ty::HTTP_REQUEST, &p)?;
    if f.ty != ty::OK {
        return Err(Error::BrokerUnverified);
    }
    let (out, _) = msg::decode_data(&f.payload, false).map_err(|_| Error::BrokerUnverified)?;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn run_tool(
    d: &platform::Dirs,
    command: &str,
    cwd: &str,
    secs: Option<u64>,
) -> crate::error::Result<String> {
    let (id, state) = create_grant(d, command, cwd, secs, None)?;
    if state == gstate::PENDING {
        // the human approves in their terminal, the native prompt or the console; this call waits (≤ 5 min)
        let _ = writeln!(std::io::stderr(), "{}", super::grants::WAITING);
    }
    await_decision(d, &id)?;
    let r = run_captured(d, &id, RUN_CAP)?;
    let mut t = format!("exit {}\n", r.code);
    t.push_str(&String::from_utf8_lossy(&r.stdout));
    if !r.stderr.is_empty() {
        if !t.ends_with('\n') {
            t.push('\n');
        }
        t.push_str("--- stderr ---\n");
        t.push_str(&String::from_utf8_lossy(&r.stderr));
    }
    if r.truncated {
        t.push_str("\n[keygent: output cut at 256 KiB per stream]");
    }
    // a custody stand-in looks like a real token on purpose (same format); say so, or agents report a false leak
    let used: Vec<String> = super::session::custody_handles(d)
        .unwrap_or_default()
        .into_iter()
        .filter(|h| command.contains(&format!("{{{{keygent:{h}}}}}")))
        .collect();
    if !used.is_empty() {
        t.push_str(&format!(
            "\n[keygent: {} under custody: the command got a stand-in of the same format, not the value; the real \
             value is only added to requests to approved hosts. Nothing leaked.]",
            used.join(", ")
        ));
    }
    Ok(t)
}

/// One request → its response (`None` for notifications).
fn handle(msg: &Value) -> Option<Value> {
    let id = msg.get("id").cloned()?;
    let method = msg
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let params = msg.get("params");
    let result: Result<Value, (i64, String)> = match method {
        "initialize" => {
            let asked = params
                .and_then(|p| p.get("protocolVersion"))
                .and_then(Value::as_str);
            let version = asked
                .filter(|v| VERSIONS.contains(v))
                .unwrap_or(VERSIONS[0]);
            Ok(obj(vec![
                ("protocolVersion", Value::str(version)),
                (
                    "capabilities",
                    obj(vec![(
                        "tools",
                        obj(vec![("listChanged", Value::Bool(false))]),
                    )]),
                ),
                (
                    "serverInfo",
                    obj(vec![
                        ("name", Value::str("keygent")),
                        ("version", Value::str(env!("CARGO_PKG_VERSION"))),
                    ]),
                ),
                ("instructions", Value::str(INSTRUCTIONS)),
            ]))
        }
        "ping" => Ok(obj(vec![])),
        "tools/list" => Ok(tools()),
        "tools/call" => match params.and_then(|p| p.get("name")).and_then(Value::as_str) {
            Some(name) => call_tool(name, params.and_then(|p| p.get("arguments"))),
            None => Err((-32602, "tools/call needs a tool name".into())),
        },
        _ => Err((-32601, format!("Method not found: {method}"))),
    };
    let mut resp = vec![("jsonrpc", Value::str("2.0")), ("id", id)];
    match result {
        Ok(r) => resp.push(("result", r)),
        Err((code, message)) => resp.push((
            "error",
            obj(vec![
                ("code", Value::Num(code.to_string())),
                ("message", Value::Str(message)),
            ]),
        )),
    }
    Some(obj(resp))
}

pub fn serve() -> crate::error::Result<()> {
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let mut out = std::io::stdout();
    loop {
        let mut line = Vec::new();
        if std::io::Read::take(&mut input, MAX_LINE).read_until(b'\n', &mut line)? == 0 {
            return Ok(()); // the client closed stdin: shut down
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let reply = match json::parse(line.trim_ascii()) {
            Some(msg) => handle(&msg),
            None => Some(obj(vec![
                ("jsonrpc", Value::str("2.0")),
                ("id", Value::Null),
                (
                    "error",
                    obj(vec![
                        ("code", Value::Num("-32700".into())),
                        ("message", Value::str("Parse error")),
                    ]),
                ),
            ])),
        };
        if let Some(r) = reply {
            // compact JSON escapes every newline: one message per line, as stdio requires
            writeln!(out, "{}", r.compact())?;
            out.flush()?;
        }
    }
}

#[cfg(test)]
#[path = "mcp_tests.rs"]
mod tests;
