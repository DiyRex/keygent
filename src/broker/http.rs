//! Broker-side HTTP for agents (K2b, ADR 0029): `HttpRequest` makes an HTTPS call with custody secrets and returns
//! the redacted response, with **no child process** holding even a stand-in.
//!
//! The call goes through a one-shot custody proxy (ADR 0022) that the broker starts for it and talks to over loopback.
//! So every custody rule applies unchanged: the value goes only into a header, only to a host the human approved for
//! that handle (an unapproved host gets 403 and a queued "allow handle → host?" request, with the native prompt), and
//! the response comes back through the session redactor. This module only validates the request and fills headers with
//! stand-ins.
//!
//! **T2:** the agent chooses method, URL, headers and body, as it can with `curl` under a custody run; it can't choose
//! where a value goes (approved hosts only) or see it (stand-ins in, redacted response out).

use super::proxy::Cred;
use super::{Shared, lock};
use crate::crypto;
use crate::error::{Error, PolicyMsg, Result};
use crate::hook::json::{self, Value};
use crate::vault::index::Mode;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const METHODS: [&str; 6] = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"];
const MAX_HEADERS: usize = 50;
const MAX_BODY: usize = 1024 * 1024;
/// The response the agent gets is cut here (it is redacted before it is cut).
pub const MAX_RESPONSE: usize = 256 * 1024;
const TIMEOUT: Duration = Duration::from_secs(90);
/// Headers the broker sets itself (framing, routing) or that would let a request escape the proxy's rules.
const RESERVED: [&str; 9] = [
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "te",
    "upgrade",
    "proxy-authorization",
    "proxy-connection",
];

/// A validated request.
#[derive(Debug, PartialEq, Eq)]
pub struct HttpReq {
    pub method: String,
    pub host: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

fn bad(m: &'static str) -> Error {
    Error::Usage(m)
}

/// The handles named by `{{keygent:<handle>}}` in `s`.
fn placeholders(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(i) = rest.find("{{keygent:") {
        let after = rest.get(i.saturating_add(10)..).unwrap_or_default();
        match after.find("}}") {
            Some(j) => {
                out.push(after.get(..j).unwrap_or_default().to_owned());
                rest = after.get(j.saturating_add(2)..).unwrap_or_default();
            }
            None => break,
        }
    }
    out
}

/// Parse and validate the JSON request `{method, url, headers?: {name: value}, body?}`.
pub fn parse(b: &[u8]) -> Result<HttpReq> {
    let v = json::parse(b).ok_or(bad("http_request: invalid request"))?;
    let method = v
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("GET")
        .to_ascii_uppercase();
    if !METHODS.contains(&method.as_str()) {
        return Err(bad(
            "http_request: method must be GET, POST, PUT, PATCH, DELETE or HEAD",
        ));
    }
    let url = v
        .get("url")
        .and_then(Value::as_str)
        .ok_or(bad("http_request: 'url' is required"))?;
    let rest = url
        .strip_prefix("https://")
        .ok_or(bad("http_request: only https:// URLs"))?;
    let (authority, path) = match rest.find(['/', '?']) {
        Some(i) => (
            rest.get(..i).unwrap_or_default(),
            rest.get(i..).unwrap_or("/"),
        ),
        None => (rest, "/"),
    };
    let host = authority
        .strip_suffix(":443")
        .unwrap_or(authority)
        .to_ascii_lowercase();
    if host.is_empty()
        || !host.contains('.')
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(bad(
            "http_request: the URL needs a plain host name (no user@, no port but 443)",
        ));
    }
    let path = if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_owned()
    };
    if path.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || !placeholders(&path).is_empty()
        || !placeholders(url).is_empty()
    {
        return Err(bad(
            "http_request: bad URL path (no spaces, no secrets in the URL: put them in a header)",
        ));
    }
    let mut headers = Vec::new();
    match v.get("headers") {
        None => {}
        Some(Value::Obj(m)) => {
            if m.len() > MAX_HEADERS {
                return Err(bad("http_request: at most 50 headers"));
            }
            for (name, val) in m {
                let Some(val) = val.as_str() else {
                    return Err(bad("http_request: header values must be strings"));
                };
                let token = !name.is_empty()
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
                if !token || val.bytes().any(|b| b < 0x20 && b != b'\t' || b == 0x7f) {
                    return Err(bad("http_request: invalid header name or value"));
                }
                if RESERVED.contains(&name.to_ascii_lowercase().as_str()) {
                    return Err(bad(
                        "http_request: Host, Content-Length, Connection etc. are set by keygent",
                    ));
                }
                headers.push((name.clone(), val.to_owned()));
            }
        }
        Some(_) => return Err(bad("http_request: 'headers' must be an object of strings")),
    }
    let body = match v.get("body") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Str(s)) => s.as_bytes().to_vec(),
        Some(_) => return Err(bad("http_request: 'body' must be a string")),
    };
    if body.len() > MAX_BODY {
        return Err(Error::TooLarge("1 MiB"));
    }
    if !placeholders(&String::from_utf8_lossy(&body)).is_empty() {
        return Err(bad(
            "http_request: secrets go in headers only, never the body",
        ));
    }
    if !headers.iter().any(|(_, v)| !placeholders(v).is_empty()) {
        return Err(bad(
            "http_request: name a secret as {{keygent:<handle>}} in a header",
        ));
    }
    Ok(HttpReq {
        method,
        host,
        path,
        headers,
        body,
    })
}

/// Make the call; returns the redacted response (status line, headers, body), cut at `MAX_RESPONSE`.
pub fn execute(shared: &Arc<Shared>, req: &HttpReq) -> Result<Vec<u8>> {
    // credentials for the named handles: custody only, the same checks a run's bindings get
    let wanted: Vec<String> = req
        .headers
        .iter()
        .flat_map(|(_, v)| placeholders(v))
        .collect();
    let (creds, redactor) = super::server::with_state(shared, |st| {
        let mut creds: Vec<Cred> = Vec::new();
        for h in &wanted {
            if creds.iter().any(|c| &c.handle == h) {
                continue;
            }
            let r = st
                .vault
                .index
                .get(h)
                .ok_or_else(|| Error::Policy(PolicyMsg::UnknownHandle(h.clone())))?;
            if r.mode == Mode::Deny {
                return Err(Error::Policy(PolicyMsg::NotAllowed(h.clone())));
            }
            if !r.custody {
                // a non-custody value would have to leave the broker: that is `run`, with approval
                return Err(Error::Policy(PolicyMsg::NotAllowed(h.clone())));
            }
            let hosts = r.hosts.clone();
            let v = st.vault.read_entry(h).map_err(|_| Error::Internal(143))?;
            if v.expose().iter().any(|&c| c < 0x20 || c == 0x7f) {
                return Err(Error::Policy(PolicyMsg::CustodyMultiline(h.clone())));
            }
            let dummy = super::custody::dummy(v.expose()).map_err(|_| Error::Internal(150))?;
            creds.push(Cred {
                handle: h.clone(),
                dummy,
                value: v,
                hosts,
            });
        }
        Ok::<_, Error>((creds, st.redactor.clone()))
    })
    .ok_or(Error::Sealed)??;
    // the request as the proxy will see it: stand-ins where the agent wrote placeholders
    let mut head = format!("{} /", req.method);
    let token = crypto::random_hex::<16>().map_err(|_| Error::Internal(151))?;
    head.push_str(&format!(
        "{token}/{}{} HTTP/1.1\r\nHost: 127.0.0.1\r\n",
        req.host, req.path
    ));
    for (name, val) in &req.headers {
        let mut val = val.clone();
        for c in &creds {
            val = val.replace(
                &format!("{{{{keygent:{}}}}}", c.handle),
                &String::from_utf8_lossy(&c.dummy),
            );
        }
        head.push_str(&format!("{name}: {val}\r\n"));
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        req.body.len()
    ));
    let connect = super::proxy::connector(&shared.dirs.state).map_err(|_| Error::Internal(152))?;
    let egress: Arc<Mutex<Vec<super::proxy::Outcome>>> = Arc::default();
    let sink = egress.clone();
    let report: Arc<super::proxy::Report> = Arc::new(move |o| lock(&sink).push(o));
    let sh = shared.clone();
    let check: Arc<super::proxy::Check> =
        Arc::new(move |handle: &str, host: &str| super::server::check_host(&sh, handle, host));
    let proxy = super::proxy::start(token, creds, redactor, connect, report, Some(check))
        .map_err(|_| Error::Internal(153))?;
    let port = proxy.port();
    let result = (|| -> std::io::Result<Vec<u8>> {
        let mut s = TcpStream::connect(("127.0.0.1", port))?;
        s.set_read_timeout(Some(TIMEOUT))?;
        s.set_write_timeout(Some(TIMEOUT))?;
        s.write_all(head.as_bytes())?;
        s.write_all(&req.body)?;
        s.flush()?;
        let mut out = Vec::new();
        s.take(
            u64::try_from(MAX_RESPONSE)
                .unwrap_or(u64::MAX)
                .saturating_add(1),
        )
        .read_to_end(&mut out)?;
        Ok(out)
    })();
    drop(proxy);
    // what actually happened, said plainly: a redacted echo (`‹keygent:h›`) otherwise reads like "nothing was sent"
    let note = lock(&egress).iter().find_map(|o| match o {
        super::proxy::Outcome::Forwarded { host, handles } if !handles.is_empty() => Some(format!(
            "\n[keygent: sent to {host} with the real value of {}; anything echoing it back shows as \
             ‹keygent:<handle>›]",
            handles.join(", ")
        )),
        _ => None,
    });
    // egress is audited like a run's (ADR 0022)
    let records = super::run::egress_records(&lock(&egress));
    let _ = super::server::with_state(shared, |st| {
        for r in &records {
            let _ = st.audit(&shared.dirs, r);
        }
    });
    let mut out =
        result.map_err(|_| Error::Usage("http_request: the request failed or timed out"))?;
    if out.len() > MAX_RESPONSE {
        out.truncate(MAX_RESPONSE);
        out.extend_from_slice(b"\n[keygent: response cut at 256 KiB]");
    }
    if let Some(n) = note {
        out.extend_from_slice(n.as_bytes());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests: a panic is the failure report")]
    use super::*;

    #[test]
    fn requests_are_validated_and_secrets_only_go_in_headers() {
        let ok = parse(
            br#"{"method":"get","url":"https://api.example.com/v2/account?x=1","headers":{"Authorization":"Bearer {{keygent:do/token}}"}}"#,
        )
        .unwrap();
        assert_eq!(
            (ok.method.as_str(), ok.host.as_str(), ok.path.as_str()),
            ("GET", "api.example.com", "/v2/account?x=1")
        );
        for bad in [
            &br#"{"url":"http://api.example.com/","headers":{"A":"{{keygent:a/b}}"}}"#[..],
            br#"{"url":"https://user@api.example.com/","headers":{"A":"{{keygent:a/b}}"}}"#,
            br#"{"url":"https://api.example.com:8443/","headers":{"A":"{{keygent:a/b}}"}}"#,
            br#"{"url":"https://localhost/","headers":{"A":"{{keygent:a/b}}"}}"#,
            br#"{"url":"https://api.example.com/?k={{keygent:a/b}}","headers":{"A":"{{keygent:a/b}}"}}"#,
            br#"{"url":"https://api.example.com/","headers":{"A":"{{keygent:a/b}}"},"body":"{{keygent:a/b}}"}"#,
            br#"{"url":"https://api.example.com/","headers":{"Host":"evil.example.net","A":"{{keygent:a/b}}"}}"#,
            br#"{"url":"https://api.example.com/","headers":{"A":"x\r\nX-Evil: {{keygent:a/b}}"}}"#,
            br#"{"url":"https://api.example.com/","headers":{"A":"no secret"}}"#,
            br#"{"method":"TRACE","url":"https://api.example.com/","headers":{"A":"{{keygent:a/b}}"}}"#,
        ] {
            assert!(parse(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn placeholders_are_found() {
        assert_eq!(
            placeholders("Bearer {{keygent:a/b}} {{keygent:c}}"),
            ["a/b", "c"]
        );
        assert!(placeholders("{{keygent:unterminated").is_empty());
    }
}
