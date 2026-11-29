//! Broker-side Postgres queries (K3, ADR 0031): a minimal client for wire protocol 3.0. The broker connects with the
//! handle's connection URL (the value never leaves it), runs **one** statement in a server-enforced read-only
//! transaction and returns the rows as text, which the caller passes through the session redactor.
//!
//! - TLS is verified (system roots, or the URL's `sslrootcert=<file>`) for every host but loopback. libpq's
//!   `require` (encryption without a certificate check) is upgraded to a full check; `sslmode=disable` is the human's
//!   explicit opt-out. Loopback hosts use plain TCP unless the URL asks for TLS.
//! - Auth: SCRAM-SHA-256 with the server signature checked, or a cleartext password only over TLS or loopback. MD5
//!   is refused (it would need a hash outside the RustCrypto set, and it is deprecated in Postgres).
//! - Read only: `default_transaction_read_only=on` and `statement_timeout` at startup, then `BEGIN READ ONLY`, the
//!   statement through the extended protocol (one statement per Parse, so no `; COMMIT; …` chaining), then
//!   `ROLLBACK`. The statement must start with SELECT, WITH, EXPLAIN, SHOW, TABLE or VALUES (defence in depth).
//!
//! **T2:** the agent chooses the statement, never the server, the user or the transaction mode. The database role's
//! own privileges still apply (side-effect functions, `dblink`): a read-only role is the strong guarantee.

use super::proxy::{Upstream, b64_decode, b64_encode};
use crate::crypto;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Rows returned to the agent; one more is fetched to know there were more.
pub const MAX_ROWS: usize = 500;
/// The statement text (a cstring in the protocol).
pub const MAX_SQL: usize = 64 * 1024;
const MAX_MSG: usize = 16 * 1024 * 1024;
/// SCRAM iteration counts above this are refused (a hostile server could make the broker spin).
const MAX_ITERATIONS: u32 = 1_000_000;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(45);
const DEADLINE: Duration = Duration::from_secs(90);
const OPTIONS: &str = "-c default_transaction_read_only=on -c statement_timeout=30000 \
                       -c idle_in_transaction_session_timeout=60000";
const READ_WORDS: [&str; 6] = ["SELECT", "WITH", "EXPLAIN", "SHOW", "TABLE", "VALUES"];

/// A parsed `postgres://` URL. Holds the password, so no `Debug`.
pub struct Target {
    pub host: String,
    pub port: u16,
    user: String,
    password: Zeroizing<Vec<u8>>,
    db: String,
    tls: bool,
    rootcert: Option<String>,
    loopback: bool,
}

const NOT_URL: &str = "db_query: the secret isn't a postgres:// URL";

pub(super) fn pct(s: &str) -> Result<Vec<u8>, &'static str> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while let Some(&c) = b.get(i) {
        if c == b'%' {
            let h = b
                .get(i.saturating_add(1)..i.saturating_add(3))
                .and_then(|h| std::str::from_utf8(h).ok())
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .ok_or("db_query: bad %-escape in the URL")?;
            out.push(h);
            i = i.saturating_add(3);
        } else {
            out.push(c);
            i = i.saturating_add(1);
        }
    }
    Ok(out)
}

pub(super) fn pct_str(s: &str) -> Result<String, &'static str> {
    String::from_utf8(pct(s)?).map_err(|_| "db_query: the URL isn't UTF-8")
}

/// Parse `postgres[ql]://user[:password]@host[:port][/db][?sslmode=…&sslrootcert=…]`.
pub fn parse_url(v: &[u8]) -> Result<Target, &'static str> {
    let s = std::str::from_utf8(v).map_err(|_| NOT_URL)?;
    let rest = s
        .strip_prefix("postgres://")
        .or_else(|| s.strip_prefix("postgresql://"))
        .ok_or(NOT_URL)?;
    let (main, query) = rest.split_once('?').unwrap_or((rest, ""));
    let (userinfo, hostpath) = match main.rfind('@') {
        Some(i) => (
            main.get(..i).unwrap_or_default(),
            main.get(i.saturating_add(1)..).unwrap_or_default(),
        ),
        None => ("", main),
    };
    let (hostport, db) = hostpath.split_once('/').unwrap_or((hostpath, ""));
    let (user, password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
    let user = pct_str(user)?;
    let password = Zeroizing::new(pct(password)?);
    let (host, port) = match hostport.strip_prefix('[') {
        Some(r) => {
            let (h, after) = r.split_once(']').ok_or("db_query: bad host in the URL")?;
            (h, after.strip_prefix(':'))
        }
        None => match hostport.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (hostport, None),
        },
    };
    let port = match port {
        Some(p) => p.parse().map_err(|_| "db_query: bad port in the URL")?,
        None => 5432,
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_:".contains(&b))
    {
        return Err("db_query: the URL needs one host (no unix sockets, no host lists)");
    }
    let db = match pct_str(db)? {
        d if d.is_empty() => user.clone(),
        d => d,
    };
    if user.is_empty() || user.contains('\0') || db.contains('\0') {
        return Err("db_query: the URL needs a user name");
    }
    let mut sslmode = None;
    let mut rootcert = None;
    for kv in query.split('&').filter(|kv| !kv.is_empty()) {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        match k {
            "sslmode" => sslmode = Some(pct_str(v)?),
            "sslrootcert" => rootcert = Some(pct_str(v)?),
            "host" | "hostaddr" => {
                return Err("db_query: unix sockets and host= aren't supported: use host:port");
            }
            _ => {}
        }
    }
    let loopback = host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    let tls = match sslmode.as_deref() {
        Some("disable") => false,
        None | Some("allow" | "prefer") => !loopback,
        Some("require" | "verify-ca" | "verify-full") => true,
        Some(_) => return Err("db_query: unknown sslmode in the URL"),
    };
    Ok(Target {
        host: host.to_owned(),
        port,
        user,
        password,
        db,
        tls,
        rootcert,
        loopback,
    })
}

/// True when `sql` starts (after comments and parentheses) with a read keyword. The server's read-only transaction
/// is the control; this only refuses obvious writes early with a clear message.
pub fn read_statement(sql: &str) -> bool {
    let mut s = sql;
    loop {
        s = s.trim_start();
        if let Some(r) = s.strip_prefix("--") {
            s = r.split_once('\n').map_or("", |x| x.1);
        } else if s.starts_with("/*") {
            // Postgres block comments nest
            let mut depth = 0usize;
            let mut rest = s;
            loop {
                if let Some(r) = rest.strip_prefix("/*") {
                    depth = depth.saturating_add(1);
                    rest = r;
                } else if let Some(r) = rest.strip_prefix("*/") {
                    depth = depth.saturating_sub(1);
                    rest = r;
                    if depth == 0 {
                        break;
                    }
                } else {
                    let mut ch = rest.chars();
                    if ch.next().is_none() {
                        return false;
                    }
                    rest = ch.as_str();
                }
            }
            s = rest;
        } else if let Some(r) = s.strip_prefix('(') {
            s = r;
        } else {
            break;
        }
    }
    let word: String = s
        .chars()
        .take_while(char::is_ascii_alphabetic)
        .collect::<String>()
        .to_ascii_uppercase();
    READ_WORDS.contains(&word.as_str())
}

pub(super) type Res<T> = Result<T, String>;

pub(super) fn lost(_: std::io::Error) -> String {
    "ERROR connection: lost or timed out".to_owned()
}

/// Trust anchors: the URL's `sslrootcert=<file>` (PEM), else the OS bundle.
fn roots(rootcert: Option<&str>) -> Res<rustls::RootCertStore> {
    let Some(path) = rootcert else {
        return super::proxy::system_roots().map_err(|_| {
            "ERROR tls: no system CA bundle (set sslrootcert=<file> in the URL)".to_owned()
        });
    };
    let pem = std::fs::read_to_string(path)
        .map_err(|_| "ERROR tls: can't read the URL's sslrootcert file".to_owned())?;
    let mut store = rustls::RootCertStore::empty();
    let mut b64 = String::new();
    let mut inside = false;
    for line in pem.lines() {
        if line.starts_with("-----BEGIN CERTIFICATE") {
            inside = true;
            b64.clear();
        } else if line.starts_with("-----END CERTIFICATE") {
            inside = false;
            if let Some(der) = b64_decode(b64.trim().as_bytes()) {
                let _ = store.add(rustls::pki_types::CertificateDer::from(der));
            }
        } else if inside {
            b64.push_str(line.trim());
        }
    }
    if store.is_empty() {
        return Err("ERROR tls: no certificate in the URL's sslrootcert file".to_owned());
    }
    Ok(store)
}

/// TCP to `host:port` (any address: the human chose the URL), with I/O timeouts. Shared with `broker::redis`.
pub(super) fn dial(host: &str, port: u16) -> Res<TcpStream> {
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|_| format!("ERROR connect: can't resolve {host}"))?;
    let tcp = addrs
        .into_iter()
        .find_map(|a| TcpStream::connect_timeout(&a, CONNECT_TIMEOUT).ok())
        .ok_or_else(|| format!("ERROR connect: {host}:{port} unreachable"))?;
    tcp.set_read_timeout(Some(IO_TIMEOUT)).map_err(lost)?;
    tcp.set_write_timeout(Some(IO_TIMEOUT)).map_err(lost)?;
    let _ = tcp.set_nodelay(true);
    Ok(tcp)
}

/// TLS over `tcp`, certificate verified for `host`; the handshake completes here so a certificate problem is
/// reported as one. Shared with `broker::redis`.
pub(super) fn tls(tcp: TcpStream, host: &str, rootcert: Option<&str>) -> Res<Box<dyn Upstream>> {
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_| "ERROR tls: config".to_owned())?
    .with_root_certificates(roots(rootcert)?)
    .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|_| "ERROR tls: bad host name".to_owned())?;
    let conn = rustls::ClientConnection::new(Arc::new(cfg), name)
        .map_err(|_| "ERROR tls: config".to_owned())?;
    let mut s = rustls::StreamOwned::new(conn, tcp);
    while s.conn.is_handshaking() {
        s.conn
            .complete_io(&mut s.sock)
            .map_err(|e| format!("ERROR tls: {e}"))?;
    }
    Ok(Box::new(s))
}

fn connect(t: &Target) -> Res<Box<dyn Upstream>> {
    let mut tcp = dial(&t.host, t.port)?;
    if !t.tls {
        return Ok(Box::new(tcp));
    }
    // SSLRequest; exactly one byte answers it, so nothing sent in the clear can be mistaken for TLS data
    tcp.write_all(&[0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f])
        .map_err(lost)?;
    let mut b = [0u8; 1];
    tcp.read_exact(&mut b).map_err(lost)?;
    if b != *b"S" {
        return Err(
            "ERROR tls: the server doesn't offer TLS (sslmode=disable in the URL allows plain TCP)"
                .to_owned(),
        );
    }
    tls(tcp, &t.host, t.rootcert.as_deref())
}

fn put(out: &mut Vec<u8>, ty: Option<u8>, body: &[u8]) -> Res<()> {
    let len = u32::try_from(body.len().saturating_add(4))
        .map_err(|_| "ERROR keygent: message too large".to_owned())?;
    if let Some(t) = ty {
        out.push(t);
    }
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    Ok(())
}

fn send(s: &mut dyn Upstream, ty: Option<u8>, body: &[u8]) -> Res<()> {
    let mut out = Vec::with_capacity(body.len().saturating_add(5));
    put(&mut out, ty, body)?;
    s.write_all(&out).map_err(lost)?;
    s.flush().map_err(lost)
}

fn recv(s: &mut dyn Upstream, deadline: Instant) -> Res<(u8, Vec<u8>)> {
    if Instant::now() > deadline {
        return Err("ERROR keygent: the query took longer than 90 s".to_owned());
    }
    let mut h = [0u8; 5];
    s.read_exact(&mut h).map_err(lost)?;
    let [t, a, b, c, d] = h;
    let len = usize::try_from(u32::from_be_bytes([a, b, c, d])).unwrap_or(usize::MAX);
    let n = len
        .checked_sub(4)
        .filter(|n| *n <= MAX_MSG)
        .ok_or_else(|| "ERROR keygent: bad or oversized message from the server".to_owned())?;
    let mut body = vec![0u8; n];
    s.read_exact(&mut body).map_err(lost)?;
    Ok((t, body))
}

/// A cursor over a message body.
struct Cur<'a>(&'a [u8]);

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = (self.0.get(..n)?, self.0.get(n..)?);
        self.0 = b;
        Some(a)
    }
    fn u16(&mut self) -> Option<u16> {
        let b = self.take(2)?;
        Some(u16::from_be_bytes([*b.first()?, *b.get(1)?]))
    }
    fn i32(&mut self) -> Option<i32> {
        let b = self.take(4)?;
        Some(i32::from_be_bytes(b.try_into().ok()?))
    }
    fn cstr(&mut self) -> Option<&'a [u8]> {
        let i = self.0.iter().position(|&b| b == 0)?;
        let s = self.take(i)?;
        self.take(1)?;
        Some(s)
    }
}

/// `ErrorResponse` → `ERROR <SQLSTATE>: <message>` (plus the hint when there is one).
fn server_error(body: &[u8]) -> String {
    let mut c = Cur(body);
    let (mut code, mut msg, mut hint) = (String::new(), String::new(), String::new());
    while let Some(&f) = c.0.first() {
        if f == 0 {
            break;
        }
        c.take(1);
        let v = String::from_utf8_lossy(c.cstr().unwrap_or_default()).into_owned();
        match f {
            b'C' => code = v,
            b'M' => msg = v,
            b'H' => hint = v,
            _ => {}
        }
    }
    let mut e = format!("ERROR {code}: {msg}");
    if !hint.is_empty() {
        e.push_str(" (hint: ");
        e.push_str(&hint);
        e.push(')');
    }
    e
}

fn auth_code(body: &[u8]) -> Option<i32> {
    Cur(body).i32()
}

fn scram(s: &mut dyn Upstream, t: &Target, mechanisms: &[u8], deadline: Instant) -> Res<()> {
    if !mechanisms.split(|&b| b == 0).any(|m| m == b"SCRAM-SHA-256") {
        return Err("ERROR auth: the server offers no SCRAM-SHA-256".to_owned());
    }
    let cnonce =
        b64_encode(&crypto::random::<18>().map_err(|_| "ERROR keygent: no randomness".to_owned())?);
    let cnonce = String::from_utf8_lossy(&cnonce).into_owned();
    // Postgres takes the user from the startup message; the SCRAM user name stays empty (as libpq sends it)
    let first_bare = format!("n=,r={cnonce}");
    let first = format!("n,,{first_bare}");
    let mut body = b"SCRAM-SHA-256\0".to_vec();
    body.extend_from_slice(&i32::try_from(first.len()).unwrap_or(0).to_be_bytes());
    body.extend_from_slice(first.as_bytes());
    send(s, Some(b'p'), &body)?;
    let server_first = match recv(s, deadline)? {
        (b'R', b) if auth_code(&b) == Some(11) => {
            String::from_utf8(b.get(4..).unwrap_or_default().to_vec()).unwrap_or_default()
        }
        (b'E', b) => return Err(server_error(&b)),
        _ => return Err("ERROR auth: unexpected SCRAM message".to_owned()),
    };
    let (mut nonce, mut salt, mut iterations) = (None, None, None);
    for attr in server_first.split(',') {
        match attr.split_at_checked(2) {
            Some(("r=", v)) => nonce = Some(v),
            Some(("s=", v)) => salt = b64_decode(v.as_bytes()),
            Some(("i=", v)) => iterations = v.parse::<u32>().ok(),
            Some(("m=", _)) => return Err("ERROR auth: unsupported SCRAM extension".to_owned()),
            _ => {}
        }
    }
    let bad = || "ERROR auth: bad SCRAM challenge from the server".to_owned();
    let nonce = nonce
        .filter(|n| {
            n.len() > cnonce.len()
                && n.starts_with(&cnonce)
                && n.bytes().all(|b| (0x21..0x7f).contains(&b))
        })
        .ok_or_else(bad)?;
    let salt = salt.filter(|s| !s.is_empty()).ok_or_else(bad)?;
    let iterations = iterations
        .filter(|i| (1..=MAX_ITERATIONS).contains(i))
        .ok_or_else(bad)?;
    let without_proof = format!("c=biws,r={nonce}");
    let auth_message = format!("{first_bare},{server_first},{without_proof}");
    let (proof, server_sig) =
        crypto::scram_sha256(&t.password, &salt, iterations, auth_message.as_bytes())
            .map_err(|_| "ERROR keygent: SCRAM".to_owned())?;
    let fin = format!(
        "{without_proof},p={}",
        String::from_utf8_lossy(&b64_encode(&proof))
    );
    send(s, Some(b'p'), fin.as_bytes())?;
    match recv(s, deadline)? {
        (b'R', b) if auth_code(&b) == Some(12) => {
            let v = b
                .get(4..)
                .and_then(|v| v.strip_prefix(b"v="))
                .and_then(b64_decode)
                .unwrap_or_default();
            if !crypto::ct_eq(&v, &server_sig) {
                return Err("ERROR auth: the server's SCRAM signature is wrong".to_owned());
            }
            Ok(())
        }
        (b'E', b) => Err(server_error(&b)),
        _ => Err("ERROR auth: unexpected SCRAM message".to_owned()),
    }
}

fn startup(s: &mut dyn Upstream, t: &Target, deadline: Instant) -> Res<()> {
    let mut body = 196_608u32.to_be_bytes().to_vec(); // protocol 3.0
    for (k, v) in [
        ("user", t.user.as_str()),
        ("database", t.db.as_str()),
        ("application_name", "keygent"),
        ("client_encoding", "UTF8"),
        ("options", OPTIONS),
    ] {
        body.extend_from_slice(k.as_bytes());
        body.push(0);
        body.extend_from_slice(v.as_bytes());
        body.push(0);
    }
    body.push(0);
    send(s, None, &body)?;
    loop {
        let (ty, b) = recv(s, deadline)?;
        match (ty, auth_code(&b)) {
            (b'R', Some(0)) => break,
            (b'R', Some(3)) => {
                // a cleartext password: only where nobody can read it on the way
                if !t.tls && !t.loopback {
                    return Err(
                        "ERROR auth: the server wants a cleartext password over plain TCP; refused"
                            .to_owned(),
                    );
                }
                let mut p = Zeroizing::new(t.password.to_vec());
                p.push(0);
                send(s, Some(b'p'), &p)?;
            }
            (b'R', Some(5)) => {
                return Err(
                    "ERROR auth: md5 password auth isn't supported; use scram-sha-256".to_owned(),
                );
            }
            (b'R', Some(10)) => scram(s, t, b.get(4..).unwrap_or_default(), deadline)?,
            (b'R', _) => return Err("ERROR auth: unsupported auth method".to_owned()),
            (b'E', _) => return Err(server_error(&b)),
            (b'N' | b'v', _) => {}
            _ => return Err("ERROR keygent: unexpected message during startup".to_owned()),
        }
    }
    // ParameterStatus, BackendKeyData … until ReadyForQuery
    loop {
        match recv(s, deadline)? {
            (b'Z', _) => return Ok(()),
            (b'E', b) => return Err(server_error(&b)),
            _ => {}
        }
    }
}

/// A simple query whose result we don't need (`BEGIN READ ONLY`, `ROLLBACK`).
fn simple(s: &mut dyn Upstream, sql: &str, deadline: Instant) -> Res<()> {
    let mut b = sql.as_bytes().to_vec();
    b.push(0);
    send(s, Some(b'Q'), &b)?;
    let mut err = None;
    loop {
        match recv(s, deadline)? {
            (b'Z', _) => return err.map_or(Ok(()), Err),
            (b'E', b) => err = Some(server_error(&b)),
            _ => {}
        }
    }
}

/// One text cell, with tabs and line breaks escaped so every row stays on one line.
fn cell(out: &mut String, v: Option<&[u8]>) {
    let Some(v) = v else {
        out.push_str("NULL");
        return;
    };
    for c in String::from_utf8_lossy(v).chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
}

fn run_statement(s: &mut dyn Upstream, sql: &str, deadline: Instant) -> Res<String> {
    let mut out = Vec::new();
    let mut q = b"\0".to_vec(); // unnamed statement
    q.extend_from_slice(sql.as_bytes());
    q.extend_from_slice(&[0, 0, 0]); // end of text, 0 parameter types
    put(&mut out, Some(b'P'), &q)?;
    put(&mut out, Some(b'B'), &[0, 0, 0, 0, 0, 0, 0, 0])?; // portal, statement, 0 formats, 0 params, 0 result formats
    put(&mut out, Some(b'D'), b"P\0")?;
    let limit = i32::try_from(MAX_ROWS.saturating_add(1)).unwrap_or(i32::MAX);
    let mut e = b"\0".to_vec();
    e.extend_from_slice(&limit.to_be_bytes());
    put(&mut out, Some(b'E'), &e)?;
    put(&mut out, Some(b'S'), &[])?;
    s.write_all(&out).map_err(lost)?;
    s.flush().map_err(lost)?;
    let mut text = String::new();
    let (mut rows, mut more, mut tag, mut err) = (0usize, false, String::new(), None);
    let bad = || "ERROR keygent: malformed row from the server".to_owned();
    loop {
        let (ty, b) = recv(s, deadline)?;
        match ty {
            b'T' => {
                let mut c = Cur(&b);
                let n = c.u16().ok_or_else(bad)?;
                for i in 0..n {
                    if i > 0 {
                        text.push('\t');
                    }
                    cell(&mut text, Some(c.cstr().ok_or_else(bad)?));
                    c.take(18).ok_or_else(bad)?;
                }
                text.push('\n');
            }
            b'D' => {
                rows = rows.saturating_add(1);
                if rows > MAX_ROWS {
                    more = true;
                    continue;
                }
                let mut c = Cur(&b);
                let n = c.u16().ok_or_else(bad)?;
                for i in 0..n {
                    if i > 0 {
                        text.push('\t');
                    }
                    let len = c.i32().ok_or_else(bad)?;
                    let v = match usize::try_from(len) {
                        Ok(l) => Some(c.take(l).ok_or_else(bad)?),
                        Err(_) => None, // -1: NULL
                    };
                    cell(&mut text, v);
                }
                text.push('\n');
            }
            b'C' => tag = String::from_utf8_lossy(Cur(&b).cstr().unwrap_or_default()).into_owned(),
            b's' => more = true,
            b'I' => tag = "empty statement".to_owned(),
            b'E' => err = Some(server_error(&b)),
            b'Z' => break,
            _ => {} // ParseComplete, BindComplete, NoData, notices
        }
    }
    if let Some(e) = err {
        return Err(e);
    }
    let shown = rows.min(MAX_ROWS);
    if more {
        text.push_str(&format!("({shown} rows shown; more not returned)\n"));
    } else if text.is_empty() {
        text.push_str(&tag);
        text.push('\n');
    } else {
        text.push_str(&format!("({shown} rows)\n"));
    }
    Ok(text)
}

/// Run one read-only statement. `Ok` is the result table (tab-separated, header first); `Err` is one `ERROR …` line.
/// Both are agent-visible after redaction.
pub fn query(t: &Target, sql: &str) -> Res<String> {
    let deadline = Instant::now()
        .checked_add(DEADLINE)
        .unwrap_or_else(Instant::now);
    let mut s = connect(t)?;
    startup(s.as_mut(), t, deadline)?;
    simple(s.as_mut(), "BEGIN READ ONLY", deadline)?;
    let r = run_statement(s.as_mut(), sql, deadline);
    let _ = simple(s.as_mut(), "ROLLBACK", deadline);
    let _ = send(s.as_mut(), Some(b'X'), &[]);
    r
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests: a panic is the failure report")]
    use super::*;

    #[test]
    fn urls_parse_with_safe_tls_defaults() {
        let t = parse_url(b"postgres://app:p%40ss@db.example.com/shop").unwrap();
        assert_eq!((t.host.as_str(), t.port), ("db.example.com", 5432));
        assert_eq!((t.user.as_str(), t.db.as_str()), ("app", "shop"));
        assert_eq!(&*t.password, b"p@ss");
        assert!(t.tls, "remote hosts verify TLS by default");
        let t = parse_url(b"postgresql://me@localhost:5433").unwrap();
        assert!(!t.tls && t.loopback && t.db == "me" && t.port == 5433);
        let t =
            parse_url(b"postgres://me@[::1]:6000/x?sslmode=require&sslrootcert=/ca.pem").unwrap();
        assert!(t.tls && t.loopback && t.host == "::1");
        assert_eq!(t.rootcert.as_deref(), Some("/ca.pem"));
        assert!(
            !parse_url(b"postgres://u@10.0.0.5/x?sslmode=disable")
                .unwrap()
                .tls
        );
        for bad in [
            &b"mysql://u@h/x"[..],
            b"postgres://u@/x",
            b"postgres://@h/x",
            b"postgres://u@h1,h2/x",
            b"postgres://u@h/x?host=/var/run",
            b"postgres://u@h/x?sslmode=bogus",
            b"postgres://u@h:99999/x",
        ] {
            assert!(parse_url(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn only_read_statements_pass_the_early_check() {
        for ok in [
            "select 1",
            "  -- c\nSELECT * FROM t",
            "/* a /* nested */ b */ WITH x AS (SELECT 1) SELECT * FROM x",
            "(SELECT 1)",
            "explain select 1",
            "SHOW server_version",
            "TABLE t",
            "VALUES (1)",
        ] {
            assert!(read_statement(ok), "{ok}");
        }
        for bad in [
            "DELETE FROM t",
            "/* /* */ SELECT */ DELETE FROM t",
            "DO $$ BEGIN END $$",
            "SET transaction_read_only = off",
            "COPY t TO STDOUT",
            "/* unterminated SELECT",
            "",
        ] {
            assert!(!read_statement(bad), "{bad}");
        }
    }

    #[test]
    fn errors_and_cells_render_on_one_line() {
        assert_eq!(
            server_error(b"SERROR\0C42601\0Msyntax error at or near \"x\"\0\0"),
            "ERROR 42601: syntax error at or near \"x\""
        );
        let mut s = String::new();
        cell(&mut s, Some(b"a\tb\nc\\"));
        cell(&mut s, None);
        assert_eq!(s, "a\\tb\\nc\\\\NULL");
    }
}
