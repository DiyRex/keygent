//! Broker-side Redis queries (K3b, ADR 0031): a minimal RESP2 client. The broker connects with the handle's
//! `redis://` / `rediss://` URL (the value never leaves it), runs **one** command from a read-only allowlist and
//! returns the reply as text, which the caller passes through the session redactor.
//!
//! - TLS: `rediss://` is verified (system roots, or `sslrootcert=<file>`); `redis://` is plain TCP, as the human
//!   wrote it (private networks and compose service names commonly use it). Redis `AUTH` sends the password as is, so
//!   plain `redis://` across a network exposes it there: ADR 0031 says to prefer `rediss://`.
//! - Read only: the command must be on `READ` (no writes, no admin, no scripting, no blocking, no pub/sub). Redis has
//!   no read-only session mode; an ACL user with `+@read` only is the strong guarantee.
//!
//! **T2:** the agent chooses the command and its arguments, never the server, the user or the database number.

use super::pg::{Res, dial, lost, pct, pct_str, tls};
use super::proxy::Upstream;
use std::io::{BufRead, BufReader, Write};
use zeroize::Zeroizing;

/// Elements (array items, at any depth) returned to the agent.
const MAX_ITEMS: usize = 500;
const MAX_BULK: usize = 16 * 1024 * 1024;
const MAX_LINE: usize = 64 * 1024;
const MAX_DEPTH: usize = 8;

/// Commands that only read keys or server state (Redis `@read` minus blocking and scripting, plus a few
/// connection/server ones). Subcommand-based admin commands (CONFIG, CLIENT, ACL, DEBUG, MODULE) are absent.
const READ: [&str; 77] = [
    "BITCOUNT",
    "BITFIELD_RO",
    "BITPOS",
    "DBSIZE",
    "ECHO",
    "EXISTS",
    "EXPIRETIME",
    "GEODIST",
    "GEOHASH",
    "GEOPOS",
    "GEORADIUSBYMEMBER_RO",
    "GEORADIUS_RO",
    "GEOSEARCH",
    "GET",
    "GETBIT",
    "GETRANGE",
    "HEXISTS",
    "HGET",
    "HGETALL",
    "HKEYS",
    "HLEN",
    "HMGET",
    "HRANDFIELD",
    "HSCAN",
    "HSTRLEN",
    "HVALS",
    "INFO",
    "KEYS",
    "LCS",
    "LINDEX",
    "LLEN",
    "LPOS",
    "LRANGE",
    "MGET",
    "PEXPIRETIME",
    "PFCOUNT",
    "PING",
    "PTTL",
    "RANDOMKEY",
    "SCAN",
    "SCARD",
    "SDIFF",
    "SINTER",
    "SINTERCARD",
    "SISMEMBER",
    "SMEMBERS",
    "SMISMEMBER",
    "SORT_RO",
    "SRANDMEMBER",
    "SSCAN",
    "STRLEN",
    "SUBSTR",
    "SUNION",
    "TIME",
    "TTL",
    "TYPE",
    "XINFO",
    "XLEN",
    "XRANGE",
    "XREVRANGE",
    "ZCARD",
    "ZCOUNT",
    "ZDIFF",
    "ZINTER",
    "ZINTERCARD",
    "ZLEXCOUNT",
    "ZMSCORE",
    "ZRANDMEMBER",
    "ZRANGE",
    "ZRANGEBYLEX",
    "ZRANGEBYSCORE",
    "ZRANK",
    "ZREVRANGE",
    "ZREVRANGEBYLEX",
    "ZREVRANGEBYSCORE",
    "ZREVRANK",
    "ZSCORE",
];

/// A parsed `redis://` URL. Holds the password, so no `Debug`.
pub struct Target {
    pub host: String,
    pub port: u16,
    user: String,
    password: Zeroizing<Vec<u8>>,
    db: u32,
    tls: bool,
    rootcert: Option<String>,
}

/// True when `v` is a Redis URL (so `db_query` picks this client).
pub fn is_url(v: &[u8]) -> bool {
    v.starts_with(b"redis://") || v.starts_with(b"rediss://")
}

/// Parse `redis[s]://[user][:password]@host[:port][/db][?sslrootcert=…]`.
pub fn parse_url(v: &[u8]) -> Result<Target, &'static str> {
    let s = std::str::from_utf8(v).map_err(|_| "db_query: the URL isn't UTF-8")?;
    let (tls, rest) = match s.strip_prefix("rediss://") {
        Some(r) => (true, r),
        None => (
            false,
            s.strip_prefix("redis://")
                .ok_or("db_query: not a redis:// URL")?,
        ),
    };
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
        None => 6379,
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_:".contains(&b))
    {
        return Err("db_query: the URL needs one host (no unix sockets)");
    }
    let db = match db {
        "" => 0,
        d => d
            .parse()
            .map_err(|_| "db_query: the URL's database must be a number")?,
    };
    let mut rootcert = None;
    for kv in query.split('&').filter(|kv| !kv.is_empty()) {
        if let Some(v) = kv.strip_prefix("sslrootcert=") {
            rootcert = Some(pct_str(v)?);
        }
    }
    Ok(Target {
        host: host.to_owned(),
        port,
        user,
        password,
        db,
        tls,
        rootcert,
    })
}

/// Split a command line into words: whitespace separates, `"…"` (with `\"`, `\\`, `\n`, `\t`) and `'…'` quote.
pub fn words(q: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut it = q.chars();
    while let Some(c) = it.next() {
        match c {
            c if c.is_whitespace() => {
                if in_word {
                    out.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            '"' => {
                in_word = true;
                loop {
                    match it.next()? {
                        '"' => break,
                        '\\' => match it.next()? {
                            'n' => cur.push('\n'),
                            't' => cur.push('\t'),
                            c => cur.push(c),
                        },
                        c => cur.push(c),
                    }
                }
            }
            '\'' => {
                in_word = true;
                loop {
                    match it.next()? {
                        '\'' => break,
                        c => cur.push(c),
                    }
                }
            }
            c => {
                in_word = true;
                cur.push(c);
            }
        }
    }
    if in_word {
        out.push(cur);
    }
    Some(out)
}

/// True when the command (first word) is on the read-only allowlist.
pub fn read_command(args: &[String]) -> bool {
    args.first()
        .is_some_and(|c| READ.contains(&c.to_ascii_uppercase().as_str()))
}

fn command(args: &[&[u8]]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", args.len()).into_bytes();
    for a in args {
        out.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
        out.extend_from_slice(a);
        out.extend_from_slice(b"\r\n");
    }
    out
}

type Conn = BufReader<Box<dyn Upstream>>;

fn line(r: &mut Conn) -> Res<Vec<u8>> {
    let mut l = Vec::new();
    let mut limited = std::io::Read::take(&mut *r, u64::try_from(MAX_LINE).unwrap_or(u64::MAX));
    limited.read_until(b'\n', &mut l).map_err(lost)?;
    if l.pop() != Some(b'\n') || l.pop() != Some(b'\r') {
        return Err("ERROR keygent: malformed reply from the server".to_owned());
    }
    Ok(l)
}

/// One reply, rendered like `redis-cli` (numbered array items, `(nil)`, `(integer) n`). Stops (`Ok(false)`) once
/// `budget` items were rendered; the connection is dropped then, so unread data doesn't matter.
fn reply(r: &mut Conn, out: &mut String, indent: usize, budget: &mut usize) -> Res<bool> {
    let l = line(r)?;
    let (&kind, rest) = l
        .split_first()
        .ok_or_else(|| "ERROR keygent: empty reply from the server".to_owned())?;
    let rest = String::from_utf8_lossy(rest).into_owned();
    match kind {
        b'+' => out.push_str(&rest),
        b'-' => return Err(format!("ERROR {rest}")),
        b':' => {
            out.push_str("(integer) ");
            out.push_str(&rest);
        }
        b'$' => {
            let n: i64 = rest
                .parse()
                .map_err(|_| "ERROR keygent: bad bulk length".to_owned())?;
            let Ok(n) = usize::try_from(n) else {
                out.push_str("(nil)");
                return Ok(true);
            };
            if n > MAX_BULK {
                return Err("ERROR keygent: value larger than 16 MiB".to_owned());
            }
            let mut b = vec![0u8; n.saturating_add(2)];
            std::io::Read::read_exact(r, &mut b).map_err(lost)?;
            b.truncate(n);
            for c in String::from_utf8_lossy(&b).chars() {
                match c {
                    '\\' => out.push_str("\\\\"),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\t' => out.push_str("\\t"),
                    c => out.push(c),
                }
            }
        }
        b'*' => {
            let n: i64 = rest
                .parse()
                .map_err(|_| "ERROR keygent: bad array length".to_owned())?;
            let Ok(n) = usize::try_from(n) else {
                out.push_str("(nil)");
                return Ok(true);
            };
            if n == 0 {
                out.push_str("(empty array)");
                return Ok(true);
            }
            if indent >= MAX_DEPTH {
                return Err("ERROR keygent: reply nested too deeply".to_owned());
            }
            for i in 1..=n {
                if *budget == 0 {
                    out.push_str("\n(more not returned)");
                    return Ok(false);
                }
                *budget = budget.saturating_sub(1);
                if i > 1 || indent > 0 {
                    out.push('\n');
                    out.push_str(&"   ".repeat(indent));
                }
                out.push_str(&format!("{i}) "));
                if !reply(r, out, indent.saturating_add(1), budget)? {
                    return Ok(false);
                }
            }
        }
        _ => return Err("ERROR keygent: unexpected reply type (RESP2 only)".to_owned()),
    }
    Ok(true)
}

/// Run one allowlisted command. `Ok` is the rendered reply; `Err` is one `ERROR …` line. Both are agent-visible after
/// redaction.
pub fn query(t: &Target, args: &[String]) -> Res<String> {
    let tcp = dial(&t.host, t.port)?;
    let stream: Box<dyn Upstream> = if t.tls {
        tls(tcp, &t.host, t.rootcert.as_deref())?
    } else {
        Box::new(tcp)
    };
    let mut r: Conn = BufReader::new(stream);
    let mut ignore = String::new();
    let mut budget = MAX_ITEMS;
    if !t.password.is_empty() {
        let mut auth: Vec<&[u8]> = vec![b"AUTH"];
        if !t.user.is_empty() {
            auth.push(t.user.as_bytes());
        }
        auth.push(&t.password);
        let msg = Zeroizing::new(command(&auth));
        r.get_mut().write_all(&msg).map_err(lost)?;
        reply(&mut r, &mut ignore, 0, &mut budget)
            .map_err(|e| e.replacen("ERROR ", "ERROR auth: ", 1))?;
    }
    if t.db != 0 {
        let db = t.db.to_string();
        r.get_mut()
            .write_all(&command(&[b"SELECT", db.as_bytes()]))
            .map_err(lost)?;
        reply(&mut r, &mut ignore, 0, &mut budget)?;
    }
    let refs: Vec<&[u8]> = args.iter().map(String::as_bytes).collect();
    r.get_mut().write_all(&command(&refs)).map_err(lost)?;
    let mut out = String::new();
    let mut budget = MAX_ITEMS;
    reply(&mut r, &mut out, 0, &mut budget)?;
    let _ = r.get_mut().write_all(&command(&[b"QUIT"]));
    out.push('\n');
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests: a panic is the failure report")]
    use super::*;

    #[test]
    fn urls_parse() {
        let t = parse_url(b"rediss://default:p%40ss@cache.example.com:6380/2?sslrootcert=/ca.pem")
            .unwrap();
        assert!(t.tls && t.host == "cache.example.com" && t.port == 6380 && t.db == 2);
        assert_eq!(
            (t.user.as_str(), t.password.as_slice()),
            ("default", &b"p@ss"[..])
        );
        assert_eq!(t.rootcert.as_deref(), Some("/ca.pem"));
        let t = parse_url(b"redis://:secret@127.0.0.1").unwrap();
        assert!(
            !t.tls && t.host == "127.0.0.1" && t.port == 6379 && t.db == 0 && t.user.is_empty()
        );
        for bad in [
            &b"redis://"[..],
            b"redis://h/x",
            b"redis://h:99999",
            b"http://h",
        ] {
            assert!(parse_url(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn words_split_and_only_reads_pass() {
        assert_eq!(
            words(r#"HGET "user:1 name" 'it''s' a\b"#).unwrap(),
            ["HGET", "user:1 name", "its", "a\\b"]
        );
        assert_eq!(words(r#"GET "a\"b\n""#).unwrap(), ["GET", "a\"b\n"]);
        assert!(words("GET \"open").is_none());
        for ok in ["get k", "HGETALL h", "scan 0 MATCH a* COUNT 10", "INFO"] {
            assert!(read_command(&words(ok).unwrap()), "{ok}");
        }
        for bad in [
            "SET k v",
            "DEL k",
            "FLUSHALL",
            "CONFIG GET requirepass",
            "EVAL \"return 1\" 0",
            "BLPOP k 0",
            "SUBSCRIBE c",
            "SORT k STORE d",
            "MULTI",
            "",
        ] {
            assert!(!read_command(&words(bad).unwrap()), "{bad}");
        }
    }

    #[test]
    fn commands_encode_as_resp_arrays() {
        assert_eq!(command(&[b"GET", b"k"]), b"*2\r\n$3\r\nGET\r\n$1\r\nk\r\n");
    }
}
