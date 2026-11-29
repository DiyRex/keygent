//! `DbQuery` (K3, ADR 0031): an agent asks for one read-only query with a handle whose value is a database URL. The
//! broker reads the URL, connects itself (`broker::pg`) and returns the redacted result, so no process but the broker
//! ever holds the credentials, not even as a stand-in.
//!
//! Only handles the human enabled with `keygent edit <h> --db read` (passphrase) qualify. The query text is never
//! logged or audited; the audit record names the handle, the host and the outcome.

use super::{Shared, server::with_state};
use crate::error::{Error, PolicyMsg, Result};
use crate::hook::json::{self, Value};
use crate::vault::index::Mode;
use std::sync::Arc;
use std::time::Instant;

/// A validated request.
pub struct DbReq {
    pub handle: String,
    pub query: String,
}

/// Parse `{handle, query}`; the query must be one read statement (the server enforces read-only regardless).
pub fn parse(b: &[u8]) -> Result<DbReq> {
    let v = json::parse(b).ok_or(Error::Usage("db_query: invalid request"))?;
    let handle = v
        .get("handle")
        .and_then(Value::as_str)
        .ok_or(Error::Usage("db_query: 'handle' is required"))?;
    crate::vault::names::check_handle(handle)?;
    let query = v
        .get("query")
        .and_then(Value::as_str)
        .ok_or(Error::Usage("db_query: 'query' is required"))?;
    if query.len() > super::pg::MAX_SQL || query.contains('\0') {
        return Err(Error::TooLarge("64 KiB"));
    }
    if !super::pg::read_statement(query) {
        return Err(Error::Usage(
            "db_query: read only — one SELECT, WITH, EXPLAIN, SHOW, TABLE or VALUES statement",
        ));
    }
    Ok(DbReq {
        handle: handle.to_owned(),
        query: query.to_owned(),
    })
}

/// Run the query; returns the redacted result (cut at the HTTP response cap) and whether it is an error.
pub fn execute(shared: &Arc<Shared>, req: &DbReq) -> Result<(Vec<u8>, bool)> {
    let h = &req.handle;
    let (target, redactor) = with_state(shared, |st| {
        let r = st
            .vault
            .index
            .get(h)
            .ok_or_else(|| Error::Policy(PolicyMsg::UnknownHandle(h.clone())))?;
        if r.mode == Mode::Deny {
            return Err(Error::Policy(PolicyMsg::NotAllowed(h.clone())));
        }
        if !r.db {
            return Err(Error::Policy(PolicyMsg::DbOff(h.clone())));
        }
        let v = st.vault.read_entry(h).map_err(|_| Error::Internal(143))?;
        let t = super::pg::parse_url(v.expose()).map_err(Error::Usage)?;
        Ok::<_, Error>((t, st.redactor.clone()))
    })
    .ok_or(Error::Sealed)??;
    // the connection and query run outside the state lock (they can take seconds)
    let started = Instant::now();
    let (text, is_err) = match super::pg::query(&target, &req.query) {
        Ok(t) => (t, false),
        Err(e) => (e, true),
    };
    // rows can hold other secrets (an API key in a config table): everything goes through the session redactor
    let (mut out, _) = redactor.redact_all(text.as_bytes());
    if out.len() > super::http::MAX_RESPONSE {
        out.truncate(super::http::MAX_RESPONSE);
        out.extend_from_slice(b"\n[keygent: result cut at 256 KiB]");
    }
    let mut rec = crate::vault::audit::Record::new("db_query");
    rec.handles = vec![h.clone()];
    rec.decision = Some(if is_err { "error" } else { "ok" });
    rec.host = Some(format!("{}:{}", target.host, target.port));
    rec.dur_ms = Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
    // the query already ran: an audit failure is reported, and the result withheld (fail closed)
    with_state(shared, |st| st.audit(&shared.dirs, &rec))
        .ok_or(Error::Sealed)?
        .map_err(|_| Error::AuditUnwritable)?;
    Ok((out, is_err))
}
