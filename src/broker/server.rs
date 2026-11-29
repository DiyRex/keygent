//! Connection handling (ADR 0004): peer-uid check, connection caps with a reserved pool, `Hello`/`Welcome`
//! handshake with the broker proof, then one request per connection. Timeouts: 5 s for the first frame, 30 s idle.
//! Errors never echo request contents.

use super::grant::{self, State as GState};
use super::{Shared, log::Level, run};
use crate::crypto;
use crate::error::{Error, PolicyMsg};
use crate::platform::ipc;
use crate::proto::frame::{self, ty};
use crate::proto::msg::{
    self, Approve, Class, ErrMsg, GrantCreate, Hello, ListEntry, PendingGrant, StatusReply,
    Welcome, code, gstate,
};
use crate::proto::tags::proto as t;
use crate::vault::index::Mode;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::time::Duration;

pub const MAX_CONNS: usize = 32;
/// Reserved for `auth`/`control` (4) and hook `MatchPrompt` (1) (SPEC §4.1).
pub const RESERVED: usize = 5;
const FIRST_FRAME: Duration = Duration::from_secs(5);
const IDLE: Duration = Duration::from_secs(30);

pub fn serve(shared: &Arc<Shared>, listener: &UnixListener) {
    for conn in listener.incoming() {
        let Ok(stream) = conn else { continue };
        // other users never get past accept (SPEC §5.4; the dir is 0700 as well)
        match ipc::peer_cred(&stream) {
            Ok((uid, _)) if uid == ipc::uid() => {}
            _ => continue,
        }
        let Some(slot) = shared.limits.conns.take(MAX_CONNS) else {
            continue;
        };
        let s = shared.clone();
        let spawned = std::thread::Builder::new()
            .stack_size(super::THREAD_STACK)
            .spawn(move || {
                let _slot = slot;
                handle(&s, stream);
            });
        if spawned.is_err() {
            shared.log.event(Level::Warn, "thread_spawn_failed", None);
        }
    }
}

fn send_err(s: &mut UnixStream, code: u16, message: &str) {
    if let Ok(p) = (ErrMsg {
        code,
        message: message.to_owned(),
    })
    .encode()
    {
        let _ = frame::write(s, ty::ERR, &p);
    }
}

/// Send a canonical `keygent:` error line with the protocol code its exit code maps to (ERRORS.md).
pub fn send_error(s: &mut UnixStream, e: &Error) {
    let c = match e {
        Error::RateLimited => code::RATE_LIMITED,
        Error::TooLarge(_) => code::TOO_LARGE,
        Error::Sealed => code::SEALED,
        Error::AuditUnwritable | Error::AuditBroken(_) => code::AUDIT,
        _ => match e.exit_code() {
            crate::error::exit::APPROVAL => code::APPROVAL_DENIED,
            crate::error::exit::NOT_TRUSTED => code::NOT_TRUSTED,
            crate::error::exit::POLICY => code::POLICY_DENIED,
            crate::error::exit::RUN_LIMIT => code::RUN_LIMIT,
            crate::error::exit::USAGE => code::BAD_REQUEST,
            crate::error::exit::HUMAN => code::FAILED,
            _ => code::INTERNAL,
        },
    };
    send_err(s, c, &e.to_string());
}

fn bad_request(s: &mut UnixStream) {
    send_err(
        s,
        code::BAD_REQUEST,
        "keygent: broker error 10 — run 'keygent doctor'",
    );
}

fn handle(shared: &Arc<Shared>, mut s: UnixStream) {
    let _ = s.set_read_timeout(Some(FIRST_FRAME));
    let _ = s.set_write_timeout(Some(IDLE));
    let Ok(f) = frame::read(&mut s) else { return };
    if f.ty != ty::HELLO {
        return;
    }
    let Ok(hello) = Hello::decode(&f.payload) else {
        return;
    };
    // the reserved pool: only auth/control may use the last RESERVED slots
    let _general = match hello.class {
        Class::Auth | Class::Control => None,
        _ => match shared
            .limits
            .general
            .take(MAX_CONNS.saturating_sub(RESERVED))
        {
            Some(g) => Some(g),
            None => {
                send_err(
                    &mut s,
                    code::RATE_LIMITED,
                    "keygent: too many requests — retry in a few seconds",
                );
                return;
            }
        },
    };
    if hello.build_id != shared.build_id {
        send_err(
            &mut s,
            code::VERSION_MISMATCH,
            "keygent: updated — run 'keygent seal' then 'keygent unseal'",
        );
        return;
    }
    let Ok(nb) = crypto::random::<{ msg::NONCE_LEN }>() else {
        return;
    };
    let proof = {
        let Some(g) = shared.lock_state() else { return };
        let Some(st) = g.as_ref() else { return };
        match st.vault.broker_proof(&hello.nonce, &nb) {
            Ok(p) => p,
            Err(_) => return,
        }
    };
    let Ok(w) = (Welcome {
        build_id: shared.build_id.clone(),
        nonce: nb,
        proof,
    })
    .encode() else {
        return;
    };
    if frame::write(&mut s, ty::WELCOME, &w).is_err() {
        return;
    }
    let _ = s.set_read_timeout(Some(IDLE));
    let Ok(req) = frame::read(&mut s) else { return };
    if shared.ttl.expired() {
        shared.seal("seal_ttl");
    }
    // `control` is limited to Seal/Status/Deny (SPEC §4.1)
    if hello.class == Class::Control && !matches!(req.ty, ty::SEAL | ty::STATUS | ty::DENY) {
        bad_request(&mut s);
        return;
    }
    match req.ty {
        ty::GRANT_CREATE => grant_create(shared, &mut s, &req.payload),
        ty::AWAIT_GRANT => await_grant(shared, &mut s, &req.payload),
        ty::PENDING if msg::expect_empty(&req.payload).is_ok() => pending(shared, &mut s),
        ty::APPROVE => approve(shared, &mut s, &req.payload, &nb, &hello.nonce),
        ty::DENY => deny(shared, &mut s, &req.payload),
        ty::UNTRUST => untrust(shared, &mut s, &req.payload),
        ty::REQUEST_HANDLE => request_handle(shared, &mut s, &req.payload),
        ty::HTTP_REQUEST => http_request(shared, &mut s, &req.payload),
        ty::DB_QUERY => db_query(shared, &mut s, &req.payload),
        ty::AUDIT_VERIFY if msg::expect_empty(&req.payload).is_ok() => audit_verify(shared, &mut s),
        ty::RUN => run_grant(shared, s, &req.payload, false),
        ty::RUN_STDIN => run_grant(shared, s, &req.payload, true),
        ty::STATUS if msg::expect_empty(&req.payload).is_ok() => status(shared, &mut s),
        ty::LIST if msg::expect_empty(&req.payload).is_ok() => list(shared, &mut s),
        ty::REDACT => redact(shared, &mut s, &req.payload, false),
        ty::REDACT_EXPOSE => redact(shared, &mut s, &req.payload, true),
        ty::MARK_EXPOSED => mark_exposed_req(shared, &mut s, &req.payload),
        ty::SEAL if msg::expect_empty(&req.payload).is_ok() => {
            let _ = frame::write(&mut s, ty::OK, &[]);
            drop(s);
            shared.seal("seal_requested")
        }
        _ => send_err(
            &mut s,
            code::BAD_REQUEST,
            "keygent: broker error 10 — run 'keygent doctor'",
        ),
    }
}

fn status(shared: &Shared, s: &mut UnixStream) {
    let reply = {
        let Some(g) = shared.lock_state() else { return };
        let Some(st) = g.as_ref() else { return };
        StatusReply {
            pid: std::process::id(),
            ttl_left_secs: shared.ttl.remaining().as_secs(),
            idle_left_secs: st.idle_deadline.remaining().as_secs(),
            handles: u32::try_from(st.vault.index.handles.len()).unwrap_or(u32::MAX),
            no_dumps: shared.hardening.no_dumps && !crypto::arena_overflowed(),
            mlockall: shared.hardening.mlockall,
        }
    };
    if let Ok(p) = reply.encode() {
        let _ = frame::write(s, ty::STATUS_REPLY, &p);
    }
}

fn list(shared: &Shared, s: &mut UnixStream) {
    let Some(entries) = with_state(shared, |st| {
        st.vault
            .index
            .handles
            .iter()
            .map(|r| ListEntry {
                handle: r.handle.clone(),
                env_name: r.env_name.clone(),
                mode: r.mode as u8,
                binding: r.binding as u8,
                exposed: r.exposed,
                description: r.description.clone(),
                custody: r.custody,
                hosts: r.hosts.clone(),
                db: r.db,
            })
            .collect::<Vec<ListEntry>>()
    }) else {
        return;
    };
    match msg::encode_list(&entries) {
        Ok(p) => {
            let _ = frame::write(s, ty::LIST_REPLY, &p);
        }
        Err(_) => send_err(s, code::TOO_LARGE, "keygent: input too large (limit 1 MiB)"),
    }
}

/// `Redact` is budgeted at 64 MiB/s (SPEC §4.1, `Limits::redact`). A `Redact` hit inherently confirms a candidate
/// value; the 80-bit strength floor is the defense, the rate limit only bounds guessing throughput (THREATS known gap).
fn redact(shared: &Shared, s: &mut UnixStream, payload: &[u8], expose: bool) {
    let Ok((data, _)) = msg::decode_data(payload, false) else {
        send_err(
            s,
            code::BAD_REQUEST,
            "keygent: broker error 10 — run 'keygent doctor'",
        );
        return;
    };
    if !shared.limits.redact.spend(data.len()) {
        send_err(
            s,
            code::RATE_LIMITED,
            "keygent: too many requests — retry in a few seconds",
        );
        return;
    }
    // take the redactor under the lock, redact outside it (up to 1 MiB must not stall other requests)
    let Some(redactor) = with_state(shared, |st| st.redactor.clone()) else {
        return;
    };
    let (out, hits, handles) = redactor.redact_all_handles(&data);
    // SPEC §6.4: a vault value in a prompt or a tool's raw output is exposed (Claude Code may keep that text)
    if expose && !handles.is_empty() {
        let _ = with_state(shared, |st| mark_exposed(shared, st, &handles, "hook"));
    }
    match msg::encode_data(&out, Some(u32::try_from(hits).unwrap_or(u32::MAX))) {
        Ok(p) => {
            let _ = frame::write(s, ty::REDACTED, &p);
        }
        Err(_) => send_err(s, code::TOO_LARGE, "keygent: input too large (limit 1 MiB)"),
    }
}

/// Mark `handles` exposed (SPEC §6.4): only those not already marked, one audited vault write. Exposure is only ever
/// added here; `keygent rotate` clears it.
fn mark_exposed(
    shared: &Shared,
    st: &mut super::State,
    handles: &[String],
    channel: &'static str,
) -> Result<(), Error> {
    let new: Vec<String> = handles
        .iter()
        .filter(|h| st.vault.index.get(h).is_some_and(|r| !r.exposed))
        .cloned()
        .collect();
    if new.is_empty() {
        return Ok(());
    }
    let mut rec = crate::vault::audit::Record::new("exposed");
    rec.handles = new.clone();
    rec.channel = Some(channel);
    shared.write_vault(st, &rec, |v| {
        for h in &new {
            if let Some(r) = v.index.get_mut(h) {
                r.exposed = true;
            }
        }
        Ok(crate::vault::Prev::Keep)
    })
}

/// `MarkExposed{HANDLE}`: agent-safe, since it can only add exposure.
fn mark_exposed_req(shared: &Shared, s: &mut UnixStream, payload: &[u8]) {
    // same shape as `RequestHandle` without a reason
    let Ok((h, None)) = msg::decode_request_handle(payload) else {
        return bad_request(s);
    };
    let r = with_state(shared, |st| {
        if st.vault.index.get(&h).is_none() {
            return Err(Error::NotFound(h.clone()));
        }
        mark_exposed(shared, st, std::slice::from_ref(&h), "cli")
    });
    match r {
        Some(Ok(())) => {
            let _ = frame::write(s, ty::OK, &[]);
        }
        Some(Err(e)) => send_error(s, &e),
        None => {}
    }
}

// ---------------------------------------------------------------- grants (SPEC §5.5.2)

/// Lock the state, reload if the vault changed (sealing on failure), and run `f`. `None` when sealed.
/// `Shared::write_vault` must only be called from inside `f` (its failures defer a seal to the end of this function).
pub(super) fn with_state<T>(shared: &Shared, f: impl FnOnce(&mut super::State) -> T) -> Option<T> {
    let mut g = shared.lock_state()?;
    let st = g.as_mut()?;
    if let Err(reason) = shared.reload_if_changed(st) {
        drop(g);
        shared.seal(reason);
    }
    shared.touch(st);
    let r = f(st);
    drop(g);
    // a seal requested under the lock (`write_vault`) happens now that the guard is gone
    shared.seal_if_deferred();
    Some(r)
}

fn wire_state(g: &grant::Grant) -> u8 {
    match g.state {
        GState::Pending => gstate::PENDING,
        GState::Approved => gstate::APPROVED,
        GState::Denied => gstate::DENIED,
        GState::Consumed => gstate::EXPIRED,
    }
}

fn first_handle(g: &grant::Grant) -> String {
    g.handles
        .first()
        .cloned()
        .unwrap_or_else(|| "this command".into())
}

fn grant_create(shared: &Shared, s: &mut UnixStream, payload: &[u8]) {
    let Ok(gc) = GrantCreate::decode(payload) else {
        return bad_request(s);
    };
    let Some((snap, trusted)) = with_state(shared, |st| {
        (
            grant::policy_snapshot(&st.vault.index),
            st.vault
                .index
                .trusted_manifests
                .iter()
                .map(|t| (t.canonical_path.clone(), t.sha256))
                .collect::<Vec<_>>(),
        )
    }) else {
        return;
    };
    // resolution and hashing happen without the state lock
    let home = run::user_home();
    let built = grant::build(
        &grant::Request {
            command: &gc.cmd,
            cwd: &gc.cwd,
            max_runtime: gc.max_runtime_secs.map(std::time::Duration::from_secs),
            capture: gc.capture.as_deref(),
        },
        &snap,
        &trusted,
        &shared.path,
        home.as_deref(),
    );
    let g = match built {
        Ok(g) => g,
        Err(e) => return send_error(s, &e),
    };
    let r = with_state(shared, |st| {
        let decision = if g.state == GState::Approved {
            "auto"
        } else {
            "pending"
        };
        st.audit(&shared.dirs, &st.grant_record(&g, "grant", decision))?;
        let id = grant::insert(&mut st.grants, g)?;
        let state = grant::find(&mut st.grants, &id).map_or(gstate::EXPIRED, |x| wire_state(x));
        Ok::<_, Error>((id, state))
    });
    match r {
        Some(Ok((id, state))) => {
            // wakes the native approval queue
            shared.decided.notify_all();
            shared.log.event(Level::Info, "grant_created", None);
            match msg::encode_grant(&id, Some(state)) {
                Ok(p) => {
                    let _ = frame::write(s, ty::GRANT_CREATED, &p);
                }
                Err(_) => bad_request(s),
            }
        }
        Some(Err(e)) => send_error(s, &e),
        None => {}
    }
}

/// True when the peer runs inside an OS sandbox the broker isn't in (ADR 0032). An unknown peer counts as sandboxed.
fn peer_sandboxed(s: &UnixStream) -> bool {
    ipc::peer_cred(s).map_or(true, |(_, pid)| ipc::sandboxed(pid))
}

/// ADR 0032: the broker spawns children outside any agent sandbox, so a run asked for from inside one would escape
/// it. Unless a human approved the grant, it goes back to the queue (native prompt, `keygent approve`); returns
/// whether it did. **T1/T2:** the sandbox is observed by the broker from the peer PID, never claimed by the client.
fn requeue_for_sandbox(shared: &Shared, st: &mut super::State, id: &[u8]) -> bool {
    let Some(g) = st.grants.iter_mut().find(|g| {
        crypto::ct_eq(&g.id, id) && g.state == GState::Approved && !g.human && g.host.is_none()
    }) else {
        return false;
    };
    g.state = GState::Pending;
    g.created = super::clock::Deadline::after(grant::QUEUE_LIFE);
    let id = g.id;
    if let Some(g) = st.grants.iter().find(|g| g.id == id) {
        let _ = st.audit(&shared.dirs, &st.grant_record(g, "grant", "sandboxed"));
    }
    true
}

/// Blocks until the grant is decided or ages out of the queue (SPEC §4.1 "Approval wait").
fn await_grant(shared: &Shared, s: &mut UnixStream, payload: &[u8]) {
    let Ok((id, _)) = msg::decode_grant(payload, false) else {
        return bad_request(s);
    };
    if peer_sandboxed(s)
        && with_state(shared, |st| requeue_for_sandbox(shared, st, &id)) == Some(true)
    {
        shared.decided.notify_all();
    }
    let outcome: Result<(), Error> = {
        let Some(mut g) = shared.lock_state() else {
            return;
        };
        loop {
            let Some(st) = g.as_mut() else { return };
            match grant::find(&mut st.grants, &id) {
                None => break Err(Error::Policy(PolicyMsg::QueueTimeout)),
                Some(x) if x.created.expired() => {
                    break Err(Error::Policy(PolicyMsg::QueueTimeout));
                }
                Some(x) => match x.state {
                    GState::Approved => break Ok(()),
                    GState::Denied | GState::Consumed => {
                        break Err(Error::Policy(PolicyMsg::Denied(first_handle(x))));
                    }
                    GState::Pending => {}
                },
            }
            g = shared
                .decided
                .wait_timeout(g, std::time::Duration::from_secs(1))
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
            // a seal deferred while we waited: don't keep using the state
            if shared.is_seal_pending() {
                drop(g);
                shared.seal_if_deferred();
                return;
            }
        }
    };
    match outcome {
        Ok(()) => {
            if let Ok(p) = msg::encode_grant(&id, Some(gstate::APPROVED)) {
                let _ = frame::write(s, ty::GRANT_DECISION, &p);
            }
        }
        Err(e) => send_error(s, &e),
    }
}

fn pending(shared: &Shared, s: &mut UnixStream) {
    let Some(list) = with_state(shared, |st| {
        grant::prune(&mut st.grants);
        let index = &st.vault.index;
        // a request is answered once the human added that secret
        st.grants
            .retain(|g| g.wanted.as_ref().is_none_or(|h| index.get(h).is_none()));
        st.grants
            .iter()
            .filter(|g| g.state == GState::Pending)
            .map(|g| PendingGrant {
                id: g.id,
                key: g.key,
                unbound: g.unbound,
                rendered: g.rendered.clone(),
            })
            .collect::<Vec<_>>()
    }) else {
        return;
    };
    match msg::encode_pending(&list) {
        Ok(p) => {
            let _ = frame::write(s, ty::PENDING_REPLY, &p);
        }
        Err(_) => send_err(s, code::TOO_LARGE, "keygent: input too large (limit 1 MiB)"),
    }
}

/// `Approve` needs `proof_c` over the request (grant id + the grant key the human saw), which only a holder of the
/// DEK — i.e. someone who just typed the passphrase — can compute. A correct proof is never delayed.
fn approve(shared: &Shared, s: &mut UnixStream, payload: &[u8], nb: &[u8], nc: &[u8]) {
    let Ok(a) = Approve::decode(payload) else {
        return bad_request(s);
    };
    let Ok(req) = a.request_bytes() else {
        return bad_request(s);
    };
    let Some(expected) = with_state(shared, |st| st.vault.auth_proof(nb, nc, &req)) else {
        return;
    };
    if !expected.is_ok_and(|e| crypto::verify_proof(&e, &a.proof)) {
        shared.log.event(Level::Warn, "auth_failed", None);
        let _ = with_state(shared, |st| {
            st.audit(&shared.dirs, &crate::vault::audit::Record::new("auth_fail"))
        });
        if shared.limits.auth_fails.hit() {
            std::thread::sleep(std::time::Duration::from_secs(1));
            send_err(
                s,
                code::NEEDS_AUTH,
                "keygent: this needs your passphrase — run it in your own terminal",
            );
        } else {
            send_error(s, &Error::RateLimited);
        }
        return;
    }
    let channel = if a.dialog { "dialog" } else { "terminal" };
    let r = with_state(shared, |st| {
        approve_pending(shared, st, &a.id, &a.key, a.remember, channel)
    });
    match r {
        Some(Ok(())) => {
            shared.decided.notify_all();
            shared.log.event(Level::Info, "grant_approved", None);
            let _ = frame::write(s, ty::OK, &[]);
        }
        Some(Err(e)) => send_error(s, &e),
        None => {}
    }
}

/// Approve a pending grant after an approval the broker itself observed (`channel`: `terminal` after a passphrase
/// proof, `native` after a native UV prompt it raised). `key` is the grant key the human was shown: a different
/// key means the request changed. A host request stores the host (audited vault write) and is consumed; a command
/// grant is audited, then marked approved. The caller notifies `decided`.
pub(super) fn approve_pending(
    shared: &Shared,
    st: &mut super::State,
    id: &[u8],
    key: &[u8; 32],
    remember: bool,
    channel: &'static str,
) -> Result<(), Error> {
    let pos = st
        .grants
        .iter()
        .position(|g| {
            crypto::ct_eq(&g.id, id) && g.state == GState::Pending && !g.created.expired()
        })
        .ok_or(Error::Policy(PolicyMsg::QueueTimeout))?;
    let g = st.grants.get(pos).ok_or(Error::Internal(144))?;
    if !crypto::ct_eq(&g.key, key) {
        return Err(Error::Policy(PolicyMsg::Changed));
    }
    // a request for a missing secret carries no value to approve: `keygent add` answers it
    if let Some(h) = &g.wanted {
        return Err(Error::AddRequested(h.clone()));
    }
    if remember && g.unbound {
        return Err(Error::Policy(PolicyMsg::NoRemember));
    }
    // a host approval stores the host for the handle (audited vault write); it is never run (ADR 0022 C1c)
    if let Some(host) = g.host.clone() {
        let handle = g.handles.first().cloned().ok_or(Error::Internal(154))?;
        let mut rec = crate::vault::audit::Record::new("host_allow");
        rec.handles = vec![handle.clone()];
        rec.host = Some(host.clone());
        rec.decision = Some("approved");
        rec.channel = Some(channel);
        shared.write_vault(st, &rec, |v| {
            let r = v
                .index
                .get_mut(&handle)
                .ok_or_else(|| Error::NotFound(handle.clone()))?;
            if !r.hosts.contains(&host) {
                r.hosts.push(host.clone());
            }
            Ok(crate::vault::Prev::Keep)
        })?;
        if let Some(g) = st.grants.get_mut(pos) {
            g.state = GState::Consumed;
        }
        return Ok(());
    }
    let mut rec = st.grant_record(g, "approve", "approved");
    rec.channel = Some(channel);
    st.audit(&shared.dirs, &rec)?;
    let g = st.grants.get_mut(pos).ok_or(Error::Internal(144))?;
    g.state = GState::Approved;
    g.human = true;
    // the approved grant waits for its run for at most another queue lifetime
    g.created = super::clock::Deadline::after(grant::QUEUE_LIFE);
    Ok(())
}

/// Deny one pending grant after a human said no at a native prompt (audited; the caller notifies `decided`).
pub(super) fn deny_pending(
    shared: &Shared,
    st: &mut super::State,
    id: &[u8],
    channel: &'static str,
) {
    if let Some(g) = st
        .grants
        .iter_mut()
        .find(|g| crypto::ct_eq(&g.id, id) && g.state == GState::Pending)
    {
        g.state = GState::Denied;
    }
    if let Some(g) = st.grants.iter().find(|g| crypto::ct_eq(&g.id, id)) {
        let mut rec = st.grant_record(g, "deny", "denied");
        rec.channel = Some(channel);
        // denial only removes capability, so a failed audit append doesn't undo it
        let _ = st.audit(&shared.dirs, &rec);
    }
}

/// `RequestHandle{handle, why?}` (K1, agent-safe): queue "please add a secret named `handle`" for the human. Only
/// names an absent handle; the reason is agent text, so it is shown escaped and never audited.
fn request_handle(shared: &Shared, s: &mut UnixStream, payload: &[u8]) {
    let Ok((handle, why)) = msg::decode_request_handle(payload) else {
        return bad_request(s);
    };
    if let Err(e) = crate::vault::names::check_handle(&handle) {
        return send_error(s, &e);
    }
    let r = with_state(shared, |st| {
        if st.vault.index.get(&handle).is_some() {
            return Ok(1u32);
        }
        let g = grant::handle_request(&handle, why.as_deref())?;
        let mut rec = crate::vault::audit::Record::new("handle_request");
        rec.handles = vec![handle.clone()];
        rec.decision = Some("pending");
        st.audit(&shared.dirs, &rec)?;
        grant::insert(&mut st.grants, g)?;
        Ok::<_, Error>(0u32)
    });
    match r {
        Some(Ok(n)) => {
            shared.decided.notify_all();
            match msg::encode_u32(t::COUNT, n) {
                Ok(p) => {
                    let _ = frame::write(s, ty::OK, &p);
                }
                Err(_) => bad_request(s),
            }
        }
        Some(Err(e)) => send_error(s, &e),
        None => {}
    }
}

/// `HttpRequest` (K2b, ADR 0029): validated here, made through a one-shot custody proxy (`broker::http`).
fn http_request(shared: &Arc<Shared>, s: &mut UnixStream, payload: &[u8]) {
    let Ok((data, _)) = msg::decode_data(payload, false) else {
        return bad_request(s);
    };
    let r = super::http::parse(&data).and_then(|req| super::http::execute(shared, &req));
    match r.and_then(|out| msg::encode_data(&out, None).map_err(|_| Error::TooLarge("1 MiB"))) {
        Ok(p) => {
            let _ = frame::write(s, ty::OK, &p);
        }
        Err(e) => send_error(s, &e),
    }
}

/// `DbQuery` (K3, ADR 0031): one read-only query, made by the broker with the handle's URL (`broker::db`).
fn db_query(shared: &Arc<Shared>, s: &mut UnixStream, payload: &[u8]) {
    let Ok((data, _)) = msg::decode_data(payload, false) else {
        return bad_request(s);
    };
    let r = super::db::parse(&data).and_then(|req| super::db::execute(shared, &req));
    match r.and_then(|(out, is_err)| {
        msg::encode_data(&out, Some(u32::from(is_err))).map_err(|_| Error::TooLarge("1 MiB"))
    }) {
        Ok(p) => {
            let _ = frame::write(s, ty::OK, &p);
        }
        Err(e) => send_error(s, &e),
    }
}

/// `Deny{id | all}`: no auth (it only removes capability). Unknown ids are not an error.
fn deny(shared: &Shared, s: &mut UnixStream, payload: &[u8]) {
    let Ok(target) = msg::decode_deny(payload) else {
        return bad_request(s);
    };
    let n = with_state(shared, |st| {
        let mut n = 0u64;
        let mut records = Vec::new();
        for g in st.grants.iter_mut().filter(|g| g.state == GState::Pending) {
            if target.is_none_or(|id| crypto::ct_eq(&g.id, &id)) {
                g.state = GState::Denied;
                n = n.saturating_add(1);
                records.push(g.id);
            }
        }
        // denial only removes capability, so a failed audit append doesn't undo it
        for id in records {
            if let Some(g) = st.grants.iter().find(|g| g.id == id) {
                let _ = st.audit(&shared.dirs, &st.grant_record(g, "deny", "denied"));
            }
        }
        n
    });
    if let Some(n) = n {
        shared.decided.notify_all();
        shared.log.event(Level::Info, "grant_denied", Some(n));
        let _ = frame::write(s, ty::OK, &[]);
    }
}

/// `Untrust{cwd}` (agent-safe, SPEC §5.1): drop the trust record of the manifest that governs `cwd`. Only removes
/// capability, so it needs no auth.
fn untrust(shared: &Shared, s: &mut UnixStream, payload: &[u8]) {
    let Ok(gc) = GrantCreate::decode(payload) else {
        return bad_request(s);
    };
    let Ok(cwd) = std::fs::canonicalize(&gc.cwd) else {
        return send_error(s, &Error::NoManifest);
    };
    let Some(m) = crate::policy::manifest::find(&cwd) else {
        return send_error(s, &Error::NoManifest);
    };
    let path = m.path.display().to_string();
    let r = with_state(shared, |st| {
        if !st
            .vault
            .index
            .trusted_manifests
            .iter()
            .any(|t| t.canonical_path == path)
        {
            return Ok(false);
        }
        let mut rec = crate::vault::audit::Record::new("untrust");
        rec.cwd = Some(path.clone());
        shared
            .write_vault(st, &rec, |v| {
                v.index
                    .trusted_manifests
                    .retain(|t| t.canonical_path != path);
                Ok(crate::vault::Prev::Keep)
            })
            .map(|()| true)
    });
    match r {
        Some(Ok(_)) => {
            let _ = frame::write(s, ty::OK, &[]);
        }
        Some(Err(e)) => send_error(s, &e),
        None => {}
    }
}

/// `AuditVerify`: check the whole chain, the anchor file and the index anchor with `K_audit` (SPEC §9).
fn audit_verify(shared: &Shared, s: &mut UnixStream) {
    let Some(r) = with_state(shared, |st| {
        let key = st.vault.audit_key()?;
        let anchor = st.vault.index.audit_anchor.as_ref().map(|a| (a.seq, a.mac));
        crate::vault::audit::verify(&shared.dirs, &key, anchor).map_err(Error::AuditBroken)
    }) else {
        return;
    };
    match r.and_then(|n| {
        msg::encode_u32(
            crate::proto::tags::proto::COUNT,
            u32::try_from(n).unwrap_or(u32::MAX),
        )
        .map_err(|_| Error::Internal(145))
    }) {
        Ok(p) => {
            let _ = frame::write(s, ty::AUDIT_OK, &p);
        }
        Err(e) => send_error(s, &e),
    }
}

/// Store a captured value as a **new** handle (SPEC §5.9): create-only (an existing handle needs the human's
/// `rotate`), default env name `KEYGENT_<HANDLE>`, mode `approve`, origin `capture`, same value rules as `add`.
pub fn store_capture(shared: &Shared, h: &str, value: &crate::crypto::Secret) -> Result<(), Error> {
    use crate::vault::{self, index, names, strength};
    let r = with_state(shared, |st| {
        if st.vault.index.get(h).is_some() {
            return Err(Error::NeedsAuth);
        }
        vault::check_new_handle(&st.vault.index, h)?;
        if value.expose().is_empty() {
            return Err(Error::ValueSize);
        }
        strength::check_secret(value.expose())?;
        vault::check_redactor_cap(&st.vault, &[value.expose()])?;
        let mut rec = crate::vault::audit::Record::new("capture");
        rec.handles = vec![h.to_owned()];
        rec.decision = Some("stored");
        shared.write_vault(st, &rec, |v| {
            let mut r = index::new_handle(
                h,
                &names::placeholder_env(h),
                "",
                Mode::Approve,
                vault::now(),
            );
            r.origin = index::Origin::Capture;
            v.index.handles.push(r);
            v.put_entry(h, 1, value)?;
            Ok(vault::Prev::Keep)
        })
    });
    r.unwrap_or(Err(Error::Sealed))
}

/// The custody proxy's live host check (ADR 0022 C1c): approved now, or queue "allow handle → host?" and say no.
pub fn check_host(shared: &Shared, handle: &str, host: &str) -> bool {
    let approved = with_state(shared, |st| {
        if st
            .vault
            .index
            .get(handle)
            .is_some_and(|r| r.custody && r.hosts.iter().any(|h| h == host))
        {
            return true;
        }
        if let Ok(g) = grant::host_request(handle, host) {
            // a full queue just means the request isn't recorded this time; the answer is still "no"
            let _ = grant::insert(&mut st.grants, g);
        }
        false
    })
    .unwrap_or(false);
    if !approved {
        // wakes the native approval queue for the request just queued
        shared.decided.notify_all();
    }
    approved
}

/// `Run{grant_id}`: consume an approved grant and execute the command stored in it.
fn run_grant(shared: &Arc<Shared>, mut s: UnixStream, payload: &[u8], stdin: bool) {
    let Ok((id, _)) = msg::decode_grant(payload, false) else {
        return bad_request(&mut s);
    };
    let Some(slot) = shared.limits.runs.take(run::MAX_RUNS) else {
        return send_error(&mut s, &Error::RateLimited);
    };
    let sandboxed = peer_sandboxed(&s);
    let job = with_state(shared, |st| {
        let pos = st
            .grants
            .iter()
            .position(|g| crypto::ct_eq(&g.id, &id))
            .ok_or(Error::Policy(PolicyMsg::QueueTimeout))?;
        let g = st.grants.get(pos).ok_or(Error::Internal(144))?;
        if g.created.expired() {
            return Err(Error::Policy(PolicyMsg::QueueTimeout));
        }
        if g.state != GState::Approved {
            return Err(Error::Policy(PolicyMsg::Denied(first_handle(g))));
        }
        // a client that skipped `AwaitGrant`: same rule, and the grant waits for a human (ADR 0032)
        if sandboxed && !g.human {
            requeue_for_sandbox(shared, st, &id);
            return Err(Error::Policy(PolicyMsg::SandboxApproval));
        }
        let g = st.grants.get(pos).ok_or(Error::Internal(144))?;
        // policy may have changed since approval (a handle denied or removed): re-check at use
        for h in &g.handles {
            match st.vault.index.get(h) {
                Some(r) if r.mode != Mode::Deny => {}
                _ => return Err(Error::Policy(PolicyMsg::NotAllowed(h.clone()))),
            }
        }
        let mut env_secrets = Vec::new();
        let mut file_secrets = Vec::new();
        let mut custody: Vec<super::proxy::Cred> = Vec::new();
        for b in &g.bindings {
            let v = st
                .vault
                .read_entry(&b.handle)
                .map_err(|_| Error::Internal(143))?;
            if b.file {
                file_secrets.push((b.var.clone(), v));
            } else if g.custody.contains(&b.handle) {
                // ADR 0022: the child gets a dummy; the value stays in the broker's proxy. Decided by the grant, never
                // by the live flag: a grant built without a prompt must not turn into a real-value run (PR #14 review).
                // Line breaks and other control bytes would split headers, so such values can't use custody.
                if v.expose().iter().any(|&c| c < 0x20 || c == 0x7f) {
                    return Err(Error::Policy(PolicyMsg::CustodyMultiline(b.handle.clone())));
                }
                let hosts = st
                    .vault
                    .index
                    .get(&b.handle)
                    .map(|r| r.hosts.clone())
                    .unwrap_or_default();
                let existing = custody
                    .iter()
                    .find(|c| c.handle == b.handle)
                    .map(|c| c.dummy.clone());
                let dummy = match existing {
                    Some(d) => d,
                    None => {
                        let d =
                            super::custody::dummy(v.expose()).map_err(|_| Error::Internal(150))?;
                        custody.push(super::proxy::Cred {
                            handle: b.handle.clone(),
                            dummy: d.clone(),
                            value: crypto::Secret::from_slice(v.expose()),
                            hosts,
                        });
                        d
                    }
                };
                env_secrets.push((b.var.clone(), crypto::Secret::new(dummy)));
            } else {
                env_secrets.push((b.var.clone(), v));
            }
        }
        // fail closed: no audit record, no run (SPEC §5.7 step 7)
        st.audit(&shared.dirs, &st.grant_record(g, "run", "start"))?;
        let job = run::Job {
            command: g.rewritten.clone(),
            cwd: g.cwd.clone(),
            env_secrets,
            file_secrets,
            custody,
            scripts: g
                .scripts
                .iter()
                .map(|x| (x.var.clone(), x.content.clone()))
                .collect(),
            programs: g.programs.clone(),
            direct: match (&g.direct, g.programs.first()) {
                (Some(argv), Some(crate::policy::resolve::Program::File { path, sha256 })) => {
                    Some(run::Direct {
                        exe: path.clone(),
                        sha256: *sha256,
                        argv: argv.clone(),
                    })
                }
                (Some(_), _) => return Err(Error::Internal(148)),
                (None, _) => None,
            },
            scratch: g.scratch,
            capture: g.capture.clone(),
            stdin,
            max_runtime: g.max_runtime,
            redactor: st.redactor.clone(),
            audit: run::EndRecord {
                key: st.vault.audit_key()?,
                record: st.grant_record(g, "run", "end"),
                egress: Vec::new(),
            },
        };
        // SPEC §6.4: a run using an exposed handle tells the human to rotate it (once per handle)
        let exposed: Vec<String> = st
            .grants
            .get(pos)
            .map(|g| {
                g.handles
                    .iter()
                    .filter(|h| st.vault.index.get(h).is_some_and(|r| r.exposed))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        if let Some(g) = st.grants.get_mut(pos) {
            g.state = GState::Consumed;
        }
        Ok((job, exposed))
    });
    match job {
        Some(Ok((job, exposed))) => {
            for h in exposed {
                let line = crate::error::exposed_notice(&h);
                if let Ok(p) = msg::encode_data(line.as_bytes(), None) {
                    let _ = frame::write(&mut s, ty::STDERR, &p);
                }
            }
            run::execute(shared, s, job);
            drop(slot);
        }
        Some(Err(e)) => send_error(&mut s, &e),
        None => {}
    }
}
