# ADR 0029 — Broker-side HTTP requests (`http_request`)

- **Status:** accepted
- **Date:** 2026-11-29
- **Verified against:** keygent's own custody proxy (ADR 0022); live with Claude Code 2.1.332 as the MCP client
  against `https://httpbin.org/headers` over the production TLS path (system CA roots)

## Context

Custody (ADR 0022) keeps values out of children, but a child still runs with a stand-in, and the agent has to write a
`curl` command. KV's `http_request` (spike 08) lets the broker make the call itself. That is simpler for agents and has
no child process at all.

## Decision

A new frame, `HttpRequest` (60). The payload is JSON: `{method, url, headers: {name: value}, body?}`. It is exposed as
the MCP tool `http_request`.

- **Validation**, done in the broker before any network access:
  - `https://` URLs only, with a plain host name (no `user@`, no port other than 443);
  - methods GET, POST, PUT, PATCH, DELETE and HEAD;
  - header names must be tokens, and values may not contain CR, LF or other control bytes (no header injection);
  - `Host`, `Content-Length`, `Connection` and the other framing headers are reserved;
  - a body of at most 1 MiB;
  - `{{keygent:<handle>}}` only in header values. Secrets in the URL or body are refused, and so is a request that
    names no secret.
- **Execution through a one-shot custody proxy.** The broker starts a proxy holding the named handles (custody
  handles only, with the same mode and control-byte checks as a run's bindings), fills the headers with stand-ins,
  and sends the request to the proxy over loopback. Every custody rule applies unchanged:
  - header-only swap;
  - the approved hosts per handle, with an unapproved host getting 403 and a queued "allow handle → host?" plus the
    native prompt;
  - the response redacted by the session redactor;
  - egress audit records.
- **Result.** The redacted response (status line, headers, body), capped at 256 KiB. When a value was sent, a factual
  note follows: *"sent to <host> with the real value of <handle>; anything echoing it back shows as
  ‹keygent:<handle>›"*. Without it, the model live read the redacted echo as "the placeholder was sent".

## Verified

- An end-to-end test (`tests/custody.rs`, a stand-in HTTPS API) walks the full path:
  - an unapproved host gives 403, queues the request, and sends nothing;
  - after approval, the API received the real value and the agent saw `‹keygent:do/token›` plus the note;
  - a secret in the URL or body, `http://`, and a `Host` override are each refused with nothing sent;
  - the egress audit records `forwarded`.
- Live: Claude Code called `http_request` against httpbin.org.
  - Before the host was approved: refused, audited as `credential_endpoint_mismatch`, nothing sent.
  - After approval: audited as `forwarded`, the echoed header came back redacted, and the canary was absent from the
    transcript. With the note, the model stated correctly that the secret reached httpbin and did not leak to it.

## Consequences

- An API key used through `http_request` is never in any process but the broker, not even as a stand-in.
- Non-custody secrets and non-HTTP protocols still need `run` (DB queries: K3).
- An approved host that is told to reflect a value in a transformed form (reversed, split) is the same residual as
  for custody runs (THREATS known gaps).
