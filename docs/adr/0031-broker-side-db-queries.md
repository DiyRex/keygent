# ADR 0031 — Broker-side database queries (`db_query`), Postgres first

- **Status:** accepted
- **Date:** 2026-11-29
- **Verified against:**
  - PostgreSQL 16.15 (Homebrew), started by `tests/db.rs` with SCRAM-SHA-256 and TLS from a test CA;
  - PostgreSQL 15 (Debian bookworm, `task linux:db`) with the same test;
  - PostgreSQL 18.7 (`postgres:18-alpine`), live over loopback;
  - the RFC 7677 SCRAM-SHA-256 example exchange (unit test).

## Context

A database URL (`postgres://user:password@host/db`) is a common secret. Today an agent can only use one through
`run` (`psql "{{keygent:db/main}}" -c …`). That needs an approval for every new command, and the child process holds
the password. KV has a `db_query` tool with a read-only flag (spike 08, K3). The broker can make the query itself,
as it does for HTTPS calls (ADR 0029), so no process but the broker ever holds the credentials.

## Decision

- **Opt-in per handle.** `keygent edit <h> --db read` (passphrase) sets a new optional index tag `db` (`0x0212`,
  bool). The tag is written only when on, so vaults that never use it keep their bytes. `ls` shows `db:read` (list tag
  `0x1029`). Off by default; a query on an off handle gets
  `keygent: queries on <h> are off — ask the user: keygent edit <h> --db read` (exit 77).
- **Request.** A new frame `DbQuery` (62) with the JSON payload `{handle, query}`. It is exposed as the CLI
  `keygent query <handle> '<SQL>'` and the MCP tool `db_query`. The reply is `OK` + `DATA` + `HITS`, where `HITS` = 1
  marks a database error. On a database error the CLI exits 1 and MCP sets `isError`.
- **Client.** A minimal wire-protocol 3.0 client in `broker/pg.rs`, with no new protocol crate:
  - **TLS:** verified (rustls, system roots or the URL's `sslrootcert=<file>`) for every non-loopback host.
    `require` and `verify-ca` are upgraded to a full check. `sslmode=disable` is the human's explicit opt-out.
    Loopback uses plain TCP unless the URL asks for TLS. The SSLRequest answer is read as exactly one byte, so
    plaintext injected before the handshake can't be mistaken for TLS (the CVE-2021-23222 class).
  - **Auth:**
    - SCRAM-SHA-256 (RFC 5802/7677), with the server's signature checked in constant time and the iteration count
      capped at 1,000,000.
    - A cleartext password is sent only over TLS or loopback.
    - MD5 is refused: it is deprecated in Postgres, and `md-5` is outside the RustCrypto set we allow.
    - Passwords are used as bytes, without SASLprep. ASCII passwords are unaffected.
  - **Crypto:** PBKDF2 comes from RustCrypto `pbkdf2` 0.13 (new dependency, over the existing `hmac`/`sha2`),
    wrapped as `crypto::scram_sha256`. There are no custom primitives.
- **Read only, enforced by the server:**
  - startup options `default_transaction_read_only=on`, `statement_timeout=30s` and
    `idle_in_transaction_session_timeout=60s`;
  - then `BEGIN READ ONLY`, the statement through the **extended** protocol (Parse accepts exactly one statement, so
    `SELECT 1; COMMIT; DELETE …` fails), then `ROLLBACK`;
  - a first-keyword check (SELECT, WITH, EXPLAIN, SHOW, TABLE, VALUES, after comments, including nested ones) refuses
    obvious writes early with a clear message. It is defence in depth, not the control.
- **Result:**
  - tab-separated text with a header row; tabs and line breaks are escaped and NULL prints as `NULL`;
  - at most 500 rows (one more is fetched to say "more not returned"), and at most 256 KiB after redaction;
  - errors as `ERROR <SQLSTATE>: <message>`;
  - everything goes through the **session redactor**, so a vault secret stored in a row comes back as
    `‹keygent:<h>›`.
- **Audit:** `{"event":"db_query","handles":[h],"decision":"ok"|"error","host":"host:port","dur_ms":…}`. The query
  text is never logged or audited. If the audit append fails, the result is withheld (fail closed).
- **Redis** (K3b) is next: the same frame and opt-in, with a read-command allowlist instead of a transaction mode.

## Security

- **T1** (careless or prompt-injected agent): the agent never sees the URL or password. Writes are refused by the
  server, and secrets inside rows are redacted.
- **T2** (hostile agent as the same OS user): the agent chooses only the statement. It can't choose the server, the
  user, the TLS mode or the transaction mode, all of which come from the human's URL. What it can still do:
  - read anything the database role can read (that is the opt-in);
  - call side-effect functions that read-only mode does not block, such as `pg_terminate_backend`, advisory locks,
    or `dblink` if installed. These depend on the role's privileges.

  **A role with read-only grants is the strong guarantee**, and `edit --db read` says so.
- A row value that *transforms* a stored secret (`reverse(v)`, `encode(v,'base64')`) gets through the redactor only
  as far as its encodings cover (base64 and hex are covered). This is the same residual as for `run` output (THREATS).

## Consequences

- +33,232 B release (aarch64-darwin: 1,587,600 → 1,620,832 B), including `pbkdf2` and the protocol code.
- `tests/db.rs` needs a Postgres install and a non-root user. Elsewhere it skips with a note; `task linux:db` runs it
  in Docker as a normal user.
- Write queries still go through `run` (`psql`), with a human approval each time.
