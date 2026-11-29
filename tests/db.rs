//! Broker-side Postgres queries end to end (K3, ADR 0031) against a real, throwaway Postgres server: SCRAM-SHA-256
//! auth, TLS verified against a test CA, a server-enforced read-only transaction, row values redacted.
//!
//! Needs `postgres`/`initdb` (on PATH, or `KEYGENT_TEST_PG_BIN`) and `openssl`, and a non-root user (Postgres refuses
//! to run as root); skipped with a note otherwise. Run with `cargo test --features test-profile --test db`.
#![cfg(feature = "test-profile")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::print_stderr,
    clippy::arithmetic_side_effects,
    reason = "tests: a panic is the failure report"
)]

mod common;
use common::*;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

/// The directory holding `postgres` and `initdb` of one install.
fn pg_bin() -> Option<PathBuf> {
    if let Ok(d) = std::env::var("KEYGENT_TEST_PG_BIN") {
        return Some(PathBuf::from(d));
    }
    let path = std::env::var("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .chain([
            PathBuf::from("/opt/homebrew/bin"),
            PathBuf::from("/usr/local/bin"),
        ])
        .filter_map(|d| std::fs::canonicalize(d.join("postgres")).ok())
        .filter_map(|p| p.parent().map(Path::to_path_buf))
        .find(|d| d.join("initdb").exists())
}

fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
}

fn sh(script: &str) {
    let ok = Command::new("/bin/sh")
        .args(["-c", script])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success();
    assert!(ok, "failed: {script}");
}

struct Pg(Child);
impl Drop for Pg {
    fn drop(&mut self) {
        // SIGTERM: a smart shutdown that also ends the backends
        let _ = Command::new("kill").arg(self.0.id().to_string()).status();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A Postgres cluster in `dir`: user `app` with `password` (SCRAM), TLS with a test CA, seeded with `seed` SQL.
fn postgres(bin: &Path, dir: &Path, password: &str, seed: &str) -> (Pg, u16) {
    sh(&format!(
        "cd '{}' && \
         openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 1 \
           -subj '/CN=keygent test CA' -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign' && \
         openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout leaf.key -out leaf.csr -subj '/CN=localhost' && \
         printf 'subjectAltName=DNS:localhost\\nextendedKeyUsage=serverAuth\\n' > ext && \
         openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out leaf.pem -days 1 -extfile ext && \
         chmod 600 leaf.key",
        dir.display()
    ));
    std::fs::write(dir.join("pw"), password).unwrap();
    let data = dir.join("data");
    let ok = Command::new(bin.join("initdb"))
        .arg("-D")
        .arg(&data)
        .args([
            "-U",
            "app",
            "--auth=scram-sha-256",
            "--no-sync",
            "-E",
            "UTF8",
        ])
        .arg(format!("--pwfile={}", dir.join("pw").display()))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success();
    assert!(ok, "initdb failed");
    let mut single = Command::new(bin.join("postgres"))
        .args(["--single", "-D"])
        .arg(&data)
        .arg("postgres")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    single
        .stdin
        .take()
        .unwrap()
        .write_all(seed.as_bytes())
        .unwrap();
    assert!(single.wait().unwrap().success(), "seeding failed");
    let port = free_port();
    let child = Command::new(bin.join("postgres"))
        .arg("-D")
        .arg(&data)
        .args([
            "-p",
            &port.to_string(),
            "-c",
            "listen_addresses=127.0.0.1",
            "-c",
            "ssl=on",
        ])
        .arg("-c")
        .arg(format!("ssl_cert_file={}", dir.join("leaf.pem").display()))
        .arg("-c")
        .arg(format!("ssl_key_file={}", dir.join("leaf.key").display()))
        .arg("-k")
        .arg(dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let pg = Pg(child);
    assert!(
        wait_until(|| std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()),
        "postgres didn't start"
    );
    std::thread::sleep(std::time::Duration::from_millis(300)); // past "the database system is starting up"
    (pg, port)
}

#[test]
fn read_only_queries_run_in_the_broker_and_come_back_redacted() {
    let Some(bin) = pg_bin().filter(|_| !is_root() && Path::new("/usr/bin/openssl").exists())
    else {
        eprintln!(
            "skip: needs postgres + initdb (or KEYGENT_TEST_PG_BIN), openssl, and a non-root user"
        );
        return;
    };
    let side = Root::new(); // the database server's files, outside the keygent root
    let pw = canary();
    let stored = canary(); // another vault secret that sits in a table row
    let seed = format!(
        "CREATE TABLE cfg (k text, v text);\n\
         INSERT INTO cfg VALUES ('plain', 'hello'), ('stripe', '{stored}');\n\
         CREATE TABLE n AS SELECT generate_series(1, 600) AS i;\n"
    );
    let (_pg, port) = postgres(&bin, &side.0, &pw, &seed);

    let root = Root::new();
    init(&root);
    let ca = side.0.join("ca.pem");
    let url = format!(
        "postgres://app:{pw}@localhost:{port}/postgres?sslmode=verify-full&sslrootcert={}",
        ca.display()
    );
    assert_eq!(add(&root, "db/main", &url).0, 0);
    assert_eq!(add(&root, "stripe/key", &stored).0, 0);
    // loopback without sslmode: plain TCP; and a wrong trust anchor for the TLS failure path
    assert_eq!(
        add(
            &root,
            "db/plain",
            &format!("postgres://app:{pw}@127.0.0.1:{port}/postgres")
        )
        .0,
        0
    );
    let bad_ca = format!(
        "postgres://app:{pw}@localhost:{port}/postgres?sslmode=require&sslrootcert={}",
        side.0.join("leaf.pem").display()
    );
    assert_eq!(add(&root, "db/badca", &bad_ca).0, 0);
    assert_eq!(unseal(&root, &[]).0, 0);
    let q = |h: &str, sql: &str| run(&root, &["query", h, sql], &[]);

    // off until the human enables it
    let (code, out, err) = q("db/main", "SELECT 1");
    assert_eq!(code, 77, "{out}{err}");
    assert!(err.contains("keygent edit db/main --db read"), "{err}");
    for h in ["db/main", "db/plain", "db/badca"] {
        let (code, _, err) = run(&root, &["edit", h, "--db", "read"], &[PASS, "y"]);
        assert_eq!(code, 0, "{err}");
    }
    let (_, ls, _) = run(&root, &["ls"], &[]);
    assert!(ls.contains("db/main") && ls.contains("db:read"), "{ls}");

    // rows come back tab-separated; a stored secret in a row is redacted; TLS was used (pg_stat_ssl)
    let (code, out, err) = q("db/main", "SELECT k, v FROM cfg ORDER BY k");
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        out,
        "k\tv\nplain\thello\nstripe\t‹keygent:stripe/key›\n(2 rows)\n"
    );
    let (_, out, _) = q(
        "db/main",
        "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()",
    );
    assert_eq!(out, "ssl\nt\n(1 rows)\n");
    let (_, out, _) = q(
        "db/plain",
        "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()",
    );
    assert_eq!(out, "ssl\nf\n(1 rows)\n");

    // writes: refused before the server, by the read-only transaction, and by one-statement-per-Parse
    let (code, _, err) = q("db/main", "DELETE FROM cfg");
    assert_eq!(code, 64, "{err}");
    let (code, out, _) = q(
        "db/main",
        "WITH d AS (DELETE FROM cfg RETURNING *) SELECT * FROM d",
    );
    assert_eq!(code, 1);
    // Postgres names the top-level command: "cannot execute SELECT in a read-only transaction"
    assert!(out.starts_with("ERROR 25006: cannot execute"), "{out}");
    let (code, out, _) = q("db/main", "SELECT 1; DELETE FROM cfg");
    assert_eq!(code, 1);
    assert!(out.starts_with("ERROR 42601:"), "{out}");
    let (code, out, _) = q("db/main", "SET transaction_read_only = off");
    assert_eq!(code, 64, "{out}");
    let (_, out, _) = q("db/main", "SELECT count(*) FROM cfg");
    assert_eq!(out, "count\n2\n(1 rows)\n", "nothing was deleted");

    // the row cap, SQL errors, and a certificate the CA didn't sign
    let (_, out, _) = q("db/main", "SELECT i FROM n ORDER BY i");
    assert!(
        out.ends_with("500\n(500 rows shown; more not returned)\n"),
        "{out}"
    );
    let (code, out, _) = q("db/main", "SELECT nope FROM cfg");
    assert_eq!(code, 1);
    assert!(
        out.starts_with("ERROR 42703: column \"nope\" does not exist"),
        "{out}"
    );
    let (code, out, _) = q("db/badca", "SELECT 1");
    assert_eq!(code, 1);
    assert!(
        out.starts_with("ERROR tls: invalid peer certificate"),
        "{out}"
    );

    // the audit names handle, host and outcome, never the query; no value anywhere on disk
    let audit = std::fs::read_to_string(root.0.join("state/audit.jsonl")).unwrap();
    assert!(
        audit.contains(r#""event":"db_query","handles":["db/main"],"decision":"ok""#),
        "{audit}"
    );
    assert!(audit.contains(r#""host":"localhost:"#), "{audit}");
    assert!(!audit.contains("FROM cfg"), "{audit}");
    assert_no_plaintext(&root, &pw);
    assert_no_plaintext(&root, &stored);
}

/// `redis-server` on PATH (or `KEYGENT_TEST_REDIS_BIN`).
fn redis_bin() -> Option<PathBuf> {
    if let Ok(b) = std::env::var("KEYGENT_TEST_REDIS_BIN") {
        return Some(PathBuf::from(b));
    }
    let path = std::env::var("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .chain([
            PathBuf::from("/opt/homebrew/bin"),
            PathBuf::from("/usr/bin"),
        ])
        .map(|d| d.join("redis-server"))
        .find(|p| p.exists())
}

/// One RESP command over a plain connection (seeding only).
fn resp(s: &mut std::net::TcpStream, args: &[&str]) {
    use std::io::Read;
    let mut m = format!("*{}\r\n", args.len());
    for a in args {
        m.push_str(&format!("${}\r\n{a}\r\n", a.len()));
    }
    s.write_all(m.as_bytes()).unwrap();
    let mut b = [0u8; 256];
    let n = s.read(&mut b).unwrap();
    assert!(
        n > 0 && b[0] != b'-',
        "{}",
        String::from_utf8_lossy(&b[..n])
    );
}

#[test]
fn redis_reads_run_in_the_broker_and_writes_are_refused() {
    let Some(bin) = redis_bin().filter(|_| Path::new("/usr/bin/openssl").exists()) else {
        eprintln!("skip: needs redis-server (or KEYGENT_TEST_REDIS_BIN) and openssl");
        return;
    };
    let side = Root::new();
    sh(&format!(
        "cd '{}' && \
         openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 1 \
           -subj '/CN=keygent test CA' -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign' && \
         openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout leaf.key -out leaf.csr -subj '/CN=localhost' && \
         printf 'subjectAltName=DNS:localhost\\nextendedKeyUsage=serverAuth\\n' > ext && \
         openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out leaf.pem -days 1 -extfile ext",
        side.0.display()
    ));
    let pw = canary();
    let stored = canary();
    let (plain, tls_port) = (free_port(), free_port());
    let child = Command::new(&bin)
        .args([
            "--port",
            &plain.to_string(),
            "--tls-port",
            &tls_port.to_string(),
        ])
        .args([
            "--bind",
            "127.0.0.1",
            "--save",
            "",
            "--appendonly",
            "no",
            "--tls-auth-clients",
            "no",
        ])
        .args(["--requirepass", &pw])
        .arg("--tls-cert-file")
        .arg(side.0.join("leaf.pem"))
        .arg("--tls-key-file")
        .arg(side.0.join("leaf.key"))
        .arg("--tls-ca-cert-file")
        .arg(side.0.join("ca.pem"))
        .arg("--dir")
        .arg(&side.0)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _redis = Pg(child);
    assert!(
        wait_until(|| std::net::TcpStream::connect(("127.0.0.1", plain)).is_ok()),
        "redis didn't start"
    );
    let mut s = std::net::TcpStream::connect(("127.0.0.1", plain)).unwrap();
    resp(&mut s, &["AUTH", &pw]);
    resp(&mut s, &["SET", "greeting", "hello world"]);
    resp(&mut s, &["SET", "cfg:stripe", &stored]);
    resp(&mut s, &["HSET", "user:1", "name", "Ada"]);
    let mut mset = vec!["MSET"];
    let keys: Vec<String> = (0..600).map(|i| format!("n:{i}")).collect();
    for k in &keys {
        mset.extend([k.as_str(), "1"]);
    }
    resp(&mut s, &mset);

    let root = Root::new();
    init(&root);
    let ca = side.0.join("ca.pem");
    let url = format!(
        "rediss://:{pw}@localhost:{tls_port}?sslrootcert={}",
        ca.display()
    );
    assert_eq!(add(&root, "cache/main", &url).0, 0);
    assert_eq!(
        add(
            &root,
            "cache/plain",
            &format!("redis://:{pw}@127.0.0.1:{plain}/0")
        )
        .0,
        0
    );
    assert_eq!(
        add(
            &root,
            "cache/wrong",
            &format!("redis://:nope@127.0.0.1:{plain}")
        )
        .0,
        0
    );
    assert_eq!(add(&root, "stripe/key", &stored).0, 0);
    assert_eq!(unseal(&root, &[]).0, 0);
    for h in ["cache/main", "cache/plain", "cache/wrong"] {
        let (code, _, err) = run(&root, &["edit", h, "--db", "read"], &[PASS, "y"]);
        assert_eq!(code, 0, "{err}");
    }
    let q = |h: &str, cmd: &str| run(&root, &["query", h, cmd], &[]);

    // reads over verified TLS and plain loopback; a stored secret comes back redacted
    assert_eq!(q("cache/main", "GET greeting").1, "hello world\n");
    assert_eq!(q("cache/plain", "get greeting").1, "hello world\n");
    assert_eq!(
        q("cache/main", "GET cfg:stripe").1,
        "‹keygent:stripe/key›\n"
    );
    assert_eq!(q("cache/main", "HGETALL user:1").1, "1) name\n2) Ada\n");
    assert_eq!(q("cache/main", "GET missing").1, "(nil)\n");
    assert_eq!(q("cache/main", "EXISTS greeting").1, "(integer) 1\n");
    let (_, out, _) = q("cache/main", "KEYS n:*");
    assert!(
        out.ends_with("500) n:") || out.contains("\n(more not returned)\n"),
        "{out}"
    );

    // writes, admin and scripting never reach the server; nothing changed
    for bad in [
        "SET greeting x",
        "DEL greeting",
        "FLUSHALL",
        "CONFIG GET requirepass",
        "EVAL \"return 1\" 0",
    ] {
        let (code, _, err) = q("cache/main", bad);
        assert_eq!(code, 64, "{bad}: {err}");
    }
    assert_eq!(q("cache/main", "GET greeting").1, "hello world\n");

    // a wrong password is a database error, not a keygent one
    let (code, out, _) = q("cache/wrong", "PING");
    assert_eq!(code, 1);
    assert!(out.starts_with("ERROR auth: WRONGPASS"), "{out}");

    let audit = std::fs::read_to_string(root.0.join("state/audit.jsonl")).unwrap();
    assert!(
        audit.contains(r#""event":"db_query","handles":["cache/main"],"decision":"ok""#),
        "{audit}"
    );
    assert!(!audit.contains("greeting"), "{audit}");
    assert_no_plaintext(&root, &pw);
    assert_no_plaintext(&root, &stored);
}
