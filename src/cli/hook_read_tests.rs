#![allow(clippy::unwrap_used, reason = "tests: a panic is the failure report")]
use super::*;
use crate::hook::json;

fn places(root: &Path) -> Places {
    Places {
        home: Some(canonical(root)),
        keygent: vec![canonical(&root.join("vault"))],
    }
}

fn input(s: &str) -> Value {
    json::parse(s.as_bytes()).unwrap()
}

#[test]
fn env_files_are_refused_but_templates_are_not() {
    for yes in [
        ".env",
        ".ENV",
        ".env.local",
        ".env.production",
        ".env.staging.local",
    ] {
        assert!(is_env_file(yes), "{yes}");
    }
    for no in [
        ".env.example",
        ".env.sample",
        ".env.local.example",
        ".envrc",
        "env",
        "dotenv.rs",
        ".env.template",
    ] {
        assert!(!is_env_file(no), "{no}");
    }
}

#[test]
fn reads_are_judged_on_the_resolved_path() {
    let root = std::env::temp_dir().join(format!("kg-read-{}", std::process::id()));
    let proj = root.join("proj");
    std::fs::create_dir_all(proj.join("sub")).unwrap();
    std::fs::write(proj.join(".env"), "X=1").unwrap();
    std::fs::write(proj.join("notes.txt"), "hi").unwrap();
    // a harmless-looking name that is really the .env file
    let _ = std::os::unix::fs::symlink(proj.join(".env"), proj.join("innocent.txt"));
    let pl = places(&root);
    let read = |p: &str| {
        check(
            "Read",
            &input(&format!(r#"{{"file_path":"{p}"}}"#)),
            &proj,
            &pl,
        )
    };
    assert_eq!(read(".env"), Some(Why::Env));
    assert_eq!(read("sub/../.env"), Some(Why::Env));
    assert_eq!(read("innocent.txt"), Some(Why::Env), "symlink resolved");
    assert_eq!(read("notes.txt"), None);
    assert_eq!(read("~/.claude/projects/x/s.jsonl"), Some(Why::Transcript));
    assert_eq!(read("~/.claude/history.jsonl"), Some(Why::Transcript));
    assert_eq!(read("~/.ssh/id_ed25519"), Some(Why::Credential));
    assert_eq!(read("~/.ssh/id_ed25519.pub"), None);
    assert_eq!(
        read(&format!("{}/vault/vault.kgt", root.display())),
        Some(Why::Vault)
    );
    // Grep: a protected path or an .env glob; a plain project search is left to the deny rules (which filter it)
    let grep = |s: &str| check("Grep", &input(s), &proj, &pl);
    assert_eq!(grep(r#"{"pattern":"x","path":".env"}"#), Some(Why::Env));
    assert_eq!(grep(r#"{"pattern":"x","glob":"**/.env"}"#), Some(Why::Env));
    assert_eq!(grep(r#"{"pattern":"x","path":"."}"#), None);
    assert_eq!(
        check("Glob", &input(r#"{"pattern":"**/.env"}"#), &proj, &pl),
        None,
        "names only"
    );
    // MCP tools: any path-like string, including inside a shell command
    let mcp = |s: &str| check("mcp__lean-ctx__ctx_shell", &input(s), &proj, &pl);
    assert_eq!(mcp(r#"{"command":"cat ./.env | head"}"#), Some(Why::Env));
    assert_eq!(
        mcp(r#"{"command":"cat innocent.txt"}"#),
        None,
        "a bare name without a path is not resolved"
    );
    assert_eq!(mcp(r#"{"command":"cat ./innocent.txt"}"#), Some(Why::Env));
    assert_eq!(
        check(
            "mcp__fs__read",
            &input(r#"{"paths":["src/main.rs","~/.aws/credentials"]}"#),
            &proj,
            &pl
        ),
        Some(Why::Credential)
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn messages_are_one_short_line() {
    for w in [Why::Env, Why::Vault, Why::Transcript, Why::Credential] {
        let m = w.message();
        assert!(
            m.starts_with("keygent: ") && m.chars().count() <= 120 && !m.contains('\n'),
            "{m}"
        );
    }
}
