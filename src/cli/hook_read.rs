//! `keygent hook read` (PreToolUse on file tools and MCP tools, SPEC §5.10.1, ADR 0027): keep the agent's file tools
//! away from files that hold secrets.
//!
//! The strong layer is Claude Code's own `permissions.deny` `Read(…)` rules, which `integrate claude` adds. Verified on
//! 2.1.332: they block the Read tool **and filter denied files out of Grep results**, in every permission mode, and
//! with the sandbox on they extend to Bash. This hook adds what name rules can't do:
//! - **symlinks and `..`**: the path is resolved before it is judged, so `notes.txt -> .env` is still refused;
//! - **MCP tools** (`mcp__*`, which deny rules don't cover): every path-like string in the input is checked;
//! - a one-line reason that names the next step;
//! - co-installed read hooks (lean-ctx `redirect`) run behind it, and a rewrite they return is checked again, so a
//!   redirect can't point a read at a protected file.
//!
//! **T1** on its own (Bash `cat` gets around file tools; the sandbox makes the deny rules **T2** for Bash).

use super::hook::{Chained, Out, compose_pass, deny, emit, parse_chain, read_input, run_spec};
use crate::hook::json::Value;
use crate::platform::{self, Platform};
use std::path::{Component, Path, PathBuf};

/// Why a path is refused (the one-line message the agent sees).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Why {
    Env,
    Vault,
    Transcript,
    Credential,
}

impl Why {
    fn message(self) -> &'static str {
        match self {
            Why::Env => {
                "keygent: that path leads to a .env file (secrets); ask the user to run 'keygent import <file>', then use {{keygent:…}}"
            }
            Why::Vault => {
                "keygent: that path leads into the keygent vault, which is off-limits; use {{keygent:<handle>}} in commands"
            }
            Why::Transcript => {
                "keygent: Claude Code's transcripts and history may hold secrets; tools can't read them"
            }
            Why::Credential => {
                "keygent: that path leads to a private key or credential file; ask the user to 'keygent add' what you need"
            }
        }
    }
}

/// `.env` files that hold real values (templates like `.env.example` stay readable).
fn is_env_file(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    if n == ".env" {
        return true;
    }
    let Some(rest) = n.strip_prefix(".env.") else {
        return false;
    };
    !["example", "sample", "template", "dist", "defaults"]
        .iter()
        .any(|t| rest == *t || rest.ends_with(&format!(".{t}")))
}

/// Where protected things live, resolved once per hook run.
pub(super) struct Places {
    pub(super) home: Option<PathBuf>,
    pub(super) keygent: Vec<PathBuf>,
}

impl Places {
    fn current() -> Places {
        let dirs = platform::dirs().ok();
        let keygent = dirs
            .map(|d| vec![d.data, d.state, d.run, d.config])
            .unwrap_or_default()
            .into_iter()
            .map(|p| canonical(&p))
            .collect();
        Places {
            home: home().map(|h| canonical(&h)),
            keygent,
        }
    }

    /// Is the resolved path protected, and why?
    pub(super) fn judge(&self, p: &Path) -> Option<Why> {
        if self.keygent.iter().any(|k| p.starts_with(k)) {
            return Some(Why::Vault);
        }
        if let Some(h) = &self.home {
            let claude = h.join(".claude");
            if p.starts_with(claude.join("projects")) || p == claude.join("history.jsonl") {
                return Some(Why::Transcript);
            }
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            if (p.starts_with(h.join(".ssh")) && name.starts_with("id_") && !name.ends_with(".pub"))
                || p == h.join(".aws").join("credentials")
            {
                return Some(Why::Credential);
            }
        }
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or_default();
        is_env_file(name).then_some(Why::Env)
    }
}

fn home() -> Option<PathBuf> {
    // test builds: the same home `integrate claude` uses (`~/.claude` lives under the test root)
    #[cfg(feature = "test-profile")]
    if let Some(r) = std::env::var_os("KEYGENT_TEST_ROOT") {
        return Some(PathBuf::from(r));
    }
    platform::os().home_dir().ok()
}

/// Lexically normalize, then resolve symlinks for the longest existing prefix (the rest may not exist yet).
pub(super) fn canonical(p: &Path) -> PathBuf {
    let mut norm = PathBuf::new();
    for c in p.components() {
        match c {
            Component::ParentDir => {
                norm.pop();
            }
            Component::CurDir => {}
            other => norm.push(other),
        }
    }
    let mut existing = norm.clone();
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    while !existing.as_os_str().is_empty() {
        if let Ok(c) = std::fs::canonicalize(&existing) {
            let mut out = c;
            for r in rest.iter().rev() {
                out.push(r);
            }
            return out;
        }
        match existing.file_name() {
            Some(n) => rest.push(n.to_owned()),
            None => break,
        }
        existing.pop();
    }
    norm
}

/// A path as the tool would see it: `~/` expanded, relative to the hook's `cwd`, then canonical.
pub(super) fn resolve(raw: &str, cwd: &Path, home: Option<&Path>) -> PathBuf {
    let p = match (raw.strip_prefix("~/"), home) {
        (Some(rest), Some(h)) => h.join(rest),
        _ => PathBuf::from(raw),
    };
    canonical(&if p.is_absolute() { p } else { cwd.join(p) })
}

/// Path-like pieces of a free-form string (MCP arguments, a shell command inside an MCP tool).
fn path_tokens(s: &str) -> impl Iterator<Item = &str> {
    s.split(|c: char| c.is_whitespace() || "'\"`=,;:|&<>()[]{}".contains(c))
        .filter(|t| !t.is_empty() && (t.contains('/') || t.starts_with('.') || t.starts_with('~')))
}

fn strings<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
    match v {
        Value::Str(s) => out.push(s),
        Value::Arr(a) => a.iter().for_each(|x| strings(x, out)),
        Value::Obj(m) => m.iter().for_each(|(_, x)| strings(x, out)),
        _ => {}
    }
}

/// The reason to refuse this tool call, if any.
pub(super) fn check(tool: &str, input: &Value, cwd: &Path, places: &Places) -> Option<Why> {
    let home = places.home.as_deref();
    let field = |k: &str| input.get(k).and_then(Value::as_str);
    let judge = |raw: &str| places.judge(&resolve(raw, cwd, home));
    match tool {
        "Read" | "NotebookRead" => field("file_path")
            .or(field("notebook_path"))
            .and_then(judge),
        "Grep" => {
            // a path naming a protected file or dir; a glob naming .env files (the deny rules filter the rest)
            let p = field("path").and_then(judge);
            p.or_else(|| {
                field("glob").and_then(|g| {
                    is_env_file(g.rsplit('/').next().unwrap_or(g)).then_some(Why::Env)
                })
            })
        }
        // Glob returns names only
        "Glob" => None,
        _ => {
            // MCP tools and other agents' read tools: any path-like string
            let mut all = Vec::new();
            strings(input, &mut all);
            all.iter().flat_map(|s| path_tokens(s)).find_map(judge)
        }
    }
}

pub fn read(chain: &[String]) -> crate::error::Result<()> {
    let chain: Vec<Chained> = parse_chain(chain)?;
    // unreadable input: the deny rules still hold; don't block an unknown tool call on our parse
    let Some(input) = read_input()? else {
        return Ok(());
    };
    let tool = input
        .get("tool_name")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let cwd = PathBuf::from(input.get("cwd").and_then(Value::as_str).unwrap_or("/"));
    let places = Places::current();
    let empty = Value::Obj(Vec::new());
    let ti = input.get("tool_input").unwrap_or(&empty);
    if let Some(why) = check(&tool, ti, &cwd, &places) {
        return emit(Out::Json(Some(deny(why.message()))));
    }
    let out = compose_pass(&input, &chain, &mut run_spec);
    // a chained hook may redirect the read (lean-ctx `redirect`): the new input is judged again
    if let Out::Json(Some(v)) = &out
        && let Some(updated) = v
            .get("hookSpecificOutput")
            .and_then(|h| h.get("updatedInput"))
        && let Some(why) = check(&tool, updated, &cwd, &places)
    {
        return emit(Out::Json(Some(deny(why.message()))));
    }
    emit(out)
}

#[cfg(test)]
#[path = "hook_read_tests.rs"]
mod tests;
