//! `keygent integrate claude [--remove]` (SPEC §5.10, ADR 0001, ADR 0026): add or remove keygent's hooks in Claude
//! Code's user settings (`~/.claude/settings.json`, home from the user database, never `$HOME`): `PreToolUse` `Bash`
//! (`hook pre`), `UserPromptSubmit` (`hook prompt`, fails closed) and `PostToolUse` `*` (`hook post`).
//!
//! The entry runs for every Bash command in exec form (no shell); `keygent hook pre` exits silently unless the command
//! holds a placeholder. No `if` filter: Claude Code strips leading env assignments before matching, so
//! `Bash(*{{keygent*)` misses `T={{keygent:h}} cmd` (verified on 2.1.332). `onFailure: continue`: if keygent is broken,
//! the command runs with the literal placeholder text, which holds no value, so failing open leaks nothing and never
//! blocks the user's other Bash commands. The file is merged, not replaced: key order is kept, a one-time backup is
//! written, and the write is atomic.
//!
//! **keygent goes first** (ADR 0002). Claude Code runs matching hooks in parallel and applies one `updatedInput`, so a
//! co-installed rewriter (lean-ctx) can replace keygent's rewrite with its own wrap of the original command (observed on
//! 2.1.332), and observers see raw prompts and output. So each event's co-installed plain command hooks are moved into
//! keygent's entry as `--chain` args (PreToolUse: Bash-only groups; UserPromptSubmit: all; PostToolUse: match-all or
//! exact-name groups), run after keygent's own step on the safe payload, and put back at their index by `--remove`.

use super::Args;
use crate::error::{Error, Result};
use crate::hook::json::{self, Value};
use crate::platform::{self, Platform};
use std::io::Write;
use std::path::{Path, PathBuf};

fn home() -> Result<PathBuf> {
    #[cfg(feature = "test-profile")]
    if let Some(r) = std::env::var_os("KEYGENT_TEST_ROOT") {
        return Ok(PathBuf::from(r));
    }
    platform::os().home_dir()
}

/// The path hooks call: stable across upgrades (Homebrew's versioned Cellar path changes; `bin/keygent` doesn't).
fn launcher() -> Result<String> {
    let exe = std::env::current_exe()?;
    let s = exe.to_str().ok_or(Error::Internal(162))?;
    if let Some(i) = s.find("/Cellar/keygent/") {
        let bin = format!("{}/bin/keygent", s.get(..i).unwrap_or_default());
        if Path::new(&bin).exists() {
            return Ok(bin);
        }
    }
    Ok(s.to_owned())
}

/// One event keygent hooks: its `keygent hook <sub>` entry, and which co-installed groups it runs behind itself.
struct Event {
    name: &'static str,
    sub: &'static str,
    matcher: Option<&'static str>,
    /// SPEC §5.10.1: prompts fail closed (a broken keygent must not let a pasted secret through); Bash and tool output
    /// fail open (a literal placeholder holds no value; `keygent run` output is redacted in the broker already).
    on_failure: &'static str,
    /// Which groups' matchers this event chains (all its groups are plain command hooks, checked separately).
    chains: fn(Option<&str>) -> bool,
}

/// Tool names that only read files, across agents (exact-name groups made only of these chain behind `hook read`).
const READ_NAMES: [&str; 13] = [
    "read",
    "readfile",
    "read_file",
    "view",
    "grep",
    "search",
    "glob",
    "listfiles",
    "list_files",
    "listdirectory",
    "list_directory",
    "notebookread",
    "ls",
];

fn exact_names(m: &str) -> Option<Vec<&str>> {
    m.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"_- ,|".contains(&b))
        .then(|| {
            m.split(['|', ','])
                .map(str::trim)
                .filter(|n| !n.is_empty())
                .collect()
        })
}

const EVENTS: [Event; 4] = [
    Event {
        name: "PreToolUse",
        sub: "pre",
        matcher: Some("Bash"),
        on_failure: "continue",
        // only groups that run for nothing but Bash
        chains: |m| {
            m.is_some_and(|m| {
                m.split('|')
                    .all(|alt| alt.trim().eq_ignore_ascii_case("bash"))
            })
        },
    },
    Event {
        name: "PreToolUse",
        sub: "read",
        // completed in `entry` with the names of the groups chained behind it, plus every MCP tool
        matcher: Some("Read|Grep|Glob|NotebookRead"),
        on_failure: "continue",
        chains: |m| {
            m.and_then(exact_names).is_some_and(|ns| {
                !ns.is_empty()
                    && ns
                        .iter()
                        .all(|n| READ_NAMES.contains(&n.to_ascii_lowercase().as_str()))
            })
        },
    },
    Event {
        name: "UserPromptSubmit",
        sub: "prompt",
        matcher: None,
        on_failure: "block",
        // UserPromptSubmit has no matcher: every group sees every prompt
        chains: |_| true,
    },
    Event {
        name: "PostToolUse",
        sub: "post",
        matcher: Some("*"),
        on_failure: "continue",
        // match-all or a list of exact names (evaluated by `hook post`); any other regex stays where it is
        chains: |m| match m.map(str::trim) {
            None | Some("" | "*" | ".*") => true,
            Some(m) => m
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_- ,|".contains(&b)),
        },
    },
];

/// One of keygent's own hook entries (any sub, or only `sub`).
fn is_ours_sub(h: &Value, sub: Option<&str>) -> bool {
    let sub_ok = matches!(h.get("args"), Some(Value::Arr(a))
    if a.first() == Some(&Value::str("hook"))
        && a.get(1).and_then(Value::as_str).is_some_and(|s| match sub {
            Some(want) => s == want,
            None => EVENTS.iter().any(|e| e.sub == s),
        }));
    sub_ok
        && h.get("command")
            .and_then(Value::as_str)
            .is_some_and(|c| Path::new(c).file_name().is_some_and(|n| n == "keygent"))
}

fn is_ours(h: &Value) -> bool {
    is_ours_sub(h, None)
}

/// A group keygent runs behind itself (ADR 0002): its matcher fits the event, and every hook is a plain command hook
/// (no `if` rule, which only Claude Code can evaluate, and not `async`).
fn chainable(ev: &Event, g: &Value) -> bool {
    (ev.chains)(g.get("matcher").and_then(Value::as_str))
        && matches!(g.get("hooks"), Some(Value::Arr(hs)) if !hs.is_empty() && hs.iter().all(|h| {
            h.get("type").and_then(Value::as_str) == Some("command")
                && h.get("command").and_then(Value::as_str).is_some()
                && h.get("if").is_none()
                && h.get("async").is_none_or(|a| *a == Value::Bool(false))
                && !is_ours(h)
        }))
}

/// Chained groups recorded in keygent's own hook args: `--chain {"at":<index>,"group":<original group>}`.
fn chained(h: &Value) -> Vec<(usize, Value)> {
    let Some(Value::Arr(a)) = h.get("args") else {
        return Vec::new();
    };
    a.windows(2)
        .filter(|w| w.first() == Some(&Value::str("--chain")))
        .filter_map(|w| json::parse(w.get(1)?.as_str()?.as_bytes()))
        .filter_map(|c| {
            let at = match c.get("at")? {
                Value::Num(n) => n.parse().ok()?,
                _ => return None,
            };
            Some((at, c.get("group")?.clone()))
        })
        .collect()
}

fn entry(
    ev: &Event,
    launcher: &str,
    chain: &[(usize, Value)],
    keep_empty: bool,
    extra: &[Value],
) -> Value {
    let mut args = vec![Value::str("hook"), Value::str(ev.sub)];
    args.extend(extra.iter().cloned());
    if keep_empty {
        // the user's file had this event as an empty list: `--remove` puts the empty list back
        args.push(Value::str("--keep-empty"));
    }
    // keygent's own step, then each chained hook's timeout (Claude Code's default for a command hook is 60 s)
    let mut timeout: u64 = 10;
    for (at, g) in chain {
        if let Some(Value::Arr(hs)) = g.get("hooks") {
            for h in hs {
                timeout = timeout.saturating_add(match h.get("timeout") {
                    Some(Value::Num(n)) => n.parse().unwrap_or(60),
                    _ => 60,
                });
            }
        }
        args.push(Value::str("--chain"));
        args.push(Value::Str(
            Value::Obj(vec![
                ("at".into(), Value::Num(at.to_string())),
                ("group".into(), g.clone()),
            ])
            .compact(),
        ));
    }
    let mut group = Vec::new();
    if ev.sub == "read" {
        // a JavaScript regex (Claude Code's rule for anything beyond names and `|`): the file tools, the names the
        // chained groups listed, and every MCP tool
        let mut names: Vec<String> = ev
            .matcher
            .unwrap_or_default()
            .split('|')
            .map(str::to_owned)
            .collect();
        for (_, g) in chain {
            for n in g
                .get("matcher")
                .and_then(Value::as_str)
                .and_then(exact_names)
                .unwrap_or_default()
            {
                if !names.iter().any(|x| x == n) {
                    names.push(n.to_owned());
                }
            }
        }
        group.push((
            "matcher".into(),
            Value::Str(format!("^({})$|^mcp__", names.join("|"))),
        ));
    } else if let Some(m) = ev.matcher {
        group.push(("matcher".into(), Value::str(m)));
    }
    group.push((
        "hooks".into(),
        Value::Arr(vec![Value::Obj(vec![
            ("type".into(), Value::str("command")),
            ("command".into(), Value::str(launcher)),
            ("args".into(), Value::Arr(args)),
            ("timeout".into(), Value::Num(timeout.min(600).to_string())),
            ("onFailure".into(), Value::str(ev.on_failure)),
        ])]),
    ));
    Value::Obj(group)
}

/// Could a group left in place also run for this event's payloads in parallel with keygent?
fn overlaps(ev: &Event, g: &Value) -> bool {
    let m = g.get("matcher").and_then(Value::as_str);
    match ev.sub {
        // match-all, a regex, a read tool's name, or an MCP tool
        "read" => m.is_none_or(|m| match exact_names(m) {
            None => true,
            Some(ns) => {
                ns.is_empty()
                    || ns.iter().any(|n| {
                        *n == "*"
                            || n.starts_with("mcp__")
                            || READ_NAMES.contains(&n.to_ascii_lowercase().as_str())
                    })
            }
        }),
        "pre" => m.is_none_or(|m| {
            m.is_empty()
                || m == "*"
                || m.split('|')
                    .any(|a| a.to_ascii_lowercase().contains("bash"))
                || m.contains(['.', '^', '$', '[', '(', '\\'])
        }),
        // every unchained prompt or output hook sees raw prompts or tool output
        _ => true,
    }
}

/// One event's groups with keygent's entries removed and the groups they chained put back where they were; unless
/// `remove`, every chainable group is then moved behind the first of keygent's entries for this event that can chain
/// it (in `EVENTS` order), and the entries are added last. All indices are positions in the user's own list, so the
/// round trip is exact even with two keygent entries on one event (`PreToolUse`: `pre` and `read`). Returns how many
/// groups still run in parallel with keygent.
fn merge_event(
    hooks: &mut Value,
    evs: &[(&Event, &[Value])],
    launcher: &str,
    remove: bool,
) -> Result<usize> {
    let Some((first, _)) = evs.first() else {
        return Ok(0);
    };
    let name = first.name;
    let (groups, existed) = match hooks.get(name) {
        Some(Value::Arr(a)) => (a.clone(), true),
        Some(_) => return Err(Error::BadSettings),
        None => (Vec::new(), false),
    };
    let mut restore: Vec<(usize, Value)> = Vec::new();
    let mut ours = false;
    let mut marked_empty = false;
    let mut groups: Vec<Value> = groups
        .into_iter()
        .filter_map(|mut g| {
            if let Some(Value::Arr(hs)) = g.get_mut("hooks") {
                hs.retain(|h| {
                    if evs.iter().any(|(e, _)| is_ours_sub(h, Some(e.sub))) {
                        ours = true;
                        marked_empty |= matches!(h.get("args"), Some(Value::Arr(a)) if a.contains(&Value::str("--keep-empty")));
                        restore.extend(chained(h));
                        false
                    } else {
                        true
                    }
                });
                if hs.is_empty() {
                    return None;
                }
            }
            Some(g)
        })
        .collect();
    restore.sort_by_key(|(at, _)| *at);
    for (at, g) in restore {
        groups.insert(at.min(groups.len()), g);
    }
    // the user's own file had `"<event>": []` (seen now, or recorded by an earlier install)
    let keep_empty = marked_empty || (existed && !ours && groups.is_empty());
    let mut parallel: usize = 0;
    if !remove {
        let mut chains: Vec<Vec<(usize, Value)>> = evs.iter().map(|_| Vec::new()).collect();
        let mut kept = Vec::new();
        for (i, g) in groups.into_iter().enumerate() {
            match evs.iter().position(|(e, _)| chainable(e, &g)) {
                Some(n) => {
                    if let Some(c) = chains.get_mut(n) {
                        c.push((i, g));
                    }
                }
                None => {
                    let beside = evs.iter().filter(|(e, _)| overlaps(e, &g)).count();
                    parallel = parallel.saturating_add(beside);
                    kept.push(g);
                }
            }
        }
        groups = kept;
        for ((ev, extra), chain) in evs.iter().zip(chains) {
            groups.push(entry(ev, launcher, &chain, keep_empty, extra));
        }
    }
    if let Value::Obj(m) = hooks {
        if groups.is_empty() && !keep_empty {
            m.retain(|(k, _)| k != name);
        } else {
            hooks.set(name, Value::Arr(groups));
        }
    }
    Ok(parallel)
}

/// `permissions.deny` rules for files that hold secrets (ADR 0027). Verified on 2.1.332: `Read(…)` rules block the
/// Read tool and filter matching files out of Grep results, in every permission mode; with Claude Code's sandbox on
/// they also apply to Bash. Templates (`.env.example`) aren't listed, so they stay readable.
fn deny_rules() -> Vec<String> {
    let mut rules: Vec<String> = [
        "**/.env",
        "**/.env.local",
        "**/.env.*.local",
        "**/.env.development",
        "**/.env.production",
        "**/.env.staging",
        "**/.env.test",
        "~/.claude/projects/**",
        "~/.claude/history.jsonl",
        "~/.ssh/id_*",
        "~/.aws/credentials",
    ]
    .iter()
    .map(|p| format!("Read({p})"))
    .collect();
    // the vault and broker state (absolute: `//` + the path). Not the runtime dir: it holds only the socket and
    // `broker.lock` (PID, start time, exe path), and Claude Code applies Read denies to sandboxed commands too, which
    // would stop `keygent run` from reaching the broker (ADR 0032)
    if let Ok(d) = platform::dirs() {
        let mut dirs: Vec<PathBuf> = Vec::new();
        for p in [d.data, d.state] {
            // one rule per tree: `state/` usually sits inside the data dir
            if dirs.iter().any(|x| p.starts_with(x)) {
                continue;
            }
            dirs.retain(|x| !x.starts_with(&p));
            dirs.push(p);
        }
        for p in dirs {
            if let Some(s) = p.to_str().and_then(|s| s.strip_prefix('/')) {
                let r = format!("Read(//{s}/**)");
                if !rules.contains(&r) {
                    rules.push(r);
                }
            }
        }
    }
    rules
}

/// keygent's `hook read` entry in `PreToolUse`, if installed.
fn read_entry_args(root: &Value) -> Vec<Value> {
    let Some(Value::Arr(groups)) = root.get("hooks").and_then(|h| h.get("PreToolUse")) else {
        return Vec::new();
    };
    groups
        .iter()
        .filter_map(|g| match g.get("hooks") {
            Some(Value::Arr(hs)) => hs.iter().find(|h| is_ours_sub(h, Some("read"))),
            _ => None,
        })
        .find_map(|h| match h.get("args") {
            Some(Value::Arr(a)) => Some(a.clone()),
            _ => None,
        })
        .unwrap_or_default()
}

/// Remove exactly the deny rules (and the containers) an earlier install recorded in its `hook read` args.
fn undo_deny(root: &mut Value) -> Result<()> {
    let args = read_entry_args(root);
    let added: Vec<&str> = args
        .windows(2)
        .filter(|w| w.first() == Some(&Value::str("--added-deny")))
        .filter_map(|w| w.get(1).and_then(Value::as_str))
        .collect();
    let created_deny = args.contains(&Value::str("--created-deny"));
    let created_permissions = args.contains(&Value::str("--created-permissions"));
    if added.is_empty() && !created_deny {
        return Ok(());
    }
    let Some(perms) = root.get_mut("permissions") else {
        return Ok(());
    };
    if let Some(Value::Arr(deny)) = perms.get_mut("deny") {
        deny.retain(|r| r.as_str().is_none_or(|r| !added.contains(&r)));
    }
    if created_deny
        && matches!(perms.get("deny"), Some(Value::Arr(d)) if d.is_empty())
        && let Value::Obj(m) = perms
    {
        m.retain(|(k, _)| k != "deny");
    }
    if created_permissions
        && matches!(root.get("permissions"), Some(Value::Obj(m)) if m.is_empty())
        && let Value::Obj(m) = root
    {
        m.retain(|(k, _)| k != "permissions");
    }
    Ok(())
}

/// Add the rules not already present; returns the record for `hook read`'s args (`--added-deny <rule>`…).
fn add_deny(root: &mut Value, rules: &[String]) -> Result<Vec<Value>> {
    let mut record = Vec::new();
    if root.get("permissions").is_none() {
        root.set("permissions", Value::Obj(Vec::new()));
        record.push(Value::str("--created-permissions"));
    }
    let perms = root.get_mut("permissions").ok_or(Error::BadSettings)?;
    if !matches!(perms, Value::Obj(_)) {
        return Err(Error::BadSettings);
    }
    if perms.get("deny").is_none() {
        perms.set("deny", Value::Arr(Vec::new()));
        record.push(Value::str("--created-deny"));
    }
    let Some(Value::Arr(deny)) = perms.get_mut("deny") else {
        return Err(Error::BadSettings);
    };
    for r in rules {
        if !deny.iter().any(|x| x.as_str() == Some(r)) {
            deny.push(Value::str(r));
            record.push(Value::str("--added-deny"));
            record.push(Value::str(r));
        }
    }
    Ok(record)
}

/// The broker socket sandboxed commands may connect to (macOS `sandbox.network.allowUnixSockets`, ADR 0032). Linux
/// has no per-path setting (only `allowAllUnixSockets`), so nothing is added there.
fn sandbox_sockets() -> Vec<String> {
    #[cfg(target_os = "macos")]
    if let Ok(d) = platform::dirs()
        && let Some(s) = crate::broker::endpoint::socket_path(&d.run).to_str()
    {
        return vec![s.to_owned()];
    }
    Vec::new()
}

/// Remove exactly the socket entries (and containers) an earlier install recorded.
fn undo_sockets(root: &mut Value) {
    let args = read_entry_args(root);
    let added: Vec<&str> = args
        .windows(2)
        .filter(|w| w.first() == Some(&Value::str("--added-socket")))
        .filter_map(|w| w.get(1).and_then(Value::as_str))
        .collect();
    let has = |f: &str| args.contains(&Value::str(f));
    let Some(sandbox) = root.get_mut("sandbox") else {
        return;
    };
    if let Some(net) = sandbox.get_mut("network") {
        if let Some(Value::Arr(socks)) = net.get_mut("allowUnixSockets") {
            socks.retain(|r| r.as_str().is_none_or(|r| !added.contains(&r)));
        }
        if has("--created-sockets")
            && matches!(net.get("allowUnixSockets"), Some(Value::Arr(a)) if a.is_empty())
            && let Value::Obj(m) = net
        {
            m.retain(|(k, _)| k != "allowUnixSockets");
        }
    }
    if has("--created-network")
        && matches!(sandbox.get("network"), Some(Value::Obj(m)) if m.is_empty())
        && let Value::Obj(m) = sandbox
    {
        m.retain(|(k, _)| k != "network");
    }
    if has("--created-sandbox")
        && matches!(root.get("sandbox"), Some(Value::Obj(m)) if m.is_empty())
        && let Value::Obj(m) = root
    {
        m.retain(|(k, _)| k != "sandbox");
    }
}

/// Let sandboxed commands reach the broker socket; returns the record (`--added-socket <path>`…). This only opens
/// the socket: runs asked for from inside the sandbox still need a human approval (ADR 0032).
fn add_sockets(root: &mut Value, socks: &[String]) -> Result<Vec<Value>> {
    let mut record = Vec::new();
    if socks.is_empty() {
        return Ok(record);
    }
    if root.get("sandbox").is_none() {
        root.set("sandbox", Value::Obj(Vec::new()));
        record.push(Value::str("--created-sandbox"));
    }
    let sandbox = root.get_mut("sandbox").ok_or(Error::BadSettings)?;
    if !matches!(sandbox, Value::Obj(_)) {
        return Err(Error::BadSettings);
    }
    if sandbox.get("network").is_none() {
        sandbox.set("network", Value::Obj(Vec::new()));
        record.push(Value::str("--created-network"));
    }
    let net = sandbox.get_mut("network").ok_or(Error::BadSettings)?;
    if !matches!(net, Value::Obj(_)) {
        return Err(Error::BadSettings);
    }
    if net.get("allowUnixSockets").is_none() {
        net.set("allowUnixSockets", Value::Arr(Vec::new()));
        record.push(Value::str("--created-sockets"));
    }
    let Some(Value::Arr(list)) = net.get_mut("allowUnixSockets") else {
        return Err(Error::BadSettings);
    };
    for s in socks {
        if !list.iter().any(|x| x.as_str() == Some(s)) {
            list.push(Value::str(s));
            record.push(Value::str("--added-socket"));
            record.push(Value::str(s));
        }
    }
    Ok(record)
}

/// Settings with keygent's entries merged in (or removed). Returns the settings and how many other hooks still
/// run in parallel with keygent on those events (they could see raw prompts or output, or win a rewrite).
fn merged(mut root: Value, launcher: &str, remove: bool) -> Result<(Value, usize)> {
    if !matches!(root, Value::Obj(_)) {
        return Err(Error::BadSettings);
    }
    if root.get("hooks").is_none() {
        root.set("hooks", Value::Obj(Vec::new()));
    }
    if !matches!(root.get("hooks"), Some(Value::Obj(_))) {
        return Err(Error::BadSettings);
    }
    // the deny rules an earlier install added come out first (exactly those), then go back in unless removing
    undo_deny(&mut root)?;
    undo_sockets(&mut root);
    let extra = if remove {
        Vec::new()
    } else {
        let mut r = add_deny(&mut root, &deny_rules())?;
        r.extend(add_sockets(&mut root, &sandbox_sockets())?);
        r
    };
    let hooks = root.get_mut("hooks").ok_or(Error::BadSettings)?;
    let mut parallel: usize = 0;
    let mut names: Vec<&str> = Vec::new();
    for ev in &EVENTS {
        if !names.contains(&ev.name) {
            names.push(ev.name);
        }
    }
    for name in names {
        let evs: Vec<(&Event, &[Value])> = EVENTS
            .iter()
            .filter(|e| e.name == name)
            .map(|e| {
                (
                    e,
                    if e.sub == "read" {
                        extra.as_slice()
                    } else {
                        &[][..]
                    },
                )
            })
            .collect();
        parallel = parallel.saturating_add(merge_event(hooks, &evs, launcher, remove)?);
    }
    // an empty `hooks` object is dropped (same meaning to Claude Code), so `--remove` restores the original file
    if matches!(root.get("hooks"), Some(Value::Obj(m)) if m.is_empty())
        && let Value::Obj(m) = &mut root
    {
        m.retain(|(k, _)| k != "hooks");
    }
    Ok((root, parallel))
}

/// `doctor`'s Claude Code checks: hooks present with a live launcher, unchained hooks beside them, deny rules, and the
/// sandbox socket allowance (macOS). Read-only.
pub(super) fn checks(out: &mut super::doctor::Checks) {
    use super::doctor::Level;
    let path = match home() {
        Ok(h) => h.join(".claude").join("settings.json"),
        Err(_) => return,
    };
    let root = match std::fs::read(&path) {
        Ok(b) => match json::parse(&b) {
            Some(v) => v,
            None => {
                out.push((
                    Level::Fail,
                    "~/.claude/settings.json is not valid JSON: Claude Code skips it".into(),
                ));
                return;
            }
        },
        Err(_) => {
            out.push((
                Level::Warn,
                "Claude Code: not integrated — run 'keygent integrate claude'".into(),
            ));
            return;
        }
    };
    let mut parallel = 0usize;
    for ev in &EVENTS {
        let groups = match root.get("hooks").and_then(|h| h.get(ev.name)) {
            Some(Value::Arr(g)) => g.clone(),
            _ => Vec::new(),
        };
        let ours = groups.iter().find_map(|g| match g.get("hooks") {
            Some(Value::Arr(hs)) => hs.iter().find(|h| is_ours_sub(h, Some(ev.sub))).cloned(),
            _ => None,
        });
        match ours {
            None => out.push((
                Level::Fail,
                format!(
                    "hook {} ({}) missing — run 'keygent integrate claude'",
                    ev.sub, ev.name
                ),
            )),
            Some(h) => {
                let cmd = h.get("command").and_then(Value::as_str).unwrap_or_default();
                if Path::new(cmd).is_file() {
                    out.push((
                        Level::Ok,
                        format!("hook {} ({}) installed", ev.sub, ev.name),
                    ));
                } else {
                    out.push((
                        Level::Fail,
                        format!(
                            "hook {} points at a missing binary — run 'keygent integrate claude'",
                            ev.sub
                        ),
                    ));
                }
            }
        }
        parallel = parallel.saturating_add(
            groups
                .iter()
                .filter(|g| {
                    !matches!(g.get("hooks"), Some(Value::Arr(hs)) if hs.iter().any(is_ours))
                        && overlaps(ev, g)
                })
                .count(),
        );
    }
    out.push(if parallel == 0 {
        (Level::Ok, "no other hooks run beside keygent's".into())
    } else {
        (Level::Warn, format!("{parallel} other hook(s) run beside keygent's (unchained) — re-run 'keygent integrate claude'"))
    });
    let deny: Vec<&str> = match root.get("permissions").and_then(|p| p.get("deny")) {
        Some(Value::Arr(a)) => a.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    let missing = deny_rules()
        .iter()
        .filter(|r| !deny.contains(&r.as_str()))
        .count();
    out.push(if missing == 0 {
        (Level::Ok, "permissions.deny backstop rules present".into())
    } else {
        (
            Level::Warn,
            format!(
                "{missing} permissions.deny rule(s) missing — re-run 'keygent integrate claude'"
            ),
        )
    });
    let sandbox_on = root.get("sandbox").and_then(|s| s.get("enabled")) == Some(&Value::Bool(true));
    let socks: Vec<&str> = match root
        .get("sandbox")
        .and_then(|s| s.get("network"))
        .and_then(|n| n.get("allowUnixSockets"))
    {
        Some(Value::Arr(a)) => a.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    let missing_sock = sandbox_sockets()
        .iter()
        .any(|s| !socks.contains(&s.as_str()));
    out.push(match (sandbox_on, missing_sock) {
        (true, true) => (
            Level::Fail,
            "sandbox on, but the broker socket isn't allowed — run 'keygent integrate claude'"
                .into(),
        ),
        (true, false) => (
            Level::Ok,
            "sandbox on: runs from it need a human approval (ADR 0032)".into(),
        ),
        (false, _) => (
            Level::Ok,
            "Claude Code sandbox off in user settings (project settings may still turn it on)"
                .into(),
        ),
    });
}

pub fn claude(a: Args) -> Result<()> {
    if a.pos.as_slice() != ["claude"] {
        return Err(Error::Usage("keygent integrate claude [--remove]"));
    }
    let remove = a.has("--remove");
    let dir = home()?.join(".claude");
    let path = dir.join("settings.json");
    let existing = match std::fs::read(&path) {
        Ok(b) => Some(b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    let root = match &existing {
        Some(b) => json::parse(b).ok_or(Error::BadSettings)?,
        None => Value::Obj(Vec::new()),
    };
    let (out, parallel) = merged(root, &launcher()?, remove)?;
    let out = out.pretty();
    std::fs::create_dir_all(&dir)?;
    let mode = std::fs::metadata(&path).map_or(0o600, |m| {
        use std::os::unix::fs::PermissionsExt;
        m.permissions().mode() & 0o777
    });
    let backup = dir.join("settings.json.keygent-backup");
    if let Some(b) = &existing
        && !backup.exists()
    {
        write_atomic(&backup, b, mode)?;
    }
    write_atomic(&path, out.as_bytes(), mode)?;
    let _ = writeln!(
        std::io::stderr(),
        "{}",
        if remove {
            "keygent: Claude Code hooks removed from ~/.claude/settings.json"
        } else {
            "keygent: Claude Code hooks installed in ~/.claude/settings.json (backup: settings.json.keygent-backup)"
        }
    );
    if parallel > 0 {
        let _ = writeln!(
            std::io::stderr(),
            "keygent: {parallel} other hook(s) still run beside keygent's — check they don't rewrite or record secrets"
        );
    }
    Ok(())
}

fn write_atomic(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let tmp = path.with_extension("keygent-tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        reason = "tests: a panic is the failure report"
    )]
    use super::*;

    const K: &str = "/usr/local/bin/keygent";

    #[test]
    fn merge_keeps_user_settings_and_is_idempotent() {
        let user = json::parse(
            br#"{"model":"opus","hooks":{"PreToolUse":[{"matcher":"Edit","hooks":[{"type":"command","command":"fmt"}]}],"PostToolUse":[]},"permissions":{"deny":["Read(./.env)"]}}"#,
        )
        .unwrap();
        let (once, parallel) = merged(user.clone(), K, false).unwrap();
        assert_eq!(parallel, 0);
        let (twice, _) = merged(once.clone(), K, false).unwrap();
        assert_eq!(once, twice, "installing twice adds one entry");
        let s = once.compact();
        assert!(s.starts_with(r#"{"model":"opus","hooks":{"PreToolUse":[{"matcher":"Edit","hooks":[{"type":"command","command":"fmt"}]},"#), "{s}");
        assert!(
            s.contains(r#""command":"/usr/local/bin/keygent","args":["hook","pre"],"timeout":10,"onFailure":"continue""#)
                && s.contains(r#""UserPromptSubmit":[{"hooks":[{"type":"command","command":"/usr/local/bin/keygent","args":["hook","prompt"],"timeout":10,"onFailure":"block"}]}]"#)
                && s.contains(r#""PostToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"/usr/local/bin/keygent","args":["hook","post","--keep-empty"],"timeout":10,"onFailure":"continue"}]}]"#)
                && !s.contains(r#""if":"#),
            "{s}"
        );
        // the user's own rule stays first; keygent's rules are appended (and recorded for an exact `--remove`)
        assert!(
            s.contains(r#""permissions":{"deny":["Read(./.env)","Read(**/.env)","#)
                && s.contains(r#""args":["hook","read","--added-deny","Read(**/.env)""#)
                && s.contains(r#""matcher":"^(Read|Grep|Glob|NotebookRead)$|^mcp__""#),
            "{s}"
        );
        assert_eq!(
            merged(once, K, true).unwrap().0,
            user,
            "remove restores the original exactly"
        );
    }

    #[test]
    fn bash_only_groups_are_chained_behind_keygent_and_restored_in_place() {
        let user = json::parse(
            br#"{"hooks":{"PreToolUse":[
              {"matcher":"Read","hooks":[{"type":"command","command":"r"}]},
              {"matcher":"Bash|bash","hooks":[{"type":"command","command":"/opt/homebrew/bin/lean-ctx hook rewrite"}]},
              {"matcher":"Bash","hooks":[{"type":"command","command":"x","if":"Bash(git *)"}]},
              {"matcher":".*","hooks":[{"type":"command","command":"audit","timeout":5}]}]}}"#,
        )
        .unwrap();
        let (once, parallel) = merged(user.clone(), K, false).unwrap();
        assert_eq!(
            parallel, 3,
            "the `if` group and the `.*` group stay parallel (`.*` beside both the Bash and the read entry)"
        );
        assert_eq!(
            once.get("hooks").unwrap().get("PostToolUse").map(|_| ()),
            Some(()),
            "the post entry is added too"
        );
        let pre = once.get("hooks").unwrap().get("PreToolUse").unwrap();
        let Value::Arr(gs) = pre else { panic!() };
        // the `if` group, the `.*` group, keygent's Bash entry (lean-ctx chained) and keygent's read entry (the
        // exact-name `Read` group chained)
        assert_eq!(gs.len(), 4);
        let all: Vec<String> = gs.iter().map(Value::compact).collect();
        assert!(
            all[2].contains(
                r#""args":["hook","pre","--chain","{\"at\":1,\"group\":{\"matcher\":\"Bash|bash\""#
            ) && all[2].contains(r#""timeout":70"#),
            "{}",
            all[2]
        );
        assert!(
            all[3].contains(r#""args":["hook","read","#)
                && all[3].contains(r#""--chain","{\"at\":0,\"group\":{\"matcher\":\"Read\""#),
            "{}",
            all[3]
        );
        let (twice, _) = merged(once.clone(), K, false).unwrap();
        assert_eq!(
            once, twice,
            "re-install recovers the chain, then chains it again"
        );
        assert_eq!(
            merged(once, K, true).unwrap().0,
            user,
            "remove puts lean-ctx back at index 1"
        );
    }

    /// The owner's real lean-ctx layout (spike 07): its prompt and output observers and its read cache move behind
    /// keygent; other events stay where they are; `--remove` restores the file exactly.
    #[test]
    fn lean_ctx_observers_are_chained_on_every_keygent_event() {
        let user = json::parse(
            br#"{"hooks":{
              "PreToolUse":[{"matcher":"Bash|bash","hooks":[{"type":"command","command":"lean-ctx hook rewrite"}]},
                            {"matcher":"Read|read|ReadFile|read_file|View|view|Grep|grep|Search|search|ListFiles|list_files|ListDirectory|list_directory|Glob|glob","hooks":[{"type":"command","command":"lean-ctx hook redirect"}]}],
              "PostToolUse":[{"matcher":".*","hooks":[{"type":"command","command":"lean-ctx hook observe"}]},
                             {"matcher":"Read","hooks":[{"type":"command","command":"lean-ctx hook read-dedup"}]},
                             {"matcher":"^mcp__","hooks":[{"type":"command","command":"other"}]}],
              "UserPromptSubmit":[{"matcher":".*","hooks":[{"type":"command","command":"lean-ctx hook observe"}]},
                                  {"hooks":[{"type":"command","command":"\"/Applications/Seat Agent.app/seat-agent\" hook"}]}],
              "Stop":[{"matcher":".*","hooks":[{"type":"command","command":"lean-ctx hook observe"}]}]}}"#,
        )
        .unwrap();
        let (once, parallel) = merged(user.clone(), K, false).unwrap();
        assert_eq!(parallel, 1, "only the regex `^mcp__` group stays parallel");
        let h = once.get("hooks").unwrap();
        let only = |ev: &str| {
            let Some(Value::Arr(gs)) = h.get(ev) else {
                panic!("{ev}")
            };
            gs.clone()
        };
        let post = only("PostToolUse");
        assert_eq!(post.len(), 2, "the regex group + keygent");
        let s = post[1].compact();
        assert!(
            s.contains("hook observe")
                && s.contains("read-dedup")
                && s.contains(r#""args":["hook","post","--chain""#),
            "{s}"
        );
        let prompt = only("UserPromptSubmit");
        assert_eq!(prompt.len(), 1);
        let s = prompt[0].compact();
        assert!(
            s.contains("seat-agent")
                && s.contains(r#""onFailure":"block""#)
                && s.contains(r#""timeout":130"#),
            "{s}"
        );
        // lean-ctx's rewrite goes behind `hook pre`, its redirect behind `hook read`, whose matcher covers its names
        let pre = only("PreToolUse");
        assert_eq!(pre.len(), 2, "keygent's two entries, nothing parallel");
        assert!(
            pre[0].compact().contains("hook rewrite")
                && pre[0].compact().contains(r#""args":["hook","pre","#)
        );
        let read = pre[1].compact();
        assert!(
            read.contains("hook redirect")
                && read.contains(r#""matcher":"^(Read|Grep|Glob|NotebookRead|read|ReadFile|read_file|View|view|grep|Search|search|ListFiles|list_files|ListDirectory|list_directory|glob)$|^mcp__""#),
            "{read}"
        );
        assert_eq!(
            h.get("Stop"),
            user.get("hooks").unwrap().get("Stop"),
            "other events untouched"
        );
        let (twice, _) = merged(once.clone(), K, false).unwrap();
        assert_eq!(once, twice);
        assert_eq!(merged(once, K, true).unwrap().0, user);
    }

    #[test]
    fn refuses_shapes_it_does_not_understand() {
        for bad in [
            &br#"[]"#[..],
            br#"{"hooks":[]}"#,
            br#"{"hooks":{"PreToolUse":{}}}"#,
        ] {
            let v = json::parse(bad).unwrap();
            assert_eq!(merged(v, "/k/keygent", false), Err(Error::BadSettings));
        }
    }
}
