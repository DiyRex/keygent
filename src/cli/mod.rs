//! Command-line front end (SPEC §5.1): argument parsing, dispatch, and the one-line `keygent:` error contract
//! (ERRORS.md). Hand-rolled parser (DEPENDENCIES: no `clap`); unknown flags are usage errors, never ignored.

#[cfg(unix)]
mod client;
mod cmds;
mod console;
#[cfg(unix)]
mod doctor;
mod dotenv;
#[cfg(unix)]
mod grants;
#[cfg(unix)]
mod hook;
#[cfg(unix)]
mod hook_events;
#[cfg(unix)]
mod hook_read;
#[cfg(unix)]
mod integrate;
#[cfg(unix)]
mod mcp;
mod recovery;
#[cfg(unix)]
mod rules;
#[cfg(unix)]
mod session;
#[cfg(unix)]
mod trust;
#[cfg(unix)]
mod uv;
#[cfg(target_os = "linux")]
mod uv_linux;

use crate::error::{Error, Result};
use std::io::Write;
use std::process::ExitCode;

const USAGE: &str = "\
keygent — let AI coding agents use secrets without seeing them

Session:  unseal [--ttl 8h] · seal · status · ls
Run:      run [--max-runtime 30m] -- '<command with {{keygent:<handle>}}>' · run --grant <id>
          capture <handle> -- '<command>'   (stores the command's stdout as a new secret)
Approve:  pending · approve [<id>] [--remember] · deny [<id> | --all]
          request <handle> [--for \"<reason>\"]   (agent: ask the user to add a missing secret)
          query <handle> '<SELECT …>' | '<GET key>'   (agent: read-only Postgres/Redis query; needs --db read)
Rules:    rule add <handle> [--home scratch] -- <program> [args… | * | ** --flag --value-flag=]
          rule ls <handle> · rule rm <handle> <n>
Project:  trust · untrust   (.keygent.toml: version = 1, then [secrets] entries)
Audit:    audit [--since 1h] [--verify] · exposed [--mark <handle>]
Vault:    init [--own-passphrase] · passwd [--own-passphrase] · rekey · recover [--own-passphrase]
          verify · backup <file> · restore <file> [--new-machine] [--own-passphrase] · status
Secrets:  add <handle> [--env NAME] [--description TEXT] [--no-custody] [--multiline | --from-file PATH [--delete]]
          rotate <handle> [--undo | --multiline | --from-file PATH [--delete]]
          rm <handle> · rename <old> <new> · ls · reveal <handle>
          edit <handle> [--env NAME] [--description TEXT] [--mode allow|confirm|approve|deny]
                        [--binding env|file] [--argv deny|allow] [--custody on|off]
                        [--allow-host HOST] [--remove-host HOST] [--db read|off]
          edit --settings [--ttl-max SECS] [--idle SECS] [--run-max-minutes N] [--remember on|off]
                          [--default-mode MODE]
          import <.env file> [--overwrite] [--delete]
Agents:   integrate claude [--remove]   (Claude Code hooks) · doctor [--report]   (checks, paste-safe)
          mcp   (stdio MCP server for any agent: list_handles, run, http_request, db_query, request_handle)
          mcp-wrap [--max-runtime 4h] -- '<MCP server command>'   (run another MCP server under keygent)
Other:    version · help
";

/// Parsed arguments: positionals plus flags declared by the command (flag → optional value).
pub struct Args {
    pub pos: Vec<String>,
    flags: Vec<(&'static str, Option<String>)>,
}

impl Args {
    /// `spec`: `("--name", takes_value)`. Unknown flags, repeated flags and missing values are usage errors.
    fn parse(raw: &[String], spec: &[(&'static str, bool)], usage: &'static str) -> Result<Args> {
        let mut pos = Vec::new();
        let mut flags: Vec<(&'static str, Option<String>)> = Vec::new();
        let mut it = raw.iter();
        let mut only_pos = false;
        while let Some(a) = it.next() {
            if only_pos || !a.starts_with("--") {
                pos.push(a.clone());
                continue;
            }
            if a == "--" {
                only_pos = true;
                continue;
            }
            let (name, inline) = match a.split_once('=') {
                Some((n, v)) => (n, Some(v.to_owned())),
                None => (a.as_str(), None),
            };
            let (key, takes) = spec
                .iter()
                .find(|(n, _)| *n == name)
                .copied()
                .ok_or(Error::Usage(usage))?;
            if flags.iter().any(|(k, _)| *k == key) {
                return Err(Error::Usage(usage));
            }
            let val = match (takes, inline) {
                (true, Some(v)) => Some(v),
                (true, None) => Some(it.next().ok_or(Error::Usage(usage))?.clone()),
                (false, None) => None,
                (false, Some(_)) => return Err(Error::Usage(usage)),
            };
            flags.push((key, val));
        }
        Ok(Args { pos, flags })
    }

    pub fn has(&self, f: &str) -> bool {
        self.flags.iter().any(|(k, _)| *k == f)
    }

    pub fn value(&self, f: &str) -> Option<&str> {
        self.flags
            .iter()
            .find(|(k, _)| *k == f)
            .and_then(|(_, v)| v.as_deref())
    }
}

fn run(argv: &[String]) -> Result<()> {
    let (cmd, rest) = argv
        .split_first()
        .ok_or(Error::Usage("keygent <command> — see 'keygent help'"))?;
    let rest = rest.to_vec();
    match cmd.as_str() {
        "help" | "--help" | "-h" => {
            let _ = std::io::stdout().write_all(USAGE.as_bytes());
            Ok(())
        }
        "version" | "--version" | "-V" => {
            let _ = writeln!(std::io::stdout(), "{}", build_id());
            Ok(())
        }
        #[cfg(unix)]
        "status" => session::status(Args::parse(&rest, &[], "keygent status")?),
        #[cfg(unix)]
        "unseal" => session::unseal(Args::parse(
            &rest,
            &[("--ttl", true), ("--log", true)],
            "keygent unseal [--ttl 8h] [--log info|debug]",
        )?),
        #[cfg(unix)]
        "run" => grants::run(Args::parse(
            &rest,
            &[
                ("--grant", true),
                ("--max-runtime", true),
                ("--dialect", true),
            ],
            "keygent run [--max-runtime 30m] -- '<command>' | run --grant <id>",
        )?),
        #[cfg(unix)]
        "rule" => rules::rule(Args::parse(
            &rest,
            &[("--home", true)],
            "keygent rule add|ls|rm — see 'keygent help'",
        )?),
        #[cfg(unix)]
        "trust" => trust::trust(Args::parse(&rest, &[], "keygent trust")?),
        #[cfg(unix)]
        "untrust" => trust::untrust(Args::parse(&rest, &[], "keygent untrust")?),
        #[cfg(unix)]
        "audit" => session::audit(Args::parse(
            &rest,
            &[("--since", true), ("--verify", false)],
            "keygent audit [--since 1h] [--verify]",
        )?),
        #[cfg(unix)]
        "capture" => grants::capture(Args::parse(
            &rest,
            &[("--max-runtime", true)],
            "keygent capture <handle> -- '<command>'",
        )?),
        #[cfg(unix)]
        "hook" => {
            let mut chain = Vec::new();
            let mut it = rest.iter().skip(1);
            while let Some(flag) = it.next() {
                // recorded for `integrate --remove` (exact undo); no effect at run time
                match flag.as_str() {
                    "--keep-empty"
                    | "--created-deny"
                    | "--created-permissions"
                    | "--created-sandbox"
                    | "--created-network"
                    | "--created-sockets" => continue,
                    "--added-deny" | "--added-socket" => {
                        let _ = it.next();
                        continue;
                    }
                    _ => {}
                }
                match (flag.as_str(), it.next()) {
                    ("--chain", Some(spec)) => chain.push(spec.clone()),
                    _ => {
                        return Err(Error::Usage(
                            "keygent hook pre|prompt|post|read [--chain '<hook json>']…",
                        ));
                    }
                }
            }
            match rest.first().map(String::as_str) {
                Some("pre") => hook::pre(&chain),
                Some("prompt") => hook_events::prompt(&chain),
                Some("post") => hook_events::post(&chain),
                Some("read") => hook_read::read(&chain),
                _ => Err(Error::Usage(
                    "keygent hook pre|prompt|post|read [--chain '<hook json>']…",
                )),
            }
        }
        #[cfg(unix)]
        "integrate" => integrate::claude(Args::parse(
            &rest,
            &[("--remove", false)],
            "keygent integrate claude [--remove]",
        )?),
        #[cfg(unix)]
        "pending" => grants::pending(Args::parse(&rest, &[], "keygent pending")?),
        #[cfg(unix)]
        "approve" => grants::approve(Args::parse(
            &rest,
            &[("--remember", false)],
            "keygent approve [<id>] [--remember]",
        )?),
        #[cfg(unix)]
        #[cfg(unix)]
        "mcp" if rest.is_empty() => mcp::serve(),
        #[cfg(unix)]
        "mcp-wrap" => grants::mcp_wrap(Args::parse(
            &rest,
            &[("--max-runtime", true)],
            "keygent mcp-wrap [--max-runtime 4h] -- '<MCP server command>'",
        )?),
        #[cfg(unix)]
        "query" => grants::query(Args::parse(
            &rest,
            &[],
            "keygent query <handle> '<SELECT …>' | '<GET key>'",
        )?),
        #[cfg(unix)]
        "request" => grants::request(Args::parse(
            &rest,
            &[("--for", true)],
            "keygent request <handle> [--for \"<reason>\"]",
        )?),
        #[cfg(unix)]
        "deny" => grants::deny(Args::parse(
            &rest,
            &[("--all", false)],
            "keygent deny [<id> | --all]",
        )?),
        #[cfg(unix)]
        "seal" => session::seal(Args::parse(&rest, &[], "keygent seal")?),
        #[cfg(all(unix, feature = "test-profile"))]
        "__redact" => session::test_redact(),
        #[cfg(unix)]
        "__uv" if rest.is_empty() => uv::helper(),
        #[cfg(unix)]
        "broker" => Err(Error::Usage(
            "keygent broker is started by 'keygent unseal'",
        )),
        "init" => cmds::init(Args::parse(
            &rest,
            &[("--own-passphrase", false)],
            "keygent init [--own-passphrase]",
        )?),
        "passwd" => cmds::passwd(Args::parse(
            &rest,
            &[("--own-passphrase", false)],
            "keygent passwd [--own-passphrase]",
        )?),
        "rekey" => cmds::rekey(Args::parse(&rest, &[], "keygent rekey")?),
        "recover" => cmds::recover(Args::parse(
            &rest,
            &[("--own-passphrase", false)],
            "keygent recover [--own-passphrase]",
        )?),
        "verify" => cmds::verify(Args::parse(&rest, &[], "keygent verify")?),
        "backup" => cmds::backup(Args::parse(&rest, &[], "keygent backup <file>")?),
        "restore" => cmds::restore(Args::parse(
            &rest,
            &[("--new-machine", false), ("--own-passphrase", false)],
            "keygent restore <file> [--new-machine] [--own-passphrase]",
        )?),
        "add" => cmds::add(Args::parse(
            &rest,
            &[
                ("--env", true),
                ("--description", true),
                ("--multiline", false),
                ("--from-file", true),
                ("--delete", false),
                ("--no-custody", false),
            ],
            "keygent add <handle> [--env N] [--description T] [--no-custody] [--multiline | --from-file P [--delete]]",
        )?),
        "rotate" => cmds::rotate(Args::parse(
            &rest,
            &[
                ("--undo", false),
                ("--multiline", false),
                ("--from-file", true),
                ("--delete", false),
            ],
            "keygent rotate <handle> [--undo | --multiline | --from-file PATH [--delete]]",
        )?),
        "rm" => cmds::rm(Args::parse(&rest, &[], "keygent rm <handle>")?),
        "rename" => cmds::rename(Args::parse(&rest, &[], "keygent rename <old> <new>")?),
        #[cfg(unix)]
        "ls" => session::ls(Args::parse(&rest, &[], "keygent ls")?),
        #[cfg(unix)]
        "doctor" => doctor::doctor(Args::parse(
            &rest,
            &[("--report", false)],
            "keygent doctor [--report]",
        )?),
        #[cfg(unix)]
        "exposed" => session::exposed(Args::parse(
            &rest,
            &[("--mark", true)],
            "keygent exposed [--mark <handle>]",
        )?),
        "reveal" => cmds::reveal(Args::parse(
            &rest,
            &[("--copy", false)],
            "keygent reveal <handle> [--copy]",
        )?),
        "edit" => cmds::edit(Args::parse(
            &rest,
            &[
                ("--env", true),
                ("--description", true),
                ("--mode", true),
                ("--binding", true),
                ("--argv", true),
                ("--custody", true),
                ("--db", true),
                ("--allow-host", true),
                ("--remove-host", true),
                ("--settings", false),
                ("--ttl-max", true),
                ("--idle", true),
                ("--run-max-minutes", true),
                ("--remember", true),
                ("--default-mode", true),
            ],
            "keygent edit <handle> [--mode …] | edit --settings […] — see 'keygent help'",
        )?),
        "import" => cmds::import(Args::parse(
            &rest,
            &[("--overwrite", false), ("--delete", false)],
            "keygent import <.env file> [--overwrite] [--delete]",
        )?),
        _ => Err(Error::Usage("keygent <command> — see 'keygent help'")),
    }
}

/// Build id = semver + target triple (+ git commit when provided at build time) (SPEC §5.3).
pub fn build_id() -> String {
    let commit = option_env!("KEYGENT_GIT_COMMIT").unwrap_or("unknown");
    format!(
        "keygent {} ({commit}, {}-{})",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::ARCH,
        std::env::consts::OS
    )
}

pub fn main() -> ExitCode {
    // internal: `keygent broker` reads its handoff from the inherited pipe (started only by `unseal`)
    #[cfg(unix)]
    if std::env::args_os().nth(1).is_some_and(|a| a == "broker") && std::env::args_os().len() == 2 {
        use std::io::IsTerminal;
        if !std::io::stdin().is_terminal() {
            return crate::broker::main();
        }
    }
    let mut argv = Vec::new();
    for a in std::env::args_os().skip(1) {
        match a.into_string() {
            Ok(s) => argv.push(s),
            Err(_) => return fail(&Error::Usage("arguments must be UTF-8")),
        }
    }
    match run(&argv) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(&e),
    }
}

fn fail(e: &Error) -> ExitCode {
    if let Error::Exit(code) = e {
        return ExitCode::from(*code);
    }
    let _ = writeln!(std::io::stderr(), "{e}");
    ExitCode::from(e.exit_code())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests: a panic is the failure report")]
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn args_strict() {
        let spec = [("--env", true), ("--delete", false)];
        let a = Args::parse(&s(&["h", "--env", "X", "--delete"]), &spec, "u").unwrap();
        assert_eq!(a.pos, vec!["h"]);
        assert_eq!(a.value("--env"), Some("X"));
        assert!(a.has("--delete"));
        let a = Args::parse(&s(&["--env=Y", "--", "--not-a-flag"]), &spec, "u").unwrap();
        assert_eq!(a.value("--env"), Some("Y"));
        assert_eq!(a.pos, vec!["--not-a-flag"]);
        assert!(Args::parse(&s(&["--unknown"]), &spec, "u").is_err());
        assert!(Args::parse(&s(&["--env"]), &spec, "u").is_err());
        assert!(Args::parse(&s(&["--delete=1"]), &spec, "u").is_err());
        assert!(Args::parse(&s(&["--env", "a", "--env", "b"]), &spec, "u").is_err());
    }

    #[test]
    fn unknown_command_is_usage() {
        assert_eq!(run(&s(&["frobnicate"])).unwrap_err().exit_code(), 64);
        assert_eq!(run(&[]).unwrap_err().exit_code(), 64);
    }
}
