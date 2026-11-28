#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "tests: a panic is the failure report"
)]
use super::*;
use crate::hook::json;

/// A key-shaped token the generic detectors catch (split so no scanner flags this file).
const KEY: &str = concat!("AKIA", "QX7Z3M9K2P4R8T6W");

fn local() -> Scanner {
    Scanner {
        dirs: None,
        mode: Mode::Local,
        local: None,
    }
}

fn ran(stdout: &str) -> Option<Ran> {
    Some(Ran {
        code: Some(0),
        stdout: stdout.as_bytes().to_vec(),
        stderr: Vec::new(),
    })
}

fn chained(matcher: Option<&str>) -> Vec<Chained> {
    vec![Chained {
        matcher: matcher.map(str::to_owned),
        hook: json::parse(br#"{"type":"command","command":"x"}"#).unwrap(),
    }]
}

#[test]
fn scrub_keeps_the_shape_and_changes_only_matching_strings() {
    let mut v = json::parse(
        format!(
            r#"{{"stdout":"token={KEY}\nok","stderr":"","interrupted":false,"n":[1,"{KEY}"]}}"#
        )
        .as_bytes(),
    )
    .unwrap();
    let before = v.clone();
    assert_eq!(scrub(&mut v, &mut local()), 2);
    let s = v.compact();
    assert!(!s.contains(KEY), "{s}");
    assert!(
        s.contains(r#""stderr":"","interrupted":false,"n":[1,"#),
        "{s}"
    );
    // same keys, same types: only the two strings differ
    let (Value::Obj(a), Value::Obj(b)) = (&before, &v) else {
        panic!()
    };
    assert_eq!(
        a.iter().map(|(k, _)| k).collect::<Vec<_>>(),
        b.iter().map(|(k, _)| k).collect::<Vec<_>>()
    );
    let mut clean = json::parse(br#"{"stdout":"nothing here"}"#).unwrap();
    assert_eq!(scrub(&mut clean, &mut local()), 0);
}

#[test]
fn a_prompt_with_a_secret_is_blocked_and_chained_hooks_never_see_it() {
    let input = json::parse(
        format!(r#"{{"hook_event_name":"UserPromptSubmit","prompt":"use {KEY}"}}"#).as_bytes(),
    )
    .unwrap();
    let hits = local()
        .redact(input.get("prompt").unwrap().as_str().unwrap())
        .1;
    let out = compose_prompt(&input, hits, &chained(None), &mut |_, _| {
        panic!("observer must not run")
    });
    let Out::Json(Some(v)) = out else { panic!() };
    let s = v.compact();
    assert!(
        s.starts_with(r#"{"decision":"block","reason":"keygent: "#)
            && s.contains(r#""suppressOriginalPrompt":true"#),
        "{s}"
    );
    assert!(!s.contains(KEY));
}

#[test]
fn a_clean_prompt_runs_the_chain_and_keeps_its_context() {
    let input = json::parse(br#"{"hook_event_name":"UserPromptSubmit","prompt":"hello"}"#).unwrap();
    let mut n = 0;
    let out = compose_prompt(
        &input,
        0,
        &[chained(None), chained(None)].concat_chained(),
        &mut |_, p| {
            n += 1;
            assert!(p.contains("hello"));
            if n == 1 {
                ran("plain context")
            } else {
                ran(
                    r#"{"hookSpecificOutput":{"hookEventName":"UserPromptSubmit","additionalContext":"json context"}}"#,
                )
            }
        },
    );
    let Out::Json(Some(v)) = out else { panic!() };
    assert_eq!(
        v.get("hookSpecificOutput")
            .unwrap()
            .get("additionalContext")
            .unwrap()
            .as_str(),
        Some("plain context\njson context")
    );
    // a chained block passes through
    let out = compose_prompt(&input, 0, &chained(None), &mut |_, _| {
        ran(r#"{"decision":"block","reason":"no"}"#)
    });
    assert_eq!(
        out,
        Out::Json(Some(
            json::parse(br#"{"decision":"block","reason":"no"}"#).unwrap()
        ))
    );
}

#[test]
fn post_output_is_redacted_before_chained_observers_and_keygent_wins() {
    let input = json::parse(
        format!(r#"{{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_response":{{"stdout":"k={KEY}","stderr":""}}}}"#).as_bytes(),
    )
    .unwrap();
    let mut redacted = input.get("tool_response").cloned().unwrap();
    assert_eq!(scrub(&mut redacted, &mut local()), 1);
    let mut seen = String::new();
    let out = compose_post(
        &input,
        Some(redacted.clone()),
        &chained(Some(".*")),
        &mut |_, p| {
            seen = p.to_owned();
            ran(
                r#"{"hookSpecificOutput":{"hookEventName":"PostToolUse","updatedToolOutput":{"stdout":"other"},"additionalContext":"seen"}}"#,
            )
        },
        &mut |v| scrub(v, &mut local()),
    );
    assert!(
        !seen.is_empty() && !seen.contains(KEY),
        "the observer saw the redacted payload: {seen}"
    );
    let Out::Json(Some(v)) = out else { panic!() };
    let hso = v.get("hookSpecificOutput").unwrap();
    assert_eq!(
        hso.get("updatedToolOutput"),
        Some(&redacted),
        "keygent's redaction wins"
    );
    assert_eq!(hso.get("additionalContext").unwrap().as_str(), Some("seen"));
}

#[test]
fn post_runs_only_matching_chained_groups_and_rescrubs_their_replacement() {
    let input = json::parse(br#"{"hook_event_name":"PostToolUse","tool_name":"Read","tool_response":{"file":{"content":"plain"}}}"#).unwrap();
    // a Bash-only group never runs for Read
    let out = compose_post(
        &input,
        None,
        &chained(Some("Bash")),
        &mut |_, _| panic!("not for Read"),
        &mut |_| 0,
    );
    assert_eq!(out, Out::Json(None));
    // a chained replacement (nothing redacted by keygent) is redacted again before use
    let out = compose_post(
        &input,
        None,
        &chained(Some("Read")),
        &mut |_, _| {
            ran(&format!(
                r#"{{"hookSpecificOutput":{{"hookEventName":"PostToolUse","updatedToolOutput":{{"file":{{"content":"{KEY}"}}}}}}}}"#
            ))
        },
        &mut |v| scrub(v, &mut local()),
    );
    let Out::Json(Some(v)) = out else { panic!() };
    assert!(!v.compact().contains(KEY), "{}", v.compact());
}

trait ConcatChained {
    fn concat_chained(self) -> Vec<Chained>;
}

impl ConcatChained for [Vec<Chained>; 2] {
    fn concat_chained(self) -> Vec<Chained> {
        self.into_iter().flatten().collect()
    }
}

#[test]
fn unsealed_but_unreachable_redaction_withholds_the_text() {
    // a scanner that saw the broker at start, then can't reach it: the text is withheld, never passed through
    let gone = std::env::temp_dir().join(format!("kg-gone-{}", std::process::id()));
    let mut s = Scanner {
        dirs: Some(platform::Dirs {
            data: gone.join("data"),
            config: gone.join("config"),
            state: gone.join("state"),
            run: gone.join("run"),
        }),
        // the broker answered earlier in this hook run
        mode: Mode::Vault,
        local: None,
    };
    let (out, hits) = s.redact("nothing secret, but unchecked");
    assert_eq!((out.as_str(), hits), (WITHHELD, 1));
    let mut v = json::parse(br#"{"stdout":"unchecked","stderr":""}"#).unwrap();
    // every non-empty string is withheld (an empty one has nothing to check)
    assert_eq!(scrub(&mut v, &mut s), 1);
    assert_eq!(v.get("stdout").and_then(Value::as_str), Some(WITHHELD));
}
