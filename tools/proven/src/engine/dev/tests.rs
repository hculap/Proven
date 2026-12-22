use super::*;
use crate::engine::{Inputs, Tools, digest, tests::Scratch};
use std::path::Path;

// Local unit fixtures have no executable and cannot pass tool preflight.
fn fixture<'a>(temp: &'a Scratch, inputs: &'a Inputs) -> Build<'a> {
    Build {
        workspace: &temp.0,
        home: Path::new("/no-tools/home"),
        evidence: Path::new("/no-tools/evidence"),
        tools: Tools::Installed {
            sdk: Path::new("/no-tools/sdk"),
            manifest_sha256: "",
        },
        name: "fixture",
        compiler_sha256: "",
        library_lock: b"",
        cache_archive_sha256: None,
        inputs,
    }
}

fn input(tmp: &Scratch, path: &str, source: &str) -> Inputs {
    let file = tmp.0.join("app").join(path);
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(file, source).unwrap();
    Inputs::from([(
        "app".to_owned(),
        [(path.to_owned(), digest(source.as_bytes()))].into(),
    )])
}

fn attempt_record(prefix: Option<&str>) -> DevAttempt {
    DevAttempt {
        invocation_id: "fixture".into(),
        only: prefix.map(String::from),
        log_ref: "launch.log".into(),
        stdout_ref: "stdout".into(),
        exit_code: 1,
        timeout: false,
        reported: None,
        emitted: 0,
        truncated: false,
        diagnostics: vec![],
    }
}

#[test]
fn literal_prefixes_only_before_any_io() {
    let tmp = Scratch::new();
    let inputs = Inputs::new();
    let build = fixture(&tmp, &inputs);
    for accepted in ["a", "foo-", "nested-fn_5", "_private"] {
        assert!(valid_prefix(accepted));
    }
    for refused in [
        "",
        "*",
        "--only",
        "--trial",
        "-bad",
        "@repo",
        "//app:a.dev",
        "a::b",
        ".dev",
        "f#1",
        "f/../g",
        "f --no-callees",
        "a\0",
        "a\n",
        "$(id)",
        "x;y",
        "'a'",
    ] {
        let report = develop(&build, Some(refused)).unwrap();
        assert_eq!(report.exit_code(), 2);
        assert!(report.attempts.is_empty());
        assert_eq!(report.diagnostics[0].kind, DevKind::InvalidPrefix);
    }
    assert!(fs::read_dir(build.workspace).unwrap().next().is_none());
}

#[test]
fn diagnostic_priority_and_missing_prefix() {
    let tmp = Scratch::new();
    let inputs = Inputs::new();
    let build = fixture(&tmp, &inputs);
    let mut observation = attempt_record(Some("absent"));
    diagnostics::parse(
        &build,
        "error: no function's name starts with `absent`\n\nfound 1 error\n",
        &mut observation,
    )
    .unwrap();
    let mut list = observation.diagnostics;
    assert_eq!(list[0].kind, DevKind::NoMatchingFunction);
    let exit = |entries| Development::finish(None, vec![], entries, 0).exit_code();
    assert_eq!(exit(list.clone()), 2);
    list.push(DevDiagnostic::new(DevKind::OpenGoal, "open", None));
    assert_eq!(exit(list.clone()), 2);
    list.push(DevDiagnostic::new(DevKind::Unrecognized, "unknown", None));
    assert_eq!(exit(list), 6);
    let mut mixed = attempt_record(Some("other"));
    diagnostics::parse(
        &build,
        "error: no function's name starts with `absent`\n\nfound 1 error\n",
        &mut mixed,
    )
    .unwrap();
    assert_eq!(exit(mixed.diagnostics), 6);
}

fn open(name: &str) -> String {
    format!(
        "error: `{name}` has goals that its tactic doesn't prove\n --> app/src/main.rt:1:1\n  |\n1 | first\n  | ^\n    goal returns-clause-ok, line 1 : a ≡ b\n\n"
    )
}

/// AnTT says at most once that its jobs waited for memory. A trial that
/// passes still passes, and one that fails keeps its open goals.
#[test]
fn a_memory_notice_changes_no_outcome() {
    const NOTE: &str = "antt: memory is short, so some of the 16 jobs wait at times: 812 MiB are left to take. Under `ulimit -v` or `ulimit -d` each job's stack counts as 1 GiB\n";
    let tmp = Scratch::new();
    let inputs = input(&tmp, "src/main.rt", "first\n");
    let build = Build {
        evidence: &tmp.0,
        ..fixture(&tmp, &inputs)
    };
    let observe = |name: &str, code: i32, log: &str| {
        let folder = tmp.0.join(name);
        fs::create_dir(&folder).unwrap();
        let passes =
            "fixture passes its trial. Only a build checks the rest, and gives a verdict.\n";
        fs::write(folder.join("stdout"), if code == 0 { passes } else { "" }).unwrap();
        fs::write(folder.join("launch.log"), log).unwrap();
        let command = invoke::CommandResult {
            stage: Stage::Development,
            log: Path::new(name).join("launch.log"),
            code,
            timeout: false,
            invocation: name.into(),
            argv: vec![],
            start: String::new(),
            end: String::new(),
        };
        let seen = trial::incremental(&build, &command, None, false);
        let kinds = seen.diagnostics.iter().map(|d| d.kind).collect::<Vec<_>>();
        (seen.reported, kinds)
    };
    let failed = open("f_1") + "found 1 error\n";
    for (name, note) in [("quiet", ""), ("short", NOTE)] {
        assert_eq!(observe(name, 0, note), (Some(0), vec![]));
        let seen = observe(&format!("{name}-open"), 1, &format!("{note}{failed}"));
        assert_eq!(seen, (Some(1), vec![DevKind::OpenGoal]));
    }
    // Any other text around the outcome is still a failure of the tool.
    let other = "antt: out of memory\n";
    for (name, code, log) in [
        ("other", 0, other.to_owned()),
        ("twice", 0, NOTE.repeat(2)),
        ("late", 0, format!("{other}{NOTE}")),
        ("other-open", 1, format!("{other}{failed}")),
        ("twice-open", 1, NOTE.repeat(2) + &failed),
    ] {
        let (_, kinds) = observe(name, code, &log);
        assert_eq!(kinds, [DevKind::ToolFailure], "{name}");
    }
}

#[test]
fn accumulate_and_recover_exact_functions() {
    let tmp = Scratch::new();
    let inputs = input(&tmp, "src/main.rt", "first\n");
    let build = fixture(&tmp, &inputs);
    let mut initial = attempt_record(None);
    let mut stream = (0..100)
        .map(|i| open(&format!("f_{i}")))
        .collect::<String>();
    stream.push_str("found 101 errors\n");
    diagnostics::parse(&build, &stream, &mut initial).unwrap();
    assert!(initial.truncated);
    assert_eq!(initial.reported, Some(101));
    assert_eq!(initial.emitted, 100);
    let mut filtered = attempt_record(Some("f_100"));
    diagnostics::parse(
        &build,
        &(open("f_10") + &open("f_100") + "found 2 errors\n"),
        &mut filtered,
    )
    .unwrap();
    let mut all = initial.diagnostics.clone();
    assert!(!recover(&filtered, "unrelated", &mut all));
    assert!(recover(&filtered, "f_100", &mut all));
    assert_eq!(all.len(), 101);
    assert_eq!(&all[..100], &initial.diagnostics);
    assert_eq!(all[100], filtered.diagnostics[1]);
    let report = Development::finish(None, vec![initial, filtered], all, 1);
    assert_eq!(report.exit_code(), 4);
}

#[test]
fn no_attribution_to_unknown_goal_or_mixed_source() {
    let tmp = Scratch::new();
    let inputs = input(&tmp, "src/main.rt", "first\n");
    let build = fixture(&tmp, &inputs);
    for body in [
        open("f").replace("1 | first", "1 | changed"),
        open("f").replace("app/src/", "app/../runtime/src/"),
        open("f").replace("goal returns", "unseen returns"),
        open("f").replace("line 1", "line 0"),
        open("f").replace("tactic", "other"),
    ] {
        let mut attempt = attempt_record(None);
        diagnostics::parse(&build, &(body + "found 1 error\n"), &mut attempt).unwrap();
        assert_eq!(attempt.diagnostics[0].kind, DevKind::Unrecognized);
        assert_eq!(attempt.diagnostics[0].function, None);
    }
    for trailer in [
        "",
        "found 3 errors\n",
        "found 101 errors\n",
        "found 1 error\nextra\n",
    ] {
        let mut attempt = attempt_record(None);
        assert!(diagnostics::parse(&build, &(open("f") + trailer), &mut attempt).is_err());
    }
}

#[test]
fn limits_are_inconclusive_even_when_the_goal_was_printed() {
    let tmp = Scratch::new();
    let inputs = input(&tmp, "src/main.rt", "first\n");
    let build = fixture(&tmp, &inputs);
    for reason in [
        "stopped at the step limit",
        "outgrew the memory limit",
        "deep recursion",
        "antt met a limit",
        "timed out",
        "timeout",
    ] {
        let body = open("f").replace("a ≡ b", &format!("a ≡ b\n      -- {reason}"));
        let mut trial = attempt_record(None);
        diagnostics::parse(&build, &(body + "found 1 error\n"), &mut trial).unwrap();
        let item = &trial.diagnostics[0];
        assert_eq!(item.kind, DevKind::ToolFailure);
        assert!(item.details.contains(reason));
        assert!(item.goals.is_empty() && item.function.is_none());
    }
}

#[test]
fn scan_only_authorized_function_candidates() {
    let tmp = Scratch::new();
    let inputs = input(
        &tmp,
        "src/stock.rt",
        "// fn ignored()\npub fn can_read()\nfn write<T>()\nfn --unsafe()\n",
    );
    let build = fixture(&tmp, &inputs);
    assert_eq!(
        candidates(&build, None).unwrap(),
        ["stock-can_read", "stock-write"]
    );
    assert_eq!(
        candidates(&build, Some("stock-c")).unwrap(),
        ["stock-can_read"]
    );
    assert!(candidates(&build, Some("stock-write")).unwrap().is_empty());
}

// Reuse only raw authenticated renderer bytes from the full-program
// archives. Normalize the package path to app/ in these parser tests.
// This does not claim that a developer trial ran.
#[test]
#[ignore = "requires actual M0, M1 and malformed-record archives"]
fn archived_compiler_messages() {
    for (run, log, source, pkg, relative, expected, goal) in [
        (
            "50549998132",
            "proof/faulty/build.log",
            "proof/faulty-input",
            "faulty",
            "src/main.rt",
            DevKind::OpenGoal,
            Some("returns-then-x-y-clause-maximum"),
        ),
        (
            "50549998132",
            "proof/syntax/build.log",
            "proof/syntax-input",
            "syntax",
            "src/main.rt",
            DevKind::Syntax,
            None,
        ),
        (
            "50554364778",
            "m1/faulty/build.log",
            "m1/inputs/faulty",
            "faulty",
            "src/main.rt",
            DevKind::OpenGoal,
            Some("returns-then-id-eq1-clause-balance"),
        ),
        (
            "50558184756",
            "m2/swap/build.log",
            "m2/inputs/swap",
            "swap",
            "src/main.rt",
            DevKind::OpenGoal,
            Some("returns-clause-step"),
        ),
        (
            "50558184756",
            "m2/guard/build.log",
            "m2/inputs/guard",
            "guard",
            "src/main.rt",
            DevKind::OpenGoal,
            Some("returns-clause-input"),
        ),
        (
            "50556451951",
            "link/record/launch.log",
            "link/record-input",
            "record",
            "proofs/Lib.antt",
            DevKind::RejectedProof,
            None,
        ),
    ] {
        let root = PathBuf::from(format!("../../out/input/{run}/review/evidence"));
        let src = fs::read_to_string(root.join(source).join(relative)).unwrap();
        let data = fs::read_to_string(root.join(log)).unwrap();
        let begin = data.find("\nerror: ").unwrap() + 1;
        let end =
            data[begin..].find("\nfound 1 error\n").unwrap() + begin + "\nfound 1 error\n".len();
        let stream = data[begin..end].replace(&format!("--> {pkg}/"), "--> app/");
        let tmp = Scratch::new();
        let inputs = input(&tmp, relative, &src);
        let mut attempt = attempt_record(None);
        diagnostics::parse(&fixture(&tmp, &inputs), &stream, &mut attempt).unwrap();
        let d = &attempt.diagnostics[0];
        assert_eq!(d.kind, expected, "source {log}");
        assert_eq!(d.goals.first().map(|g| g.id.as_str()), goal);
        assert!(d.generated_span.is_some());
        let sites = [(format!("app/{relative}"), inputs["app"][relative].clone())].into();
        let ordinary = rejection::parse(
            &fixture(&tmp, &inputs),
            &stream,
            &sites,
            expected == DevKind::Syntax,
            data.matches("\nerror: ").count() > 1,
        )
        .unwrap();
        assert_eq!(ordinary.len(), 1);
        assert_eq!(ordinary[0].details, d.details);
        assert_eq!(
            ordinary[0].log_ref.as_deref(),
            Some(Path::new("program/launch.log"))
        );
        println!("renderer {run} {log} {:?} {:?}", d.kind, goal);
    }
}

// Renderer tests only. A .dev transcript can never create a strict failure
// or a mutation decision through the public engine API.
#[test]
#[ignore = "requires retained 50560709832 raw compiler trials"]
fn hosted_ordinary_parser() {
    for (name, kind) in [
        ("open", DevKind::OpenGoal),
        ("term", DevKind::RejectedProof),
        ("record", DevKind::RejectedProof),
        ("truncated", DevKind::OpenGoal),
        ("unrecognized", DevKind::Unrecognized),
    ] {
        let (dir, _, _) = crate::engine::tests::dev_capture(name);
        let inputs: Inputs =
            serde_json::from_slice(&fs::read(dir.join("link/inputs.json")).unwrap()).unwrap();
        let tmp = Scratch::new();
        let build = Build {
            workspace: &dir.join("input"),
            ..fixture(&tmp, &inputs)
        };
        let sites = inputs["app"]
            .iter()
            .map(|(path, hash)| (format!("app/{path}"), hash.clone()))
            .collect();
        let log = fs::read_to_string(dir.join("link/dev/0/launch.log")).unwrap();
        let raw = &log[log.find("\nerror: ").unwrap() + 1..];
        let validation = kind == DevKind::RejectedProof;
        let parse = |text: &str| rejection::parse(&build, text, &sites, false, validation);
        if kind == DevKind::Unrecognized {
            let unknown = parse(raw).unwrap();
            assert_eq!(unknown[0].kind, DevKind::Unrecognized);
            assert!(unknown[0].function.is_none() && unknown[0].goals.is_empty());
            continue;
        }
        let entries = parse(raw).unwrap();
        assert_eq!(entries[0].kind, kind);
        assert!(rejection::parse(&build, raw, &sites, true, true).is_err());
        assert!(rejection::parse(&build, raw, &Default::default(), false, validation).is_err());
        if name == "truncated" {
            assert_eq!(entries.len(), 101);
            assert_eq!(entries.last().unwrap().kind, DevKind::Incomplete);
            assert!(parse(&raw.replace("found 101", "found 99")).is_err());
        } else {
            assert_eq!(entries.len(), 1);
            let (block, tail) = raw.split_once("found 1 error").unwrap();
            assert!(parse(&format!("{block}{block}found 2 errors{tail}")).is_err());
        }
        if name == "open" {
            let first = raw.split_once("found 1 error").unwrap().0;
            let unknown = raw
                .replace("has goals that", "unknown wording")
                .replace("found 1 error", "found 2 errors");
            let mixed = parse(&format!("{first}{unknown}")).unwrap();
            assert_eq!(mixed.len(), 2);
            assert_eq!(mixed[0].kind, DevKind::OpenGoal);
            assert_eq!(mixed[1].kind, DevKind::Unrecognized);
            assert!(parse(&raw.replacen("`round_trip`", "`other`", 1)).is_err());
            assert!(parse(&raw.replace("line 7 :", "line 999 :")).is_err());
            assert!(parse(&raw.replace("does not follow.", "step limit reached.")).is_err());
        }
        if name == "term" {
            let code = fs::read_to_string(build.workspace.join("app/proofs/Lib.antt")).unwrap();
            let moved = input(&tmp, "specs/Lib.antt", &code);
            let changed = fixture(&tmp, &moved);
            let term = raw.replace("app/proofs/", "app/specs/");
            let sites = [("app/specs/Lib.antt".into(), digest(code.as_bytes()))].into();
            let entries = rejection::parse(&changed, &term, &sites, false, true).unwrap();
            assert_eq!(entries[0].kind, DevKind::RejectedProof);
            assert!(rejection::parse(&changed, &term, &Default::default(), false, true).is_err());
        }
        if name == "record" {
            let duplicate =
                raw.replacen("`returns-clause-unchanged`", "`unchanged`, `unchanged`", 1);
            assert!(parse(&duplicate).is_err());
            assert!(parse(&raw.replacen("`missing_field`", "`mismatched_id`", 1)).is_err());
            assert!(rejection::parse(&build, raw, &sites, false, false).is_err());
        }
        println!(
            "50560709832 parser {name} {:?} entries {}",
            entries[0].kind,
            entries.len()
        );
    }
}

const EXAMPLE_PROOF: &str = include_str!("../../../../../examples/hello/proofs/Lib.antt");

#[test]
#[ignore = "requires retained SDK starter compiler output"]
fn hosted_sdk_hole() {
    let path = "../../out/input/dev-logs/hello-kit/014551-619886178-hello.log";
    let raw = fs::read_to_string(path).unwrap();
    assert_eq!(
        digest(raw.as_bytes()),
        "735a050533079f1170cb12c2a39c74f28d443cccfcdf77afd73482a02ae4b1e1"
    );
    let (_, renderer) = raw.split_once('\n').unwrap();
    let (text, _) = renderer.split_once("developer check exited").unwrap();
    let text = text.replace("/crate/proofs", "app/proofs");
    let source = EXAMPLE_PROOF.replace("specs.witnesses", "?");
    let tmp = Scratch::new();
    let manifest = input(&tmp, "proofs/Lib.antt", &source);
    let approved = fixture(&tmp, &manifest);
    let mut record = attempt_record(None);
    diagnostics::parse(&approved, &text, &mut record).unwrap();
    let reported = &record.diagnostics[0];
    assert_eq!(reported.kind, DevKind::OpenGoal);
    assert_eq!(reported.function.as_deref(), Some("initial"));
    assert_eq!(reported.goals.len(), 1);
    let id = "initial-returns-clause-examples";
    assert_eq!(reported.goals[0].id, id);
    assert_eq!(reported.goals[0].line, Some(9));
    assert_eq!(
        reported.goals[0].statement,
        text.lines().next().unwrap().split('`').nth(1).unwrap()
    );
    assert_eq!(
        Development::finish(None, vec![], record.diagnostics.clone(), 0).exit_code(),
        4
    );
    let sites = [("app/proofs/Lib.antt".to_owned(), digest(source.as_bytes()))].into();
    for validation in [false, true] {
        let parsed = rejection::parse(&approved, &text, &sites, false, validation).unwrap();
        assert_eq!(parsed[0].details, reported.details);
        assert!(
            rejection::parse(&approved, &text, &Default::default(), false, validation).is_err()
        );
    }
    assert!(rejection::parse(&approved, &text, &sites, true, true).is_err());
    println!("SDK04 raw compiler example {id} -> {:?}", reported.kind);
}

#[test]
fn explicit_hole_requires_exact_source_and_context() {
    let source = EXAMPLE_PROOF.replace("specs.witnesses", "?");
    let raw = concat!(
        "error: this hole needs `some type`\n",
        " --> app/proofs/Lib.antt:9:41\n",
        "  |\n9 | initial-returns-clause-examples known = ?\n",
        "  |                                         ^\n",
        "    this_target : ThisTarget\n",
        "    known : needs.initial-known-0 {𝓁}\n\nfound 1 error\n"
    );
    let check = |file: &str, body: &str, text: &str| {
        let tmp = Scratch::new();
        let manifest = input(&tmp, file, body);
        let mut attempt = attempt_record(None);
        diagnostics::parse(&fixture(&tmp, &manifest), text, &mut attempt).unwrap();
        let input = &attempt.diagnostics[0];
        let status = Development::finish(None, vec![], attempt.diagnostics.clone(), 0).exit_code();
        if input.kind == DevKind::OpenGoal {
            assert_eq!(status, 4);
            true
        } else {
            assert!(input.function.is_none() && input.goals.is_empty());
            assert_eq!(status, 6);
            false
        }
    };
    let path = "proofs/Lib.antt";
    assert!(check(path, &source, raw));
    assert!(!check(
        "specs/Lib.antt",
        &source,
        &raw.replace("/proofs/", "/specs/")
    ));
    for bad in [
        source.replace("examples-goal", "history-goal"),
        source.replace("needs.initial", "needs.other"),
        source.replace('?', "tt"),
        format!("{source}{source}"),
    ] {
        assert!(!check(path, &bad, raw));
    }
    for bad in [
        raw.replace("some type", ""),
        raw.replace("needs.initial", "needs.other"),
        raw.replace("initial-known-0", "initial-known-1"),
        raw.replace("this_target", "other"),
        raw.replace(":9:41", ":9:40"),
        raw.replace('^', "^^"),
        raw.replace("some type", "step limit reached"),
    ] {
        assert!(!check(path, &source, &bad));
    }
}

#[test]
fn reduced_mismatch_requires_the_complete_antt_form() {
    let report = "computed as far as they go, the two types first differ where one has `G.Instance` (expected) and the other has `◌≤◌` (found): expected type `G7Instance init`, but this has type `ValidStock init`";
    assert!(diagnostics::type_mismatch(report));
    for edit in [
        report.replace("(found):", "(unspecified):"),
        report.replace("G.Instance", "◌≤◌"),
        report.replace("G7Instance init", ""),
        format!("unknown {report}"),
        format!("{report} truncated"),
    ] {
        assert!(!diagnostics::type_mismatch(&edit));
    }
}

// Exercise the renderer and attribution using recorded real compiler output.
// Only the separate live paired action and ordinary replay audits establish
// producer eligibility. This test never assigns a proof or mutation outcome.
#[test]
#[ignore = "requires hosted sensitivity logs and exact source inputs"]
fn observed_witness_failures() {
    let root = std::path::PathBuf::from(std::env::var_os("PROVEN_CONTROL_LOGS").unwrap());
    for name in ["shared", "witness-link", "equality", "contradiction"] {
        let dir = root.join(name);
        let inputs: Inputs =
            serde_json::from_slice(&fs::read(dir.join("link/inputs.json")).unwrap()).unwrap();
        let tmp = Scratch::new();
        let build = Build {
            workspace: &dir.join("input"),
            ..fixture(&tmp, &inputs)
        };
        let sites = inputs["app"]
            .iter()
            .map(|(path, hash)| (format!("app/{path}"), hash.clone()))
            .collect();
        let log = fs::read_to_string(dir.join("link/program/launch.log")).unwrap();
        let (mut main, mut tests) = (None, None);
        for block in log.split("\nERROR: ").skip(1) {
            let Some((head, raw)) = block.split_once("\nerror: ") else {
                continue;
            };
            let (prefix, rest) = raw.split_once("\n\nfound ").unwrap();
            let text = format!(
                "error: {prefix}\n\nfound {}\n",
                rest.lines().next().unwrap()
            );
            let parsed = rejection::parse(&build, &text, &sites, false, true).unwrap();
            if head.lines().next().unwrap().contains(".tests failed:") {
                assert!(tests.replace(parsed).is_none());
            } else {
                assert!(main.replace(parsed).is_none());
            }
        }
        let primary = main.unwrap();
        assert_eq!(primary.len(), 1);
        assert!(primary[0].generated_span.is_some());
        if name == "shared" || name == "witness-link" {
            assert_eq!(
                primary[0].kind,
                if name == "shared" {
                    DevKind::RejectedProof
                } else {
                    DevKind::OpenGoal
                }
            );
            if let Some(also) = tests {
                assert_eq!(primary, also);
            }
            continue;
        }
        let validation = tests.unwrap();
        let joined = rejection::with_witnesses(primary.clone(), validation.clone()).unwrap();
        assert_eq!(joined.len(), 2);
        assert_eq!(
            joined[1].goals.len(),
            if name == "equality" { 3 } else { 7 }
        );
        let mut unrelated = validation.clone();
        unrelated[1].goals[0].statement = "⟦Unrelated⟧ where x = 1".into();
        assert!(rejection::with_witnesses(primary.clone(), unrelated).is_err());
        let mut changed = validation.clone();
        changed[0].message.push('!');
        assert!(rejection::with_witnesses(primary.clone(), changed).is_err());
        let mut another = validation;
        another[1].generated_span.as_mut().unwrap().path = "app/src/main.rt".into();
        assert!(rejection::with_witnesses(primary, another).is_err());
    }
}

#[test]
#[ignore = "requires authenticated assessment fixture, see docs/operator/diagnostics.md"]
fn validation_only_capture() {
    let dir = Path::new(
        "../../out/input/study/ai06-validation/state/guest/credits-api/out/p-b83e1863c3353172113c596c86c54461",
    );
    let inputs: Inputs =
        serde_json::from_slice(&fs::read(dir.join("build/link/inputs.json")).unwrap()).unwrap();
    let tmp = Scratch::new();
    let build = Build {
        workspace: &dir.join("generated"),
        ..fixture(&tmp, &inputs)
    };
    let sites = inputs["app"]
        .iter()
        .map(|(p, sha)| (format!("app/{p}"), sha.clone()))
        .collect();
    let log = fs::read_to_string(dir.join("build/link/program/launch.log")).unwrap();
    let raw = &log[log.find("\nerror: ").unwrap() + 1
        ..log.find("\nfound 3 errors\n").unwrap() + "\nfound 3 errors\n".len()];
    let diagnostics = rejection::parse(&build, raw, &sites, false, true).unwrap();
    assert_eq!(diagnostics.len(), 3);
    for error in diagnostics {
        assert_eq!(error.kind, DevKind::OpenGoal);
        assert!(error.function.unwrap().starts_with("witnesses-"));
        assert!(!error.goals.is_empty());
    }
    assert!(rejection::parse(&build, raw, &sites, true, true).is_err());
    assert!(
        rejection::parse(
            &build,
            &raw.replace("found 3", "found 2"),
            &sites,
            false,
            true
        )
        .is_err()
    );
}
