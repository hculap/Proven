use super::*;
use crate::action::{archive::Outcome, digest};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

const WORKER: &str = "/home/runner/work/Proven/Proven/out/build";
const WORKSPACE: &str = "../../toolchain/cycle/link";
const REVIEW: &str = "../../out/input/50554661517/review";
const SUMS: &str = "1c4b73a02bcad0d5c12e2ec3a29b42f67a25d0b961e89adaf0ffd014add28f2b";
const RECORD_REVIEW: &str = "../../out/input/50556451951/review";
const RECORD_SUMS: &str = "4c8b57d994afc21718f75c7a403ff25a705d49ea7ff736f8ab159f1507586ef2";

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "linked-audit-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn generated_openapi_is_an_immutable_program_input() {
    let tmp = Scratch::new();
    let root = &tmp.0;
    let mut inputs = BTreeMap::new();
    for (name, entry) in [("runtime", "src/lib.rt"), ("app", "src/main.rt")] {
        fs::create_dir_all(root.join(name).join("src")).unwrap();
        let mut files = Digests::new();
        for file in ["BUILD.bazel", entry] {
            fs::write(root.join(name).join(file), file).unwrap();
            files.insert(file.to_owned(), digest(file.as_bytes()));
        }
        inputs.insert(name.to_owned(), files);
    }
    let openapi = "src/openapi.json";
    let doc = b"{\"openapi\":\"3.1.0\"}\n";
    fs::write(root.join("app").join(openapi), doc).unwrap();
    inputs
        .get_mut("app")
        .unwrap()
        .insert(openapi.to_owned(), digest(doc));
    fs::write(
        root.join("inputs.json"),
        serde_json::to_vec(&inputs).unwrap(),
    )
    .unwrap();
    let lock = include_bytes!("../../../../../toolchain/library.lock.json");
    let library: serde_json::Value = serde_json::from_slice(lock).unwrap();
    let compiler = library["compilerSha256"].as_str().unwrap();
    let p = LinkedProfile::pinned("hello", compiler, lock, None, inputs.clone()).unwrap();
    assert_eq!(p.sources().len(), 3);
    assert_eq!(p.sources()["app/src/openapi.json"], digest(doc));
    assert_eq!(p.verify_inputs(root, root).unwrap(), p.sources());
    inputs
        .get_mut("runtime")
        .unwrap()
        .insert(openapi.to_owned(), digest(doc));
    assert!(LinkedProfile::pinned("hello", compiler, lock, None, inputs.clone()).is_err());
    inputs.get_mut("runtime").unwrap().remove(openapi);
    inputs
        .get_mut("app")
        .unwrap()
        .insert(openapi.to_owned(), digest(b"{}"));
    fs::write(root.join("app").join(openapi), b"{}").unwrap();
    fs::write(
        root.join("inputs.json"),
        serde_json::to_vec(&inputs).unwrap(),
    )
    .unwrap();
    for failed in [false, true] {
        assert!(p.check_inputs(root, root, failed).is_err());
    }
}

#[test]
fn product_namespace() {
    let tmp = Scratch::new();
    let link = &tmp.0;
    assert_eq!(products_dir(link, "app").unwrap(), "");
    // Both failed and successful program builds have a library receipt.
    fs::create_dir(link.join("upstream")).unwrap();
    assert_eq!(products_dir(link, "upstream").unwrap(), "products/");
    fs::create_dir(link.join("products")).unwrap();
    assert_eq!(products_dir(link, "upstream").unwrap(), "products/");
    for name in ["program", "tests", "testlogs"] {
        fs::create_dir(link.join(name)).unwrap();
        assert_eq!(products_dir(link, name).unwrap(), "products/");
    }
    assert_eq!(products_dir(link, "products").unwrap(), "products/");
    for name in ["app", "tests.verdict", "program.verdict.axioms"] {
        fs::write(link.join(name), []).unwrap();
        assert!(products_dir(link, name.split('.').next().unwrap()).is_err());
    }
}

#[test]
fn pinned_external_inputs_and_cache_opt_in() {
    let bytes = include_bytes!("../../../../../toolchain/library.lock.json");
    let library: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    let compiler = library["compilerSha256"].as_str().unwrap();
    let sha = digest(&[]);
    let paths = BTreeMap::from([
        (
            "runtime".to_owned(),
            Digests::from([
                ("BUILD.bazel".to_owned(), sha.clone()),
                ("src/lib.rt".to_owned(), sha.clone()),
            ]),
        ),
        (
            "app".to_owned(),
            Digests::from([
                ("BUILD.bazel".to_owned(), sha.clone()),
                ("src/main.rt".to_owned(), sha.clone()),
            ]),
        ),
    ]);
    let profile = LinkedProfile::pinned("program", compiler, bytes, None, paths.clone()).unwrap();
    assert!(profile.cache.is_none());
    assert_eq!(
        profile.test_targets(),
        ["//runtime:runtime_test", "//app:program_test"]
    );
    for name in ["", "runtime", "../alias", "a:app", "crate/target"] {
        assert!(LinkedProfile::pinned(name, compiler, bytes, None, paths.clone()).is_err());
    }
    assert!(LinkedProfile::pinned("a", compiler, b"{}", None, paths.clone()).is_err());
    assert!(LinkedProfile::pinned("a", &sha, bytes, None, paths.clone()).is_err());
    assert!(LinkedProfile::pinned("a", compiler, bytes, Some(&sha), paths.clone()).is_err());
    for path in ["src/../other.rt", "proofs/../Lib.antt", "scripts/start.sh"] {
        let mut modified = paths.clone();
        modified
            .get_mut("app")
            .unwrap()
            .insert(path.to_owned(), sha.clone());
        assert!(LinkedProfile::pinned("a", compiler, bytes, None, modified).is_err());
    }
}

fn profile() -> LinkedProfile {
    reviewed_profile(REVIEW, SUMS)
}

fn reviewed_profile(review: &str, expected: &str) -> LinkedProfile {
    let dir = Path::new(review);
    let sums = fs::read_to_string(dir.join("checksums.txt")).unwrap();
    assert_eq!(digest(sums.as_bytes()), expected);
    for line in sums.lines() {
        let (sha, path) = line.split_once("  ").unwrap();
        if path.starts_with("evidence/link/") || path == "evidence/library.lock.json" {
            assert_eq!(crate::integrity::file_digest(&dir.join(path)).unwrap(), sha);
        }
    }
    let bytes = fs::read(dir.join("evidence/library.lock.json")).unwrap();
    let library: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let inputs =
        serde_json::from_slice(&fs::read(dir.join("evidence/link/inputs.json")).unwrap()).unwrap();
    LinkedProfile::pinned(
        "probe_app",
        library["compilerSha256"].as_str().unwrap(),
        &bytes,
        library["cacheSha256"].as_str(),
        inputs,
    )
    .unwrap()
}

#[test]
#[ignore = "uses the pinned cross-crate probe"]
fn hosted_plans() {
    let profile = profile();
    let link = Path::new(REVIEW).join("evidence/link");
    let worker = Path::new(WORKER);
    for tests in [false, true] {
        let observed = capture::capture(
            Path::new(WORKSPACE),
            &link,
            &profile,
            Some((&worker.join("external"), &worker.join("evidence/link"))),
            tests,
            Outcome::Success,
        )
        .unwrap();
        assert_eq!(observed.graph.required.len(), if tests { 30 } else { 11 });
        let name = if tests { "tests" } else { "program" };
        let bytes = fs::read(link.join(format!("{name}.json"))).unwrap();
        let mut with_doc = reviewed_profile(REVIEW, SUMS);
        with_doc
            .inputs
            .get_mut("app")
            .unwrap()
            .insert("src/openapi.json".into(), digest(b"{}"));
        let err = with_doc.plan(&bytes, tests).unwrap_err();
        assert!(
            err.to_string()
                .contains("different source or local dependency"),
            "{err}"
        );
        let plan = profile.plan(&bytes, tests).unwrap();
        assert_eq!(plan.required, observed.graph.required);
        assert_eq!(plan.binary, format!("{BIN}app/probe_app"));
        let mut data: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let kind = if tests { "TestRunner" } else { "RattleTyping" };
        let rule = data["actions"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|row| {
                row["mnemonic"] == kind
                    && row["arguments"][if tests { 1 } else { 3 }]
                        .as_str()
                        .is_some_and(|s| s.starts_with("runtime"))
            })
            .unwrap();
        rule["arguments"]
            .as_array_mut()
            .unwrap()
            .push("--no-check".into());
        let error = profile
            .plan(&serde_json::to_vec(&data).unwrap(), tests)
            .unwrap_err();
        assert!(
            error.to_string().contains("forbidden action option"),
            "{error}"
        );
        let labels = if tests {
            profile.test_targets().to_vec()
        } else {
            vec![profile.target()]
        };
        for cache in [None, Some("/other/cache")] {
            let request = archive::Request {
                command: if tests { "test" } else { "build" },
                targets: &labels,
                checksum: if tests {
                    grammar::TEST_CONFIGURATION
                } else {
                    &observed.graph.checksum
                },
                cache,
            };
            let err = archive::events(
                &link.join(name).join("events.jsonl"),
                &request,
                &worker.join("evidence/link").join(name),
                Outcome::Success,
            )
            .unwrap_err();
            assert!(err.to_string().contains("cache"), "{err}");
        }
    }
}

// This calibration uses a third package from the same probe as the
// authenticated program. Only this test reuses prior runtime products on
// a rejection. audit_linked_failure requires fresh app and runtime actions.
#[test]
#[ignore = "uses the authenticated malformed-proof probe"]
fn hosted_proof_record() {
    use crate::action::{
        ExpectedDiagnostic, FailureClass, FailureExpectation, PlannedEdit,
        failure::{FailedBuild, attribute},
    };
    let p = reviewed_profile(RECORD_REVIEW, RECORD_SUMS);
    let link = Path::new(RECORD_REVIEW).join("evidence/link");
    let worker = Path::new(WORKER);
    let original: (&Path, &Path) = (&worker.join("external"), &worker.join("evidence/link"));
    let program = audit_linked(Path::new(WORKSPACE), &link, &p, Some(original)).unwrap();
    let work = Scratch::new();
    let manifest: Digests =
        serde_json::from_slice(&fs::read(link.join("record-sources.json")).unwrap()).unwrap();
    assert_eq!(
        manifest.keys().collect::<Vec<_>>(),
        p.inputs["app"].keys().collect::<Vec<_>>()
    );
    assert_eq!(manifest["BUILD.bazel"], p.inputs["app"]["BUILD.bazel"]);
    let mut baseline = Digests::new();
    let mut sources = Digests::new();
    for (name, hash) in manifest {
        let contents = fs::read(link.join("record-input").join(&name)).unwrap();
        assert_eq!(digest(&contents), hash);
        let file = format!("record/{name}");
        let path = work.0.join(&file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
        if name != "BUILD.bazel" {
            baseline.insert(file.clone(), p.inputs["app"][&name].clone());
            sources.insert(file, hash);
        }
    }
    let mut cap = capture::read(
        &link,
        &p,
        original,
        "record",
        sources,
        Outcome::Failure,
        "record",
    )
    .unwrap();
    assert!(
        archive::utc(&program.invocation.finish).unwrap()
            <= archive::utc(&cap.invocation.start).unwrap()
    );
    let expected = FailureExpectation {
        target: "//record:probe_app",
        compiler_sha256: &p.compiler,
        sources: &baseline,
        operation_id: "round_trip",
        property_id: "unchanged",
        edit: PlannedEdit {
            path: "record/proofs/Lib.antt",
            line: 4,
            before: "pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic",
            after: concat!(
                "pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic\n\n",
                "use Rattle.probe_app.crate.needs as needs\n",
                "pub round_trip {𝓁} : needs.round_trip-needs {𝓁}\n",
                "round_trip = record { missing_field = λ _. tt; }"
            ),
        },
        diagnostic: ExpectedDiagnostic::ProofRecord {
            path: "record/proofs/Lib.antt",
            line: 8,
            column: 23,
            field: "missing_field",
            record: "needs.round_trip-needs",
            fields: "`returns-clause-unchanged`",
        },
        library: p.failure_library(),
    };
    let dir = link.join("record");
    let log = dir.join("spawns.json");
    // This is inadequate as a standalone release rejection.
    let ordinary = execute::failed_program(&log, &cap, &p).err().unwrap();
    assert!(
        ordinary.to_string().contains("missing linked execution"),
        "{ordinary}"
    );
    let rejected = execute::observe(&log, &cap, &p, None, Some(&expected.diagnostic))
        .err()
        .unwrap();
    assert!(
        rejected.to_string().contains("missing linked execution"),
        "{rejected}"
    );
    cap.graph
        .required
        .retain(|path| path.starts_with(&format!("{BIN}record/")));
    assert_eq!(cap.graph.required.len(), 5);
    let goal = ExpectedDiagnostic::Goal {
        function: "round_trip",
        line: 1,
        column: 1,
        clause: "unchanged",
        goal: "returns-clause-unchanged",
        goal_line: 1,
        statement: "unchanged",
    };
    for wrong in [
        goal,
        ExpectedDiagnostic::Syntax {
            column: 1,
            message: "expected an expression",
        },
    ] {
        let err = execute::observe(&log, &cap, &p, Some(&program.products), Some(&wrong))
            .err()
            .unwrap();
        assert!(
            err.to_string().contains("failed, cached or nonlocal"),
            "{err}"
        );
    }
    let observed = execute::observe(
        &log,
        &cap,
        &p,
        Some(&program.products),
        Some(&expected.diagnostic),
    )
    .unwrap();
    let failed = FailedBuild {
        actions: observed.actions,
        invocation: cap.invocation,
        logs: cap.logs,
        sources: cap.sources,
        graph: &cap.graph.actions,
        checksum: &cap.graph.checksum,
        logfile: "launch.log",
    };
    let result = attribute(&work.0, &dir, &expected, failed).unwrap();
    assert_eq!(result.class, FailureClass::Invalid);
    assert!(result.goal.is_none() && result.statement.is_none());
    assert_eq!(result.actions.len(), 3);
    assert_eq!(result.diagnostics.len(), 2);
    println!(
        "record {:?} {} {}",
        result.class, result.invocation.invocation_id, result.logs["record/launch.log"]
    );
    // Reuse only the authenticated observations to calibrate attribution
    // of an ordinary error. The source of a valid mutation decision stays
    // the separate, expectation-driven check above.
    let ordinary = crate::action::failure::ordinary(
        &dir,
        expected.target,
        &p.compiler,
        FailedBuild {
            actions: result.actions,
            invocation: result.invocation,
            logs: result.logs,
            sources: result.sources,
            graph: &cap.graph.actions,
            checksum: &cap.graph.checksum,
            logfile: "launch.log",
        },
    )
    .unwrap();
    assert!(!ordinary.body_failed && ordinary.validation_failed);
    // The operator probe used the successful program as the preceding
    // invocation. Check the same workspace and timestamp constraints.
    let prior = &program.invocation;
    let actual = &ordinary.invocation;
    ordinary
        .check_invocation(prior, &actual.invocation_id, &actual.start, &actual.finish)
        .unwrap();
    for (id, start, end) in [
        (&prior.invocation_id, &actual.start, &actual.finish),
        (&actual.invocation_id, &prior.start, &actual.finish),
        (&actual.invocation_id, &actual.start, &actual.start),
    ] {
        assert!(ordinary.check_invocation(prior, id, start, end).is_err());
    }
    assert!(ordinary.sites.contains_key("record/proofs/Lib.antt"));
    assert!(
        ordinary
            .transcript
            .starts_with("error: `missing_field` is not a field")
    );
}

// The retained spawns are a concatenated stream with one command per
// top-level object. Edit original bytes without reserializing other records.
fn rows(data: &str) -> Vec<&str> {
    let mut starts: Vec<_> = data
        .match_indices("{\n  \"commandArgs\": [")
        .map(|(i, _)| i)
        .collect();
    starts.push(data.len());
    starts.windows(2).map(|p| &data[p[0]..p[1]]).collect()
}

#[test]
#[ignore = "uses the pinned cross-crate probe"]
fn hosted_program_corruption() {
    let p = profile();
    let link = Path::new(REVIEW).join("evidence/link");
    let worker = Path::new(WORKER);
    let cap = capture::capture(
        Path::new(WORKSPACE),
        &link,
        &p,
        Some((&worker.join("external"), &worker.join("evidence/link"))),
        false,
        Outcome::Success,
    )
    .unwrap();
    let bytes = fs::read_to_string(link.join("program/spawns.json")).unwrap();
    let original = rows(&bytes);
    assert_eq!(original.len(), 11);
    let tmp = Scratch::new();
    let log = tmp.0.join("spawns.json");
    let reject = |data: &str, message: &str| {
        fs::write(&log, data).unwrap();
        let error = execute::observe(&log, &cap, &p, None, None)
            .err()
            .expect("tamper accepted");
        assert!(
            error.to_string().contains(message),
            "expected {message}, got {error}"
        );
    };
    reject(
        &bytes.replacen("\"cacheHit\": false", "\"cacheHit\": true", 1),
        "cached",
    );
    reject(
        &bytes.replacen(&p.compiler, &digest(&[]), 1),
        "wrong compiler",
    );
    reject(&[original[0], &bytes].concat(), "repeated");
    for (marker, failure) in [
        ("runtime.tests.theorem", "missing linked execution"),
        ("probe_app.tests.theorem", "missing linked execution"),
        ("RattlePublish", "missing linked execution"),
    ] {
        let shorter: Vec<_> = original
            .iter()
            .copied()
            .filter(|row| !row.contains(marker))
            .collect();
        assert_eq!(shorter.len() + 1, original.len());
        reject(&shorter.concat(), failure);
    }
    let mut substitution = bytes.clone();
    let pos = substitution.rfind("runtime/runtime.typing\"").unwrap();
    let hash = pos + substitution[pos..].find("\"hash\": \"").unwrap() + "\"hash\": \"".len();
    substitution.replace_range(hash..hash + 64, &digest(&[]));
    reject(&substitution, "substituted linked edge");
    let mut changed = bytes;
    let start = changed.rfind("actualOutputs").unwrap();
    let hash = start + changed[start..].find("\"hash\": \"").unwrap() + "\"hash\": \"".len();
    changed.replace_range(hash..hash + 64, &digest(&[]));
    reject(&changed, "publication changed verdict bytes");
}

#[test]
#[ignore = "uses the pinned cross-crate probe"]
fn hosted_program() {
    let profile = profile();
    let link = Path::new(REVIEW).join("evidence/link");
    let worker = Path::new(WORKER);
    let original: (&Path, &Path) = (&worker.join("external"), &worker.join("evidence/link"));
    let mut program = audit_linked(Path::new(WORKSPACE), &link, &profile, Some(original)).unwrap();
    println!(
        "program {} {}",
        program.invocation.invocation_id, program.archived_sha256
    );
    assert_eq!(program.actions.len(), 11);
    assert_eq!(
        program.archived_sha256,
        program.products["bazel-out/k8-fastbuild/bin/app/probe_app.verdict"]
    );

    let expected = BTreeMap::from([
        (
            "//runtime:runtime_test".to_owned(),
            BTreeSet::from(["runtime::at_zero".to_owned()]),
        ),
        (
            "//app:probe_app_test".to_owned(),
            BTreeSet::from(["probe_app::right_crate".to_owned()]),
        ),
    ]);
    let tests = audit_linked_tests(
        Path::new(WORKSPACE),
        &link,
        &profile,
        &program,
        &expected,
        Some(original),
    )
    .unwrap();
    println!(
        "tests {} {:?}",
        tests.invocation.invocation_id,
        tests.suites.keys()
    );
    assert_eq!(tests.actions.len(), 30);
    assert_eq!(tests.suites.len(), 2);
    negative_tests(&link.join("tests"), &tests, &profile, &expected);
    program.archived_sha256 = digest(&[]);
    let err = audit_linked_tests(
        Path::new(WORKSPACE),
        &link,
        &profile,
        &program,
        &expected,
        Some(original),
    )
    .unwrap_err();
    assert!(err.to_string().contains("program receipt"), "{err}");
}

fn negative_tests(
    folder: &Path,
    tests: &LinkedTests,
    profile: &LinkedProfile,
    expected: &BTreeMap<String, BTreeSet<String>>,
) {
    use crate::action::execution::Spawn;
    let bytes = fs::read_to_string(folder.join("spawns.json")).unwrap();
    let original: Vec<_> = rows(&bytes)
        .into_iter()
        .filter(|e| e.contains("\"mnemonic\": \"TestRunner\""))
        .collect();
    assert_eq!(original.len(), 4);
    let fresh = || -> Vec<Spawn> {
        original
            .iter()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect()
    };
    let audit = |r| runner::audit(r, &tests.invocation, &tests.products, profile);
    let mut short = fresh();
    short.pop();
    assert!(audit(short).is_err());
    let mut repeated = fresh();
    repeated.push(fresh().remove(0));
    assert!(audit(repeated).is_err());
    for i in 0..4 {
        let mut rows = fresh();
        rows[i].cache_hit = true;
        assert!(audit(rows).is_err());
        let mut rows = fresh();
        rows[i].command_args.push("--test_filter=none".to_owned());
        assert!(audit(rows).is_err());
        let mut rows = fresh();
        rows[i].environment_variables[0].value = "substituted".into();
        assert!(audit(rows).is_err());
        for j in 0..fresh()[i].inputs.len() {
            let mut rows = fresh();
            rows[i].inputs[j].digest.as_mut().unwrap().hash = digest(b"wrong input");
            let input = &rows[i].inputs[j].path.clone();
            // XML consumes the log generated by Bazel outside the first
            // spawn. Its bytes need separate verification if archived.
            if !input.ends_with("/test.log") {
                assert!(audit(rows).is_err(), "accepted substituted {input}");
            }
        }
    }
    let tmp = Scratch::new();
    let copy = &tmp.0;
    let event = fs::read_to_string(folder.join("events.jsonl")).unwrap();
    let log = fs::read_to_string(folder.join("launch.log")).unwrap();
    fs::write(copy.join("launch.log"), &log).unwrap();
    fs::write(
        copy.join("events.jsonl"),
        crate::action::progress::exchanged(&event),
    )
    .unwrap();
    events::audit(
        copy,
        &tests.invocation,
        &mut audit(fresh()).unwrap(),
        expected,
    )
    .unwrap();
    for (pattern, change) in [
        (
            r#""children":[{"progress":{"opaqueCount":1}}"#,
            r#""children":[{"progress":{"opaqueCount":2}}"#,
        ),
        ("\"status\":\"PASSED\"", "\"status\":\"FAILED\""),
        (
            "\"status\":\"PASSED\"",
            "\"cachedLocally\":true,\"status\":\"PASSED\"",
        ),
        ("\"strategy\":", "\"cachedRemotely\":true,\"strategy\":"),
        ("\"attempt\":1", "\"attempt\":2"),
        ("\"attemptCount\":1", "\"attemptCount\":2"),
        (
            "\"overallStatus\":\"PASSED\"",
            "\"overallStatus\":\"FAILED\"",
        ),
    ] {
        assert!(event.contains(pattern));
        fs::write(
            copy.join("events.jsonl"),
            event.replacen(pattern, change, 1),
        )
        .unwrap();
        assert!(
            events::audit(
                copy,
                &tests.invocation,
                &mut audit(fresh()).unwrap(),
                expected
            )
            .is_err(),
            "accepted {change}"
        );
    }
    fs::write(copy.join("events.jsonl"), &event).unwrap();
    let mut missing = expected.clone();
    missing
        .get_mut("//runtime:runtime_test")
        .unwrap()
        .insert("missing".into());
    assert!(
        events::audit(
            copy,
            &tests.invocation,
            &mut audit(fresh()).unwrap(),
            &missing
        )
        .is_err()
    );
    fs::write(
        copy.join("launch.log"),
        log.replace("::right_crate", "::wrong_crate"),
    )
    .unwrap();
    assert!(
        events::audit(
            copy,
            &tests.invocation,
            &mut audit(fresh()).unwrap(),
            expected
        )
        .is_err()
    );
}
