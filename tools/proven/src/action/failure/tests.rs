//! Test-only M0 calibration. Production attribution has no application names.
use super::*;
use crate::action::audit;
use crate::integrity::file_digest;
use serde::Deserialize;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

const WORKER: &str = "/home/runner/work/Proven/Proven/out/build";
const APPROVED: &str = "../../toolchain/library.lock.json";
const REVIEW: &str = "../../out/input/50549998132/review";
const GOAL: &str = "returns-then-x-y-clause-maximum";
const STATEMENT: &str = "⟦specs.Maximum x y result⟧ where x = args.x, y = args.y, result = args.x";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Lock {
    checksums_sha256: String,
    compiler_sha256: String,
    library: Library,
}

#[derive(Deserialize)]
struct Library {
    #[serde(rename = "logic.json")]
    logic: BTreeMap<String, Projection>,
    #[serde(rename = "logic-sources.json")]
    sources: BTreeMap<String, Projection>,
    #[serde(rename = "proof-products.json")]
    products: Digests,
    #[serde(rename = "theorems.json")]
    theorems: Digests,
}

struct Fixture {
    work: PathBuf,
    bundle: PathBuf,
    original: PathBuf,
    target: String,
    path: String,
    baseline: Digests,
    lock: Lock,
    sums: Digests,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.work).unwrap();
    }
}

impl Fixture {
    fn load(name: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let work = std::env::temp_dir().join(format!(
            "proof-negative-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&work).unwrap();
        let lock: Lock = serde_json::from_slice(&fs::read(APPROVED).unwrap()).unwrap();
        let sums = fs::read_to_string(Path::new(REVIEW).join("checksums.txt")).unwrap();
        assert_eq!(digest(sums.as_bytes()), lock.checksums_sha256);
        let sums: Digests = sums
            .lines()
            .map(|line| {
                let (sha, path) = line.split_once("  ").unwrap();
                (path.to_owned(), sha.to_owned())
            })
            .collect();
        let read = |file: &str| {
            let path = format!("evidence/proof/{file}");
            let data = fs::read(Path::new(REVIEW).join(&path)).unwrap();
            assert_eq!(digest(&data), sums[&path]);
            data
        };
        let approved: Digests = serde_json::from_slice(&read("positive/sources.json")).unwrap();
        let mut baseline = Digests::new();
        for (path, sha) in approved {
            let rel = path.strip_prefix("numeric/").unwrap();
            let edited = format!("{name}/{rel}");
            fs::create_dir_all(work.join(&edited).parent().unwrap()).unwrap();
            let bytes = if name == "positive" {
                fs::read(Path::new("../../toolchain/m0").join(&path)).unwrap()
            } else {
                read(&format!("{name}-input/{rel}"))
            };
            fs::write(work.join(&edited), bytes).unwrap();
            baseline.insert(edited, sha);
        }
        let bundle = work.join("bundle");
        fs::create_dir(&bundle).unwrap();
        for path in sums
            .keys()
            .filter_map(|path| path.strip_prefix(&format!("evidence/proof/{name}/")))
        {
            assert!(super::super::component(path));
            fs::write(bundle.join(path), read(&format!("{name}/{path}"))).unwrap();
        }
        Self {
            work,
            bundle,
            target: format!("//{name}:proof_probe"),
            path: format!("{name}/src/main.rt"),
            original: Path::new(WORKER).join("evidence/proof").join(name),
            baseline,
            lock,
            sums,
        }
    }

    fn expected(&self, syntax: bool) -> FailureExpectation<'_> {
        FailureExpectation {
            target: &self.target,
            compiler_sha256: &self.lock.compiler_sha256,
            sources: &self.baseline,
            operation_id: "numeric",
            property_id: "maximum",
            edit: PlannedEdit {
                path: &self.path,
                line: 8,
                before: "        return y;",
                after: if syntax {
                    "        return ; ]"
                } else {
                    "        return x;"
                },
            },
            diagnostic: if syntax {
                ExpectedDiagnostic::Syntax {
                    column: 18,
                    message: "expected an expression",
                }
            } else {
                ExpectedDiagnostic::Goal {
                    function: "larger",
                    line: 4,
                    column: 1,
                    clause: "maximum",
                    goal: GOAL,
                    goal_line: 8,
                    statement: STATEMENT,
                }
            },
            library: FailureLibrary {
                logic: &self.lock.library.logic,
                sources: &self.lock.library.sources,
                products: &self.lock.library.products,
            },
        }
    }

    fn run(&self, wanted: &FailureExpectation<'_>) -> io::Result<Rejection> {
        audit_failure(
            &self.work,
            &self.bundle,
            wanted,
            Some((&Path::new(WORKER).join("external"), &self.original)),
        )
    }

    // This single-package job predates the linked profile. Replay its
    // independently sealed action evidence through the shared BEP reader.
    fn ordinary(&self, syntax: bool) -> io::Result<ProgramFailure> {
        let archive::Build {
            plan,
            invocation,
            logs,
            sources,
        } = archive::build(
            &self.work,
            &self.bundle,
            &self.target,
            &self.lock.compiler_sha256,
            Some((&Path::new(WORKER).join("external"), &self.original)),
            archive::Outcome::Failure,
        )?;
        let actions = execution::rejected(
            &plan,
            &self.bundle,
            &sources,
            &self.expected(syntax),
            &invocation,
        )?;
        let failed = FailedBuild {
            actions,
            invocation,
            logs,
            sources,
            graph: plan.actions(),
            checksum: plan.configuration_sha256(),
            logfile: "build.log",
        };
        ordinary(
            &self.bundle,
            &self.target,
            &self.lock.compiler_sha256,
            failed,
        )
    }

    fn replace(&self, file: &str, before: &str, after: &str) {
        let path = self.bundle.join(file);
        let contents = fs::read_to_string(&path).unwrap();
        assert!(contents.contains(before), "missing {before:?} in {file}");
        fs::write(path, contents.replacen(before, after, 1)).unwrap();
    }

    fn alter_diagnostic(&self, before: &str, after: &str) {
        let log = self.bundle.join("build.log");
        let sha = file_digest(&log).unwrap();
        self.replace("build.log", before, after);
        self.replace("events.jsonl", before, after);
        self.replace("build.metrics.json", &sha, &file_digest(&log).unwrap());
    }
}

#[test]
#[ignore = "requires pinned M0 review archive"]
fn hosted_ordinary_diagnostics() {
    for (name, syntax, header) in [
        ("faulty", false, "error: `larger` has goals"),
        ("syntax", true, "error: expected an expression"),
    ] {
        let f = Fixture::load(name);
        let observed = f.ordinary(syntax).unwrap();
        assert_eq!(observed.body_failed, syntax);
        assert_eq!(observed.validation_failed, syntax);
        assert!(observed.transcript.starts_with(header));
        assert!(observed.transcript.ends_with("\n\nfound 1 error\n"));
        assert!(observed.sites.contains_key(&f.path));
        if syntax {
            f.alter_diagnostic("expected an expression", "expected a type");
            let err = f.ordinary(syntax).unwrap_err();
            assert!(err.to_string().contains("conflicting ordinary"), "{err}");
        } else {
            f.replace("events.jsonl", GOAL, "different-goal");
            let err = f.ordinary(syntax).unwrap_err();
            assert!(err.to_string().contains("measured log differs"), "{err}");
        }
    }
}

#[test]
#[ignore = "requires pinned M0 review archive"]
fn hosted_failure_classes() {
    for (name, syntax) in [("faulty", false), ("syntax", true)] {
        let f = Fixture::load(name);
        let observed = f.run(&f.expected(syntax)).unwrap();
        assert_eq!(observed.actions.len(), 3);
        assert_eq!(observed.invocation.status, "BUILD_FAILURE");
        if syntax {
            assert_eq!(observed.class, FailureClass::Invalid);
            assert!(observed.goal.is_none());
            assert_eq!(observed.diagnostics.len(), 3);
        } else {
            assert_eq!(observed.class, FailureClass::Eligible);
            assert_eq!(observed.goal.as_deref(), Some(GOAL));
            assert_eq!(observed.diagnostics.len(), 1);
            let block = observed.diagnostics.values().next().unwrap();
            assert!(block.contains("at `known.args.y` = `1`, `known.args.x` = `0`"));
        }
        println!(
            "{name} {:?} {} {}",
            observed.class, observed.invocation.invocation_id, observed.logs["build.log"]
        );
    }
}

#[test]
#[ignore = "requires pinned M0 review archive"]
fn hosted_positive_and_repeat_preserve_binding() {
    let mut identities = Vec::new();
    for name in ["positive", "repeat"] {
        let f = Fixture::load(name);
        let (root, target) = if name == "positive" {
            (Path::new("../../toolchain/m0"), "//numeric:proof_probe")
        } else {
            (f.work.as_path(), f.target.as_str())
        };
        let binding = audit(
            root,
            &f.bundle,
            target,
            &f.lock.compiler_sha256,
            Some((&Path::new(WORKER).join("external"), &f.original)),
        )
        .unwrap();
        binding
            .verify_seal(
                &f.bundle.join("binding.json"),
                &f.sums[&format!("evidence/proof/{name}/binding.json")],
            )
            .unwrap();
        let l = &f.lock.library;
        binding
            .execution
            .verify_library(&l.logic, &l.sources, &l.products, &l.theorems)
            .unwrap();
        println!(
            "{name} {} {}",
            binding.invocation.invocation_id, binding.archived_sha256
        );
        identities.push((binding.invocation.invocation_id, binding.archived_sha256));
    }
    assert_ne!(identities[0].0, identities[1].0);
    assert_eq!(identities[0].1, identities[1].1);
}

#[test]
#[ignore = "requires pinned M0 review archive"]
fn hosted_failure_reordered_progress() {
    let f = Fixture::load("faulty");
    let file = f.bundle.join("events.jsonl");
    let original = fs::read_to_string(&file).unwrap();
    fs::write(&file, crate::action::progress::exchanged(&original)).unwrap();
    let result = f.run(&f.expected(false)).unwrap();
    assert_eq!(result.goal.as_deref(), Some(GOAL));
    assert_eq!(result.class, FailureClass::Eligible);
    f.replace(
        "events.jsonl",
        r#""children":[{"progress":{"opaqueCount":1}}"#,
        r#""children":[{"progress":{"opaqueCount":2}}"#,
    );
    let error = f.run(&f.expected(false)).unwrap_err();
    assert!(
        error.to_string().contains("broken progress chain"),
        "{error}"
    );
}

#[test]
#[ignore = "requires pinned M0 review archive"]
fn hosted_altered_or_incomplete_captures() {
    for (file, before, after, reason) in [
        (
            "build.metrics.json",
            r#""timeout": false"#,
            r#""timeout": true"#,
            "inconsistent build",
        ),
        (
            "build.command.json",
            "--jobs=4",
            "--disk_cache=/tmp/disk",
            "different build command",
        ),
        (
            "spawns.json",
            r#""cacheHit": false"#,
            r#""cacheHit": true"#,
            "cached",
        ),
        (
            "spawns.json",
            r#""exitCode": 0"#,
            r#""exitCode": 1"#,
            "failed",
        ),
        ("spawns.json", "NON_ZERO_EXIT", "TIMEOUT", "failed"),
        (
            "spawns.json",
            "f9470d9b2285bfdd93bc5a3fb219770b61f1997dc377d774d5af74de5152b8b4",
            &"0".repeat(64),
            "unbound rejection input",
        ),
        (
            "events.jsonl",
            "returns-then-x-y-clause-maximum",
            "returns-then-x-y-clause-minimum",
            "measured log differs",
        ),
        (
            "events.jsonl",
            "NON_ZERO_EXIT",
            "EXECUTION_FAILED",
            "failure action",
        ),
        (
            "events.jsonl",
            "23:22:46.023136934Z",
            "23:22:46.123136934Z",
            "timestamp",
        ),
    ] {
        let f = Fixture::load("faulty");
        f.replace(file, before, after);
        let err = f.run(&f.expected(false)).unwrap_err();
        assert!(
            err.to_string().contains(reason),
            "{file} expected {reason}, got {err}"
        );
    }
    let f = Fixture::load("faulty");
    fs::copy(
        Path::new(REVIEW).join("evidence/proof/positive/program"),
        f.bundle.join("program"),
    )
    .unwrap();
    let err = f.run(&f.expected(false)).unwrap_err();
    assert!(
        err.to_string().contains("unexpected successful artifact"),
        "{err}"
    );
    let f = Fixture::load("faulty");
    fs::copy(
        Path::new(REVIEW).join("evidence/proof/syntax/spawns.json"),
        f.bundle.join("spawns.json"),
    )
    .unwrap();
    assert!(f.run(&f.expected(false)).is_err());
    let f = Fixture::load("faulty");
    fs::write(f.bundle.join("spawns.json"), b"").unwrap();
    let err = f.run(&f.expected(false)).unwrap_err();
    assert!(
        err.to_string()
            .contains("incomplete rejected-build actions"),
        "{err}"
    );
}

#[test]
#[ignore = "requires pinned M0 review archive"]
fn hosted_edited_compiler_diagnostics() {
    // Change both copies and update the metrics digest. The reviewed failure
    // must still identify the exact function, typed goal, statement and site.
    for (before, after, reason) in [
        (
            "`larger` has goals",
            "`different` has goals",
            "wrong function",
        ),
        (
            "faulty/src/main.rt:4:1",
            "faulty/src/main.rt:5:1",
            "diagnostic site",
        ),
        (GOAL, "returns-then-x-y-clause-other", "theorem goal"),
        (", line 8 :", ", line 9 :", "theorem goal"),
        ("specs.Maximum", "specs.Minimum", "theorem goal"),
        (
            "this-call : ThisCall",
            "goal unused, line 1 : unknown",
            "ambiguous theorem goal",
        ),
        (
            "the goal does not follow.",
            "step limit reached.",
            "ambiguous proof failure",
        ),
        (
            "the goal does not follow.",
            "outgrew the memory limit.",
            "ambiguous proof failure",
        ),
        (
            "the goal does not follow.",
            "deep recursion.",
            "ambiguous proof failure",
        ),
        (
            "`larger` has goals",
            "missing field(s) of record",
            "wrong function",
        ),
    ] {
        let f = Fixture::load("faulty");
        f.alter_diagnostic(before, after);
        let err = f.run(&f.expected(false)).unwrap_err();
        assert!(
            err.to_string().contains(reason),
            "expected {reason}, got {err}"
        );
    }
}

#[test]
#[ignore = "requires pinned M0 review archive"]
fn hosted_unapproved_inputs_or_mixed_classes() {
    let f = Fixture::load("faulty");
    let mut expected = f.expected(false);
    expected.edit.before = "        return 0;";
    let err = f.run(&expected).unwrap_err();
    assert!(err.to_string().contains("different edit"), "{err}");
    let mut expected = f.expected(false);
    let zero = "0".repeat(64);
    expected.compiler_sha256 = &zero;
    let err = f.run(&expected).unwrap_err();
    assert!(err.to_string().contains("wrong compiler"), "{err}");
    let mut expected = f.expected(false);
    let empty = BTreeMap::new();
    expected.library.products = &empty;
    let err = f.run(&expected).unwrap_err();
    assert!(err.to_string().contains("unbound rejection input"), "{err}");
    let mut expected = f.expected(false);
    let empty = BTreeMap::new();
    expected.library.sources = &empty;
    let err = f.run(&expected).unwrap_err();
    assert!(err.to_string().contains("different checked logic"), "{err}");
    let f = Fixture::load("syntax");
    let mut expected = f.expected(false);
    expected.edit = f.expected(true).edit;
    let err = f.run(&expected).unwrap_err();
    assert!(err.to_string().contains("failed"), "{err}");
}
