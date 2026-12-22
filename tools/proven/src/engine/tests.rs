mod sensitivity;

use super::*;
use serde::Deserialize;
use std::sync::atomic::{AtomicUsize, Ordering};

pub(super) struct Scratch(pub(super) PathBuf);
impl Scratch {
    pub(super) fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "engine-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        directory(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn private_validation_outputs_are_measured_and_never_promoted() {
    use std::os::unix::fs::symlink;
    let case = Case::new();
    let build = case.setup();
    let bin = case
        .home
        .join(".cache/bazel/worker/execroot/_main/bazel-out/k8-fastbuild/bin");
    let dir = bin.join("app");
    fs::create_dir_all(&dir).unwrap();
    symlink(&bin, case.workspace.join("bazel-bin")).unwrap();
    let bytes = b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0\x02\x00\x3e\x00";
    let pin = digest(bytes);
    let inspect = || tools::failed_outputs(&build, Some(&pin));
    tools::failed_outputs(&build, None).unwrap();
    let program = dir.join("case");
    let verdict = dir.join("case.verdict");
    fs::write(&program, bytes).unwrap();
    assert!(inspect().is_err());
    fs::write(&verdict, bytes).unwrap();
    inspect().unwrap();
    assert!(tools::failed_outputs(&build, None).is_err());
    assert!(tools::failed_outputs(&build, Some(&digest(b"foreign"))).is_err());
    let axioms = dir.join("case.verdict.axioms");
    fs::write(&axioms, b"").unwrap();
    assert!(inspect().is_err());
    fs::remove_file(axioms).unwrap();
    fs::write(&program, [bytes.as_slice(), b"x"].concat()).unwrap();
    assert!(inspect().is_err());
    fs::remove_file(&program).unwrap();
    symlink(&verdict, &program).unwrap();
    assert!(inspect().is_err());
    assert!(!case.evidence.exists());
}

#[test]
fn append_free_capture() {
    let tmp = Scratch::new();
    let path = tmp.0.join("log");
    write_json(&path, &"original").unwrap();
    assert!(write_json(&path, &"replacement").is_err());
    assert_eq!(fs::read_to_string(path).unwrap(), "\"original\"\n");
}

// These fixture trees do not contain a compiler or executable. Tests below
// exercise only the checks which must run before any authorized launch.
struct Case {
    tmp: Scratch,
    workspace: PathBuf,
    home: PathBuf,
    evidence: PathBuf,
    upstream: PathBuf,
    repository: PathBuf,
    inputs: Inputs,
    compiler: String,
}

impl Case {
    fn new() -> Self {
        let tmp = Scratch::new();
        let workspace = tmp.0.join("workspace");
        let home = tmp.0.join("home");
        let evidence = tmp.0.join("evidence");
        let upstream = tmp.0.join("upstream/rattle");
        let repository = tmp.0.join("repos");
        for dir in [&workspace, &upstream, &repository] {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(
            workspace.join(".bazelversion"),
            include_bytes!("../../../../.bazelversion"),
        )
        .unwrap();
        fs::write(
            workspace.join("MODULE.bazel.lock"),
            include_bytes!("../../../../MODULE.bazel.lock"),
        )
        .unwrap();
        fs::write(
            workspace.join("MODULE.bazel"),
            include_str!("../../../../MODULE.bazel")
                .replace("upstream/rattle", "../upstream/rattle"),
        )
        .unwrap();
        let mut inputs = Inputs::new();
        for (pkg, main) in [("app", "src/main.rt"), ("runtime", "src/lib.rt")] {
            fs::create_dir_all(workspace.join(pkg).join("src")).unwrap();
            let mut rows = Digests::new();
            for (file, contents) in [(main, "first\nold\n"), ("BUILD.bazel", "unused\n")] {
                fs::write(workspace.join(pkg).join(file), contents).unwrap();
                rows.insert(file.to_owned(), digest(contents.as_bytes()));
            }
            inputs.insert(pkg.to_owned(), rows);
        }
        let lock: serde_json::Value =
            serde_json::from_slice(include_bytes!("../../../../toolchain/compiler.lock.json"))
                .unwrap();
        let compiler = lock["compilerSha256"].as_str().unwrap().to_owned();
        Self {
            tmp,
            workspace,
            home,
            evidence,
            upstream,
            repository,
            inputs,
            compiler,
        }
    }

    fn setup(&self) -> Build<'_> {
        let lock = include_bytes!("../../../../toolchain/library.lock.json");
        Build {
            workspace: &self.workspace,
            home: &self.home,
            evidence: &self.evidence,
            tools: Tools::Prepared {
                bazel: Path::new("/no-tools/bazel"),
                bazel_sha256: "unknown",
                upstream: &self.upstream,
                repository_cache: &self.repository,
            },
            name: "case",
            compiler_sha256: &self.compiler,
            library_lock: lock,
            cache_archive_sha256: None,
            inputs: &self.inputs,
        }
    }
}

#[test]
fn ordinary_failure_requires_the_actual_failed_command() {
    let c = Case::new();
    let b = c.setup();
    let mut failure = Stage::Program.error("Bazel process exited with status 1");
    failure.exit_code = Some(1);
    failure.log = Some("program/launch.log".into());
    fs::create_dir(b.evidence).unwrap();
    write_json(&b.evidence.join("engine.error.json"), &failure).unwrap();
    assert!(program_diagnostics(&b, &failure, &|| Ok(())).is_none());
}

#[test]
fn controlled_preflight_observes_cancellation_before_workspace_or_tools() {
    let c = Case::new();
    let b = c.setup();
    for (kind, timeout) in [
        (io::ErrorKind::Interrupted, false),
        (io::ErrorKind::TimedOut, true),
    ] {
        let stop = || Err(io::Error::new(kind, "already stopped"));
        for failure in [
            compile_controlled(&b, Request::Program, &stop).unwrap_err(),
            develop_controlled(&b, Some("prefix"), &stop).unwrap_err(),
        ] {
            assert_eq!(failure.stage, Stage::Preflight);
            assert_eq!(failure.exit_code, None);
            assert_eq!(failure.timeout, timeout);
            assert_eq!(failure.message, "already stopped");
            assert!(!b.home.exists() && !b.evidence.exists());
        }
    }
}

#[test]
fn a_deadline_while_the_sdk_is_read_stays_a_deadline() {
    let c = Case::new();
    let sdk = c.tmp.0.join("sdk");
    let pin = crate::integrity::tests::installation(&sdk);
    let mut b = c.setup();
    b.tools = Tools::Installed {
        sdk: &sdk,
        manifest_sha256: &pin,
    };
    fs::write(b.workspace.join(".bazelrc"), bazelrc(&b).unwrap()).unwrap();
    fs::write(
        b.workspace.join("MODULE.bazel"),
        include_str!("../../../../MODULE.bazel")
            .replace("upstream/rattle", "../sdk/lib/upstream/rattle"),
    )
    .unwrap();
    // One question before the first file, then one before each of them.
    let stopped = |kind: io::ErrorKind, allowed: usize| {
        let asked = std::cell::Cell::new(0);
        let poll = || {
            asked.set(asked.get() + 1);
            if asked.get() > allowed {
                return Err(kind.into());
            }
            Ok(())
        };
        let strict = compile_controlled(&b, Request::Program, &poll).unwrap_err();
        asked.set(0);
        let trial = develop_controlled(&b, Some("prefix"), &poll).unwrap_err();
        assert!(!b.home.exists() && !b.evidence.exists());
        for failure in [&strict, &trial] {
            assert_eq!(failure.stage, Stage::Preflight);
            assert_eq!(failure.exit_code, None);
        }
        assert_eq!(strict.timeout, trial.timeout);
        assert_eq!(strict.message, trial.message);
        strict
    };
    for allowed in 1..=5 {
        let deadline = stopped(io::ErrorKind::TimedOut, allowed);
        assert!(deadline.timeout, "{deadline}");
        assert!(!stopped(io::ErrorKind::Interrupted, allowed).timeout);
    }
    // A changed file that is found before the next question stays the reason.
    fs::write(sdk.join("share/unexpected"), b"extra").unwrap();
    let mismatch = stopped(io::ErrorKind::TimedOut, 7);
    assert!(!mismatch.timeout, "{mismatch}");
    assert_eq!(mismatch.message, "SDK input changed at share/unexpected");
}

#[test]
fn offline_configuration_and_tool_substitution_precede_execution() {
    let c = Case::new();
    let mut b = c.setup();
    let prepared = bazelrc(&b).unwrap();
    assert!(prepared.contains("common --repository_disable_download\n"));
    assert!(!prepared.contains("repo_env=CC"));
    fs::write(b.workspace.join(".bazelrc"), &prepared).unwrap();
    tools::verify_workspace(&b).unwrap();
    let error = compile(&b, Request::Program).unwrap_err();
    assert_eq!(error.stage, Stage::Preflight);
    assert!(
        error.message.contains("unexpected prepared Bazel"),
        "{error}"
    );
    assert!(!b.home.exists() && !b.evidence.exists());
    fs::write(b.workspace.join("user.bazelrc"), []).unwrap();
    assert!(tools::verify_workspace(&b).is_err());
    fs::remove_file(b.workspace.join("user.bazelrc")).unwrap();
    fs::write(
        b.workspace.join(".bazelrc"),
        prepared.replace("checked=off", "checked=on"),
    )
    .unwrap();
    assert!(tools::verify_workspace(&b).is_err());
    fs::write(b.workspace.join(".bazelrc"), prepared).unwrap();
    fs::write(b.workspace.join("MODULE.bazel.lock"), []).unwrap();
    assert!(tools::verify_workspace(&b).is_err());
    b.tools = Tools::Installed {
        sdk: &c.tmp.0,
        manifest_sha256: "untrusted",
    };
    let installed = bazelrc(&b).unwrap();
    assert!(installed.contains(&format!(
        "common --repo_env=CC={}/bin/cc",
        c.tmp.0.display()
    )));
    assert!(installed.contains(&format!(
        "common --repository_cache={}/lib/repos",
        c.tmp.0.display()
    )));
    assert!(tools::verify_tools(&b, &|| Ok(())).is_err());
    b.home = Path::new("/private/dir\ncommon --unsafe");
    assert!(bazelrc(&b).is_err());
}

#[test]
fn controlled_edit_has_exact_closed_input_diff() {
    let c = Case::new();
    let b = c.setup();
    let mut variant = b.inputs.clone();
    let after = "first\nchanged\n";
    fs::write(b.workspace.join("app/src/main.rt"), after).unwrap();
    variant
        .get_mut("app")
        .unwrap()
        .insert("src/main.rt".into(), digest(after.as_bytes()));
    let edit = PlannedEdit {
        path: "app/src/main.rt",
        line: 2,
        before: "old",
        after: "changed",
    };
    let check = |inputs, edit| {
        mutation(
            &b,
            Request::Mutation {
                inputs,
                operation_id: "op",
                property_id: "prop",
                edit,
                diagnostics: &[ExpectedDiagnostic::Syntax {
                    column: 1,
                    message: "expected an expression",
                }],
            },
        )
    };
    check(&variant, edit).unwrap();
    assert!(check(&variant, PlannedEdit { line: 1, ..edit }).is_err());
    let err = check(
        &variant,
        PlannedEdit {
            path: "app/src/../../outside.rt",
            ..edit
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("unknown mutation file"), "{err}");
    let mut other = variant.clone();
    other
        .get_mut("runtime")
        .unwrap()
        .insert("src/lib.rt".into(), digest(b"unapproved"));
    assert!(check(&other, edit).is_err());
    fs::write(
        b.workspace.join("app/src/main.rt"),
        "first\nchanged\nextra\n",
    )
    .unwrap();
    assert!(check(&variant, edit).is_err());
}

#[test]
fn stale_products_and_testlogs_are_ineligible() {
    use std::os::unix::fs::symlink;
    let c = Case::new();
    let b = c.setup();
    directory(b.evidence).unwrap();
    let p = b.profile(b.inputs).unwrap();
    for (name, leaf) in [("bazel-bin", "bin"), ("bazel-testlogs", "testlogs")] {
        let stale = c
            .tmp
            .0
            .join("old/.cache/bazel/previous/execroot/_main/bazel-out/k8-fastbuild")
            .join(leaf);
        fs::create_dir_all(&stale).unwrap();
        symlink(stale, b.workspace.join(name)).unwrap();
    }
    let err = tools::archive_program(&b).unwrap_err();
    assert!(err.to_string().contains("outside this build"), "{err}");
    let err = tools::archive_tests(&b, &p).unwrap_err();
    assert!(err.to_string().contains("outside this build"), "{err}");
    assert!(fs::read_dir(b.evidence).unwrap().next().is_none());
}

#[derive(Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum GuestTools {
    Prepared {
        bazel: PathBuf,
        bazel_sha256: String,
        upstream: PathBuf,
        repository_cache: PathBuf,
    },
    Installed {
        sdk: PathBuf,
        manifest_sha256: String,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Guest {
    workspace: PathBuf,
    home: PathBuf,
    evidence: PathBuf,
    compiler_sha256: String,
    library_lock: PathBuf,
    cache_archive_sha256: Option<String>,
    name: String,
    inputs: PathBuf,
    tests: Option<PathBuf>,
    only: Option<String>,
    expected: Option<u8>,
    tools: GuestTools,
}

fn approved(file: &Path) -> Vec<u8> {
    assert!(file.is_absolute() && file.symlink_metadata().unwrap().is_file());
    assert_eq!(file.canonicalize().unwrap(), file);
    fs::read(file).unwrap()
}

// Host-only integration test. The test binary runs on separately authorized
// guest files. No product binary reads a build request from the environment.
#[test]
#[ignore = "requires an authenticated disposable guest and PROVEN_ENGINE_REQUEST"]
fn authorized_guest() {
    guest_run(GuestAction::Test)
}

#[test]
#[ignore = "requires an authenticated disposable guest and PROVEN_ENGINE_REQUEST"]
fn authorized_development() {
    guest_run(GuestAction::Development)
}

#[test]
#[ignore = "requires an authenticated disposable guest and PROVEN_ENGINE_REQUEST"]
fn authorized_program_failure() {
    guest_run(GuestAction::ProgramFailure)
}

#[derive(PartialEq, Eq)]
enum GuestAction {
    Test,
    Development,
    ProgramFailure,
}

fn guest_run(action: GuestAction) {
    let request = std::env::var_os("PROVEN_ENGINE_REQUEST").expect("missing operator request");
    let bytes = approved(Path::new(&request));
    let guest: Guest = serde_json::from_slice(&bytes).unwrap();
    let lock = approved(&guest.library_lock);
    let input_bytes = approved(&guest.inputs);
    let inputs: Inputs = serde_json::from_slice(&input_bytes).unwrap();
    let development = action == GuestAction::Development;
    assert_eq!(guest.tests.is_some(), action == GuestAction::Test);
    assert_eq!(guest.expected.is_some(), development);
    assert!(development || guest.only.is_none());
    let tools = match &guest.tools {
        GuestTools::Prepared {
            bazel,
            bazel_sha256,
            upstream,
            repository_cache,
        } => Tools::Prepared {
            bazel,
            bazel_sha256,
            upstream,
            repository_cache,
        },
        GuestTools::Installed {
            sdk,
            manifest_sha256,
        } => Tools::Installed {
            sdk,
            manifest_sha256,
        },
    };
    let build = Build {
        workspace: &guest.workspace,
        home: &guest.home,
        evidence: &guest.evidence,
        tools,
        name: &guest.name,
        compiler_sha256: &guest.compiler_sha256,
        library_lock: &lock,
        cache_archive_sha256: guest.cache_archive_sha256.as_deref(),
        inputs: &inputs,
    };
    let path = build.workspace.join(".bazelrc");
    let wanted = bazelrc(&build).unwrap();
    assert!(
        build.workspace.is_absolute() && build.workspace.canonicalize().unwrap() == build.workspace
    );
    match path.symlink_metadata() {
        Ok(_) => assert_eq!(approved(&path), wanted.as_bytes()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            create(&path).unwrap().write_all(wanted.as_bytes()).unwrap()
        }
        Err(e) => panic!("checking trusted rc {e}"),
    }
    println!(
        "authorized request {} inputs {} library {}",
        digest(&bytes),
        digest(&input_bytes),
        digest(&lock)
    );
    if action == GuestAction::ProgramFailure {
        let mut err = compile(&build, Request::Program).expect_err("unexpected full verdict");
        let Some(items) = program_diagnostics(&build, &err, &|| Ok(())) else {
            panic!("unauthenticated failure: {err}")
        };
        assert!(!items.is_empty());
        assert!(!guest.evidence.join("engine.json").exists());
        assert!(!guest.evidence.join("products").exists());
        // Capture the public API result separately. The independent
        // controller checks the precise diagnostic against its own case.
        write_json(&guest.evidence.join("observed.json"), &items).unwrap();
        err.message.push_str(" [tampered]");
        assert!(program_diagnostics(&build, &err, &|| Ok(())).is_none());
        println!("authenticated {} ordinary errors", items.len());
        return;
    }
    if development {
        let report = develop(&build, guest.only.as_deref()).unwrap();
        assert_eq!(report.exit_code(), guest.expected.unwrap());
        assert!(!report.attempts.is_empty());
        assert!(!guest.evidence.join("products").exists());
        assert!(!guest.evidence.join("engine.json").exists());
        println!(
            "trial {:?} diagnostics {} recovered {}",
            report.status,
            report.diagnostics.len(),
            report.recovered
        );
        return;
    }
    let suite_bytes = approved(guest.tests.as_deref().unwrap());
    let tests: Suites = serde_json::from_slice(&suite_bytes).unwrap();
    println!("suites {}", digest(&suite_bytes));
    let Run::Built {
        program,
        tests: Some(actual),
        upstream,
    } = compile(&build, Request::Tests(&tests)).unwrap()
    else {
        panic!("no verified application and both suites");
    };
    assert_eq!(
        program.archived_sha256,
        file_digest(&build.evidence.join("products").join(build.name)).unwrap()
    );
    for (label, names) in tests {
        assert_eq!(actual.suites[&label].passed, names);
    }
    println!(
        "upstream {} executed {} reused {} program {} sha256 {} tests {}",
        upstream.invocation.invocation_id,
        upstream.executed,
        upstream.reused,
        program.invocation.invocation_id,
        program.archived_sha256,
        actual.invocation.invocation_id
    );
}

// Replay the retained raw input, invocation and event files only. The
// guest failed before collecting the final syntax and recovery trials.
pub(super) fn dev_capture(name: &str) -> (PathBuf, serde_json::Value, invoke::CommandResult) {
    let root = Path::new("../../out/input/replay-checks/dev-50560709832");
    let list = fs::read_to_string(root.join("checksums.txt")).unwrap();
    assert_eq!(
        digest(list.as_bytes()),
        "c5ff8ca2ddb6bd8c2aa52309dec7c2ac55ecfe191189109ca5c8c1861852c190"
    );
    for entry in list.lines() {
        let (hash, file) = entry.split_once("  ").unwrap();
        if file.starts_with(&format!("{name}/")) {
            assert_eq!(file_digest(&root.join(file)).unwrap(), hash);
        }
    }
    let dir = root.join(name);
    let load = |path: &str| -> serde_json::Value {
        serde_json::from_slice(&fs::read(dir.join(path)).unwrap()).unwrap()
    };
    let (stage, prefix) = if name == "syntax" {
        (Stage::Upstream, "upstream/upstream")
    } else {
        (Stage::Development, "dev/0/launch")
    };
    let info = load(&format!("link/{prefix}.command.json"));
    let metrics = load(&format!("link/{prefix}.metrics.json"));
    let request = load("request.json");
    assert_eq!(info["cwd"], request["workspace"]);
    let argv: Vec<String> = serde_json::from_value(info["argv"].clone()).unwrap();
    let invocation = argv
        .iter()
        .find_map(|s| s.strip_prefix("--invocation_id="))
        .unwrap()
        .to_owned();
    let cmd = invoke::CommandResult {
        stage,
        log: format!("{prefix}.log").into(),
        code: serde_json::from_value(metrics["exitCode"].clone()).unwrap(),
        timeout: metrics["timeout"].as_bool().unwrap(),
        invocation,
        argv,
        start: metrics["start"].as_str().unwrap().into(),
        end: metrics["end"].as_str().unwrap().into(),
    };
    (dir, request, cmd)
}
