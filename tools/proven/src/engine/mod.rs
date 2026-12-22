//! Native, synchronous build driver shared by the trusted CLI and controller.
//!
//! The caller must authorize the immutable input tree, toolchain, policy,
//! mutation plan, tests and cache provenance *before* calling [compile].
//! This module checks the two configured plans and all measured executions.
//! It never publishes an ELF, launches the application or awards a kill.
mod dev;
mod invoke;
pub mod iteration;
pub mod peer;
pub mod preview;
#[cfg(test)]
mod tests;
mod tools;
mod upstream;

use crate::action::{
    self, Digests, ExpectedDiagnostic, FailureExpectation, LinkedProfile, LinkedProgram,
    LinkedTests, PlannedEdit, Rejection,
};
use crate::integrity::{digest, file_digest};
pub use dev::rejection::program_diagnostics;
pub use dev::{
    DevAttempt, DevDiagnostic, DevGoal, DevKind, DevPhase, DevSpan, DevStatus, Development,
    cache_hits, cache_rebuilt, develop, develop_controlled, develop_incremental, valid_prefix,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
pub use tools::bazelrc;
pub use upstream::Upstream;

/// Package name -> complete relative input file map. Includes BUILD.bazel.
pub type Inputs = BTreeMap<String, Digests>;
/// Exact Bazel test label -> expected fully qualified Rattle test names.
pub type Suites = BTreeMap<String, BTreeSet<String>>;

/// Caller-owned cancellation or deadline check. Return Interrupted for a
/// cancellation or TimedOut for a deadline. Must be quick and non-panicking.
pub type Poll<'a> = &'a dyn Fn() -> io::Result<()>;

fn check_control(stage: Stage, poll: Poll<'_>) -> Result<(), BuildError> {
    poll().map_err(|error| stage.stopped(&error))
}

/// Installed releases have an externally approved manifest. In the operator
/// layout, `bazel` is the pinned Bazel ELF, `upstream` ends in rattle, and
/// `repository_cache` contains content_addressable/sha256.
#[derive(Clone, Copy, Debug)]
pub enum Tools<'a> {
    Installed {
        sdk: &'a Path,
        manifest_sha256: &'a str,
    },
    Resident {
        sdk: &'a Path,
        manifest_sha256: &'a str,
        custody: &'a crate::integrity::resident::Session,
    },
    Prepared {
        bazel: &'a Path,
        bazel_sha256: &'a str,
        upstream: &'a Path,
        repository_cache: &'a Path,
    },
}

/// Use canonical absolute paths. Home and evidence are fresh directories
/// created by the driver. Their parents must already exist and be private.
pub struct Build<'a> {
    pub workspace: &'a Path,
    pub home: &'a Path,
    pub evidence: &'a Path,
    pub tools: Tools<'a>,
    pub name: &'a str,
    pub compiler_sha256: &'a str,
    pub library_lock: &'a [u8],
    /// Only after independent archive authentication and private extraction.
    pub cache_archive_sha256: Option<&'a str>,
    /// The approved baseline, even on an intentional failure.
    pub inputs: &'a Inputs,
}

#[derive(Clone, Copy)]
pub enum Request<'a> {
    Program,
    Tests(&'a Suites),
    /// Supply the separately approved changed map and the exact edit.
    /// Only one diagnostic may match. Unrecognized failures are errors.
    Mutation {
        inputs: &'a Inputs,
        operation_id: &'a str,
        property_id: &'a str,
        edit: PlannedEdit<'a>,
        diagnostics: &'a [ExpectedDiagnostic<'a>],
    },
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Run {
    Built {
        program: Box<LinkedProgram>,
        tests: Option<Box<LinkedTests>>,
        upstream: Upstream,
    },
    Rejected {
        rejection: Box<Rejection>,
        upstream: Upstream,
    },
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Stage {
    Preflight,
    ProgramGraph,
    TestsGraph,
    Upstream,
    Program,
    Tests,
    Development,
    Audit,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BuildError {
    pub stage: Stage,
    pub exit_code: Option<i32>,
    pub timeout: bool,
    /// Path relative to Build.evidence when a process was captured.
    pub log: Option<PathBuf>,
    pub message: String,
    #[serde(skip)]
    rejection: Option<Box<dev::rejection::Record>>,
}

impl std::fmt::Display for BuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?} {}", self.stage, self.message)
    }
}

impl std::error::Error for BuildError {}

impl Stage {
    fn error(self, err: impl ToString) -> BuildError {
        BuildError {
            stage: self,
            exit_code: None,
            timeout: false,
            log: None,
            message: err.to_string(),
            rejection: None,
        }
    }

    /// As [Self::error], for work that runs the caller's callback. Its deadline
    /// stays a deadline. A mismatch found after it stays a mismatch.
    fn stopped(self, err: &io::Error) -> BuildError {
        BuildError {
            timeout: err.kind() == io::ErrorKind::TimedOut,
            ..self.error(err)
        }
    }
}

fn bad(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn require(condition: bool, message: impl Into<String>) -> io::Result<()> {
    if condition { Ok(()) } else { Err(bad(message)) }
}

fn directory(path: &Path) -> io::Result<()> {
    fs::DirBuilder::new().mode(0o700).create(path)
}

fn create(path: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

fn write_json(path: &Path, value: &impl Serialize) -> io::Result<()> {
    let mut stream = io::BufWriter::new(create(path)?);
    serde_json::to_writer(&mut stream, value)?;
    stream.write_all(b"\n")?;
    stream.flush()
}

impl Build<'_> {
    fn profile(&self, inputs: &Inputs) -> io::Result<LinkedProfile> {
        if let Some(auth) = iteration::program(self)? {
            return LinkedProfile::companion(self.name, &auth, inputs.clone());
        }
        LinkedProfile::pinned(
            self.name,
            self.compiler_sha256,
            self.library_lock,
            self.cache_archive_sha256,
            inputs.clone(),
        )
    }

    fn cache(&self) -> io::Result<Option<PathBuf>> {
        let parent = self
            .workspace
            .parent()
            .ok_or_else(|| bad("invalid workspace root"))?;
        Ok(self
            .cache_archive_sha256
            .map(|_| parent.join("upstream-cache")))
    }

    fn recheck(&self, profile: &LinkedProfile) -> io::Result<()> {
        profile.verify_inputs(self.workspace, self.evidence)?;
        tools::verify_workspace(self)
    }
}

fn mutation(build: &Build<'_>, request: Request<'_>) -> io::Result<()> {
    let Request::Mutation {
        inputs,
        operation_id,
        property_id,
        edit,
        diagnostics,
    } = request
    else {
        return Ok(());
    };
    let file = edit
        .path
        .strip_prefix("app/")
        .ok_or_else(|| bad("mutation outside app"))?;
    let proof = file.starts_with("proofs/") && file.ends_with(".antt");
    let text = |s: &str| !s.trim().is_empty() && !s.chars().any(char::is_control);
    require(
        (proof || file.starts_with("src/") && file.ends_with(".rt"))
            && text(operation_id)
            && text(property_id)
            && edit.line > 0
            && !diagnostics.is_empty()
            && (!proof
                || diagnostics.iter().all(
                    |d| matches!(d,ExpectedDiagnostic::ProofRecord{path,..} if *path==edit.path),
                ))
            && !edit.before.trim().is_empty()
            && !edit.before.contains(['\n', '\r', '\0'])
            && !edit.after.trim().is_empty()
            && !edit.after.contains(['\r', '\0'])
            && (!edit.after.contains('\n') || proof && !edit.after.ends_with('\n'))
            && edit.before != edit.after,
        "invalid mutation plan",
    )?;
    // Both maps passed LinkedProfile::pinned, which rejects path aliases.
    // Resolve only reviewed package members, including before the first read.
    let mut original = inputs.clone();
    let hash = original
        .get_mut("app")
        .and_then(|files| files.get_mut(file))
        .ok_or_else(|| bad("unknown mutation file"))?;
    let source = fs::read_to_string(build.workspace.join(edit.path))?;
    require(
        digest(source.as_bytes()) == *hash,
        "changed mutation source",
    )?;
    let mut lines: Vec<_> = source.split('\n').collect();
    let start = edit.line - 1;
    let end = start
        .checked_add(edit.after.split('\n').count())
        .ok_or_else(|| bad("bad edit length"))?;
    require(
        lines
            .get(start..end)
            .is_some_and(|s| s.iter().copied().eq(edit.after.split('\n'))),
        "mutation does not match the reviewed change",
    )?;
    lines.splice(start..end, [edit.before]);
    *hash = digest(lines.join("\n").as_bytes());
    require(
        &original == build.inputs,
        "mutation changed additional protected input",
    )
}

fn prepare(
    build: &Build<'_>,
    request: Request<'_>,
    poll: Poll<'_>,
) -> io::Result<(LinkedProfile, LinkedProfile)> {
    let baseline = build.profile(build.inputs)?;
    let inputs = match request {
        Request::Mutation { inputs, .. } => inputs,
        Request::Tests(suites) => {
            require(
                suites.len() == 2
                    && baseline.test_targets().iter().all(|key| {
                        suites.get(key).is_some_and(|set| {
                            !set.is_empty()
                                && set.iter().all(|name| {
                                    !name.is_empty() && !name.chars().any(char::is_whitespace)
                                })
                        })
                    }),
                "incomplete test requirements",
            )?;
            build.inputs
        }
        Request::Program => build.inputs,
    };
    let profile = build.profile(inputs)?;
    tools::preflight(build, poll)?;
    directory(build.evidence)?;
    directory(build.home)?;
    write_json(&build.evidence.join("inputs.json"), inputs)?;
    build.recheck(&profile)?;
    mutation(build, request)?;
    Ok((baseline, profile))
}

fn graph(
    build: &Build<'_>,
    profile: &LinkedProfile,
    tests: bool,
    poll: Poll<'_>,
) -> Result<action::LinkedPlan, BuildError> {
    let stage = if tests {
        Stage::TestsGraph
    } else {
        Stage::ProgramGraph
    };
    let path = invoke::analyze(build, profile, stage, poll)?;
    fs::read(&path)
        .and_then(|data| profile.plan(&data, tests))
        .and_then(|plan| {
            build.recheck(profile)?;
            Ok(plan)
        })
        .map_err(|error| stage.error(error))
}

fn reject(
    build: &Build<'_>,
    baseline: &LinkedProfile,
    request: Request<'_>,
) -> io::Result<Rejection> {
    let Request::Mutation {
        operation_id,
        property_id,
        edit,
        diagnostics,
        ..
    } = request
    else {
        return Err(bad("no controlled failure expected"));
    };
    let sources = baseline.sources();
    let target = baseline.target();
    let mut matched = None;
    let mut errors = Vec::new();
    for diagnostic in diagnostics {
        let expected = FailureExpectation {
            target: &target,
            compiler_sha256: build.compiler_sha256,
            sources: &sources,
            operation_id,
            property_id,
            edit,
            diagnostic: *diagnostic,
            library: baseline.failure_library(),
        };
        match action::audit_linked_failure(
            build.workspace,
            build.evidence,
            baseline,
            &expected,
            None,
        ) {
            Ok(rejection) => {
                require(
                    matched.replace(rejection).is_none(),
                    "ambiguous rejection mapping",
                )?;
            }
            Err(error) => errors.push(error.to_string()),
        }
    }
    matched.ok_or_else(|| bad(format!("unattributed failure ({})", errors.join(", "))))
}

fn library(
    build: &Build<'_>,
    profile: &LinkedProfile,
    plan: &action::LinkedPlan,
    poll: Poll<'_>,
) -> Result<Upstream, BuildError> {
    let library = invoke::launch(build, profile, Stage::Upstream, poll)?;
    library.success()?;
    let upstream = upstream::audit(build, plan, &library).map_err(|err| library.error(err))?;
    write_json(&build.evidence.join("upstream/receipt.json"), &upstream)
        .and_then(|()| build.recheck(profile))
        .map_err(|err| Stage::Upstream.error(err))?;
    Ok(upstream)
}

fn drive(
    build: &Build<'_>,
    request: Request<'_>,
    base: &LinkedProfile,
    profile: &LinkedProfile,
    poll: Poll<'_>,
) -> Result<Run, BuildError> {
    let plan = graph(build, profile, false, poll)?;
    if matches!(request, Request::Tests(_)) {
        graph(build, profile, true, poll)?;
    }
    let upstream = library(build, profile, &plan, poll)?;
    let command = invoke::launch(build, profile, Stage::Program, poll)?;
    build.recheck(profile).map_err(|err| command.error(err))?;
    if command.code == 1 && !command.timeout && matches!(request, Request::Mutation { .. }) {
        tools::no_program(build).map_err(|err| command.error(err))?;
        let rejection = reject(build, base, request).map_err(|err| command.error(err))?;
        return Ok(Run::Rejected {
            rejection: Box::new(rejection),
            upstream,
        });
    }
    if command.code == 1 && !command.timeout {
        check_control(Stage::Program, poll)?;
        let mut failure = command.error("Bazel process exited with status 1");
        match dev::rejection::record(build, profile, &command, &upstream, poll) {
            Ok(record) => failure.rejection = Some(Box::new(record)),
            Err(e) => failure.message = format!("Unattributed program failure ({e})"),
        }
        check_control(Stage::Program, poll)?;
        return Err(failure);
    }
    command.success()?;
    tools::archive_program(build).map_err(|err| command.error(err))?;
    let program = action::audit_linked(build.workspace, build.evidence, profile, None)
        .map_err(|err| command.error(err))?;
    let tests = if let Request::Tests(required) = request {
        let command = invoke::launch(build, profile, Stage::Tests, poll)?;
        command.success()?;
        tools::archive_tests(build, profile)
            .and_then(|()| build.recheck(profile))
            .map_err(|err| command.error(err))?;
        Some(Box::new(
            action::audit_linked_tests(
                build.workspace,
                build.evidence,
                profile,
                &program,
                required,
                None,
            )
            .map_err(|err| command.error(err))?,
        ))
    } else {
        None
    };
    Ok(Run::Built {
        program: Box::new(program),
        tests,
        upstream,
    })
}

/// Execute a fresh offline build. All outputs are evidence only. Revalidate
/// and externally seal the receipt and actual bytes before any consumer.
/// A successful mutation build goes through the normal program audit.
pub fn compile(build: &Build<'_>, request: Request<'_>) -> Result<Run, BuildError> {
    compile_controlled(build, request, &|| Ok(()))
}

/// As [compile], with cancellation checks at preflight, before every child
/// launch, during child execution and before sealing the local receipt.
pub fn compile_controlled(
    build: &Build<'_>,
    request: Request<'_>,
    poll: Poll<'_>,
) -> Result<Run, BuildError> {
    check_control(Stage::Preflight, poll)?;
    let (base, profile) =
        prepare(build, request, poll).map_err(|err| Stage::Preflight.stopped(&err))?;
    let result = drive(build, request, &base, &profile, poll).and_then(|run| {
        check_control(Stage::Audit, poll)?;
        build
            .recheck(&profile)
            .and_then(|()| tools::verify_tools(build, poll))
            .map_err(|err| Stage::Audit.stopped(&err))?;
        check_control(Stage::Audit, poll)?;
        write_json(&build.evidence.join("engine.json"), &run)
            .map_err(|err| Stage::Audit.error(err))?;
        Ok(run)
    });
    if let Err(err) = &result {
        write_json(&build.evidence.join("engine.error.json"), err)
            .map_err(|e| Stage::Audit.error(e))?;
    }
    result
}
