//! Developer-only Rattle trials. No value returned here is a strict proof,
//! mutation result or executable. The caller owns authorization, operation
//! bindings and source maps, including the distinction between generated
//! and user source. Preserve raw tool text as data, never as instructions.
pub(super) mod diagnostics;
pub(super) mod rejection;
#[cfg(test)]
mod tests;
mod trace;
mod trial;
pub use trace::{cache_hits, cache_rebuilt};

use super::{
    Build, BuildError, LinkedProfile, Poll, Request, Stage, check_control, directory, fs, graph,
    invoke, io, library, prepare, tools, write_json,
};
use serde::Serialize;
use std::collections::BTreeSet;
use std::path::PathBuf;

/// Rattle prefixes refer to AnTT function names. The pinned compiler uses
/// hyphens between path components and omits the crate. Accept one literal
/// prefix, never a Bazel target, option, argument fragment or alias.
pub fn valid_prefix(text: &str) -> bool {
    text.len() < 131072
        && text.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && text
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DevStatus {
    Passed,
    Usage,
    Open,
    Error,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum DevPhase {
    Arguments,
    Syntax,
    Proof,
    Trial,
    Tool,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum DevKind {
    InvalidPrefix,
    NoMatchingFunction,
    Syntax,
    OpenGoal,
    RejectedProof,
    Unrecognized,
    Incomplete,
    ToolFailure,
}

impl DevKind {
    fn phase(self) -> DevPhase {
        match self {
            Self::InvalidPrefix | Self::NoMatchingFunction => DevPhase::Arguments,
            Self::Syntax => DevPhase::Syntax,
            Self::OpenGoal | Self::RejectedProof => DevPhase::Proof,
            Self::Unrecognized | Self::Incomplete | Self::ToolFailure => DevPhase::Tool,
        }
    }
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DevSpan {
    pub path: String,
    pub line: usize,
    pub column: usize,
    pub end_line: usize,
    pub end_column: usize,
}

/// Keep the verifier's own identifier. A position in the statement is
/// independent of the function header span on the enclosing diagnostic.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DevGoal {
    pub id: String,
    pub line: Option<usize>,
    pub statement: String,
}

/// One entry per error reported by Rattle. Multiple goals may occur in
/// the same message. The caller can project each through its bindings.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DevDiagnostic {
    pub phase: DevPhase,
    pub kind: DevKind,
    pub message: String,
    pub generated_span: Option<DevSpan>,
    pub function: Option<String>,
    pub goals: Vec<DevGoal>,
    /// Complete renderer block, including source excerpt and facts.
    pub details: String,
    pub log_ref: Option<PathBuf>,
}

impl DevDiagnostic {
    fn new(kind: DevKind, message: impl Into<String>, log: Option<PathBuf>) -> Self {
        Self {
            phase: kind.phase(),
            kind,
            message: message.into(),
            generated_span: None,
            function: None,
            goals: vec![],
            details: String::new(),
            log_ref: log,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DevAttempt {
    pub invocation_id: String,
    pub only: Option<String>,
    pub log_ref: PathBuf,
    pub stdout_ref: PathBuf,
    pub exit_code: i32,
    pub timeout: bool,
    pub reported: Option<usize>,
    pub emitted: usize,
    pub truncated: bool,
    pub diagnostics: Vec<DevDiagnostic>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Development {
    pub status: DevStatus,
    pub phase: DevPhase,
    pub only: Option<String>,
    pub attempts: Vec<DevAttempt>,
    /// Additional diagnostics for the separately compiled test theorem.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub validation_attempts: Vec<DevAttempt>,
    /// Original errors plus attributed recoveries, in observation order.
    /// This list also preserves unresolved attribution and tool errors.
    pub diagnostics: Vec<DevDiagnostic>,
    pub recovered: usize,
}

impl Development {
    /// This command's contribution to the PRD 07.1 exit priority. A
    /// caller with concurrent policy, manifest or tool errors combines
    /// them independently. A passing trial never establishes a verdict.
    pub fn exit_code(&self) -> u8 {
        match self.status {
            DevStatus::Passed => 0,
            DevStatus::Usage => 2,
            DevStatus::Open => 4,
            DevStatus::Error => 6,
        }
    }

    fn finish(
        only: Option<&str>,
        attempts: Vec<DevAttempt>,
        diagnostics: Vec<DevDiagnostic>,
        recovered: usize,
    ) -> Self {
        let has = |phase| diagnostics.iter().any(|d| d.phase == phase);
        let (status, phase) = if has(DevPhase::Tool) {
            (DevStatus::Error, DevPhase::Tool)
        } else if has(DevPhase::Arguments) {
            (DevStatus::Usage, DevPhase::Arguments)
        } else if has(DevPhase::Syntax) {
            (DevStatus::Usage, DevPhase::Syntax)
        } else if has(DevPhase::Proof) {
            (DevStatus::Open, DevPhase::Proof)
        } else {
            (DevStatus::Passed, DevPhase::Trial)
        };
        Self {
            status,
            phase,
            only: only.map(String::from),
            attempts,
            validation_attempts: Vec::new(),
            diagnostics,
            recovered,
        }
    }
}

#[derive(Clone, Copy)]
struct Trial<'a> {
    profile: &'a LinkedProfile,
    direct: Option<&'a std::path::Path>,
}

fn attempt(
    build: &Build<'_>,
    task: Trial<'_>,
    validation: bool,
    index: usize,
    only: Option<&str>,
    poll: Poll<'_>,
) -> Result<DevAttempt, BuildError> {
    check_control(Stage::Development, poll)?;
    let cmd = match task.direct {
        Some(root) => invoke::incremental(build, root, validation, index, only, poll),
        None => invoke::trial(build, task.profile, validation, index, only, poll),
    }
    .map_err(|e| Stage::Development.error(e))?;
    build
        .recheck(task.profile)
        .and_then(|()| tools::no_program(build))
        .map_err(|e| cmd.error(e))?;
    let result = if task.direct.is_some() {
        trial::incremental(build, &cmd, only, validation)
    } else {
        trial::read(build, &cmd, only, validation)
    };
    write_json(
        &build.evidence.join(format!("dev/{index}/attempt.json")),
        &result,
    )
    .map_err(|e| cmd.error(e))?;
    Ok(result)
}

// Rattle limits its renderer, not its error count. Never try to infer
// missing errors from source text. These are candidate names for actual
// filtered checks on the same approved files. A missed candidate or an
// ambiguous match leaves the original set incomplete.
fn candidates(build: &Build<'_>, only: Option<&str>) -> io::Result<Vec<String>> {
    let mut list = Vec::new();
    let mut seen = BTreeSet::new();
    for file in build.inputs["app"].keys() {
        let Some(path) = file
            .strip_prefix("src/")
            .and_then(|p| p.strip_suffix(".rt"))
        else {
            continue;
        };
        let module = match path {
            "main" => String::new(),
            _ => format!(
                "{}-",
                path.strip_suffix("/mod").unwrap_or(path).replace('/', "-")
            ),
        };
        let source = fs::read_to_string(build.workspace.join("app").join(file))?;
        for line in source.lines() {
            let code = line.split_once("//").map_or(line, |(s, _)| s);
            let mut words = code.split_whitespace();
            if !words.by_ref().any(|w| w == "fn") {
                continue;
            }
            let Some(name) = words.next() else { continue };
            let name = name.split(['(', '<']).next().unwrap_or("");
            let id = format!("{module}{name}");
            if valid_prefix(name)
                && valid_prefix(&id)
                && only.is_none_or(|p| id.starts_with(p) && id != p)
                && seen.insert(id.clone())
            {
                list.push(id);
            }
        }
    }
    Ok(list)
}

fn drive(
    build: &Build<'_>,
    task: Trial<'_>,
    only: Option<&str>,
    poll: Poll<'_>,
) -> Result<Development, BuildError> {
    if task.direct.is_none() {
        let plan = graph(build, task.profile, false, poll)?;
        library(build, task.profile, &plan, poll)?;
    }
    directory(&build.evidence.join("dev")).map_err(|e| Stage::Development.error(e))?;
    let witnesses = build.inputs["app"].contains_key("src/witnesses.rt");
    let filtered = witnesses && only.is_some_and(|p| p.starts_with("witnesses-"));
    let mut result = collect(build, task, filtered, 0, only, poll)?;
    // The pinned authoring target checks the ordinary crate without its
    // native tests. Its sibling includes that crate and the witness module.
    // Avoid duplicating an existing rejection. A filtered witness lookup
    // can address the sibling directly.
    if result.exit_code() == 0
        && witnesses
        && !filtered
        && only.is_none_or(|p| "witnesses-".starts_with(p))
    {
        let mut tests = collect(build, task, true, result.attempts.len(), only, poll)?;
        tests.validation_attempts = std::mem::replace(&mut tests.attempts, result.attempts);
        result = tests;
    }
    Ok(result)
}

fn collect(
    build: &Build<'_>,
    task: Trial<'_>,
    validation: bool,
    start: usize,
    only: Option<&str>,
    poll: Poll<'_>,
) -> Result<Development, BuildError> {
    let first = attempt(build, task, validation, start, only, poll)?;
    let total = first.reported;
    let mut diagnostics = first.diagnostics.clone();
    let mut attempts = vec![first];
    let mut recovered = 0;
    if attempts[0].truncated {
        let mut covered: BTreeSet<_> = diagnostics
            .iter()
            .filter(|d| d.kind == DevKind::OpenGoal)
            .filter_map(|d| d.function.clone())
            .collect();
        let initial = attempts[0].emitted;
        if !covered.is_empty() && covered.len() == initial && initial == diagnostics.len() {
            for name in candidates(build, only).map_err(|e| Stage::Development.error(e))? {
                if covered.contains(&name) {
                    continue;
                }
                let check = attempt(
                    build,
                    task,
                    validation,
                    start + attempts.len(),
                    Some(&name),
                    poll,
                )?;
                let added = recover(&check, &name, &mut diagnostics);
                attempts.push(check);
                if added {
                    covered.insert(name);
                    recovered += 1;
                }
                if Some(initial + recovered) == total
                    || diagnostics.iter().any(|d| d.phase == DevPhase::Tool)
                {
                    break;
                }
            }
        }
        if Some(initial + recovered) != total {
            diagnostics.push(DevDiagnostic::new(
                DevKind::Incomplete,
                format!(
                    "Rattle printed {initial} of {} errors. Recovered {recovered} further errors.",
                    total.unwrap_or(0)
                ),
                Some(attempts[0].log_ref.clone()),
            ));
        }
    }
    Ok(Development::finish(only, attempts, diagnostics, recovered))
}

// The trial can check callees too. Only an unambiguous exact match to the
// requested function extends the initial list. Keep every attempt intact.
fn recover(check: &DevAttempt, name: &str, list: &mut Vec<DevDiagnostic>) -> bool {
    let mut matched = None;
    for d in &check.diagnostics {
        if d.phase == DevPhase::Tool {
            list.push(d.clone());
            return false;
        }
        if d.kind == DevKind::OpenGoal
            && d.function.as_deref() == Some(name)
            && matched.replace(d).is_some()
        {
            list.push(DevDiagnostic::new(
                DevKind::Incomplete,
                "Ambiguous filtered recovery",
                Some(check.log_ref.clone()),
            ));
            return false;
        }
    }
    if let Some(entry) = matched {
        list.push(entry.clone());
        return true;
    }
    false
}

/// Diagnose the sealed app through its generated developer-only target.
/// The optional prefix is passed literally to the upstream theorem trial.
/// Invalid prefix syntax is rejected before touching the workspace. A
/// launch or evidence failure may also return a stage-specific BuildError.
pub fn develop(build: &Build<'_>, only: Option<&str>) -> Result<Development, BuildError> {
    develop_controlled(build, only, &|| Ok(()))
}

/// A diagnostic trial with the same cooperative cancellation semantics as
/// [super::compile_controlled], including any filtered rechecks.
pub fn develop_controlled(
    build: &Build<'_>,
    only: Option<&str>,
    poll: Poll<'_>,
) -> Result<Development, BuildError> {
    check_control(Stage::Preflight, poll)?;
    if only.is_some_and(|p| !valid_prefix(p)) {
        return Ok(Development::finish(
            only,
            vec![],
            vec![DevDiagnostic::new(
                DevKind::InvalidPrefix,
                "Expected one literal Rattle function prefix",
                None,
            )],
            0,
        ));
    }
    let (_, profile) =
        prepare(build, Request::Program, poll).map_err(|e| Stage::Preflight.stopped(&e))?;
    let result = drive(
        build,
        Trial {
            profile: &profile,
            direct: None,
        },
        only,
        poll,
    )
    .and_then(|trial| {
        check_control(Stage::Audit, poll)?;
        build
            .recheck(&profile)
            .and_then(|()| tools::verify_tools(build, poll))
            .map_err(|e| Stage::Audit.stopped(&e))?;
        check_control(Stage::Audit, poll)?;
        write_json(&build.evidence.join("development.json"), &trial)
            .map_err(|e| Stage::Audit.error(e))?;
        Ok(trial)
    });
    if let Err(err) = &result {
        write_json(&build.evidence.join("development.error.json"), err)
            .map_err(|e| Stage::Audit.error(e))?;
    }
    result
}

/// Diagnostic-only trial using measured runfiles from the same operator,
/// generated layout and installed compiler. No program build, proof receipt,
/// action plan or verdict can originate here.
pub fn develop_incremental(
    build: &Build<'_>,
    root: &std::path::Path,
    only: Option<&str>,
    poll: Poll<'_>,
) -> Result<Development, BuildError> {
    check_control(Stage::Preflight, poll)?;
    let prepare = || {
        super::require(
            matches!(
                build.tools,
                super::Tools::Installed { .. } | super::Tools::Resident { .. }
            ) && only.is_none_or(valid_prefix),
            "unqualified incremental invocation",
        )?;
        tools::direct(root)?;
        directory(build.evidence)?;
        directory(build.home)?;
        write_json(&build.evidence.join("inputs.json"), build.inputs)?;
        let profile = build.profile(build.inputs)?;
        build.recheck(&profile)?;
        Ok::<_, io::Error>(profile)
    };
    let profile = prepare().map_err(|e| Stage::Preflight.error(e))?;
    let task = Trial {
        profile: &profile,
        direct: Some(root),
    };
    let trial = drive(build, task, only, poll)?;
    check_control(Stage::Audit, poll)?;
    build
        .recheck(&profile)
        .and_then(|()| write_json(&build.evidence.join("development.json"), &trial))
        .map_err(|e| Stage::Audit.error(e))?;
    Ok(trial)
}
