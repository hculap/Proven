//! Attribute a failed pinned build. A theorem rejection can be eligible for
//! comparison to an independent witness. This module cannot declare a kill.
mod events;
#[cfg(test)]
mod tests;

use super::{
    Digests, Invocation, Metrics, Projection, archive, bad, check, digest, direct_file, execution,
    hash_json, is_digest,
};
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::Path;

/// One reviewed source replacement. Lines are one-based, include indentation
/// and exclude the newline. Paths are relative to the execution workspace.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct PlannedEdit<'a> {
    pub path: &'a str,
    pub line: usize,
    pub before: &'a str,
    pub after: &'a str,
}

/// Expected compiler wording from the protected diagnostic map. Goal sites
/// can differ from both the function declaration and the line being edited.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(tag = "kind", rename_all_fields = "camelCase")]
pub enum ExpectedDiagnostic<'a> {
    Goal {
        function: &'a str,
        line: usize,
        column: usize,
        clause: &'a str,
        goal: &'a str,
        goal_line: usize,
        statement: &'a str,
    },
    Syntax {
        column: usize,
        message: &'a str,
    },
}

/// Authenticated cold library projections. A rejected build consumes the
/// checked logic and interfaces, but cannot provide a full program verdict.
pub struct FailureLibrary<'a> {
    pub logic: &'a BTreeMap<String, Projection>,
    pub sources: &'a BTreeMap<String, Projection>,
    pub products: &'a Digests,
}

/// The caller must take these fields from a trusted plan outside the mutant.
/// `sources` identifies the *unmodified* source bytes, using the paths in
/// the isolated mutation workspace. The edit is reconstructed in reverse.
pub struct FailureExpectation<'a> {
    pub target: &'a str,
    pub compiler_sha256: &'a str,
    pub sources: &'a Digests,
    pub operation_id: &'a str,
    pub property_id: &'a str,
    pub edit: PlannedEdit<'a>,
    pub diagnostic: ExpectedDiagnostic<'a>,
    pub library: FailureLibrary<'a>,
}

/// Only a candidate for semantic detection, or an invalid source edit.
/// Missing, contradictory and unknown evidence instead returns an I/O error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FailureClass {
    Eligible,
    Invalid,
}

/// Actual execution including partial cache outputs on a failed theorem.
/// Never treat a partial output as an executable or a proved theorem.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FailureAction {
    pub action_key: String,
    pub target: String,
    pub mnemonic: String,
    pub output: String,
    pub input_count: usize,
    pub inputs_sha256: String,
    pub outputs: Digests,
    pub runner: String,
    pub exit_code: i32,
    pub metrics: Metrics,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Rejection {
    pub class: FailureClass,
    pub operation_id: String,
    pub property_id: String,
    pub target: String,
    pub compiler_sha256: String,
    pub invocation: Invocation,
    pub actions: Vec<FailureAction>,
    /// Keys are the failed primary outputs. Values are the raw compiler
    /// blocks independently present in the process log and Bazel progress.
    pub diagnostics: BTreeMap<String, String>,
    pub goal: Option<String>,
    pub statement: Option<String>,
    pub baseline_sources_sha256: String,
    pub edit_sha256: String,
    pub expectation_sha256: String,
    pub sources: Digests,
    pub logs: Digests,
}

fn single_line(text: &str) -> bool {
    !text.trim().is_empty() && !text.contains(['\n', '\r', '\0'])
}

fn edited_source(
    root: &Path,
    observed: &Digests,
    expected: &FailureExpectation<'_>,
) -> io::Result<String> {
    let edit = expected.edit;
    check(
        observed.keys().eq(expected.sources.keys())
            && expected.sources.values().all(|hash| is_digest(hash))
            && observed.contains_key(edit.path)
            && edit.path.ends_with(".rt")
            && edit.line > 0
            && single_line(edit.before)
            && single_line(edit.after)
            && edit.before != edit.after,
        "untrusted source set or edit",
    )?;
    let mut source = String::new();
    direct_file(&root.join(edit.path))?.read_to_string(&mut source)?;
    check(
        digest(source.as_bytes()) == observed[edit.path],
        "source changed during attribution",
    )?;
    let mut baseline = source.split('\n').collect::<Vec<_>>();
    let line = baseline
        .get_mut(edit.line - 1)
        .ok_or_else(|| bad("missing edit site"))?;
    check(*line == edit.after, "planned change absent at edit site")?;
    *line = edit.before;
    let mut reconstructed = observed.clone();
    reconstructed.insert(edit.path.to_owned(), digest(baseline.join("\n").as_bytes()));
    check(
        &reconstructed == expected.sources,
        "different edit or unapproved source change",
    )?;
    Ok(source)
}

/// Validate a real failed application build against a reviewed edit plan.
/// `original` follows [super::audit]. Treat every error as ERROR, never as
/// evidence of semantic detection. An Eligible result still requires an
/// independently checked witness, exact diff and successful unchanged run.
pub fn audit_failure(
    root: &Path,
    bundle: &Path,
    expected: &FailureExpectation<'_>,
    original: Option<(&Path, &Path)>,
) -> io::Result<Rejection> {
    check(
        single_line(expected.operation_id) && single_line(expected.property_id),
        "missing operation or property identity",
    )?;
    let archive::Build {
        plan,
        invocation,
        mut logs,
        sources,
    } = archive::build(
        root,
        bundle,
        expected.target,
        expected.compiler_sha256,
        original,
        archive::Outcome::Failure,
    )?;
    logs.insert(
        "analysis.exit".to_owned(),
        crate::integrity::file_digest(&bundle.join("analysis.exit"))?,
    );
    for path in [
        "program",
        "program.verdict",
        "program.verdict.axioms",
        "binding.json",
    ] {
        match bundle.join(path).symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
            Ok(_) => return Err(bad(format!("unexpected successful artifact {path}"))),
        }
    }
    let source = edited_source(root, &sources, expected)?;
    let actions = execution::rejected(&plan, bundle, &sources, expected, &invocation)?;
    let diagnostics = events::audit(bundle, &plan, &invocation, &actions, expected, &source)?;
    let (class, goal, statement) = match expected.diagnostic {
        ExpectedDiagnostic::Goal {
            goal, statement, ..
        } => (
            FailureClass::Eligible,
            Some(goal.to_owned()),
            Some(statement.to_owned()),
        ),
        ExpectedDiagnostic::Syntax { .. } => (FailureClass::Invalid, None, None),
    };
    Ok(Rejection {
        class,
        operation_id: expected.operation_id.to_owned(),
        property_id: expected.property_id.to_owned(),
        target: expected.target.to_owned(),
        compiler_sha256: expected.compiler_sha256.to_owned(),
        invocation,
        actions,
        diagnostics,
        goal,
        statement,
        baseline_sources_sha256: hash_json(expected.sources)?,
        edit_sha256: hash_json(&expected.edit)?,
        expectation_sha256: hash_json(&expected.diagnostic)?,
        sources,
        logs,
    })
}
