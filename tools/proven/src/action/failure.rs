//! Attribute a failed pinned build. A theorem rejection can be eligible for
//! comparison to an independent witness. This module cannot declare a kill.
mod events;
pub(crate) use events::memory_notice;
#[cfg(test)]
mod tests;

use super::{
    Action, Digests, Invocation, Metrics, Projection, archive, bad, check, digest, direct_file,
    execution, hash_json, is_digest,
};
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::Path;

/// One reviewed source replacement. Lines are one-based, include indentation
/// and exclude the newline. Paths are relative to the execution workspace.
/// Only an INVALID proof-file control can replace one line with a block.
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
    /// The field and record names exclude backticks. The approved fields
    /// retain the exact compiler rendering, including backticks. The proof
    /// location may differ from the source line being changed.
    ProofRecord {
        path: &'a str,
        line: usize,
        column: usize,
        field: &'a str,
        record: &'a str,
        fields: &'a str,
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
    let proof_file = matches!(expected.diagnostic,ExpectedDiagnostic::ProofRecord { path,.. }
        if path==edit.path && path.ends_with(".antt"));
    check(
        observed.keys().eq(expected.sources.keys())
            && expected.sources.values().all(|hash| is_digest(hash))
            && observed.contains_key(edit.path)
            && (edit.path.ends_with(".rt") || proof_file)
            && edit.line > 0
            && single_line(edit.before)
            && (single_line(edit.after)
                || (proof_file
                    && !edit.after.trim().is_empty()
                    && !edit.after.contains(['\r', '\0'])
                    && !edit.after.ends_with('\n')))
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
    let start = edit.line - 1;
    let end = start
        .checked_add(edit.after.split('\n').count())
        .ok_or_else(|| bad("bad edit length"))?;
    check(
        baseline
            .get(start..end)
            .is_some_and(|lines| lines.iter().copied().eq(edit.after.split('\n'))),
        "planned change absent at edit site",
    )?;
    baseline.splice(start..end, [edit.before]);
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
    let actions = execution::rejected(&plan, bundle, &sources, expected, &invocation)?;
    let failed = FailedBuild {
        actions,
        invocation,
        logs,
        sources,
        graph: plan.actions(),
        checksum: plan.configuration_sha256(),
        logfile: "build.log",
    };
    attribute(root, bundle, expected, failed)
}

pub(super) struct FailedBuild<'a> {
    pub actions: Vec<FailureAction>,
    pub invocation: Invocation,
    pub logs: Digests,
    pub sources: Digests,
    pub graph: &'a BTreeMap<String, Action>,
    pub checksum: &'a str,
    pub logfile: &'a str,
}

pub(super) fn attribute(
    root: &Path,
    bundle: &Path,
    expected: &FailureExpectation<'_>,
    build: FailedBuild<'_>,
) -> io::Result<Rejection> {
    check(
        single_line(expected.operation_id) && single_line(expected.property_id),
        "missing operation or property identity",
    )?;
    let FailedBuild {
        actions,
        invocation,
        logs,
        sources,
        graph,
        checksum,
        logfile,
    } = build;
    let plan = events::EventPlan {
        target: expected.target,
        checksum,
        actions: graph,
        logfile,
    };
    let mut source = edited_source(root, &sources, expected)?;
    if let ExpectedDiagnostic::ProofRecord { path, .. } = expected.diagnostic {
        let package = expected
            .target
            .strip_prefix("//")
            .and_then(|label| label.split_once(':'))
            .ok_or_else(|| bad("missing proof package"))?
            .0;
        let prefix = if package.is_empty() {
            "proofs/".to_owned()
        } else {
            format!("{package}/proofs/")
        };
        check(
            path.starts_with(&prefix)
                && path.ends_with(".antt")
                && sources.contains_key(path)
                && actions.iter().filter(|row| row.exit_code != 0).all(|row| {
                    graph.get(&row.output).is_some_and(|node| {
                        node.mnemonic == "RattleTheorem"
                            && node.inputs.get(path) == Some(&false)
                            && super::flags(&node.arguments, "--antt").any(|arg| {
                                arg.split_once('=').is_some_and(|(_, file)| file == path)
                            })
                    })
                }),
            "proof record outside the failing theorem inputs",
        )?;
        source.clear();
        direct_file(&root.join(path))?.read_to_string(&mut source)?;
        check(
            digest(source.as_bytes()) == sources[path],
            "changed proof record input",
        )?;
    }
    let diagnostics = events::audit(bundle, &plan, &invocation, &actions, expected, &source)?;
    let (class, goal, statement) = match expected.diagnostic {
        ExpectedDiagnostic::Goal {
            goal, statement, ..
        } => (
            FailureClass::Eligible,
            Some(goal.to_owned()),
            Some(statement.to_owned()),
        ),
        ExpectedDiagnostic::Syntax { .. } | ExpectedDiagnostic::ProofRecord { .. } => {
            (FailureClass::Invalid, None, None)
        }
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

/// Measured ordinary failure. Unlike Rejection, this carries no claim,
/// operation, mutation identity or eligibility for semantic detection.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProgramFailure {
    target: String,
    compiler_sha256: String,
    pub invocation: Invocation,
    actions: Vec<FailureAction>,
    sources: Digests,
    pub logs: Digests,
    /// Exact inputs consumed by every failing compiler action.
    pub sites: Digests,
    pub body_failed: bool,
    pub validation_failed: bool,
    pub transcript: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validation_transcript: Option<String>,
}

impl ProgramFailure {
    /// With --keep_going a sole test theorem failure can coexist with a
    /// successful, private program publication. The full graph, inputs,
    /// action times and publication edge were checked during replay.
    /// Return the digest only to remeasure those failed-build leftovers.
    pub(crate) fn sibling_digest(&self, name: &str) -> io::Result<Option<&str>> {
        let mut failures = self.actions.iter().filter(|a| a.exit_code != 0);
        let failed = failures
            .next()
            .ok_or_else(|| bad("missing failed action"))?;
        if !self.validation_failed || self.body_failed || failures.next().is_some() {
            return Ok(None);
        }
        let program = format!("{}app/{name}", super::BIN);
        check(
            self.target == format!("//app:{name}")
                && failed.target == format!("{}.tests", self.target)
                && failed.output == format!("{program}.tests.theorem")
                && failed.mnemonic == "RattleTheorem"
                && failed.exit_code == 1,
            "unexpected validation target",
        )?;
        let product = |mnemonic: &str, path: &str| {
            let mut rows = self
                .actions
                .iter()
                .filter(|a| a.target == self.target && a.mnemonic == mnemonic && a.output == path);
            let row = rows.next().ok_or_else(|| bad("missing sibling action"))?;
            let cache = format!("{path}.cache/");
            check(
                rows.next().is_none()
                    && row.exit_code == 0
                    && row.outputs.keys().all(|key| {
                        key == path
                            || (mnemonic == "RattleVerdict"
                                && key.strip_prefix(&cache).is_some_and(|s| !s.is_empty()))
                    }),
                "inconsistent sibling action",
            )?;
            row.outputs
                .get(path)
                .map(String::as_str)
                .ok_or_else(|| bad("missing sibling digest"))
        };
        let publication = product("RattlePublish", &program)?;
        check(
            product("RattleVerdict", &format!("{program}.verdict"))? == publication,
            "sibling verdict differs from publication",
        )?;
        Ok(Some(publication))
    }

    /// Require the same trusted workspace and the live program command,
    /// ordered after this build's separate library invocation.
    pub(crate) fn check_invocation(
        &self,
        upstream: &Invocation,
        id: &str,
        start: &str,
        end: &str,
    ) -> io::Result<()> {
        let current = &self.invocation;
        check(
            id == current.invocation_id
                && id != upstream.invocation_id
                && current.workspace == upstream.workspace
                && current.bazel == upstream.bazel
                && archive::utc(&upstream.finish)? <= archive::utc(start)?
                && archive::utc(start)? <= archive::utc(&current.start)?
                && archive::utc(&current.finish)? <= archive::utc(end)?,
            "failure from another invocation",
        )
    }
}

pub(super) fn ordinary(
    bundle: &Path,
    target: &str,
    compiler: &str,
    build: FailedBuild<'_>,
) -> io::Result<ProgramFailure> {
    let plan = events::EventPlan {
        target,
        checksum: build.checksum,
        actions: build.graph,
        logfile: build.logfile,
    };
    let (transcript, validation_transcript) =
        events::ordinary(bundle, &plan, &build.invocation, &build.actions)?;
    let roles: Vec<_> = build.actions.iter().filter(|a| a.exit_code != 0).collect();
    let mut sites = build.sources.clone();
    let validation = format!("{target}.tests");
    let (mut main, mut body, mut tests) = (false, false, false);
    for row in roles {
        let role = match (row.mnemonic.as_str(), row.target.as_str()) {
            ("RattleTheorem", label) if label == target => &mut main,
            ("RattleTheorem", label) if label == validation => &mut tests,
            ("RattleBodies", label) if label == target => &mut body,
            _ => return Err(bad("unrelated failed action")),
        };
        check(
            !*role && row.exit_code == 1,
            "duplicate or abnormal failure",
        )?;
        *role = true;
        let node = build
            .graph
            .get(&row.output)
            .ok_or_else(|| bad("missing failed producer"))?;
        sites.retain(|file, _| {
            node.inputs.get(file) == Some(&false)
                && (file.ends_with(".rt")
                    || file.ends_with(".antt")
                        && node.mnemonic == "RattleTheorem"
                        && super::flags(
                            &node.arguments,
                            if file.starts_with("app/specs/") {
                                "--spec"
                            } else {
                                "--antt"
                            },
                        )
                        .any(|arg| arg.split_once('=').is_some_and(|(_, path)| path == file)))
        });
    }
    check(
        (if body { main && tests } else { main || tests }) && !sites.is_empty(),
        "incomplete ordinary compiler failure",
    )?;
    Ok(ProgramFailure {
        target: target.to_owned(),
        compiler_sha256: compiler.to_owned(),
        invocation: build.invocation,
        actions: build.actions,
        sources: build.sources,
        logs: build.logs,
        sites,
        body_failed: body,
        validation_failed: tests,
        transcript,
        validation_transcript,
    })
}
