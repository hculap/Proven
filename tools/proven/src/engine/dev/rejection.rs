//! Attribute ordinary full-program compiler diagnostics. The private
//! association with BuildError is created only on the failed live action,
//! never from caller-provided JSON or a mutation run.
use super::{
    BTreeSet, Build, BuildError, DevDiagnostic, DevKind, LinkedProfile, Stage, diagnostics, fs,
    invoke::CommandResult, io, tools, write_json,
};
use crate::engine::{Digests, Poll, Upstream, bad, digest, file_digest, require};
use std::path::{Path, PathBuf};

const DELIVERY: &str = "program/diagnostics.json";
const LOG: &str = "program/launch.log";

#[derive(Debug)]
pub(in crate::engine) struct Record {
    workspace: PathBuf,
    evidence: PathBuf,
    home: PathBuf,
    scope: String,
    files: Digests,
    private_sibling: Option<String>,
    entries: Vec<DevDiagnostic>,
}

fn scope(build: &Build<'_>) -> io::Result<String> {
    let tools = match build.tools {
        crate::engine::Tools::Installed {
            sdk,
            manifest_sha256,
        } => serde_json::to_vec(&("installed", sdk, manifest_sha256))?,
        crate::engine::Tools::Resident {
            sdk,
            manifest_sha256,
            ..
        } => serde_json::to_vec(&("resident", sdk, manifest_sha256))?,
        crate::engine::Tools::Prepared {
            bazel,
            bazel_sha256,
            upstream,
            repository_cache,
        } => serde_json::to_vec(&("prepared", bazel, bazel_sha256, upstream, repository_cache))?,
    };
    Ok(digest(&serde_json::to_vec(&(
        build.name,
        digest(&tools),
        build.compiler_sha256,
        digest(build.library_lock),
        build.cache_archive_sha256,
        build.inputs,
    ))?))
}

fn json_digest(value: &impl serde::Serialize) -> io::Result<String> {
    let mut bytes = serde_json::to_vec(value)?;
    bytes.push(b'\n');
    Ok(digest(&bytes))
}

fn absent(root: &Path, file: &str) -> io::Result<()> {
    match root.join(file).symlink_metadata() {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(bad(format!("unexpected failure artifact {file}"))),
    }
}

fn verify(
    build: &Build<'_>,
    profile: &LinkedProfile,
    files: &Digests,
    private_sibling: Option<&str>,
    poll: Poll<'_>,
) -> io::Result<()> {
    build.recheck(profile)?;
    tools::verify_tools(build, poll)?;
    tools::failed_outputs(build, private_sibling)?;
    require(
        build.home.symlink_metadata()?.is_dir() && build.home.canonicalize()? == build.home,
        "changed failed build home",
    )?;
    for item in [
        "engine.json",
        "development.json",
        "products",
        "tests",
        "dev",
        "testlogs",
    ] {
        absent(build.evidence, item)?;
    }
    for (name, expected) in files {
        let path = build.evidence.join(name);
        require(
            path.canonicalize()? == path && file_digest(&path)? == *expected,
            format!("different ordinary failure evidence {name}"),
        )?;
    }
    Ok(())
}

fn attribution(build: &Build<'_>, d: &DevDiagnostic, sites: &Digests) -> io::Result<()> {
    let span = d
        .generated_span
        .as_ref()
        .ok_or_else(|| bad("unlocated compiler failure"))?;
    let text = fs::read_to_string(build.workspace.join(&span.path))?;
    require(
        sites.get(&span.path) == Some(&digest(text.as_bytes())),
        "unconsumed diagnostic source",
    )?;
    let source = text
        .lines()
        .nth(span.line - 1)
        .ok_or_else(|| bad("unknown compiler site"))?;
    let tail: Vec<_> = d.details.lines().skip(5).collect();
    require(
        tail.iter().all(|line| line.starts_with("    "))
            && !diagnostics::tool_failure(&d.message, &d.details),
        "mixed or incomplete compiler response",
    )?;
    match d.kind {
        DevKind::OpenGoal if span.path.starts_with("app/proofs/") => {
            let (function, goal) = diagnostics::proof_hole(&text, span, &d.message, &tail)
                .ok_or_else(|| bad("ambiguous proof hole"))?;
            require(
                d.function.as_ref() == Some(&function) && d.goals == [goal],
                "inconsistent proof hole attribution",
            )
        }
        DevKind::OpenGoal => {
            let name = d
                .function
                .as_deref()
                .ok_or_else(|| bad("unidentified failed function"))?;
            let local = name.rsplit('-').next().unwrap_or(name);
            let mut words = source.split_whitespace();
            let declared = words.by_ref().any(|w| w == "fn")
                && words.next().and_then(|w| w.split(['(', '<']).next()) == Some(local);
            let mut seen = BTreeSet::new();
            require(
                declared
                    && !d.goals.is_empty()
                    && span.end_column == span.column + 1
                    && d.goals.iter().all(|g| {
                        seen.insert(&g.id)
                            && g.line.is_none_or(|n| text.lines().nth(n - 1).is_some())
                    })
                    && tail
                        .iter()
                        .filter(|s| s.trim_start().starts_with("goal "))
                        .count()
                        == d.goals.len(),
                "ambiguous function, clause or goal site",
            )
        }
        DevKind::Syntax => require(tail.is_empty(), "ambiguous syntax diagnostic"),
        DevKind::RejectedProof if d.function.is_some() => {
            let field = d
                .message
                .strip_prefix('`')
                .and_then(|s| s.split_once('`'))
                .map(|pair| pair.0)
                .ok_or_else(|| bad("missing proof field"))?;
            let fields = d
                .message
                .split_once(" — its fields are ")
                .ok_or_else(|| bad("missing proof record"))?
                .1;
            let width = span.end_column - span.column;
            let mut labels = BTreeSet::new();
            require(
                tail.is_empty()
                    && width == field.chars().count()
                    && source
                        .chars()
                        .skip(span.column - 1)
                        .take(width)
                        .eq(field.chars())
                    && fields.split(", ").all(|quoted| {
                        quoted
                            .strip_prefix('`')
                            .and_then(|s| s.strip_suffix('`'))
                            .is_some_and(|s| {
                                super::valid_prefix(s) && s != field && labels.insert(s)
                            })
                    }),
                "ambiguous or mismatched proof record",
            )
        }
        DevKind::RejectedProof => require(
            diagnostics::type_mismatch(&d.message)
                && d.goals.is_empty()
                && !tail.iter().any(|s| s.trim_start().starts_with("goal ")),
            "unrecognized proof term",
        ),
        // An unknown renderer block is an ERROR even alongside located
        // syntax or proof diagnostics. Preserve the measured details.
        DevKind::Unrecognized => require(
            d.function.is_none() && d.goals.is_empty(),
            "unexpected attribution on unknown failure",
        ),
        _ => Err(bad("unrecognized strict diagnostic")),
    }
}

pub(super) fn parse(
    build: &Build<'_>,
    transcript: &str,
    sites: &Digests,
    body: bool,
    tests: bool,
) -> io::Result<Vec<DevDiagnostic>> {
    let (mut entries, total) = diagnostics::renderer(build, transcript, None, Path::new(LOG))?;
    let total = total.ok_or_else(|| bad("unreported ordinary error count"))?;
    require(
        diagnostics::count_matches(total, entries.len()),
        "ordinary compiler count mismatch",
    )?;
    let mut unique = BTreeSet::new();
    for d in &entries {
        let expected = match (body, tests) {
            (true, true) => d.kind == DevKind::Syntax,
            // The validation build must repeat the complete shared prefix.
            (false, true) => matches!(d.kind, DevKind::OpenGoal | DevKind::RejectedProof),
            (false, false) => {
                d.kind == DevKind::OpenGoal
                    || (d.kind == DevKind::RejectedProof && d.function.is_none())
            }
            (true, false) => false,
        };
        require(
            (expected || d.kind == DevKind::Unrecognized) && unique.insert(&d.details),
            "duplicate or conflicting failed action",
        )?;
        attribution(build, d, sites)?;
    }
    if total > entries.len() {
        entries.push(DevDiagnostic::new(
            DevKind::Incomplete,
            format!("Rattle printed {} of {total} errors.", entries.len()),
            Some(LOG.into()),
        ));
    }
    Ok(entries)
}

pub(super) fn with_witnesses(
    primary: Vec<DevDiagnostic>,
    validation: Vec<DevDiagnostic>,
) -> io::Result<Vec<DevDiagnostic>> {
    fn precondition(goal: &super::DevGoal) -> Option<(&str, &str, &str)> {
        let (call, clause) = goal.id.split_once("-requires-clause-")?;
        let (callee, _) = call.split_once('-')?;
        let (formula, facts) = goal.statement.strip_prefix('⟦')?.split_once("⟧ where ")?;
        (!callee.is_empty()
            && !clause.is_empty()
            && !formula.is_empty()
            && !facts.is_empty()
            && goal.line.is_some())
        .then_some((callee, clause, formula))
    }
    let [base] = &primary[..] else {
        return Err(bad("ambiguous validation prefix"));
    };
    let [shared, extra] = &validation[..] else {
        return Err(bad("ambiguous validation supplement"));
    };
    let pre = base.goals.first().and_then(precondition);
    require(
        base == shared
            && base.kind == DevKind::OpenGoal
            && base.goals.len() == 1
            && pre.is_some()
            && base
                .generated_span
                .as_ref()
                .is_some_and(|s| s.path == "app/src/main.rt")
            && extra.kind == DevKind::OpenGoal
            && extra
                .generated_span
                .as_ref()
                .is_some_and(|s| s.path == "app/src/witnesses.rt")
            && extra
                .function
                .as_deref()
                .is_some_and(|n| n.starts_with("witnesses-"))
            && !extra.goals.is_empty()
            && extra.goals.iter().all(|goal| precondition(goal) == pre),
        "unrelated validation witness failure",
    )?;
    Ok(validation)
}

pub(in crate::engine) fn record(
    build: &Build<'_>,
    profile: &LinkedProfile,
    cmd: &CommandResult,
    upstream: &Upstream,
    poll: Poll<'_>,
) -> io::Result<Record> {
    let mut observed = profile.failed_program(build.workspace, build.evidence)?;
    observed.check_invocation(&upstream.invocation, &cmd.invocation, &cmd.start, &cmd.end)?;
    require(
        observed.logs["program/launch.command.json"] == digest(&cmd.program_envelope(build)?),
        "different failed process envelope",
    )?;
    for file in ["program-graph.samples", "program/launch.samples"] {
        observed
            .logs
            .insert(file.into(), file_digest(&build.evidence.join(file))?);
    }
    attribute(build, profile, observed, upstream, poll)
}

pub(in crate::engine) fn attribute(
    build: &Build<'_>,
    profile: &LinkedProfile,
    observed: crate::action::ProgramFailure,
    upstream: &Upstream,
    poll: Poll<'_>,
) -> io::Result<Record> {
    let mut entries = parse(
        build,
        &observed.transcript,
        &observed.sites,
        observed.body_failed,
        observed.validation_failed,
    )?;
    if let Some(extra) = &observed.validation_transcript {
        require(
            observed.validation_failed && !observed.body_failed,
            "unrelated validation",
        )?;
        let validation = parse(build, extra, &observed.sites, false, true)?;
        entries = with_witnesses(entries, validation)?;
    }
    let mut files = upstream.logs.clone();
    files.extend(observed.logs.clone());
    files.insert("upstream/receipt.json".into(), json_digest(upstream)?);
    let private_sibling = observed.sibling_digest(build.name)?.map(str::to_owned);
    verify(build, profile, &files, private_sibling.as_deref(), poll)?;
    let report = serde_json::json!({
        "failure":observed, "diagnostics":entries,
        "upstreamReceiptSha256":files["upstream/receipt.json"],
    });
    write_json(&build.evidence.join(DELIVERY), &report)?;
    files.insert(DELIVERY.into(), json_digest(&report)?);
    Ok(Record {
        workspace: build.workspace.to_owned(),
        evidence: build.evidence.to_owned(),
        home: build.home.to_owned(),
        scope: scope(build)?,
        files,
        private_sibling,
        entries,
    })
}

fn checked(build: &Build<'_>, err: &BuildError, poll: Poll<'_>) -> io::Result<Vec<DevDiagnostic>> {
    let record = err
        .rejection
        .as_ref()
        .ok_or_else(|| bad("no authenticated ordinary failure"))?;
    require(
        err.stage == Stage::Program
            && err.exit_code == Some(1)
            && !err.timeout
            && err.log.as_deref() == Some(Path::new(LOG))
            && record.workspace == build.workspace
            && record.home == build.home
            && record.evidence == build.evidence
            && record.scope == scope(build)?
            && file_digest(&build.evidence.join("engine.error.json"))? == json_digest(err)?,
        "different failed command or authorization",
    )?;
    let profile = build.profile(build.inputs)?;
    verify(
        build,
        &profile,
        &record.files,
        record.private_sibling.as_deref(),
        poll,
    )?;
    Ok(record.entries.clone())
}

/// Retrieve ordinary compiler errors from the actual failed compile while
/// its authorized workspace, home and evidence are intact. None means no
/// reliable attribution. Treat that and any unrecovered Incomplete entry
/// as infrastructure errors. This API never supplies mutation evidence.
/// A caller whose callback stopped the check decides on its own error.
pub fn program_diagnostics(
    build: &Build<'_>,
    err: &BuildError,
    poll: Poll<'_>,
) -> Option<Vec<DevDiagnostic>> {
    checked(build, err, poll).ok()
}
