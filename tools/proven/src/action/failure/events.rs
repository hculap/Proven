//! Check Bazel's failed action identities and correlate the compiler output
//! rendered in the Build Event Protocol stream with the measured process log.
use super::{ExpectedDiagnostic, FailureAction, FailureExpectation, Invocation, single_line};
use crate::action::progress::{Progress, ProgressId, Stream};
use crate::action::{Action, archive::utc, bad, check, direct_file};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;

mod scheduler;
pub(crate) use scheduler::memory_notice;

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct SpawnExit {
    code: String,
    spawn_exit_code: i32,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct Detail {
    message: String,
    spawn: SpawnExit,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct Configuration {
    id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FailedAction {
    #[serde(default)]
    success: bool,
    exit_code: i32,
    label: String,
    configuration: Configuration,
    #[serde(rename = "type")]
    mnemonic: String,
    command_line: Vec<String>,
    failure_detail: Detail,
    start_time: String,
    end_time: String,
}

#[derive(Deserialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct ActionId {
    primary_output: String,
    configuration: Configuration,
    label: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EventId {
    started: Option<serde::de::IgnoredAny>,
    progress: Option<ProgressId>,
    action_completed: Option<ActionId>,
    target_completed: Option<serde::de::IgnoredAny>,
    build_finished: Option<serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Failed {
    failure_detail: Detail,
}

#[derive(Deserialize)]
struct Event {
    id: EventId,
    #[serde(default)]
    children: Vec<EventId>,
    action: Option<FailedAction>,
    completed: Option<Failed>,
    finished: Option<Failed>,
    progress: Option<Progress>,
    aborted: Option<serde::de::IgnoredAny>,
}

pub(super) struct EventPlan<'a> {
    pub target: &'a str,
    pub checksum: &'a str,
    pub actions: &'a BTreeMap<String, Action>,
    pub logfile: &'a str,
}

fn action(
    id: &ActionId,
    observed: &FailedAction,
    node: &Action,
    spawn: &FailureAction,
    plan: &EventPlan<'_>,
    invocation: &Invocation,
) -> io::Result<()> {
    check(
        !observed.success
            && observed.exit_code == 1
            && observed.failure_detail.spawn.code == "NON_ZERO_EXIT"
            && observed.failure_detail.spawn.spawn_exit_code == 1
            && id.configuration.id == plan.checksum
            && observed.configuration == id.configuration
            && id.primary_output == node.primary
            && id.label == node.owner
            && observed.label == node.owner
            && observed.mnemonic == node.mnemonic
            && observed.command_line == node.arguments
            && spawn.exit_code == 1,
        "failure action, plan and execution disagree",
    )?;
    let start = utc(&observed.start_time)?;
    let end = utc(&observed.end_time)?;
    // The execution log truncates the BEP timestamp to whole milliseconds.
    let mut stamp = start;
    stamp[6] -= stamp[6] % 1_000_000;
    check(
        stamp == utc(&spawn.metrics.start_time)?
            && utc(&invocation.start)? <= start
            && start <= end
            && end <= utc(&invocation.finish)?,
        "inconsistent rejection timestamp",
    )?;
    let message = &observed.failure_detail.message;
    let rule = if node.owner == plan.target {
        "_binary"
    } else {
        "_library"
    };
    let prefix = format!(
        "rattle failed: error executing {} command (from {rule} rule target {}) {} ",
        node.mnemonic, node.owner, node.arguments[0]
    );
    check(
        message.starts_with(&prefix)
            && message
                .lines()
                .next()
                .is_some_and(|s| s.contains(&node.primary))
            && !message
                .lines()
                .any(|line| line.starts_with("error:") || line.trim_start().starts_with("goal ")),
        "different failed command summary",
    )
}

/// Re-join progress records in order, and require an action record for every
/// and only failed spawn. The target and build must report the same cause.
fn stream(
    bundle: &Path,
    plan: &EventPlan<'_>,
    invocation: &Invocation,
    actions: &[FailureAction],
) -> io::Result<(String, BTreeMap<String, Detail>)> {
    let mut causes = BTreeMap::<String, (ActionId, Detail)>::new();
    let mut target: Option<Detail> = None;
    let mut finished = false;
    let mut stream = Stream::default();
    for line in BufReader::new(direct_file(&bundle.join("events.jsonl"))?).lines() {
        let event: Event = serde_json::from_str(&line?)?;
        check(
            event.aborted.is_none()
                && event.id.progress.is_some() == event.progress.is_some()
                && event.id.action_completed.is_some() == event.action.is_some()
                && event.id.target_completed.is_some() == event.completed.is_some()
                && event.id.build_finished.is_some() == event.finished.is_some()
                && [
                    event.progress.is_some(),
                    event.action.is_some(),
                    event.completed.is_some(),
                    event.finished.is_some(),
                ]
                .into_iter()
                .filter(|v| *v)
                .count()
                    <= 1,
            "ambiguous or aborted failure event",
        )?;
        stream.observe(
            event.id.started.is_some(),
            event.id.progress,
            event.progress,
            event.children.iter().filter_map(|child| child.progress),
        )?;
        if let (Some(id), Some(observed)) = (event.id.action_completed, event.action) {
            check(target.is_none(), "late failed action")?;
            let key = id.primary_output.clone();
            let node = plan
                .actions
                .get(&key)
                .ok_or_else(|| bad("unplanned failure event"))?;
            let spawn = actions
                .iter()
                .find(|row| row.output == key)
                .ok_or_else(|| bad("failure without spawn"))?;
            action(&id, &observed, node, spawn, plan, invocation)?;
            check(
                causes.insert(key, (id, observed.failure_detail)).is_none(),
                "duplicate failure event",
            )?;
        }
        if let Some(done) = event.completed {
            let mut seen = BTreeSet::new();
            for child in event.children {
                let id = child
                    .action_completed
                    .ok_or_else(|| bad("non-action cause"))?;
                check(
                    causes
                        .get(&id.primary_output)
                        .is_some_and(|(known, _)| known == &id)
                        && seen.insert(id.primary_output),
                    "unrelated or repeated failure cause",
                )?;
            }
            check(
                seen.len() == causes.len()
                    && target.is_none()
                    && causes
                        .values()
                        .any(|(_, detail)| *detail == done.failure_detail),
                "inconsistent target failure",
            )?;
            target = Some(done.failure_detail);
        }
        if let Some(done) = event.finished {
            check(
                target.as_ref() == Some(&done.failure_detail) && !finished,
                "inconsistent build failure",
            )?;
            finished = true;
        }
    }
    check(
        finished && causes.len() == actions.iter().filter(|a| a.exit_code != 0).count(),
        "incomplete failure events",
    )?;
    let (stderr, stdout) = stream.finish()?;
    check(stdout.is_empty(), "unexpected failure stdout")?;
    let mut process = String::new();
    direct_file(&bundle.join(plan.logfile))?.read_to_string(&mut process)?;
    let before = process
        .strip_suffix("INFO: Build Event Protocol files produced successfully.\n")
        .and_then(|log| log.strip_suffix(&stderr))
        .ok_or_else(|| bad("measured log differs from failure events"))?;
    check(
        before.is_empty()
            || (before.lines().count() == 1
                && before.starts_with("OpenJDK 64-Bit Server VM warning: ")),
        "unaccounted process diagnostics",
    )?;
    Ok((
        stderr,
        causes
            .into_iter()
            .map(|(key, (_, detail))| (key, detail))
            .collect(),
    ))
}

fn compiler_tail<'a>(stderr: &'a str, node: &Action, detail: &Detail) -> io::Result<&'a str> {
    let phase = if node.mnemonic == "RattleBodies" {
        "Running the bodies step"
    } else {
        "Checking the theorem"
    };
    let marker = format!(
        ": {phase} of {} failed: (Exit 1): {}\n",
        node.owner, detail.message
    );
    let (header, block) = stderr
        .split_once(&marker)
        .ok_or_else(|| bad("missing compiler failure context"))?;
    let block = scheduler::before_error(block, &node.mnemonic, &node.arguments)?;
    check(
        header
            .lines()
            .last()
            .is_some_and(|s| s.starts_with("ERROR: "))
            && !block.contains(&marker)
            && block.starts_with("error: "),
        "ambiguous compiler failure context",
    )?;
    Ok(block)
}

fn compiler_block<'a>(stderr: &'a str, node: &Action, detail: &Detail) -> io::Result<&'a str> {
    let block = compiler_tail(stderr, node, detail)?;
    let (diagnostic, _) = block
        .split_once("\n\nfound 1 error\n")
        .ok_or_else(|| bad("incomplete compiler failure"))?;
    check(
        !diagnostic.contains("\nERROR: ")
            && !diagnostic.contains("\nerror: ")
            && !diagnostic.contains("\nfound "),
        "ambiguous compiler error count",
    )?;
    Ok(diagnostic)
}

/// Ordinary diagnostics may contain several renderer errors. Preserve
/// their order and the actual total. Shared diagnostics must be identical.
/// Checking the test harness may also reject calls in its own witnesses.
/// Preserve that entire second transcript for independent attribution.
/// The separate mutation reader still requires a single expected error.
pub(super) fn ordinary(
    bundle: &Path,
    plan: &EventPlan<'_>,
    invocation: &Invocation,
    actions: &[FailureAction],
) -> io::Result<(String, Option<String>)> {
    let (stderr, causes) = stream(bundle, plan, invocation, actions)?;
    let count = causes.len();
    let occurrences = |prefix: &str| stderr.lines().filter(|s| s.starts_with(prefix)).count();
    check(
        count > 0
            && occurrences("ERROR: ") == count + 1
            && occurrences("found ") == count
            && occurrences("ERROR: Build did NOT complete successfully") == 1
            && occurrences(&format!("Target {} failed to build", plan.target)) == 1,
        "unrelated or missing ordinary build failure",
    )?;
    let mut primary = None;
    let mut blocks = Vec::new();
    let mut errors = 0;
    for (key, detail) in causes {
        let producer = &plan.actions[&key];
        let block = compiler_tail(&stderr, producer, &detail)?;
        let (prefix, rest) = block
            .split_once("\n\nfound ")
            .ok_or_else(|| bad("missing compiler count"))?;
        let (summary, _) = rest
            .split_once('\n')
            .ok_or_else(|| bad("truncated compiler count"))?;
        let text = &block[..prefix.len() + "\n\nfound ".len() + summary.len() + 1];
        check(
            !prefix
                .lines()
                .any(|line| line.starts_with("ERROR: ") || line.starts_with("found ")),
            "conflicting ordinary compiler diagnostics",
        )?;
        if producer.mnemonic == "RattleTheorem"
            && (producer.owner == plan.target
                || (count == 1 && producer.owner == format!("{}.tests", plan.target)))
        {
            check(
                primary.replace(text).is_none(),
                "multiple primary compiler transcripts",
            )?;
        }
        errors += prefix.lines().filter(|s| s.starts_with("error: ")).count();
        blocks.push((producer, text));
    }
    let text = primary.ok_or_else(|| bad("missing ordinary compiler output"))?;
    check(
        occurrences("error: ") == errors,
        "unattributed compiler diagnostic",
    )?;
    let mut validation = None;
    for (producer, other) in blocks {
        if text != other {
            let (prefix, _) = text
                .split_once("\n\nfound ")
                .ok_or_else(|| bad("compiler count"))?;
            check(
                count == 2
                    && producer.owner == format!("{}.tests", plan.target)
                    && producer.mnemonic == "RattleTheorem"
                    && other
                        .strip_prefix(prefix)
                        .is_some_and(|s| s.starts_with("\n\nerror: "))
                    && validation.is_none(),
                "conflicting ordinary compiler diagnostics",
            )?;
            validation = Some(other.to_owned());
        }
    }
    Ok((text.to_owned(), validation))
}

fn verify_diagnostic(
    block: &str,
    expected: &FailureExpectation<'_>,
    source: &str,
) -> io::Result<()> {
    let mut path = expected.edit.path;
    let (message, line, column) = match expected.diagnostic {
        ExpectedDiagnostic::Goal {
            function,
            line,
            column,
            clause,
            goal,
            goal_line,
            statement,
        } => {
            check(
                [function, clause, goal, statement]
                    .into_iter()
                    .all(single_line)
                    && goal.ends_with(&format!("-clause-{clause}"))
                    && goal_line > 0
                    && source.lines().nth(goal_line - 1).is_some(),
                "invalid expected clause binding",
            )?;
            let exact = format!("    goal {goal}, line {goal_line} : {statement}");
            let mut goals = block
                .lines()
                .filter(|s| s.trim_start().starts_with("goal "));
            check(
                goals.next() == Some(exact.as_str()) && goals.next().is_none(),
                "different, missing or ambiguous theorem goal",
            )?;
            (
                format!("`{function}` has goals that its tactic doesn't prove"),
                line,
                column,
            )
        }
        ExpectedDiagnostic::Syntax { message, column } => {
            check(
                single_line(message) && !block.lines().any(|s| s.trim_start().starts_with("goal ")),
                "unexpected syntax diagnostic",
            )?;
            (message.to_owned(), expected.edit.line, column)
        }
        ExpectedDiagnostic::ProofRecord {
            path: proof,
            line,
            column,
            field,
            record,
            fields,
        } => {
            check(
                [field, record, fields].into_iter().all(single_line)
                    && !field.contains('`')
                    && !record.contains('`')
                    && fields.starts_with('`')
                    && fields.ends_with('`')
                    && !fields.contains(&format!("`{field}`"))
                    && !block.lines().any(|s| s.trim_start().starts_with("goal ")),
                "invalid proof record expectation",
            )?;
            path = proof;
            (
                format!("`{field}` is not a field of record `{record}` — its fields are {fields}"),
                line,
                column,
            )
        }
    };
    let current = line
        .checked_sub(1)
        .and_then(|n| source.lines().nth(n))
        .ok_or_else(|| bad("missing diagnostic site"))?;
    check(
        column > 0 && column <= current.chars().count() + 1,
        "invalid diagnostic column",
    )?;
    let rendered: String = current
        .chars()
        .map(|c| match c as u32 {
            0..=0x1f | 0x7f => ' ',
            0x80..=0x9f => '\u{a0}',
            _ => c,
        })
        .collect();
    let margin = " ".repeat(line.to_string().len());
    let prefix = format!(
        "error: {message}\n{margin}--> {path}:{line}:{column}\n{margin} |\n{line} | {rendered}\n{margin} | {}",
        " ".repeat(column - 1)
    );
    let tail = block
        .strip_prefix(&prefix)
        .ok_or_else(|| bad("wrong function, source excerpt or diagnostic site"))?;
    let underlining = tail.lines().next().unwrap_or_default();
    check(
        !underlining.is_empty() && underlining.bytes().all(|c| c == b'^'),
        "missing diagnostic underline",
    )?;
    match expected.diagnostic {
        ExpectedDiagnostic::Syntax { .. } => {
            check(tail == underlining, "unexpected trailing syntax error")
        }
        ExpectedDiagnostic::ProofRecord { field, .. } => check(
            tail == underlining
                && tail.len() == field.chars().count()
                && current
                    .chars()
                    .skip(column - 1)
                    .take(field.chars().count())
                    .eq(field.chars()),
            "different field or trailing record error",
        ),
        ExpectedDiagnostic::Goal { .. } => {
            let mut lines = tail.lines();
            check(
                lines.next() == Some("^")
                    && lines.all(|s| s.starts_with("    "))
                    && ![
                        "step limit",
                        "memory limit",
                        "met a limit",
                        "deep recursion",
                        "nests too deeply",
                        "timed out",
                        "timeout",
                        "compiler bug:",
                        "internal error:",
                        "out of memory",
                    ]
                    .iter()
                    .any(|part| tail.to_ascii_lowercase().contains(part)),
                "ambiguous proof failure or limit",
            )
        }
    }
}

pub(super) fn audit(
    bundle: &Path,
    plan: &EventPlan<'_>,
    invocation: &Invocation,
    actions: &[FailureAction],
    expected: &FailureExpectation<'_>,
    source: &str,
) -> io::Result<BTreeMap<String, String>> {
    let (stderr, causes) = stream(bundle, plan, invocation, actions)?;
    let count = causes.len();
    let occurrences = |prefix: &str| {
        stderr
            .lines()
            .filter(|line| line.starts_with(prefix))
            .count()
    };
    check(
        occurrences("ERROR: ") == count + 1
            && occurrences("error: ") == count
            && occurrences("found ") == count
            && occurrences("ERROR: Build did NOT complete successfully") == 1
            && occurrences(&format!("Target {} failed to build", plan.target)) == 1,
        "unrelated or missing errors",
    )?;
    let mut diagnostics = BTreeMap::new();
    for (key, detail) in causes {
        let block = compiler_block(&stderr, &plan.actions[&key], &detail)?;
        verify_diagnostic(block, expected, source)?;
        if matches!(expected.diagnostic, ExpectedDiagnostic::Goal { .. }) {
            check(
                diagnostics.values().all(|other| other == block),
                "conflicting program and validation goal evidence",
            )?;
        }
        diagnostics.insert(key, block.to_owned());
    }
    Ok(diagnostics)
}
