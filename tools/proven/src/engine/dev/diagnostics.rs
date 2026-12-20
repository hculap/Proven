use super::{Build, DevAttempt, DevDiagnostic, DevGoal, DevKind, DevSpan, fs, io, valid_prefix};
use crate::engine::{bad, require};
use std::path::Path;

// Pinned compiler/limits/src/lib.rt and cli/src/render.rt. More than
// this many reported errors must trigger attribution recovery or ERROR.
const DISPLAY_LIMIT: usize = 100;

fn count(s: &str) -> Option<usize> {
    let n: usize = s.parse().ok()?;
    (n > 0 && n.to_string() == s).then_some(n)
}

fn summary(line: &str) -> Option<usize> {
    let (n, noun) = line.strip_prefix("found ")?.split_once(' ')?;
    let total = count(n)?;
    (noun == if total == 1 { "error" } else { "errors" }).then_some(total)
}

fn excerpt(build: &Build<'_>, text: &str) -> Option<DevSpan> {
    let mut lines = text.lines();
    let location = lines.next()?.trim_start().strip_prefix("--> ")?;
    let (file, pos) = location.split_once(':')?;
    let (line, column) = pos.split_once(':')?;
    let (line, column) = (count(line)?, count(column)?);
    let rel = file.strip_prefix("app/")?;
    if !build.inputs.get("app")?.contains_key(rel) {
        return None;
    }
    let source = fs::read_to_string(build.workspace.join(file)).ok()?;
    let snippet = source.lines().nth(line - 1)?;
    let snippet: String = snippet
        .chars()
        .map(|c| match c as u32 {
            0..=0x1f | 0x7f => ' ',
            0x80..=0x9f => '\u{a0}',
            _ => c,
        })
        .collect();
    if lines.next()?.trim_start() != "|" || lines.next()? != format!("{line} | {snippet}") {
        return None;
    }
    let marks = lines.next()?.trim_start().strip_prefix("| ")?;
    let carets = marks.trim_start_matches(' ');
    let end = column.checked_add(carets.len())?;
    if marks.len() - carets.len() != column - 1
        || carets.is_empty()
        || !carets.bytes().all(|b| b == b'^')
        || column > snippet.chars().count() + 1
        || end > snippet.chars().count() + 2
    {
        return None;
    }
    Some(DevSpan {
        path: file.to_owned(),
        line,
        column,
        end_line: line,
        end_column: end,
    })
}

fn goal(line: &str) -> Option<DevGoal> {
    let (label, statement) = line.split_once(" : ")?;
    let (id, line) = if let Some((id, raw)) = label.split_once(", line ") {
        (id, Some(count(raw)?))
    } else {
        (label, None)
    };
    if id.is_empty()
        || id.contains([',', '`'])
        || id.chars().any(char::is_whitespace)
        || statement.trim().is_empty()
    {
        return None;
    }
    Some(DevGoal {
        id: id.into(),
        line,
        statement: statement.into(),
    })
}

fn function(header: &str) -> Option<&str> {
    let (name, why) = header.strip_prefix('`')?.split_once("` has goals that ")?;
    (valid_prefix(name) && matches!(why, "its tactic doesn't prove" | "proofs/ doesn't answer"))
        .then_some(name)
}

fn proof_record(header: &str) -> Option<String> {
    let (field, body) = header
        .strip_prefix('`')?
        .split_once("` is not a field of record `needs.")?;
    let (name, fields) = body.split_once("-needs` — its fields are ")?;
    if valid_prefix(field) && valid_prefix(name) && fields.starts_with('`') && fields.ends_with('`')
    {
        return Some(name.to_string());
    }
    None
}

// See compiler/proving/prover/src/generated.rt::limit_in. A tactic or
// elaborator limit is inconclusive, including inside a goal's explanation.
// Ignore the quoted source line so comments cannot create a tool failure.
pub(super) fn tool_failure(header: &str, body: &str) -> bool {
    let text = std::iter::once(header)
        .chain(body.lines().skip(5))
        .collect::<Vec<_>>()
        .join("\n")
        .to_ascii_lowercase();
    [
        "step limit",
        "memory limit",
        "met a limit",
        "deep recursion",
        "nests too deeply",
        "timed out",
        "compiler bug:",
        "internal error:",
        "out of memory",
    ]
    .iter()
    .any(|marker| text.contains(marker))
        || text
            .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '-'))
            .any(|token| token == "timeout")
}

fn block(build: &Build<'_>, only: Option<&str>, log: &Path, body: &str) -> DevDiagnostic {
    let (header, rest) = body.split_once('\n').unwrap_or((body, ""));
    let site = excerpt(build, rest);
    let location = site.as_ref().map_or("", |s| s.path.as_str());
    let mut kind = DevKind::Unrecognized;
    let mut name = None;
    let mut goals = vec![];
    if only.is_some_and(|p| {
        header == format!("no function's name starts with `{p}`") && rest.trim().is_empty()
    }) {
        kind = DevKind::NoMatchingFunction;
    } else if location.starts_with("app/src/") && location.ends_with(".rt") {
        if let Some(known) = function(header) {
            let entries: Option<Vec<_>> = rest
                .lines()
                .filter_map(|s| s.strip_prefix("    goal "))
                .map(goal)
                .collect();
            if let Some(all) = entries
                && !all.is_empty()
            {
                name = Some(known.into());
                goals = all;
                kind = DevKind::OpenGoal;
            }
        } else if matches!(
            header,
            "expected an expression"
                | "expected a type"
                | "expected a pattern"
                | "expected an item"
                | "expected a name"
        ) {
            kind = DevKind::Syntax;
        }
    } else if location.starts_with("app/proofs/") && location.ends_with(".antt") {
        if let Some(symbol) = proof_record(header) {
            name = Some(symbol);
            kind = DevKind::RejectedProof;
        } else if header
            .strip_prefix("expected type `")
            .and_then(|s| s.strip_suffix('`'))
            .and_then(|s| s.split_once("`, but this has type `"))
            .is_some_and(|(expected, actual)| !expected.is_empty() && !actual.is_empty())
        {
            kind = DevKind::RejectedProof;
        }
    }
    if matches!(kind, DevKind::OpenGoal | DevKind::RejectedProof) && tool_failure(header, body) {
        kind = DevKind::ToolFailure;
        name = None;
        goals.clear();
    }
    let mut diagnostic = DevDiagnostic::new(kind, header, Some(log.to_owned()));
    diagnostic.details = format!("error: {body}");
    diagnostic.generated_span = site;
    diagnostic.function = name;
    diagnostic.goals = goals;
    diagnostic
}

pub(super) fn renderer(
    build: &Build<'_>,
    stream: &str,
    only: Option<&str>,
    log: &Path,
) -> io::Result<(Vec<DevDiagnostic>, Option<usize>)> {
    // Split only at column zero, never at an untrusted message, quote,
    // comment or source line inside an indented compiler excerpt.
    let data = stream
        .strip_prefix("error: ")
        .ok_or_else(|| bad("missing Rattle diagnostics"))?;
    let (data, trailer) = data
        .strip_suffix('\n')
        .and_then(|s| s.rsplit_once('\n'))
        .unwrap_or((data, ""));
    let entries = data
        .split("\nerror: ")
        .map(|m| block(build, only, log, m))
        .collect();
    Ok((entries, summary(trailer)))
}

pub(super) fn count_matches(total: usize, emitted: usize) -> bool {
    emitted == total.min(DISPLAY_LIMIT)
}

pub(super) fn parse(build: &Build<'_>, stream: &str, attempt: &mut DevAttempt) -> io::Result<()> {
    (attempt.diagnostics, attempt.reported) =
        renderer(build, stream, attempt.only.as_deref(), &attempt.log_ref)?;
    attempt.emitted = attempt.diagnostics.len();
    let total = attempt
        .reported
        .ok_or_else(|| bad("missing Rattle error count"))?;
    require(
        count_matches(total, attempt.emitted),
        "inconsistent Rattle error count",
    )?;
    attempt.truncated = total > attempt.emitted;
    Ok(())
}
