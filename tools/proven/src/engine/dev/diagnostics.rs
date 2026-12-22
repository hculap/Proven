use super::{Build, DevAttempt, DevDiagnostic, DevGoal, DevKind, DevSpan, fs, io, valid_prefix};
use crate::engine::{Digests, bad, require};
use std::path::Path;

// Pinned compiler/limits/src/lib.rt and cli/src/render.rt. More than
// this many reported errors must trigger attribution recovery or ERROR.
const DISPLAY_LIMIT: usize = 100;

fn count(s: &str) -> Option<usize> {
    let n: usize = s.parse().ok()?;
    (n > 0 && n.to_string() == s).then_some(n)
}

pub(in crate::engine) fn summary(line: &str) -> Option<usize> {
    let (n, noun) = line.strip_prefix("found ")?.split_once(' ')?;
    let total = count(n)?;
    (noun == if total == 1 { "error" } else { "errors" }).then_some(total)
}

/// Accept a location only if its quoted line and marks match the file in
/// the workspace at `root`. `app` lists the application files there.
pub(in crate::engine) fn excerpt(root: &Path, app: &Digests, text: &str) -> Option<DevSpan> {
    let mut lines = text.lines();
    let location = lines.next()?.trim_start().strip_prefix("--> ")?;
    let (file, pos) = location.split_once(':')?;
    let (line, column) = pos.split_once(':')?;
    let (line, column) = (count(line)?, count(column)?);
    let rel = file.strip_prefix("app/")?;
    if !app.contains_key(rel) {
        return None;
    }
    let source = fs::read_to_string(root.join(file)).ok()?;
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

// An explicit hole carries the type in the compiler header. Its generated
// identifier and owning function must agree with the source annotation,
// context and precise location. More complex terms remain unclassified.
pub(super) fn proof_hole(
    source: &str,
    site: &DevSpan,
    header: &str,
    context: &[&str],
) -> Option<(String, DevGoal)> {
    let statement = header
        .strip_prefix("this hole needs `")?
        .strip_suffix('`')?;
    let ["    this_target : ThisTarget", known] = context else {
        return None;
    };
    let function = known
        .strip_prefix("    known : needs.")?
        .strip_suffix("-known-0 {𝓁}")?;
    let mut lines = source.lines().skip(site.line.checked_sub(2)?);
    let annotation = lines.next()?;
    let definition = lines.next()?;
    let id = definition.strip_suffix(" known = ?")?;
    let tail = id.strip_prefix(function)?.strip_prefix('-')?;
    if !site.path.starts_with("app/proofs/")
        || !site.path.ends_with(".antt")
        || statement.trim().is_empty()
        || statement.contains('`')
        || !valid_prefix(function)
        || !valid_prefix(tail)
        || annotation != format!("pub {id} {{𝓁}} : needs.{id}-goal {{𝓁}}")
        || site.column != definition.chars().count()
        || site.end_column != site.column + 1
        || source.lines().filter(|s| *s == annotation).count() != 1
        || source.lines().filter(|s| *s == definition).count() != 1
    {
        return None;
    }
    Some((
        function.to_owned(),
        DevGoal {
            id: id.to_owned(),
            line: Some(site.line),
            statement: statement.to_owned(),
        },
    ))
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

/// Pinned AnTT can preface a type mismatch with the first differing
/// reduced heads. Recognize its complete shape, never a keyword inside
/// an arbitrary diagnostic. Keep the unabridged message for the caller.
pub(super) fn type_mismatch(header: &str) -> bool {
    let tail = match header
        .strip_prefix("computed as far as they go, the two types first differ where one has `")
    {
        Some(raw) => {
            let Some((a, rest)) = raw.split_once("` (expected) and the other has `") else {
                return false;
            };
            let Some((b, term)) = rest.split_once("` (found): ") else {
                return false;
            };
            if a == b || a.is_empty() || b.is_empty() || a.contains('`') || b.contains('`') {
                return false;
            }
            term
        }
        None => header,
    };
    tail.strip_prefix("expected type `")
        .and_then(|s| s.strip_suffix('`'))
        .and_then(|s| s.split_once("`, but this has type `"))
        .is_some_and(|(expected, actual)| {
            !expected.is_empty()
                && !actual.is_empty()
                && !expected.contains('`')
                && !actual.contains('`')
        })
}

fn block(build: &Build<'_>, only: Option<&str>, log: &Path, body: &str) -> DevDiagnostic {
    let (header, rest) = body.split_once('\n').unwrap_or((body, ""));
    let site = build
        .inputs
        .get("app")
        .and_then(|app| excerpt(build.workspace, app, rest));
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
    } else if (location.starts_with("app/proofs/") || location.starts_with("app/specs/"))
        && location.ends_with(".antt")
    {
        if header.starts_with("this hole needs `")
            && let Some(site) = site.as_ref()
            && let Ok(source) = fs::read_to_string(build.workspace.join(location))
            && let Some((symbol, goal)) = proof_hole(
                &source,
                site,
                header,
                &body.lines().skip(5).collect::<Vec<_>>(),
            )
        {
            name = Some(symbol);
            goals.push(goal);
            kind = DevKind::OpenGoal;
        } else if location.starts_with("app/proofs/")
            && let Some(symbol) = proof_record(header)
        {
            name = Some(symbol);
            kind = DevKind::RejectedProof;
        } else if type_mismatch(header) {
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
