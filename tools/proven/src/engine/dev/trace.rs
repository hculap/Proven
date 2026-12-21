//! Diagnostic-only AnTT cache observations. The pinned antt-elab
//! report::say writes one LF-terminated record to stderr. Keep the
//! original stderr as evidence even when parsing a separate stream.
//! Neither a cached judgment nor a kernel item admitted on trust is
//! evidence of a fresh strict proof.
use std::collections::BTreeSet;

enum Event<'a> {
    Used(&'a str),
    Rebuilt(&'a str),
    Refused(&'a str),
    Restart,
    Note,
}

fn count(s: &str) -> Option<u64> {
    if !(s.len() > 1 && s.starts_with('0')) && s.bytes().all(|b| b.is_ascii_digit()) {
        s.parse().ok()
    } else {
        None
    }
}

// Exact successful module outcomes in antt-elab/src/session/{checking,
// files,standing}.rs. A retained judgment can skip opening the file.
// The by-need loader may admit only the requested subset of its items.
fn reused(outcome: &str) -> bool {
    if matches!(
        outcome,
        "loaded (when it was needed)"
            | "stands as judged; nothing that it read has changed; not visited"
            | "stands as judged; nothing that it read has changed; not read"
            | "stands as judged; it and all that it reaches are unchanged; not visited"
            | "stands as judged; it and all that it reaches are unchanged; not read"
    ) {
        return true;
    }
    if let Some(n) = outcome.strip_suffix(" reads of other modules asked: valid, left unopened") {
        return count(n).is_some();
    }
    let Some(body) = outcome.strip_prefix("loaded (") else {
        return false;
    };
    if let Some(n) = body.strip_suffix(" kernel items, admitted on trust)") {
        return count(n).is_some();
    }
    let Some((taken, total)) = body
        .strip_suffix(" kernel items, admitted on trust; the others when they are asked for)")
        .and_then(|n| n.split_once(" of "))
    else {
        return false;
    };
    // antt-elab/src/session/files.rs open_by_need emits loader.brought's
    // delta across dependencies followed by the local header.items.
    // They describe different sets. The first can exceed the second.
    count(taken).is_some() && count(total).is_some()
}

fn event(line: &str) -> Option<Event<'_>> {
    let body = line.strip_prefix("antt: cache: ")?;
    if body.chars().any(char::is_control) {
        return None;
    }
    if body
        == "a name that is passed on or listed in a set was wanted before it was looked up: the check starts over"
        || body.starts_with("all told: loaded whole: ")
            && body.ends_with("; this attempt is given up")
    {
        return Some(Event::Restart);
    }
    if [
        "all told: loaded whole: ",
        "GROWN to ",
        "the time of the thread that chooses, and how often it turned to each thing: ",
        "a lower step's parts may have changed during this check, ",
    ]
    .iter()
    .any(|tag| body.starts_with(tag))
    {
        return Some(Event::Note);
    }
    let (module, outcome) = body.split_once(": ")?;
    if !module.split('.').all(|part| {
        !part.is_empty()
            && part
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '\''))
    }) {
        return None;
    }
    if reused(outcome) {
        return Some(Event::Used(module));
    }
    if outcome == "its file is not the one that the record states: the check starts over"
        || (outcome.starts_with("left unopened, and now refused (")
            || outcome.starts_with("opened by need, and now refused ("))
            && outcome.ends_with("): the check starts over")
    {
        return Some(Event::Restart);
    }
    if outcome.starts_with("artifact refused: ") {
        return Some(Event::Refused(module));
    }
    if outcome.starts_with("artifact encoded and written in ") && outcome.ends_with(" bytes)")
        || outcome.starts_with("artifact not written: ")
        || (outcome.starts_with("elaborating (")
            || outcome.starts_with("source-only (")
            || outcome.starts_with("no checked file in part ("))
            && outcome.ends_with(')')
    {
        return Some(Event::Rebuilt(module));
    }
    // Per-group lines can even report reuse of a refusal. They and the
    // record-pack accounting in recorded.rs never count as module hits.
    if outcome.starts_with("no usable records (")
        || outcome.starts_with("cannot be judged apart from the session (")
        || outcome.starts_with("its `--@ reaches` line ")
        || outcome.starts_with("record pack not written: ")
        || outcome.contains(" group(s) reused from records, ")
        || [
            ": reused (",
            ": not reused — ",
            ": no record",
            ": not cached, ",
        ]
        .iter()
        .any(|tag| outcome.contains(tag))
    {
        return Some(Event::Note);
    }
    None
}

/// Keep all other bytes, including incomplete lines, source excerpts,
/// unknown message forms and diagnostic spacing. Trace rows retain their
/// exact text and order, omitting only the final LF.
pub(super) fn split(log: &str) -> (String, Vec<String>) {
    let mut diagnostics = String::new();
    let mut trace = Vec::new();
    for raw in log.split_inclusive('\n') {
        match raw.strip_suffix('\n') {
            Some(line) if event(line).is_some() => trace.push(line.to_owned()),
            _ => diagnostics.push_str(raw),
        }
    }
    (diagnostics, trace)
}

/// Return positively observed module names in one theorem invocation.
/// A file may come from a lower cache. The caller must intersect these
/// names with its own authenticated prior cache inventory. Exclude modules
/// regenerated within this invocation and observations from abandoned
/// attempts. A missing record says nothing about whether a miss occurred.
pub fn cache_hits(trace: &[String]) -> BTreeSet<String> {
    let mut hits = BTreeSet::new();
    let mut excluded = BTreeSet::new();
    for line in trace {
        match event(line) {
            Some(Event::Used(name)) if !excluded.contains(name) => {
                hits.insert(name.to_owned());
            }
            Some(Event::Rebuilt(name) | Event::Refused(name)) => {
                excluded.insert(name);
                hits.remove(name);
            }
            Some(Event::Restart) => hits.clear(),
            _ => {}
        }
    }
    hits
}

/// Modules observed undergoing elaboration or artifact generation in
/// the retained attempt. This includes failed elaborations. A refusal
/// alone, a declaration-pack statistic, or the absence of a hit cannot
/// establish that the module was processed again.
pub fn cache_rebuilt(trace: &[String]) -> BTreeSet<String> {
    let mut rebuilt = BTreeSet::new();
    for line in trace {
        match event(line) {
            Some(Event::Rebuilt(name)) => {
                rebuilt.insert(name.to_owned());
            }
            Some(Event::Restart) => rebuilt.clear(),
            _ => {}
        }
    }
    rebuilt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserve_diagnostics_and_unknown_or_incomplete_rows() {
        let hit = "antt: cache: lib.A: loaded (12 kernel items, admitted on trust)";
        let diagnostic = format!(
            "error: proof\n\n  {hit}\nquoted {hit}\n{hit}\r\nantt: cache: lib.A: unknown\n"
        );
        let (log, trace) = split(&format!("{hit}\n{diagnostic}{hit}"));
        assert_eq!(log, format!("{diagnostic}{hit}"));
        assert_eq!(trace, [hit]);
    }

    #[test]
    fn recognize_only_positive_module_observations() {
        let raw = concat!(
            "antt: cache: lib.A: loaded (17 kernel items, admitted on trust)\n",
            "antt: cache: lib.B: 0 reads of other modules asked: valid, left unopened\n",
            "antt: cache: lib.C: stands as judged; nothing that it read has changed; not read\n",
            "antt: cache: lib.D: stands as judged; it and all that it reaches are unchanged; not visited\n",
            "antt: cache: lib.E-'.piece'001: loaded (3 of 7 kernel items, admitted on trust; the others when they are asked for)\n",
            "antt: cache: lib.F: loaded (when it was needed)\n",
            "antt: cache: lib.G: f: reused (items admitted on trust)\n",
            "antt: cache: lib.H: f: reused (its refusal)\n",
            "antt: cache: lib.I: f: not reused — the key changed\n",
            "antt: cache: lib.J: 3 group(s) reused from records, 1 new record(s) made; pack read in 0.1 ms, 0.2 ms finding and validating records, 0.3 ms making them; pack unchanged\n",
        );
        let (log, trace) = split(raw);
        assert!(log.is_empty());
        assert_eq!(trace.join("\n") + "\n", raw);
        let expected = [
            "lib.A",
            "lib.B",
            "lib.C",
            "lib.D",
            "lib.E-'.piece'001",
            "lib.F",
        ];
        assert_eq!(
            cache_hits(&trace),
            BTreeSet::from(expected.map(str::to_owned))
        );
        assert!(cache_rebuilt(&trace).is_empty());
    }

    #[test]
    fn ignore_refusals_restarts_and_same_invocation_outputs() {
        let (log, trace) = split(concat!(
            "antt: cache: lib.Old: elaborating (source changed)\n",
            "antt: cache: lib.A: loaded (when it was needed)\n",
            "antt: cache: lib.B: left unopened, and now refused (x): the check starts over\n",
            "antt: cache: lib.C: loaded (when it was needed)\n",
            "antt: cache: all told: loaded whole: 1 modules; this attempt is given up\n",
            "antt: cache: lib.D: loaded (when it was needed)\n",
            "antt: cache: lib.D: artifact refused: stale\n",
            "antt: cache: lib.E: elaborating (source changed)\n",
            "antt: cache: lib.E: loaded (when it was needed)\n",
            "antt: cache: lib.F: artifact encoded and written in 2.0 ms (1024 bytes)\n",
            "antt: cache: lib.G: loaded (when it was needed)\n",
            "antt: cache: lib.G: elaborating (its dependency changed)\n",
        ));
        assert!(log.is_empty());
        assert!(cache_hits(&trace).is_empty());
        assert_eq!(
            cache_rebuilt(&trace),
            BTreeSet::from(["lib.E", "lib.F", "lib.G"].map(str::to_owned))
        );
    }

    #[test]
    fn by_need_loading_counts_include_lower_modules() {
        let (log, trace) = split(concat!(
            "antt: cache: RattleGenerated.Prelude: loaded (888 of 25 kernel items, admitted on trust; the others when they are asked for)\n",
            "antt: cache: lib.A: loaded (3 of 1 kernel items, admitted on trust; the others when they are asked for)\n",
            "error: this hole needs a term\n"
        ));
        assert_eq!(log, "error: this hole needs a term\n");
        assert_eq!(
            cache_hits(&trace),
            BTreeSet::from(["RattleGenerated.Prelude", "lib.A"].map(str::to_owned))
        );
    }

    #[test]
    fn incomplete_counts_paths_and_quoted_outcomes_are_not_hits() {
        let forged = [
            "antt: cache: ../A: loaded (when it was needed)",
            "antt: cache: lib.A: loaded (03 of 1 kernel items, admitted on trust; the others when they are asked for)",
            "antt: cache: lib.A: loaded (3 of 18446744073709551616 kernel items, admitted on trust; the others when they are asked for)",
            "antt: cache: lib.A: loaded (-1 kernel items, admitted on trust)",
            "antt: cache: lib.A: loaded (1 kernel items, admitted on trust) extra",
            "antt: cache: lib.A: artifact refused: loaded (when it was needed)",
            "antt: cache: lib.A: stands as judged; unknown; not read",
        ];
        assert!(cache_hits(&forged.map(str::to_owned)).is_empty());
    }
}
