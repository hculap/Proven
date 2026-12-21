"""Add timing probes to private copies of the Rattle and AnTT sources.

No build or cache identifiers are overridden. These binaries are for timing
only and require their own newly built modules, proofs and checked logic.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parent))

from phases import insert, load, project

FACADE = Path("compiler/antt-facade/src/check.rs")
ELAB = Path("../antt/crates/antt-elab/src/session/checks.rs")
LOOP = ELAB.with_name("checking.rs")

CLOCK = """
fn observe_proven_phase(label: &str) {
    use std::io::Write;
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    if std::env::var_os("PROVEN_PHASES").is_some() {
        let start = START.get_or_init(std::time::Instant::now);
        let _ = writeln!(std::io::stderr().lock(), "timing PREFIX {} {}", start.elapsed().as_nanos(), label);
    }
}
"""

LISTENER = """
        // Record individual declarations on the first cold, isolated check, too.
        // This is the native CheckOptions default. No change to checking or acceptance.
        if std::env::var_os("PROVEN_DECLS").is_some() {
            options.keeps_records = |_, _| true;
        }
        if std::env::var_os("PROVEN_PHASES").is_some() {
            use antt_elab::session::{Event, Progress};
            options.progress = Some(Progress::to(|event| {
                match event {
                    Event::Begun { module } => observe_proven_phase(&format!("begin {module}")),
                    Event::Done { module, to_come, .. } =>
                        observe_proven_phase(&format!("done {module} {to_come}")),
                    Event::StartsOver => observe_proven_phase("restart"),
                }
            }));
        }
        observe_proven_phase("check_modules");
"""
SUMMARY = """
        observe_proven_phase("modules_checked");
        if std::env::var_os("PROVEN_PHASES").is_some() {
            let mut origins = std::collections::BTreeMap::new();
            for entry in &checked.modules {
                *origins.entry(entry.origin_name()).or_insert(0_u64) += 1;
            }
            observe_proven_phase(&format!("origins {origins:?}"));
        }
"""


def instrument(path, pin, prefix, marks):
    body = load(path, pin)
    for anchor, label in marks:
        indent = anchor[: len(anchor) - len(anchor.lstrip())]
        body = insert(body, anchor, f'{indent}observe_proven_phase("{label}");\n')
    return body + CLOCK.replace("PREFIX", prefix)


def once(text, key, value):
    if text.count(key) != 1:
        raise ValueError(f"unreviewed anchor {key}")
    return text.replace(key, value)


def timing():
    if not Path("../.disposable-observer").is_file() or Path("../.git").exists():
        raise SystemExit("requires an isolated projection")
    project(discard=False)
    facade = instrument(
        FACADE,
        "3044b2409ad92cccd6e9adff51800a22f5694fd48aaeb90bcb0684d1326b72b0",
        "facade",
        [
            ("    let fail = |message: String|", "run"),
            ("    project.share_roots();", "share_roots"),
            ("    let filed = Filed::needed_by", "checks_complete"),
            ("    let undivided = definition_count", "divide"),
            ("    let (attempts, folder) =", "prepare"),
            ("    let attempt = begin(", "begin"),
            ("    let hashed = project.hashed.clone()", "wait_for_damage_check"),
            ("    let mut attempt = attempt?", "integrity"),
            ("    let (leaves, homes) =", "errors"),
            ("    let items = KernelItems::of", "computed"),
            ("    let parts = std::mem::take", "export"),
            ("    Ok(Accepted {", "finish"),
        ],
    )
    key = "fn new(project: &mut Project, options: CheckOptions)"
    facade = once(facade, key, key.replace("options:", "mut options:"))
    key = "        let checked = check_modules(&roots, &mut resolver, options).map_err(|it| it.to_string())?;"
    FACADE.write_text(once(facade, key, LISTENER + key + SUMMARY))

    session = instrument(
        ELAB,
        "dd06f65a0a339059ca4c8d2912afd9feb40014cef460aee59b309fe9032c7c6e",
        "session",
        [
            ("    let (first_attempt, passed_over) =", "enter"),
            ("    let leave_unopened =", "prelude"),
            ("    let (mut graph, mut loaded, mut asked) =", "load"),
            ("    let goes_by_the_record =", "record"),
            (
                "    let Elaborated {\n        globals,\n        mut table,",
                "elaborating",
            ),
            ("    if more.is_some_and(held::More::has_handed_over)", "elaborated"),
            ("    #[cfg(antt_second_reading)]\n    let globals = crate::second_reading::modules_are_checked", "review"),
            ("    let stood = match (front, &opts.cache)", "cache"),
            ("    let carried = opts.carry.as_ref().map", "carry"),
            ("    let done = std::mem::take(&mut graph.done);", "finalizing"),
            ("    drop(scope_globals);", "release"),
        ],
    )
    ELAB.write_text(session)
    body = instrument(
        LOOP,
        "ce3195ae77303f2821172a218daf407348cc87b87b5953513d27ea40e4fcdddf",
        "iteration",
        [
            ("    graph.asks_anew_what_is_passed_on(resolve, opts);", "recheck"),
            ("    let mut it = Checking {", "schedule"),
            ("        while it.a_turn(graph)", "start"),
            ("        if !it.hands_over(graph)", "complete"),
        ],
    )
    LOOP.write_text(body)


if __name__ == "__main__":
    timing()
