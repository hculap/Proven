use super::{
    BTreeMap, Digests, LinkedProfile, Path, bad, capture::Capture, check, grammar::HARNESS, io,
};
use crate::action::{
    Action, BIN, COMPILER, ExpectedDiagnostic, FailureAction, TOOLS,
    archive::utc,
    direct_file,
    execution::{Spawn, check_spawn, checked_files, project, under},
    flags, hash_json,
};
use std::io::BufReader;

/// Pinned rattle/bazel/harness source files from the same upstream revision
/// as stdlib.json. They are extra source inputs, outside the checked logic.
fn harness_source(path: &str) -> Option<&'static str> {
    match path.strip_prefix(HARNESS)? {
        "plain.rt" => Some("cfd04eaf9ca4cd33e5d34b967744bd476bcfce43d920358a20d28b15c3c26391"),
        "protocol.rt" => Some("ea45650b4c73b7af26e05054eae94541f00778085694d0ca1a68d936c6a48b2e"),
        "with_io.rt" => Some("e820fb077cbc7a1007690b28212b8a1a3ab6f12205b9216a74c5f4870604f250"),
        "proofs/Lib.antt" => {
            Some("42249a2fd947612c876d528b49c2357ed312eb46bd0f3841087cc6fd88346e08")
        }
        _ => None,
    }
}

fn inputs(
    node: &Action,
    files: &Digests,
    sources: &Digests,
    profile: &LinkedProfile,
) -> io::Result<Digests> {
    let checked = flags(&node.arguments, "--checked-logic").next();
    if let Some(tree) = checked {
        let mut logic = BTreeMap::new();
        let mut external_sources = BTreeMap::new();
        project(&mut logic, tree, files, |p| under(p, tree))?;
        project(&mut external_sources, tree, files, |p| {
            p.starts_with("external/") && !p.starts_with(HARNESS)
        })?;
        check(
            logic.get(tree) == profile.library.logic.get(tree)
                && external_sources.get(tree) == profile.library.sources.get(tree),
            format!("unbound external logic input for {}", node.primary),
        )?;
    }
    let mut dependencies = Digests::new();
    for (path, hash) in files {
        let approved = if path == COMPILER {
            Some(profile.compiler.as_str())
        } else if path.starts_with(HARNESS) {
            harness_source(path)
        } else if checked.is_some_and(|tree| under(path, tree) || path.starts_with("external/")) {
            continue;
        } else if path.starts_with(TOOLS) {
            if path.ends_with(".theorem") {
                profile.library.theorems.get(path).map(String::as_str)
            } else {
                profile.library.products.get(path).map(String::as_str)
            }
        } else if path.starts_with(BIN) {
            dependencies.insert(path.clone(), hash.clone());
            continue;
        } else {
            sources.get(path).map(String::as_str)
        };
        check(
            approved == Some(hash),
            format!("unbound linked input {path}"),
        )?;
    }
    Ok(dependencies)
}

pub(super) struct Observed {
    pub actions: Vec<FailureAction>,
    pub products: Digests,
    pub runners: Vec<Spawn>,
    pub edges: BTreeMap<String, Digests>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Success,
    ExpectedGoal,
    ExpectedSyntax,
    ExpectedRecord,
    OrdinaryFailure,
}

pub(super) fn observe(
    log: &Path,
    capture: &Capture,
    profile: &LinkedProfile,
    previous: Option<&Digests>,
    rejection: Option<&ExpectedDiagnostic<'_>>,
) -> io::Result<Observed> {
    let mode = match rejection {
        None => Mode::Success,
        Some(ExpectedDiagnostic::Goal { .. }) => Mode::ExpectedGoal,
        Some(ExpectedDiagnostic::Syntax { .. }) => Mode::ExpectedSyntax,
        Some(ExpectedDiagnostic::ProofRecord { .. }) => Mode::ExpectedRecord,
    };
    measured(log, capture, profile, Base::Fresh(previous), mode)
}

/// Ordinary failed builds have no predeclared mutant or witness. Only
/// the three local compiler actions can fail, and the caller must check
/// the resulting pattern against the actual BEP and compiler transcripts.
pub(super) fn failed_program(
    log: &Path,
    capture: &Capture,
    profile: &LinkedProfile,
) -> io::Result<Observed> {
    measured(
        log,
        capture,
        profile,
        Base::Fresh(None),
        Mode::OrdinaryFailure,
    )
}

enum Base<'a> {
    /// Full fresh graph, with prior program products only for test harnesses.
    Fresh(Option<&'a Digests>),
    /// A sealed runtime from a previous successful full program.
    Runtime(super::resident::Bound<'a>),
}

pub(super) fn retained(
    log: &Path,
    capture: &Capture,
    profile: &LinkedProfile,
    bound: super::resident::Bound<'_>,
) -> io::Result<Observed> {
    measured(
        log,
        capture,
        profile,
        Base::Runtime(bound),
        retained_mode(capture)?,
    )
}

fn retained_mode(capture: &Capture) -> io::Result<Mode> {
    match capture.invocation.status.as_str() {
        "SUCCESS" => Ok(Mode::Success),
        "BUILD_FAILURE" => Ok(Mode::OrdinaryFailure),
        _ => Err(bad("unsupported retained build outcome")),
    }
}

// Called only after independently checking the program stream
// against the authenticated request. The bounded and original
// streaming deserializers share every typed and semantic check.
pub(super) fn peer(
    log: &Path,
    verified: Option<&[u8]>,
    capture: &Capture,
    profile: &LinkedProfile,
    runtime: Option<super::resident::Bound<'_>>,
) -> io::Result<Observed> {
    let Some(bytes) = verified else {
        return match runtime {
            Some(bound) => retained(log, capture, profile, bound),
            None => observe(log, capture, profile, None, None),
        };
    };
    let (base, mode) = match runtime {
        Some(bound) => (Base::Runtime(bound), retained_mode(capture)?),
        None => (Base::Fresh(None), Mode::Success),
    };
    let mut rows = serde_json::Deserializer::from_slice(bytes).into_iter::<Spawn>();
    reconcile(&mut rows, capture, profile, base, mode)
}

fn measured(
    log: &Path,
    capture: &Capture,
    profile: &LinkedProfile,
    base: Base<'_>,
    mode: Mode,
) -> io::Result<Observed> {
    let mut rows = serde_json::Deserializer::from_reader(BufReader::new(direct_file(log)?))
        .into_iter::<Spawn>();
    reconcile(&mut rows, capture, profile, base, mode)
}

fn reconcile(
    stream: &mut dyn Iterator<Item = serde_json::Result<Spawn>>,
    capture: &Capture,
    profile: &LinkedProfile,
    base: Base<'_>,
    mode: Mode,
) -> io::Result<Observed> {
    let mut actions = Vec::new();
    let mut products = Digests::new();
    let mut runners = Vec::new();
    let mut edges = BTreeMap::new();
    let mut start = BTreeMap::new();
    let mut remaining = capture.graph.required.clone();
    let (previous, harness) = match &base {
        Base::Fresh(prior) => (*prior, prior.is_some()),
        Base::Runtime(bound) => (Some(bound.remove_from(&mut remaining)?), false),
    };
    let lower = utc(&capture.invocation.start)?;
    let upper = utc(&capture.invocation.finish)?;
    let binary = &capture.graph.binary;
    for entry in stream {
        let mut row = entry?;
        if row.mnemonic == "TestRunner" {
            check(
                harness && runners.len() < 4,
                "unexpected test runner execution",
            )?;
            runners.push(row);
            continue;
        }
        row.listed_outputs.sort();
        let output = row
            .listed_outputs
            .iter()
            .find(|p| remaining.remove(*p))
            .ok_or_else(|| {
                bad(format!(
                    "unexpected or repeated local execution {}",
                    row.target_label
                ))
            })?
            .clone();
        let node = &capture.graph.actions[&output];
        let main = output == format!("{binary}.theorem");
        let tests = output == format!("{binary}.tests.theorem");
        let bodies = output == format!("{binary}.rtb");
        let failed = match mode {
            Mode::Success => false,
            // Both labels can check the same local definitions. A second
            // failure at validation requires the very same reviewed goal
            // and transcript, checked independently by failure::events.
            Mode::ExpectedGoal => main || (tests && row.exit_code == 1),
            Mode::ExpectedRecord => main || tests,
            Mode::ExpectedSyntax => main || tests || bodies,
            Mode::OrdinaryFailure => (main || tests || bodies) && row.exit_code == 1,
        };
        let instant = check_spawn(node, &row, &profile.compiler, failed)?;
        check(
            lower <= instant
                && instant <= upper
                && matches!(
                    row.runner.as_str(),
                    "processwrapper-sandbox" | "linux-sandbox"
                ),
            "linked execution outside invocation or sandbox",
        )?;
        let recorded = checked_files(row.inputs, &node.inputs)?;
        let local = inputs(node, &recorded, &capture.sources, profile)?;
        let actual = if failed {
            let cache = node
                .outputs
                .iter()
                .filter(|(_, tree)| **tree)
                .map(|(p, t)| (p.clone(), *t))
                .collect();
            checked_files(row.actual_outputs, &cache)?
        } else {
            checked_files(row.actual_outputs, &node.outputs)?
        };
        check(
            !actual
                .keys()
                .any(|k| node.outputs.get(k) == Some(&true) || k.ends_with(".verdict.axioms")),
            "invalid linked output",
        )?;
        if !failed {
            for (file, tree) in &node.outputs {
                if !tree {
                    check(
                        products
                            .insert(file.clone(), actual[file].clone())
                            .is_none()
                            && previous.is_none_or(|old| !old.contains_key(file)),
                        "duplicate linked product",
                    )?;
                    start.insert(file.clone(), instant);
                }
            }
        }
        edges.insert(output.clone(), local);
        actions.push(FailureAction {
            action_key: node.key.clone(),
            target: node.owner.clone(),
            mnemonic: node.mnemonic.clone(),
            output,
            input_count: recorded.len(),
            inputs_sha256: hash_json(&recorded)?,
            outputs: actual,
            runner: row.runner,
            exit_code: row.exit_code,
            metrics: row.metrics.ok_or_else(|| bad("missing metrics"))?,
        });
    }
    // With --keep_going, the validation theorem can be the sole failed
    // action. Its sibling program can reach publication in the same failed
    // build. Require every successful edge in that case, including equal
    // verdict and publication digests. Never use this for a mutation.
    let validation_only = mode == Mode::OrdinaryFailure
        && actions.iter().filter(|a| a.exit_code != 0).count() == 1
        && actions
            .iter()
            .any(|a| a.exit_code == 1 && a.output == format!("{binary}.tests.theorem"));
    if mode != Mode::Success && !validation_only {
        check(
            remaining.remove(binary) && remaining.remove(&format!("{binary}.verdict")),
            "failed build produced a verdict or publication",
        )?;
    }
    check(
        remaining.is_empty(),
        format!("missing linked execution {remaining:?}"),
    )?;
    for action in &actions {
        let child = utc(&action.metrics.start_time)?;
        for (path, hash) in &edges[&action.output] {
            if let Some(parent) = start.get(path) {
                check(
                    *parent <= child && products.get(path) == Some(hash),
                    format!("out-of-order or substituted linked edge {path}"),
                )?;
            } else {
                // Both harnesses and retained programs can depend on exact
                // previously measured runtime files only.
                check(
                    path.starts_with(&format!("{BIN}runtime/runtime."))
                        && previous.and_then(|rows| rows.get(path)) == Some(hash),
                    format!("unverified linked dependency {path}"),
                )?;
            }
        }
        if action.mnemonic == "RattlePublish" {
            let output = &action.output;
            check(
                products[output] == products[&format!("{output}.verdict")],
                "publication changed verdict bytes",
            )?;
            if !output.ends_with("_io_harness") {
                check(
                    products[output] != crate::action::digest(&[]),
                    "empty primary harness or program",
                )?;
            }
        }
    }
    actions.sort_by(|a, b| a.output.cmp(&b.output));
    Ok(Observed {
        actions,
        products,
        runners,
        edges,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn typed_spawn_stream_rejects_malformed_shapes_in_both_readers() {
        let row = r#"{"mnemonic":"RattleTheorem","listedOutputs":[],"actualOutputs":[],"targetLabel":"//app:hello","commandArgs":[],"environmentVariables":[],"inputs":[],"runner":"linux-sandbox","cacheHit":false,"status":"","exitCode":0,"metrics":null}"#;
        let compare = |s: &str, expected: Option<usize>| {
            let count = |stream: &mut dyn Iterator<Item = serde_json::Result<Spawn>>| {
                stream
                    .map(|row| row.map(|_| ()))
                    .collect::<Result<Vec<_>, _>>()
                    .ok()
                    .map(|rows| rows.len())
            };
            let bytes = s.as_bytes();
            assert_eq!(
                count(&mut serde_json::Deserializer::from_slice(bytes).into_iter()),
                expected
            );
            assert_eq!(
                count(
                    &mut serde_json::Deserializer::from_reader(BufReader::new(bytes)).into_iter()
                ),
                expected
            );
        };
        compare(row, Some(1));
        compare(&format!("{row}\n{row}\n"), Some(2));
        for invalid in [
            format!("[{row}]"),
            format!("{row}{{"),
            row.replace("false", "0"),
            row.replace("false", r#"false,"cacheHit":true"#),
            row.replace(r#""inputs":[]"#, r#""inputs":{}"#),
            row.replace(r#""exitCode":0"#, r#""exitCode":"0""#),
            row.replace(r#""targetLabel""#, r#""missingTarget""#),
        ] {
            compare(&invalid, None);
        }
    }
}
