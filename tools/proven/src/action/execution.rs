//! Reconcile the configured actions with Bazel 9's concatenated JSON spawns.
use super::{
    Action, COMPILER, Digests, Plan, TOOLS, bad, check, component, direct_file, flags, graph,
    hash_json, is_digest,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufReader};
use std::path::Path;

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Projection {
    pub count: usize,
    pub sha256: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Executed {
    pub action_key: String,
    pub target: String,
    pub mnemonic: String,
    pub configuration: u32,
    pub output: String,
    pub declared: Vec<String>,
    pub sha256: String,
    pub runner: String,
    pub cache_hit: bool,
    pub exit_code: i32,
    pub metrics: Metrics,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Metrics {
    pub start_time: String,
    #[serde(flatten)]
    pub details: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Execution {
    pub executed: Vec<Executed>,
    pub spawn_counts: BTreeMap<String, usize>,
    pub verdict_inputs: Digests,
    pub logic_inputs: BTreeMap<String, Projection>,
    pub logic_sources: BTreeMap<String, Projection>,
    pub library_inputs: BTreeMap<String, Digests>,
    pub verdict_sha256: String,
    pub published_sha256: String,
}

impl Execution {
    /// Compare all consumed library products to the four projections of
    /// an independently verified cold upstream build. The caller must
    /// authenticate those files and their common compiler/run first.
    pub fn verify_library(
        &self,
        logic: &BTreeMap<String, Projection>,
        sources: &BTreeMap<String, Projection>,
        products: &Digests,
        theorems: &Digests,
    ) -> io::Result<()> {
        check(
            &self.logic_inputs == logic && &self.logic_sources == sources,
            "different checked logic or sources",
        )?;
        for (consumer, inputs) in &self.library_inputs {
            for (file, hash) in inputs {
                check(
                    products.get(file) == Some(hash),
                    format!("unbound library input {file} for {consumer}"),
                )?;
            }
        }
        for (file, hash) in &self.verdict_inputs {
            if file.starts_with(TOOLS) {
                check(
                    theorems.get(file) == Some(hash),
                    format!("unbound library theorem {file}"),
                )?;
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct FileHash {
    pub hash_function_name: String,
    pub hash: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct FileRow {
    pub path: String,
    pub digest: Option<FileHash>,
    #[serde(default)]
    pub symlink_target_path: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Spawn {
    pub mnemonic: String,
    pub listed_outputs: Vec<String>,
    pub actual_outputs: Vec<FileRow>,
    pub target_label: String,
    pub command_args: Vec<String>,
    pub environment_variables: Vec<graph::Env>,
    pub inputs: Vec<FileRow>,
    pub runner: String,
    pub cache_hit: bool,
    pub status: String,
    pub exit_code: i32,
    pub metrics: Option<Metrics>,
}

pub(super) fn under(path: &str, directory: &str) -> bool {
    path == directory
        || path
            .strip_prefix(directory)
            .is_some_and(|s| s.starts_with('/'))
}

pub(super) fn project(
    out: &mut BTreeMap<String, Projection>,
    dir: &str,
    files: &Digests,
    filter: impl Fn(&str) -> bool,
) -> io::Result<()> {
    let selected: BTreeMap<_, _> = files.iter().filter(|(p, _)| filter(p)).collect();
    check(
        !selected.is_empty(),
        format!("missing tree or logic sources {dir}"),
    )?;
    let item = Projection {
        count: selected.len(),
        sha256: hash_json(&selected)?,
    };
    if let Some(old) = out.get(dir) {
        check(
            *old == item,
            format!("conflicting tree or logic sources {dir}"),
        )?;
    } else {
        out.insert(dir.to_owned(), item);
    }
    Ok(())
}

pub(super) fn checked_files(
    files: Vec<FileRow>,
    declared: &BTreeMap<String, bool>,
) -> io::Result<Digests> {
    let trees: Vec<_> = declared
        .iter()
        .filter_map(|(p, tree)| tree.then_some(p))
        .collect();
    let mut result = Digests::new();
    for row in files {
        let path = row.path;
        check(
            row.symlink_target_path.is_empty()
                && path.split('/').all(component)
                && (declared.contains_key(&path) || trees.iter().any(|tree| under(&path, tree))),
            format!("undeclared or indirect spawn file {path}"),
        )?;
        let hash = row
            .digest
            .ok_or_else(|| bad(format!("missing digest for {path}")))?;
        check(
            hash.hash_function_name == "SHA-256" && is_digest(&hash.hash),
            format!("invalid SHA-256 for {path}"),
        )?;
        check(
            result.insert(path, hash.hash).is_none(),
            "duplicate spawn file",
        )?;
    }
    for (name, tree) in declared {
        // Bazel may emit no rows for an empty output cache. Every checked
        // logic input tree is separately required to have a projection.
        check(
            *tree || result.contains_key(name),
            format!("missing spawn file {name}"),
        )?;
    }
    Ok(result)
}

pub(super) fn check_spawn(
    node: &Action,
    spawn: &Spawn,
    compiler: &str,
    failed: bool,
) -> io::Result<[u32; 7]> {
    let output = &node.primary;
    check(
        node.mnemonic == spawn.mnemonic
            && node.owner == spawn.target_label
            && node.arguments == spawn.command_args
            && node.outputs.keys().eq(spawn.listed_outputs.iter()),
        format!("wrong producer, arguments or outputs for {output}"),
    )?;
    graph::environment(&spawn.environment_variables, &node.mnemonic)?;
    check(
        !spawn.cache_hit
            && spawn.exit_code == i32::from(failed)
            && spawn.status == if failed { "NON_ZERO_EXIT" } else { "" }
            && matches!(
                spawn.runner.as_str(),
                "processwrapper-sandbox" | "linux-sandbox" | "local" | "standalone"
            ),
        format!("failed, cached or nonlocal execution {output}"),
    )?;
    let metrics = spawn
        .metrics
        .as_ref()
        .ok_or_else(|| bad(format!("missing execution time for {output}")))?;
    if node.mnemonic != "RattlePublish" {
        let mut items = spawn.inputs.iter().filter(|r| r.path == COMPILER);
        let receipt = items.next().and_then(|r| r.digest.as_ref());
        check(
            items.next().is_none()
                && receipt.is_some_and(|h| h.hash_function_name == "SHA-256" && h.hash == compiler),
            format!("wrong compiler for {output}"),
        )?;
    }
    super::archive::utc(&metrics.start_time)
}

impl Plan {
    /// Require each mandatory action to have run locally in the supplied
    /// spawn log. The caller supplies the pre-build map from [Plan::sources]
    /// and an authenticated compiler SHA-256. Other input files are retained
    /// as projections for checking against independent library receipts.
    pub fn execution(
        &self,
        log: &Path,
        sources: &Digests,
        compiler_sha256: &str,
    ) -> io::Result<Execution> {
        check(is_digest(compiler_sha256), "untrusted compiler digest")?;
        check(
            self.source_paths.iter().eq(sources.keys()) && sources.values().all(|v| is_digest(v)),
            "wrong source digest set",
        )?;
        let mut observed = BTreeMap::new();
        let mut seen = BTreeSet::new();
        let mut inputs = BTreeMap::new();
        let mut produced = Digests::new();
        let mut started = BTreeMap::new();
        let mut executed = Vec::new();
        let mut logic_inputs = BTreeMap::new();
        let mut logic_sources = BTreeMap::new();
        let mut library_inputs = BTreeMap::new();
        let mut shared = Digests::new();
        let program = self.program();
        let protected: BTreeSet<_> = program
            .iter()
            .flat_map(|node| node.outputs.keys())
            .collect();
        let stream = serde_json::Deserializer::from_reader(BufReader::new(direct_file(log)?))
            .into_iter::<Spawn>();
        for row in stream {
            let mut spawn = row?;
            *observed.entry(spawn.mnemonic.clone()).or_default() += 1;
            let outputs = || {
                spawn
                    .listed_outputs
                    .iter()
                    .chain(spawn.actual_outputs.iter().map(|r| &r.path))
            };
            check(
                !outputs().any(|out| out.ends_with(".verdict.axioms")),
                "executed axiom output",
            )?;
            let touches_program = outputs().any(|out| protected.iter().any(|p| under(out, p)));
            if !spawn.mnemonic.starts_with("Rattle") {
                check(
                    !touches_program,
                    "non-Rattle producer of a required artifact",
                )?;
                continue;
            }
            spawn.listed_outputs.sort();
            let node = spawn
                .listed_outputs
                .iter()
                .find_map(|p| self.actions.get(p))
                .ok_or_else(|| bad(format!("unplanned Rattle execution {}", spawn.mnemonic)))?;
            let instant = check_spawn(node, &spawn, compiler_sha256, false)?;
            let out = &node.primary;
            check(seen.insert(out), format!("multiple executions of {out}"))?;
            if !protected.contains(out) {
                check(
                    !touches_program,
                    "unrelated producer of a required artifact",
                )?;
                continue;
            }
            started.insert(out, instant);
            let actual = checked_files(spawn.actual_outputs, &node.outputs)?;
            let recorded = checked_files(spawn.inputs, &node.inputs)?;
            for (file, hash) in &recorded {
                if let Some(expected) = sources.get(file) {
                    check(
                        expected == hash,
                        format!("different source bytes for {file}"),
                    )?;
                }
                if let Some(old) = shared.insert(file.clone(), hash.clone()) {
                    check(old == *hash, format!("conflicting inputs for {file}"))?;
                }
            }
            for tree in flags(&node.arguments, "--checked-logic") {
                project(&mut logic_inputs, tree, &recorded, |p| under(p, tree))?;
                project(&mut logic_sources, tree, &recorded, |p| {
                    p.starts_with("external/")
                })?;
            }
            if node.mnemonic != "RattlePublish" {
                library_inputs.insert(
                    out.clone(),
                    recorded
                        .iter()
                        .filter(|(p, _)| {
                            p.starts_with(TOOLS)
                                && p.as_str() != COMPILER
                                && node.inputs.get(*p) == Some(&false)
                        })
                        .map(|(p, d)| (p.clone(), d.clone()))
                        .collect(),
                );
            }
            let sha256 = actual
                .get(out)
                .ok_or_else(|| bad(format!("missing result for {out}")))?
                .clone();
            produced.insert(out.clone(), sha256.clone());
            inputs.insert(out, recorded);
            executed.push(Executed {
                action_key: node.key.clone(),
                target: node.owner.clone(),
                mnemonic: node.mnemonic.clone(),
                configuration: node.configuration,
                output: out.clone(),
                declared: spawn.listed_outputs,
                sha256,
                runner: spawn.runner,
                cache_hit: spawn.cache_hit,
                exit_code: spawn.exit_code,
                metrics: spawn.metrics.ok_or_else(|| bad("missing metrics"))?,
            });
        }
        for node in program {
            check(
                inputs.contains_key(&node.primary),
                format!("missing execution {}", node.primary),
            )?;
        }
        let [theorem, verdict, publish, _, bodies] = program;
        for (parent, child) in [(theorem, verdict), (bodies, verdict), (verdict, publish)] {
            check(
                started[&parent.primary] <= started[&child.primary],
                format!(
                    "out-of-order execution {} before {}",
                    child.primary, parent.primary
                ),
            )?;
            check(
                inputs[&child.primary].get(&parent.primary) == Some(&produced[&parent.primary]),
                format!(
                    "different bytes on edge {} to {}",
                    parent.primary, child.primary
                ),
            )?;
        }
        let verdict_inputs = self
            .linked
            .iter()
            .map(|p| (p.clone(), inputs[&verdict.primary][p].clone()))
            .collect();
        let verdict_sha256 = produced[&verdict.primary].clone();
        let published_sha256 = produced[&publish.primary].clone();
        check(
            verdict_sha256 == published_sha256,
            "publication changed verdict bytes",
        )?;
        executed.sort_by(|a, b| a.output.cmp(&b.output));
        Ok(Execution {
            executed,
            spawn_counts: observed,
            verdict_inputs,
            logic_inputs,
            logic_sources,
            library_inputs,
            verdict_sha256,
            published_sha256,
        })
    }
}

/// Resolve every rejected-build input against an approved snapshot, compiler,
/// library product or a checked logic tree. No verdict is expected here.
fn rejected_inputs(
    node: &Action,
    recorded: &Digests,
    sources: &Digests,
    expected: &super::FailureExpectation<'_>,
) -> io::Result<()> {
    let checked = flags(&node.arguments, "--checked-logic").next();
    if let Some(tree) = checked {
        let mut logic = BTreeMap::new();
        let mut external_sources = BTreeMap::new();
        project(&mut logic, tree, recorded, |p| under(p, tree))?;
        project(&mut external_sources, tree, recorded, |p| {
            p.starts_with("external/")
        })?;
        check(
            logic.get(tree) == expected.library.logic.get(tree)
                && external_sources.get(tree) == expected.library.sources.get(tree),
            "different checked logic or sources",
        )?;
    }
    for (path, hash) in recorded {
        let approved = if path == COMPILER {
            Some(expected.compiler_sha256)
        } else if let Some(source) = sources.get(path) {
            Some(source.as_str())
        } else if checked.is_some_and(|tree| under(path, tree) || path.starts_with("external/")) {
            continue;
        } else {
            expected.library.products.get(path).map(String::as_str)
        };
        check(
            approved == Some(hash),
            format!("unbound rejection input {path}"),
        )?;
    }
    Ok(())
}

/// A warm mutation build executes exactly the body and both theorem actions.
/// The failing program theorem may write incidental cache entries. It must
/// not produce its declared primary output, a verdict or a publication.
pub(super) fn rejected(
    plan: &Plan,
    bundle: &Path,
    sources: &Digests,
    expected: &super::FailureExpectation<'_>,
    invocation: &super::Invocation,
) -> io::Result<Vec<super::FailureAction>> {
    use super::{ExpectedDiagnostic, FailureAction, archive::utc};
    let [theorem, _, _, validation, bodies] = plan.program();
    let syntax = matches!(expected.diagnostic, ExpectedDiagnostic::Syntax { .. });
    let record = matches!(expected.diagnostic, ExpectedDiagnostic::ProofRecord { .. });
    let mut remaining = BTreeMap::from([
        (&theorem.primary, (theorem, true)),
        (&validation.primary, (validation, syntax || record)),
        (&bodies.primary, (bodies, syntax)),
    ]);
    let mut actions = Vec::new();
    let lower = utc(&invocation.start)?;
    let upper = utc(&invocation.finish)?;
    let stream = serde_json::Deserializer::from_reader(BufReader::new(direct_file(
        &bundle.join("spawns.json"),
    )?))
    .into_iter::<Spawn>();
    for row in stream {
        let mut spawn = row?;
        spawn.listed_outputs.sort();
        let (node, failed) = spawn
            .listed_outputs
            .iter()
            .find_map(|p| remaining.remove(p))
            .ok_or_else(|| bad("unexpected or repeated failed-build action"))?;
        let instant = check_spawn(node, &spawn, expected.compiler_sha256, failed)?;
        check(
            lower <= instant && instant <= upper,
            "execution outside rejected invocation",
        )?;
        check(
            matches!(
                spawn.runner.as_str(),
                "processwrapper-sandbox" | "linux-sandbox"
            ),
            "unsandboxed failed action",
        )?;
        let inputs = checked_files(spawn.inputs, &node.inputs)?;
        rejected_inputs(node, &inputs, sources, expected)?;
        let outputs = if failed {
            let cache = node
                .outputs
                .iter()
                .filter(|(_, tree)| **tree)
                .map(|(p, t)| (p.clone(), *t))
                .collect::<BTreeMap<_, _>>();
            let observed = checked_files(spawn.actual_outputs, &cache)?;
            check(
                !observed
                    .keys()
                    .any(|k| cache.contains_key(k) || k.ends_with(".verdict.axioms")),
                "invalid partial output",
            )?;
            observed
        } else {
            checked_files(spawn.actual_outputs, &node.outputs)?
        };
        actions.push(FailureAction {
            action_key: node.key.clone(),
            target: node.owner.clone(),
            mnemonic: node.mnemonic.clone(),
            output: node.primary.clone(),
            input_count: inputs.len(),
            inputs_sha256: hash_json(&inputs)?,
            outputs,
            runner: spawn.runner,
            exit_code: spawn.exit_code,
            metrics: spawn.metrics.ok_or_else(|| bad("missing metrics"))?,
        });
    }
    check(remaining.is_empty(), "incomplete rejected-build actions")?;
    actions.sort_by(|a, b| a.output.cmp(&b.output));
    Ok(actions)
}
