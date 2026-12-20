//! Decode aquery's numbered path fragments and transitive depsets. Compare
//! external edges against the protected policy captured for the pinned SDK.

use super::{
    COMPILER, Digests, MALLOC, bad, check, component, external, flags, hash_json, is_digest,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;

type Id = u32;
type Artifacts = BTreeMap<String, bool>;

/// One configured action. Artifact maps use `true` for Bazel tree artifacts.
/// Retain the graph as well as this projection for later independent review.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Action {
    pub owner: String,
    pub mnemonic: String,
    pub key: String,
    pub configuration: Id,
    pub arguments: Vec<String>,
    pub inputs: Artifacts,
    pub outputs: Artifacts,
    pub primary: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Graph {
    targets: Vec<Target>,
    configuration: Vec<Configuration>,
    path_fragments: Vec<Fragment>,
    artifacts: Vec<Artifact>,
    dep_set_of_files: Vec<DepSet>,
    actions: Vec<Node>,
}

#[derive(Deserialize)]
struct Target {
    id: Id,
    label: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Configuration {
    id: Id,
    mnemonic: String,
    platform_name: String,
    checksum: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Fragment {
    id: Id,
    label: String,
    parent_id: Option<Id>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Artifact {
    id: Id,
    path_fragment_id: Id,
    #[serde(default)]
    is_tree_artifact: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DepSet {
    id: Id,
    #[serde(default)]
    direct_artifact_ids: Vec<Id>,
    #[serde(default)]
    transitive_dep_set_ids: Vec<Id>,
}

#[derive(Deserialize, Serialize)]
pub(super) struct Env {
    #[serde(alias = "name")]
    pub key: String,
    // aquery omits empty strings on unrelated Cargo metadata actions.
    #[serde(default)]
    pub value: String,
}

pub(super) fn environment(env: &[Env], step: &str) -> io::Result<()> {
    let ok = if step == "RattlePublish" {
        env.is_empty()
    } else {
        matches!(env, [item] if item.key == "GLIBC_TUNABLES" && item.value == MALLOC)
    };
    check(ok, format!("unexpected environment on {step}"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Node {
    target_id: Id,
    mnemonic: String,
    #[serde(default)]
    action_key: String,
    #[serde(default)]
    configuration_id: Id,
    #[serde(default)]
    execution_platform: String,
    #[serde(default)]
    arguments: Vec<String>,
    #[serde(default)]
    environment_variables: Vec<Env>,
    #[serde(default)]
    execution_info: Vec<Env>,
    #[serde(default)]
    param_files: Vec<serde::de::IgnoredAny>,
    #[serde(default)]
    input_dep_set_ids: Vec<Id>,
    output_ids: Vec<Id>,
    #[serde(default)]
    primary_output_id: Id,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Library {
    proof_actions: Digests,
    logic: Vec<String>,
}

#[derive(Deserialize)]
struct Edges {
    application: Digests,
    rattle: Digests,
}

fn index<T>(values: Vec<T>, id: impl Fn(&T) -> Id) -> io::Result<BTreeMap<Id, T>> {
    let mut result = BTreeMap::new();
    for row in values {
        let key = id(&row);
        check(
            key != 0 && result.insert(key, row).is_none(),
            "invalid or duplicate graph ID",
        )?;
    }
    Ok(result)
}

fn lookup<T>(values: &BTreeMap<Id, T>, key: Id) -> io::Result<&T> {
    values
        .get(&key)
        .ok_or_else(|| bad(format!("missing graph ID {key}")))
}

fn artifacts(
    fragments: Vec<Fragment>,
    files: Vec<Artifact>,
) -> io::Result<BTreeMap<Id, (String, bool)>> {
    let fragments = index(fragments, |p| p.id)?;
    let mut result = BTreeMap::new();
    let mut names = BTreeSet::new();
    for row in files {
        let mut parts = Vec::new();
        let mut next = Some(row.path_fragment_id);
        let mut seen = BTreeSet::new();
        while let Some(id) = next {
            let item = lookup(&fragments, id)?;
            check(
                seen.insert(id) && component(&item.label),
                "cyclic or invalid graph path",
            )?;
            parts.push(item.label.as_str());
            next = item.parent_id;
        }
        parts.reverse();
        let path = parts.join("/");
        check(
            !path.ends_with(".verdict.axioms"),
            "axiom artifact declared",
        )?;
        check(names.insert(path.clone()), "overlapping artifact paths")?;
        check(
            row.id != 0
                && result
                    .insert(row.id, (path, row.is_tree_artifact))
                    .is_none(),
            "duplicate artifact ID",
        )?;
    }
    Ok(result)
}

// Iterative, memoized expansion. Never recurse on an untrusted ID chain.
fn expand(sets: Vec<DepSet>) -> io::Result<BTreeMap<Id, BTreeSet<Id>>> {
    let nodes = index(sets, |v| v.id)?;
    let mut result = BTreeMap::<Id, BTreeSet<Id>>::new();
    let mut active = BTreeSet::new();
    for root in nodes.keys() {
        let mut stack = vec![(*root, false)];
        while let Some((id, finish)) = stack.pop() {
            if result.contains_key(&id) {
                continue;
            }
            let node = lookup(&nodes, id)?;
            if finish {
                let mut files: BTreeSet<_> = node.direct_artifact_ids.iter().copied().collect();
                for child in &node.transitive_dep_set_ids {
                    files.extend(lookup(&result, *child)?);
                }
                result.insert(id, files);
                active.remove(&id);
            } else {
                check(active.insert(id), "cyclic graph depset")?;
                stack.push((id, true));
                stack.extend(node.transitive_dep_set_ids.iter().map(|n| (*n, false)));
            }
        }
    }
    Ok(result)
}

/// Pinned upstream proof exclusions checked in configured action arguments.
pub fn exclusions() -> BTreeMap<&'static str, &'static [&'static str]> {
    BTreeMap::from([
        (
            "core",
            [
                "any-outline-unproved",
                "mem-unproved",
                "object-unproved",
                "slice-disjoint-unproved",
            ]
            .as_slice(),
        ),
        (
            "alloc",
            ["alloc-unproved", "object-unproved", "vec-unproved"].as_slice(),
        ),
        (
            "std",
            [
                "error-unproved",
                "object-unproved",
                "rc-object-counts-unproved",
                "string-unproved",
                "sync-arc-object-counts-unproved",
            ]
            .as_slice(),
        ),
    ])
}

fn coverage(owner: &str, step: &str, args: &[String]) -> io::Result<()> {
    check(step != "RattleTake", "precomputed proof substituted")?;
    for arg in args {
        let flag = arg.split('=').next().unwrap_or_default();
        check(
            !matches!(
                flag,
                "--unproved" | "--axiom" | "--only" | "--foreign" | "--no-check" | "--partial"
            ) && !arg.starts_with("--unproved-module=")
                && !arg.contains("checked.sh")
                && !arg.contains("/build/checked/"),
            format!("forbidden action option {arg}"),
        )?;
    }
    let mut expected = &[][..];
    if step == "RattleTheorem" {
        for (lib, items) in exclusions() {
            let target = format!("@@rattle+//library/{lib}:{lib}");
            if owner == target || owner == format!("{target}.tests") {
                expected = items;
            }
        }
    }
    check(
        args.last().is_none_or(|v| v != "--unproved-module")
            && flags(args, "--unproved-module").eq(expected.iter().copied()),
        format!("unexpected module coverage for {owner} {step}"),
    )
}

pub(super) struct Configured {
    pub actions: BTreeMap<String, Action>,
    pub checksum: String,
    pub logic: Vec<String>,
}

pub(super) fn configure(bytes: &[u8], label: &str) -> io::Result<Configured> {
    decode(bytes, label, None)
}

/// A separate set of approved local producers for the two-crate profile.
/// The linked grammar verifies the exact local action edges and arguments.
pub(super) fn linked(bytes: &[u8], owners: &BTreeSet<String>) -> io::Result<Configured> {
    decode(bytes, "", Some(owners))
}

fn decode(bytes: &[u8], label: &str, owners: Option<&BTreeSet<String>>) -> io::Result<Configured> {
    let graph: Graph = serde_json::from_slice(bytes)?;
    let library: Library =
        serde_json::from_slice(include_bytes!("../../../../toolchain/stdlib.json"))?;
    let edges: Edges = serde_json::from_slice(include_bytes!("../../../../toolchain/edges.json"))?;
    let targets = index(graph.targets, |v| v.id)?;
    let configs = index(graph.configuration, |v| v.id)?;
    let files = artifacts(graph.path_fragments, graph.artifacts)?;
    let sets = expand(graph.dep_set_of_files)?;
    let mut producers = BTreeMap::new();
    for node in &graph.actions {
        for id in &node.output_ids {
            *producers.entry(*id).or_insert(0usize) += 1;
        }
    }
    let mut actions = BTreeMap::new();
    let mut keys = BTreeSet::new();
    let mut measured = Digests::new();
    let mut dependencies = Digests::new();
    let mut common = None;
    for node in graph.actions.into_iter().filter(|n| {
        n.mnemonic.starts_with("Rattle") || (owners.is_some() && n.mnemonic == "TestRunner")
    }) {
        let owner = lookup(&targets, node.target_id)?.label.clone();
        let step = node.mnemonic;
        let config = lookup(&configs, node.configuration_id)?;
        check(
            config.mnemonic == "k8-fastbuild"
                && config.platform_name == "k8"
                && is_digest(&config.checksum)
                && node.execution_platform == "@@platforms//host:host"
                && if step == "TestRunner" {
                    // aquery has a distinct top-level runner configuration.
                    config.checksum
                        == "46fd4fde3383b146da3c6f90c7fab8d20ef047f50feac118ea922e9a8c7ef776"
                } else {
                    *common.get_or_insert(config.id) == config.id
                },
            "unexpected configuration",
        )?;
        // The two pinned Bazel TestRunner actions use the same strategy key
        // even though their command, runfiles and outputs are different.
        // Keep Rattle action keys unique and separately pin the strategy.
        if step == "TestRunner" {
            check(
                node.action_key
                    == "d9fe26ccae2a2d7285499ee7d0e8fd5c96304c83a8c041cd2092b2e4e1280a10",
                "unexpected test runner key",
            )?;
        } else {
            check(
                is_digest(&node.action_key) && keys.insert(node.action_key.clone()),
                "invalid or duplicate action key",
            )?;
        }
        coverage(&owner, &step, &node.arguments)?;
        if step == "TestRunner" {
            check(
                matches!(node.environment_variables.as_slice(), [item]
                    if item.key == "PATH" && item.value == "/bin:/usr/bin:/usr/local/bin"),
                "unexpected test environment",
            )?;
        } else {
            environment(&node.environment_variables, &step)?;
        }
        // The pinned rules use executionInfo only for resource scheduling.
        // Reject overrides such as no-sandbox or requires-network.
        for item in &node.execution_info {
            let amount = item
                .key
                .strip_prefix("cpu:")
                .or_else(|| item.key.strip_prefix("resources:memory:"));
            check(
                item.value.is_empty()
                    && amount.is_some_and(|s| s.parse::<u32>().is_ok_and(|v| v > 0)),
                format!("unexpected execution property {} on {step}", item.key),
            )?;
        }
        check(
            node.param_files.is_empty(),
            "unrecognized Rattle parameter file",
        )?;
        let mut inputs = Artifacts::new();
        for set in node.input_dep_set_ids {
            for id in lookup(&sets, set)? {
                let file = lookup(&files, *id)?;
                inputs.insert(file.0.clone(), file.1);
            }
        }
        if !matches!(step.as_str(), "RattlePublish" | "TestRunner") {
            check(
                inputs.get(COMPILER) == Some(&false),
                format!("missing compiler on {owner} {step}"),
            )?;
        }
        let primary = lookup(&files, node.primary_output_id)?.0.clone();
        check(
            node.output_ids.contains(&node.primary_output_id),
            "invalid primary output",
        )?;
        let mut outputs = Artifacts::new();
        for id in node.output_ids {
            check(producers.get(&id) == Some(&1), "multiple graph producers")?;
            let file = lookup(&files, id)?;
            outputs.insert(file.0.clone(), file.1);
        }
        if owner.starts_with("@@rattle+//") {
            let body = (
                &node.arguments,
                inputs.iter().collect::<Vec<_>>(),
                outputs.iter().collect::<Vec<_>>(),
                &node.environment_variables,
            );
            dependencies.insert(primary.clone(), hash_json(&(&owner, &step, body))?);
            if matches!(
                step.as_str(),
                "RattleLogic" | "RattleTheorem" | "RattleContracts" | "RattleTyping"
            ) {
                measured.insert(
                    primary.clone(),
                    hash_json(&(&owner, &step, &node.arguments))?,
                );
            }
        } else {
            check(
                owners.map_or_else(
                    || owner == label || owner == format!("{label}.tests"),
                    |allowed| allowed.contains(&owner),
                ),
                format!("unexpected Rattle owner {owner}"),
            )?;
            let script = format!("{}.sh", owner.trim_start_matches("//").replace(':', "/"));
            let prefix = match step.as_str() {
                "RattleBodies" => [COMPILER, "bodies"],
                "RattleObject" => [COMPILER, "object"],
                "RattleInterface" => [COMPILER, "interface"],
                "RattleMir" => [COMPILER, "mir"],
                "RattleTestList" => [COMPILER, "test-list"],
                "RattleContracts" => [COMPILER, "contracts"],
                "RattleTheorem" => [COMPILER, "theorem"],
                "RattleVerdict" if owners.is_some() || owner == label => [COMPILER, "verdict"],
                "RattlePublish" if owners.is_some() || owner == label => ["/bin/bash", "-c"],
                "RattleTyping" if owners.is_some() => [COMPILER, "typing"],
                "TestRunner" if owners.is_some() => {
                    ["external/bazel_tools/tools/test/test-setup.sh", &script]
                }
                _ => return Err(bad(format!("unexpected application step {owner} {step}"))),
            };
            check(
                node.arguments.get(..2).is_some_and(|p| p == prefix),
                format!("unexpected command on {step}"),
            )?;
            if owners.is_none()
                && let Some(expected) = edges.application.get(&step)
            {
                let deps: Vec<_> = inputs.iter().filter(|(p, _)| external(p)).collect();
                check(
                    hash_json(&("external", &step, deps))? == *expected,
                    format!("changed external inputs on {step}"),
                )?;
            }
        }
        let action = Action {
            owner,
            mnemonic: step,
            key: node.action_key,
            configuration: node.configuration_id,
            arguments: node.arguments,
            inputs,
            outputs,
            primary: primary.clone(),
        };
        check(
            actions.insert(primary, action).is_none(),
            "repeated action output",
        )?;
    }
    check(
        dependencies == edges.rattle,
        "changed upstream action dependencies",
    )?;
    check(
        measured == library.proof_actions,
        "unexpected standard library proof graph",
    )?;
    let checksum = lookup(
        &configs,
        common.ok_or_else(|| bad("missing Rattle configuration"))?,
    )?
    .checksum
    .clone();
    Ok(Configured {
        actions,
        checksum,
        logic: library.logic,
    })
}
