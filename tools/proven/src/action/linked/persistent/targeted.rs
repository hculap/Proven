//! Cold JSON and the current full binary aquery must describe exactly the
//! same configured graph. This is only a parser equivalence check. The caller
//! authenticates every original command, event, source, spawn and product.
//!
//! Scope: Bazel 9.3.1 Hello, observed in 50910822209 and 50920213675.
//! Every ID is renamed by a bijection. Configuration IDs also appear in
//! serialized Action rows and must remain identical. Only top-level table
//! order is irrelevant. Every nested list, edge, duplicate and scalar counts.
mod schema;
#[cfg(test)]
mod tests;
mod wire;

use crate::integrity::digest;
use schema::*;
use std::collections::{BTreeMap, BTreeSet};
use std::io;

type Result<T> = io::Result<T>;
type Numbers = BTreeMap<u32, u32>;
type Index = BTreeMap<u32, usize>;
const COLD: &str = "3fdade149357e464d908db93d754a25876151be60fac1fb5a38a91bf6ac406e7";

fn bad(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn require(valid: bool, message: &'static str) -> Result<()> {
    if valid { Ok(()) } else { Err(bad(message)) }
}

pub(super) struct Reference(Graph);

impl Reference {
    pub(super) fn cold(data: &[u8]) -> Result<Self> {
        require(digest(data) == COLD, "unapproved cold Hello graph")?;
        let mut graph = wire::json(data)?;
        sort(&mut graph);
        Ok(Self(graph))
    }
    pub(super) fn verify(&self, data: &[u8]) -> Result<()> {
        self.compare(wire::binary(data)?)
    }
    fn compare(&self, mut current: Graph) -> Result<()> {
        rename(&self.0, &mut current)?;
        sort(&mut current);
        require(
            self.0 == current,
            "different graph fields, references or multiplicities",
        )
    }
}

trait Identified: Clone + Ord {
    fn id(&self) -> u32;
    fn id_mut(&mut self) -> &mut u32;
}
macro_rules! identified {
    ($($kind:ty),+) => {$(
        impl Identified for $kind{
            fn id(&self)->u32{self.id}
            fn id_mut(&mut self)->&mut u32{&mut self.id}
        }
    )+};
}
identified!(
    Artifact,
    Target,
    DepSetOfFiles,
    Configuration,
    AspectDescriptor,
    RuleClass,
    PathFragment
);

fn index<T: Identified>(rows: &[T]) -> Result<Index> {
    let mut ids = Index::new();
    for (i, row) in rows.iter().enumerate() {
        require(
            row.id() != 0 && ids.insert(row.id(), i).is_none(),
            "missing or repeated ID",
        )?;
    }
    Ok(ids)
}

// Postorder over numbered references. Never recurse through an input chain.
fn ordered<T: Identified>(rows: &[T], edges: impl Fn(&T) -> &[u32]) -> Result<Vec<usize>> {
    let ids = index(rows)?;
    let mut finished = vec![0u8; rows.len()];
    let mut result = Vec::with_capacity(rows.len());
    for root in 0..rows.len() {
        let mut stack = vec![(root, false)];
        while let Some((at, done)) = stack.pop() {
            if done {
                finished[at] = 2;
                result.push(at);
            } else if finished[at] != 2 {
                require(finished[at] == 0, "cyclic graph")?;
                finished[at] = 1;
                stack.push((at, true));
                for parent in edges(&rows[at]) {
                    stack.push((
                        *ids.get(parent).ok_or_else(|| bad("dangling graph edge"))?,
                        false,
                    ));
                }
            }
        }
    }
    Ok(result)
}
fn parents(row: &PathFragment) -> &[u32] {
    if row.parent_id == 0 {
        &[]
    } else {
        std::slice::from_ref(&row.parent_id)
    }
}
fn bind<T: Identified>(left: &[T], right: &mut [T]) -> Result<Numbers> {
    let mut rows = BTreeMap::new();
    for r in left {
        let mut key = r.clone();
        *key.id_mut() = 0;
        require(rows.insert(key, r.id()).is_none(), "ambiguous graph anchor")?;
    }
    let mut ids = Numbers::new();
    for row in right {
        let source = row.id();
        require(source != 0, "missing source ID")?;
        *row.id_mut() = 0;
        let dest = rows
            .remove(row)
            .ok_or_else(|| bad("unmatched graph anchor"))?;
        *row.id_mut() = dest;
        require(ids.insert(source, dest).is_none(), "duplicate source ID")?;
    }
    require(rows.is_empty(), "missing graph anchors")?;
    Ok(ids)
}

fn replace(key: &mut u32, names: &Numbers) -> Result<()> {
    *key = *names.get(key).ok_or_else(|| bad("unmapped ID"))?;
    Ok(())
}
fn replace_all(keys: &mut [u32], names: &Numbers) -> Result<()> {
    for k in keys {
        replace(k, names)?;
    }
    Ok(())
}

fn paths(left: &[PathFragment], right: &mut [PathFragment]) -> Result<Numbers> {
    let mut anchors = BTreeMap::new();
    for r in left {
        require(
            anchors
                .insert((r.parent_id, r.label.clone()), r.id)
                .is_none(),
            "ambiguous path fragment",
        )?;
    }
    let mut ids = Numbers::new();
    for i in ordered(right, parents)? {
        let row = &mut right[i];
        if row.parent_id != 0 {
            replace(&mut row.parent_id, &ids)?;
        }
        let dest = anchors
            .remove(&(row.parent_id, row.label.clone()))
            .ok_or_else(|| bad("path fragment mismatch"))?;
        require(ids.insert(row.id, dest).is_none(), "duplicate path mapping")?;
        row.id = dest;
    }
    require(anchors.is_empty(), "missing path")?;
    Ok(ids)
}

fn signature(a: &Action) -> (&str, u32, u32, u32, &str) {
    (
        &a.action_key,
        a.target_id,
        a.configuration_id,
        a.primary_output_id,
        &a.mnemonic,
    )
}
fn pair_edges(todo: &mut Vec<(u32, u32)>, current: &[u32], origin: &[u32]) -> Result<()> {
    require(current.len() == origin.len(), "different edge count")?;
    todo.extend(current.iter().copied().zip(origin.iter().copied()));
    Ok(())
}

// Equal definitions are allowed. The incoming action and position uniquely
// determine the correspondence. Neither DAG can merge or split a shared node.
fn dependencies(left: &Graph, right: &mut Graph) -> Result<()> {
    let origin = index(&left.dep_set_of_files)?;
    let current = index(&right.dep_set_of_files)?;
    let mut roots = BTreeMap::new();
    for action in &left.actions {
        require(
            roots
                .insert(signature(action), &action.input_dep_set_ids)
                .is_none_or(|old| *old == action.input_dep_set_ids),
            "ambiguous input roots",
        )?;
    }
    let mut todo = Vec::new();
    for action in &right.actions {
        let inputs = roots
            .get(&signature(action))
            .ok_or_else(|| bad("unmatched action"))?;
        pair_edges(&mut todo, &action.input_dep_set_ids, inputs)?;
    }
    let mut ids = Numbers::new();
    let mut taken = BTreeSet::new();
    while let Some((from, to)) = todo.pop() {
        if let Some(key) = ids.get(&from) {
            require(*key == to, "changed dependency sharing")?;
            continue;
        }
        require(taken.insert(to), "multiple IDs merged")?;
        ids.insert(from, to);
        let a = *current
            .get(&from)
            .ok_or_else(|| bad("missing current edge"))?;
        let b = *origin.get(&to).ok_or_else(|| bad("missing origin edge"))?;
        pair_edges(
            &mut todo,
            &right.dep_set_of_files[a].transitive_dep_set_ids,
            &left.dep_set_of_files[b].transitive_dep_set_ids,
        )?;
    }
    require(
        ids.len() == current.len() && ids.len() == origin.len(),
        "unmapped depset",
    )?;
    for row in &mut right.dep_set_of_files {
        replace(&mut row.id, &ids)?;
        replace_all(&mut row.transitive_dep_set_ids, &ids)?;
    }
    for a in &mut right.actions {
        replace_all(&mut a.input_dep_set_ids, &ids)?;
    }
    Ok(())
}

fn rename(old: &Graph, new: &mut Graph) -> Result<()> {
    let classes = bind(&old.rule_classes, &mut new.rule_classes)?;
    for t in &mut new.targets {
        replace(&mut t.rule_class_id, &classes)?;
    }
    let targets = bind(&old.targets, &mut new.targets)?;
    let configs = bind(&old.configuration, &mut new.configuration)?;
    require(
        configs.iter().all(|(from, to)| from == to),
        "different configuration ID",
    )?;
    let aspects = bind(&old.aspect_descriptors, &mut new.aspect_descriptors)?;
    let paths = paths(&old.path_fragments, &mut new.path_fragments)?;
    for r in &mut new.artifacts {
        replace(&mut r.path_fragment_id, &paths)?;
    }
    let files = bind(&old.artifacts, &mut new.artifacts)?;
    for deps in &mut new.dep_set_of_files {
        replace_all(&mut deps.direct_artifact_ids, &files)?;
    }
    for a in &mut new.actions {
        replace(&mut a.target_id, &targets)?;
        replace(&mut a.configuration_id, &configs)?;
        replace_all(&mut a.aspect_descriptor_ids, &aspects)?;
        replace(&mut a.primary_output_id, &files)?;
        replace_all(&mut a.output_ids, &files)?;
    }
    dependencies(old, new)
}
fn sort(g: &mut Graph) {
    g.rule_classes.sort_unstable();
    g.targets.sort_unstable();
    g.configuration.sort_unstable();
    g.aspect_descriptors.sort_unstable();
    g.path_fragments.sort_unstable();
    g.artifacts.sort_unstable();
    g.dep_set_of_files.sort_unstable();
    g.actions.sort_unstable();
}
