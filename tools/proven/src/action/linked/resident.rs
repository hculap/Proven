//! Explicit origin of the six runtime actions in a retained Bazel workspace.
//!
//! Issuance requires a sealed, all-fresh program. The live controller must
//! authenticate the SDK, upstream receipt, workspace, server, process and
//! observer before creating the session key and again on every transition.
//! Nothing in this module accepts a deserialized receipt as authority.
//! Historical runtime rows never become current invocation rows.

use super::{
    BTreeSet, Digests, LinkedPlan, LinkedProfile, LinkedProgram, bad, capture::Capture, check,
};
use crate::action::{BIN, archive::utc, hash_json, is_digest};
use serde::Serialize;
use std::io;

const RUNTIME: [&str; 6] = [
    ".rtb",
    ".rti",
    ".contracts",
    ".theorem",
    ".tests.theorem",
    ".typing",
];
const APP: [&str; 5] = [".rtb", ".theorem", ".tests.theorem", ".verdict", ""];

fn runtime_paths() -> BTreeSet<String> {
    RUNTIME
        .into_iter()
        .map(|suffix| format!("{BIN}runtime/runtime{suffix}"))
        .collect()
}

fn roster(graph: &LinkedPlan, profile: &LinkedProfile) -> io::Result<Digests> {
    let binary = format!("{BIN}app/{}", profile.name);
    let mut paths = runtime_paths();
    paths.extend(APP.map(|suffix| format!("{binary}{suffix}")));
    check(
        graph.binary == binary && graph.required == paths,
        "expected the complete two-crate program",
    )?;
    runtime_paths()
        .into_iter()
        .map(|key| {
            let node = graph
                .actions
                .get(&key)
                .ok_or_else(|| bad("missing retained action"))?;
            check(
                node.primary == key
                    && matches!(
                        node.owner.as_str(),
                        "//runtime:runtime" | "//runtime:runtime.tests"
                    )
                    && node.outputs.get(&key) == Some(&false)
                    && !node
                        .inputs
                        .keys()
                        .any(|k| k.starts_with("app/") || k.starts_with(&format!("{BIN}app/"))),
                "runtime depends on the application or another owner",
            )?;
            Ok((key, hash_json(node)?))
        })
        .collect()
}

fn context(profile: &LinkedProfile, graph: &LinkedPlan, session: &str) -> io::Result<String> {
    let runtime = profile
        .inputs
        .get("runtime")
        .ok_or_else(|| bad("missing runtime map"))?;
    let package = profile
        .inputs
        .get("app")
        .and_then(|f| f.get("BUILD.bazel"))
        .ok_or_else(|| bad("missing application build input"))?;
    check(
        is_digest(session) && profile.cache.as_deref().is_some_and(is_digest),
        "unbound session or upstream cache",
    )?;
    hash_json(&(
        "proven.runtime.context.v1",
        session,
        &profile.compiler,
        &profile.lock,
        &profile.cache,
        &graph.checksum,
        &profile.name,
        runtime,
        package,
    ))
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct RuntimeOrigin {
    workspace: String,
    invocation: String,
    finished: String,
    cold_receipt_sha256: String,
    context_sha256: String,
    actions: Digests,
    products: Digests,
    #[serde(skip)]
    seal: String,
}

/// A capability with no public constructor. Its lifetime is strictly bounded
/// by the immutable cold receipt. Never use general harness inputs here.
pub(super) struct Bound<'a>(&'a RuntimeOrigin);
impl Bound<'_> {
    pub(super) fn remove_from<'a>(
        &'a self,
        remaining: &mut BTreeSet<String>,
    ) -> io::Result<&'a Digests> {
        for name in self.0.actions.keys() {
            check(remaining.remove(name), "runtime producer was not required")?;
        }
        check(remaining.len() == APP.len(), "wrong fresh action count")?;
        Ok(&self.0.products)
    }
}

impl RuntimeOrigin {
    pub(super) fn issue(
        cold: &LinkedProgram,
        profile: &LinkedProfile,
        graph: &LinkedPlan,
        session: &str,
    ) -> io::Result<Self> {
        check(
            cold.seal == hash_json(cold)?
                && cold.invocation.status == "SUCCESS"
                && cold.target == profile.target()
                && cold.compiler_sha256 == profile.compiler
                && cold.library_lock_sha256 == profile.lock
                && cold.cache_archive_sha256 == profile.cache
                && cold.sources == profile.sources()
                && cold.actions.len() == graph.required.len()
                && cold.products.get(&graph.binary) == Some(&cold.archived_sha256)
                && cold.products.get(&format!("{}.verdict", graph.binary))
                    == Some(&cold.archived_sha256),
            "unverified or changed cold program",
        )?;
        let actions = roster(graph, profile)?;
        let mut pending = graph.required.clone();
        let mut products = Digests::new();
        for row in &cold.actions {
            check(
                row.exit_code == 0 && pending.remove(&row.output),
                "repeated or unsuccessful cold action",
            )?;
            let node = graph
                .actions
                .get(&row.output)
                .ok_or_else(|| bad("missing cold graph row"))?;
            check(
                node.key == row.action_key
                    && node.owner == row.target
                    && node.mnemonic == row.mnemonic,
                "cold action differs from graph",
            )?;
            if !actions.contains_key(&row.output) {
                continue;
            }
            for (file, tree) in &node.outputs {
                if !tree {
                    let sha = cold
                        .products
                        .get(file)
                        .ok_or_else(|| bad("missing cold runtime bytes"))?;
                    check(
                        file.starts_with(&format!("{BIN}runtime/runtime."))
                            && is_digest(sha)
                            && row.outputs.get(file) == Some(sha)
                            && products.insert(file.clone(), sha.clone()).is_none(),
                        "invalid runtime product",
                    )?;
                }
            }
        }
        check(pending.is_empty(), "missing cold action")?;
        let mut origin = Self {
            workspace: cold.invocation.workspace.clone(),
            invocation: cold.invocation.invocation_id.clone(),
            finished: cold.invocation.finish.clone(),
            cold_receipt_sha256: cold.seal.clone(),
            context_sha256: context(profile, graph, session)?,
            actions,
            products,
            seal: String::new(),
        };
        origin.seal = hash_json(&origin)?;
        Ok(origin)
    }

    pub(super) fn bind<'a>(
        &'a self,
        current: &Capture,
        profile: &LinkedProfile,
        session: &str,
    ) -> io::Result<Bound<'a>> {
        check(
            self.seal == hash_json(self)?
                && current.invocation.workspace == self.workspace
                && current.invocation.invocation_id != self.invocation
                && utc(&self.finished)? <= utc(&current.invocation.start)?
                && current.sources == profile.sources()
                && self.context_sha256 == context(profile, &current.graph, session)?
                && self.actions == roster(&current.graph, profile)?,
            "changed server, runtime, inputs or origin",
        )?;
        Ok(Bound(self))
    }
}

#[cfg(test)]
mod tests;
