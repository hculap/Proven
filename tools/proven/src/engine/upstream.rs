//! Verify the dedicated library-only invocation before spending any of
//! its products. The projection below covers all commands, environment,
//! listed outputs, and every measured input and output including cache
//! tree bytes. Timing and execution origin are verified separately.
mod events;
#[cfg(test)]
mod tests;

use super::{
    BTreeMap, Build, Digests, Path, Serialize, bad, digest, file_digest, fs, invoke::CommandResult,
    io, require,
};
use super::{
    iteration::Snapshot,
    peer::{ProgramAuthority, Receipt, Role},
};
use crate::action::{Invocation, LinkedPlan, Metrics};
use crate::integrity::is_digest;
use serde::Deserialize;
use std::io::BufReader;

// Independently retained cold library and logic-hash executions from
// 50549998132, compared to the isolated 50554661517 disk restore. The
// ignored replay tests recompute this value from both archives.
pub(super) const PIN: &str = "f408e5de5430c898e86f0a3a9bddf01bd1a41598228252a38edf58126ae1b8aa";
const COMPILER: &str = "bazel-out/k8-fastbuild/bin/external/rattle+/rattle";

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Upstream {
    pub invocation: Invocation,
    pub library_lock_sha256: String,
    pub compiler_sha256: String,
    pub cache_archive_sha256: Option<String>,
    pub projection_sha256: String,
    /// Counts include the compiler copy and four library hashing actions.
    pub executed: usize,
    pub reused: usize,
    pub actions: BTreeMap<String, Step>,
    pub logs: Digests,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Step {
    pub target: String,
    pub mnemonic: String,
    pub runner: String,
    pub cache_hit: bool,
    pub start_time: String,
    pub inputs: usize,
    pub outputs: usize,
    pub sha256: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileDigest {
    hash: String,
    hash_function_name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Artifact {
    path: String,
    digest: FileDigest,
    symlink_target_path: String,
}

#[derive(Deserialize)]
struct Var {
    name: String,
    value: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Row {
    target_label: String,
    mnemonic: String,
    command_args: Vec<String>,
    environment_variables: Vec<Var>,
    listed_outputs: Vec<String>,
    inputs: Vec<Artifact>,
    actual_outputs: Vec<Artifact>,
    cache_hit: bool,
    runner: String,
    exit_code: i32,
    status: String,
    metrics: Metrics,
}

fn files(rows: Vec<Artifact>) -> io::Result<Digests> {
    let mut result = Digests::new();
    for row in rows {
        require(
            row.symlink_target_path.is_empty()
                && row.digest.hash_function_name == "SHA-256"
                && is_digest(&row.digest.hash)
                && result.insert(row.path, row.digest.hash).is_none(),
            "duplicate, indirect or invalid upstream artifact",
        )?;
    }
    Ok(result)
}

#[derive(Default)]
struct Ledger {
    records: BTreeMap<String, Step>,
    products: Digests,
}

impl Ledger {
    // Shared with the streaming broker and commissioning readers. The
    // supplementary CLI path must meet these obligations as well as add().
    fn require_restored(&self, item: &Row) -> io::Result<()> {
        require(
            item.cache_hit
                && item.runner == "disk cache hit"
                && item.target_label.starts_with("@@rattle+//")
                && item.exit_code == 0
                && item.status.is_empty()
                && self.records.len() < 56,
            "expected exclusively restored upstream rows",
        )?;
        events::stamp(&item.metrics.start_time)?;
        Ok(())
    }

    fn restored_projection(&self, compiler: &str, expected: &str) -> io::Result<String> {
        let observed = self.projection()?;
        require(
            self.records.len() == 56
                && observed == expected
                && observed != PIN
                && self.products.get(COMPILER).is_some_and(|s| s == compiler),
            "different cold and restored library projections",
        )?;
        Ok(observed)
    }

    fn paired(
        bytes: &[u8],
        plan: &LinkedPlan,
        compiler: &str,
        invocation: &Invocation,
    ) -> io::Result<Self> {
        let mut ledger = Ledger::default();
        for row in serde_json::Deserializer::from_slice(bytes).into_iter::<Row>() {
            let item = row?;
            ledger.require_restored(&item)?;
            ledger.add(item, plan, compiler, true, invocation)?;
        }
        Ok(ledger)
    }

    fn add(
        &mut self,
        row: Row,
        plan: &LinkedPlan,
        compiler: &str,
        cache: bool,
        invocation: &Invocation,
    ) -> io::Result<()> {
        require(
            row.target_label.starts_with("@@rattle+//")
                && row.exit_code == 0
                && row.status.is_empty(),
            "foreign or failed upstream step",
        )?;
        if row.cache_hit {
            require(
                cache && row.runner == "disk cache hit",
                "unapproved upstream reuse",
            )?;
            // A hit can contain the original build's timestamp.
            events::stamp(&row.metrics.start_time)?;
        } else {
            let now = events::stamp(&row.metrics.start_time)?;
            require(
                matches!(
                    row.runner.as_str(),
                    "processwrapper-sandbox" | "linux-sandbox"
                ) && events::stamp(&invocation.start)? <= now
                    && now <= events::stamp(&invocation.finish)?,
                "nonlocal or stale upstream execution",
            )?;
        }
        self.add_verified(row, plan, compiler)
    }

    fn add_verified(&mut self, mut row: Row, plan: &LinkedPlan, compiler: &str) -> io::Result<()> {
        row.listed_outputs.sort();
        let label = row
            .listed_outputs
            .first()
            .ok_or_else(|| bad("empty upstream action"))?;
        let inputs = files(row.inputs)?;
        let outputs = files(row.actual_outputs)?;
        if row.mnemonic.starts_with("Rattle") {
            let node = row
                .listed_outputs
                .iter()
                .find_map(|name| plan.actions.get(name))
                .ok_or_else(|| bad(format!("upstream action outside plan {label}")))?;
            require(
                row.mnemonic == node.mnemonic
                    && row.target_label == node.owner
                    && row.command_args == node.arguments
                    && node.outputs.keys().eq(row.listed_outputs.iter())
                    && inputs.get(COMPILER).is_some_and(|sha| sha == compiler),
                format!("changed upstream producer {label}"),
            )?;
        } else {
            require(
                matches!(row.mnemonic.as_str(), "Action" | "Genrule"),
                "unapproved upstream utility",
            )?;
        }
        let mut env = BTreeMap::new();
        for item in row.environment_variables {
            require(
                env.insert(item.name, item.value).is_none(),
                "repeated upstream environment key",
            )?;
        }
        let normalized = (
            &row.target_label,
            &row.mnemonic,
            &row.command_args,
            &env,
            &row.listed_outputs,
            &inputs,
            &outputs,
        );
        let sha256 = digest(&serde_json::to_vec(&normalized)?);
        let record = Step {
            target: row.target_label,
            mnemonic: row.mnemonic,
            runner: row.runner,
            cache_hit: row.cache_hit,
            start_time: row.metrics.start_time,
            inputs: inputs.len(),
            outputs: outputs.len(),
            sha256,
        };
        require(
            self.records.insert(label.clone(), record).is_none(),
            "repeated upstream execution",
        )?;
        for (path, hash) in outputs {
            require(
                self.products.insert(path, hash).is_none(),
                "multiple upstream producers",
            )?;
        }
        Ok(())
    }

    fn read(
        &mut self,
        log: &Path,
        plan: &LinkedPlan,
        compiler: &str,
        cache: bool,
        invocation: &Invocation,
    ) -> io::Result<()> {
        let rows = serde_json::Deserializer::from_reader(BufReader::new(fs::File::open(log)?))
            .into_iter::<Row>();
        for row in rows {
            self.add(row?, plan, compiler, cache, invocation)?;
        }
        Ok(())
    }

    fn verify(&self, lock: &[u8], compiler: &str) -> io::Result<String> {
        self.verify_pinned(lock, compiler, PIN)
    }
    fn verify_pinned(&self, lock: &[u8], compiler: &str, expected: &str) -> io::Result<String> {
        #[derive(Deserialize)]
        struct Lock {
            library: Library,
        }
        #[derive(Deserialize)]
        struct Library {
            #[serde(rename = "proof-products.json")]
            products: Digests,
        }
        let item: Lock = serde_json::from_slice(lock)?;
        require(
            self.products
                .get(COMPILER)
                .is_some_and(|sha| sha == compiler)
                && item
                    .library
                    .products
                    .iter()
                    .all(|(p, s)| self.products.get(p) == Some(s)),
            "missing or altered cold library product",
        )?;
        let observed = self.projection()?;
        require(
            observed == expected,
            format!("unrecognized upstream projection {observed}"),
        )?;
        Ok(observed)
    }

    fn projection(&self) -> io::Result<String> {
        let normalized: BTreeMap<_, _> = self
            .records
            .iter()
            .map(|(name, row)| (name, &row.sha256))
            .collect();
        Ok(digest(&serde_json::to_vec(&normalized)?))
    }
}

/// This read-only exercise can only compare disk hits with an independently
/// authenticated cold projection. It never issues a production Upstream.
pub(super) fn restore_only(
    path: &Path,
    plan: &LinkedPlan,
    compiler: &str,
    expected: &str,
) -> io::Result<String> {
    Ok(restored_products(path, plan, compiler, expected)?.0)
}

pub(super) fn restored_products(
    path: &Path,
    plan: &LinkedPlan,
    compiler: &str,
    expected: &str,
) -> io::Result<(String, Digests)> {
    let rows = serde_json::Deserializer::from_reader(BufReader::new(fs::File::open(path)?))
        .into_iter::<Row>();
    let mut ledger = Ledger::default();
    for row in rows {
        let item = row?;
        ledger.require_restored(&item)?;
        ledger.add_verified(item, plan, compiler)?;
    }
    let observed = ledger.restored_projection(compiler, expected)?;
    Ok((observed, ledger.products))
}

pub(super) fn audit(
    build: &Build<'_>,
    plan: &LinkedPlan,
    command: &CommandResult,
) -> io::Result<Upstream> {
    let dir = build.evidence.join("upstream");
    let mut logs = Digests::new();
    for file in [
        "upstream.command.json",
        "upstream.metrics.json",
        "upstream.exit",
        "upstream.samples",
        "upstream.log",
        "events.jsonl",
        "spawns.json",
    ] {
        logs.insert(format!("upstream/{file}"), file_digest(&dir.join(file))?);
    }
    let invocation = events::read(&dir, build.workspace, command, &plan.checksum)?;
    reconcile(build, plan, invocation, logs, None)
}

/// Only after authenticating the dedicated library process and BEP.
/// Both execution profiles must satisfy the same upstream projection.
pub(super) fn reconcile(
    build: &Build<'_>,
    plan: &LinkedPlan,
    invocation: Invocation,
    logs: Digests,
    restore: Option<&super::iteration::Snapshot>,
) -> io::Result<Upstream> {
    let dir = build.evidence.join("upstream");
    let mut ledger = Ledger::default();
    let cache = build.cache_archive_sha256.is_some();
    if let Some(bytes) = restore
        .map(|r| {
            r.bytes(
                super::peer::Role::Upstream,
                logs.get("upstream/spawns.json")
                    .ok_or_else(|| bad("missing upstream spawn digest"))?,
            )
        })
        .transpose()?
        .flatten()
    {
        // Decode the exact authenticated bytes through the same Row
        // deserializer. No reserialization or alternate JSON vocabulary.
        for row in serde_json::Deserializer::from_slice(bytes).into_iter::<Row>() {
            ledger.add(row?, plan, build.compiler_sha256, cache, &invocation)?;
        }
    } else {
        ledger.read(
            &dir.join("spawns.json"),
            plan,
            build.compiler_sha256,
            cache,
            &invocation,
        )?;
    }
    finalize(build, invocation, logs, &mut ledger)
}

fn finalize(
    build: &Build<'_>,
    invocation: Invocation,
    logs: Digests,
    ledger: &mut Ledger,
) -> io::Result<Upstream> {
    let projection_sha256 = if let Some(auth) = super::iteration::program(build)? {
        require(
            ledger.records.len() == 56 && ledger.records.values().all(|r| r.cache_hit),
            "supplemental library was not restored",
        )?;
        ledger.verify_pinned(auth.bytes(), auth.client(), auth.projection())?
    } else {
        ledger.verify(build.library_lock, build.compiler_sha256)?
    };
    let reused = ledger.records.values().filter(|row| row.cache_hit).count();
    Ok(Upstream {
        invocation,
        library_lock_sha256: digest(build.library_lock),
        compiler_sha256: build.compiler_sha256.to_owned(),
        cache_archive_sha256: build.cache_archive_sha256.map(str::to_owned),
        projection_sha256,
        executed: ledger.records.len() - reused,
        reused,
        actions: std::mem::take(&mut ledger.records),
        logs,
    })
}

/// A single-use borrow ties the products to the very same immutable
/// objects in this synchronous audit, including the complete graph.
/// Neither another replay nor an equal serialized receipt can supply it.
pub(super) struct VerifiedProducts<'a> {
    authority: &'a ProgramAuthority,
    command: &'a Receipt,
    plan: &'a LinkedPlan,
    files: Digests,
}

impl VerifiedProducts<'_> {
    pub(super) fn take(
        self,
        authority: &ProgramAuthority,
        plan: &LinkedPlan,
        command: &Receipt,
    ) -> io::Result<Digests> {
        require(
            std::ptr::eq(self.authority, authority)
                && std::ptr::eq(self.command, command)
                && std::ptr::eq(self.plan, plan),
            "changed worker restore scope",
        )?;
        Ok(self.files)
    }
}

/// A new independent pass for each Chain. Only the exact enrolled worker
/// path with a bounded authenticated archive can use one shared decoder.
/// Oversized captures retain the two streaming readers and broker hash.
pub(super) fn reconcile_peer<'a>(
    build: &Build<'_>,
    plan: &'a LinkedPlan,
    invocation: Invocation,
    logs: Digests,
    restore: &mut Snapshot,
    worker: Option<(&'a ProgramAuthority, &'a Receipt)>,
) -> io::Result<(Upstream, Option<VerifiedProducts<'a>>)> {
    let pin = logs
        .get("upstream/spawns.json")
        .ok_or_else(|| bad("missing upstream spawn digest"))?;
    if let Some((auth, command)) = worker
        && restore.bytes(Role::Upstream, pin)?.is_some()
    {
        require(
            build.compiler_sha256 == auth.client()
                && build.library_lock == auth.bytes()
                && build.cache_archive_sha256 == Some(auth.archive())
                && command.files.get("spawns.json") == Some(pin)
                && command.invocation == invocation.invocation_id,
            "different worker restore source",
        )?;
        return restore.paired(command, |bytes| {
            let mut ledger = Ledger::paired(bytes, plan, build.compiler_sha256, &invocation)?;
            let projection = ledger.restored_projection(auth.client(), auth.projection())?;
            let report = finalize(build, invocation, logs, &mut ledger)?;
            require(
                report.projection_sha256 == projection,
                "inconsistent restore audits",
            )?;
            let products = VerifiedProducts {
                authority: auth,
                command,
                plan,
                files: ledger.products,
            };
            Ok((report, Some(products)))
        });
    }
    let report = reconcile(build, plan, invocation, logs, Some(restore))?;
    Ok((report, None))
}
