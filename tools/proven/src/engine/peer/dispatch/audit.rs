//! Match physical worker files, peer tickets and acknowledged client calls
//! against the original JSON execution stream of this Bazel invocation.
use super::super::{Identity, Receipt};
use super::*;
use crate::{action::Digests, integrity::file_digest};
use broker::Observation;
use scope::Rule;
use std::collections::BTreeSet;
use std::fs::File;
use std::io::BufReader;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Fingerprint {
    hash: String,
    hash_function_name: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    path: String,
    digest: Fingerprint,
    symlink_target_path: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Executed {
    target_label: String,
    mnemonic: String,
    command_args: Vec<String>,
    listed_outputs: Vec<String>,
    inputs: Vec<Entry>,
    actual_outputs: Vec<Entry>,
    cache_hit: bool,
    runner: String,
    exit_code: i32,
    status: String,
}

fn files(entries: Vec<Entry>) -> io::Result<Digests> {
    let mut files = Digests::new();
    for e in entries {
        require(
            scope::legal(&e.path)
                && e.symlink_target_path.is_empty()
                && e.digest.hash_function_name == "SHA-256"
                && is_digest(&e.digest.hash)
                && files.insert(e.path, e.digest.hash).is_none(),
            "ambiguous spawn artifact",
        )?;
    }
    Ok(files)
}

fn tenant(child: &Identity, peer: &Identity) -> bool {
    child.same_guest(peer) && child.network == peer.network && child.pid > 1 && child.start > 0
}

// One command holds all its opened directory descriptors. An inode may
// reappear under a different sandbox number only after the previous
// driver's acknowledgment and bidirectional shutdown. The journal's key
// order is independent of the order in which the spawns ran.
#[derive(Default)]
struct Directories(Vec<((u64, u64), u64, u64)>);

impl Directories {
    fn accept(&mut self, device: u64, inode: u64, start: u64, end: u64) -> io::Result<()> {
        let id = (device, inode);
        require(
            device > 0
                && inode > 0
                && start > 0
                && end > start
                && self
                    .0
                    .iter()
                    .all(|&(key, a, b)| key != id || end < a || b < start),
            "overlapping or invalid compiler directory lifetime",
        )?;
        self.0.push((id, start, end));
        Ok(())
    }
}

#[test]
fn disjoint_directory_use_in_any_journal_order() -> io::Result<()> {
    let mut observed = Directories::default();
    observed.accept(1, 2, 20, 30)?;
    observed.accept(1, 2, 1, 19)?;
    observed.accept(1, 2, 31, 40)?;
    observed.accept(1, 3, 10, 28)?;
    observed.accept(2, 2, 16, 29)?;
    for (a, b) in [
        (0, 1),
        (12, 21),
        (3, 36),
        (20, 30),
        (40, 41),
        (42, 42),
        (55, 53),
    ] {
        assert!(observed.accept(1, 2, a, b).is_err());
    }
    assert!(observed.accept(0, 2, 1, 3).is_err());
    assert!(observed.accept(2, 0, 1, 3).is_err());
    Ok(())
}

impl Observation {
    fn check(
        &self,
        rule: &Rule,
        journal: &Journal,
        run: &Receipt,
        driver: &str,
        worker: &str,
    ) -> io::Result<()> {
        let req = &self.request;
        let grant = &self.grant;
        let done = &self.completion;
        let child = &done.process;
        let family = &self.family;
        let peer = &run.peer;
        require(
            req.peer_pid == peer.pid
                && req.peer_start == peer.start
                && req.argv == rule.argv
                && req.pid == family.driver.pid
                && req.start == family.driver.start
                && req.driver_sha256 == driver
                && family.driver.exe_sha256 == driver
                && family.driver.exe == custody::exec()?.join(DRIVER)
                && family.driver.parent == family.wrapper.pid
                && family.wrapper.parent == run.server.pid
                && family.wrapper.exe == Path::new(custody::WRAPPER)
                && family.wrapper.exe_sha256 == custody::WRAPPER_SHA
                && family.daemon == run.server
                && tenant(&family.driver, peer)
                && tenant(&family.wrapper, peer)
                && family.driver.start >= family.wrapper.start
                && family.wrapper.start >= family.daemon.start
                && self.primary == rule.primary
                && grant.plan_sha256 == run.plan_sha256
                && grant.command_sha256 == journal.approval_sha256
                && grant.invocation == run.invocation
                && grant.compiler_sha256 == worker
                && grant.action_sha256 == rule.action_sha256
                && grant.inputs_sha256 == self.inputs_sha256
                && grant.project == run.name,
            "execution unrelated to the enrolled role",
        )?;
        require(
            run.start_ns <= self.accepted_ns
                && self.accepted_ns < self.received_ns
                && self.accepted_ns <= self.issued_ns
                && self.issued_ns <= self.started_ns
                && self.started_ns <= self.received_ns
                && self
                    .closed_ns
                    .is_some_and(|end| self.received_ns <= end && end <= run.stop_ns)
                && child.stop_ns <= self.received_ns
                && child.start_ns > 0
                && child.start_ns <= child.stop_ns
                && child.elapsed_ns > 0
                && child.compiler == WORKER
                && child.compiler_sha256 == worker
                && child.start > 0
                && child.pid > 1
                && ![peer.pid, req.pid, family.wrapper.pid, run.server.pid].contains(&child.pid),
            "different compiler or time interval",
        )?;
        require(
            self.ready == grant.ready(req)?
                && done.grant_sha256 == hash(grant)?
                && done.ready_sha256 == hash(&self.ready)?
                && done.exit <= 1
                && done.result_sha256 == self.result.as_ref().map(hash).transpose()?
                && self.acknowledged.completion_sha256 == hash(done)?
                && self.acknowledged.nonce == req.nonce,
            "invalid compiler receipt chain",
        )?;
        match (&grant.generation, &self.trace, &self.result) {
            (None, None, None) => require(
                child.start >= req.start && child.start_ns >= self.issued_ns,
                "different batch process",
            ),
            (Some(offer), Some(trace), Some(frame)) => {
                frame.validate(req, grant)?;
                require(
                    &trace.offer == offer
                        && self.received_ns <= trace.finished.wall_ns
                        && self
                            .closed_ns
                            .is_some_and(|end| trace.finished.wall_ns <= end)
                        && trace.nonce == req.nonce
                        && trace.sandbox == req.sandbox
                        && trace.inode == req.inode
                        && trace.device == req.device
                        && trace.driver_argv == req.argv
                        && hash(&trace.argv)? == offer.argv_sha256
                        && grant.entered.as_ref() == Some(&trace.entered)
                        && trace.returned == frame.returned
                        && trace.returned.process == *child
                        && trace.returned.exit == done.exit,
                    "changed worker transcript",
                )
            }
            _ => Err(bad("ambiguous compiler transcript")),
        }
    }
}

impl Journal {
    pub(in crate::engine) fn verify(
        &self,
        plan: &Approval,
        run: &Receipt,
        driver: &str,
        worker: &str,
    ) -> io::Result<()> {
        let library = plan.publication_sha256.is_none();
        require(
            library == self.enrollment.is_none(),
            "mismatched compiler action enrollment",
        )?;
        let official = run
            .files
            .get("spawns.json")
            .ok_or_else(|| bad("no execution log"))?;
        require(
            self.format == "proven.compiler-actions.v1"
                && self.approval_sha256 == plan.commitment()?
                && self.invocation == plan.invocation
                && run.invocation == self.invocation
                && run.name == plan.project
                && run.inputs_sha256 == plan.inputs_sha256
                && is_digest(driver)
                && is_digest(worker)
                && run.role
                    == if library {
                        Role::Upstream
                    } else {
                        Role::Program
                    }
                && (!library || (self.idle.is_empty() && run.code == 0))
                && run.output == run.directory.join("spawns.json")
                && file_digest(&run.output)? == *official
                && !self.commands.is_empty(),
            "different broker enrollment or log",
        )?;
        let mut seen = BTreeSet::new();
        let mut nonces = BTreeSet::new();
        let mut pids = BTreeSet::new();
        let mut sandboxes = BTreeSet::new();
        let mut directories = Directories::default();
        let mut failures = 0;
        let mut utilities = 0;
        let mut generators = 0;
        let mut publishes = 0;
        let file = BufReader::new(File::open(&run.output)?);
        for item in serde_json::Deserializer::from_reader(file).into_iter::<Executed>() {
            let mut item = item?;
            require(
                !item.cache_hit
                    && item.runner == "processwrapper-sandbox"
                    && (item.exit_code == 0 && item.status.is_empty()
                        || !library && item.exit_code == 1 && item.status == "NON_ZERO_EXIT"),
                "unexpected compiler execution mode",
            )?;
            if library && item.target_label.starts_with("@@rattle+//") {
                if item.mnemonic == "Action" {
                    utilities += 1;
                    continue;
                }
                if item.mnemonic == "Genrule" {
                    generators += 1;
                    require(
                        files(item.actual_outputs)?
                            .get(DRIVER)
                            .is_some_and(|p| p == driver),
                        "wrong compiler genrule",
                    )?;
                    continue;
                }
            }
            if !library && item.mnemonic == "RattlePublish" && item.exit_code == 0 {
                publishes += 1;
                continue;
            }
            let key = hash(&item.command_args)?;
            let rule = plan
                .rules
                .values()
                .find(|r| r.spawn_sha256 == key)
                .ok_or_else(|| bad("compiler call outside current graph"))?;
            let entry = self
                .commands
                .get(&rule.primary)
                .ok_or_else(|| bad("missing compiler receipt"))?;
            let req = &entry.request;
            let grant = &entry.grant;
            entry.check(rule, self, run, driver, worker)?;
            item.listed_outputs.sort();
            let input = files(item.inputs)?;
            frozen::audit_bindings(self.enrollment.as_ref(), rule, req, &input, &entry.bindings)?;
            let output = files(item.actual_outputs)?;
            require(
                item.target_label == rule.owner
                    && item.mnemonic == rule.mnemonic
                    && item.listed_outputs.iter().eq(rule.outputs.keys())
                    && item.exit_code == i32::from(entry.completion.exit)
                    && input.get(DRIVER).is_some_and(|h| h == driver)
                    && hash(&input)? == entry.inputs_sha256
                    && hash(&output)? == entry.outputs_sha256
                    && entry.trace.as_ref().is_none_or(|t| {
                        t.empty_test
                            == (rule.primary.ends_with(".tests.theorem")
                                && output.get(&rule.primary) == Some(&digest(&[])))
                    })
                    && grant.graph_sha256 == plan.graph_sha256
                    && seen.insert(&rule.primary)
                    && nonces.insert(&req.nonce)
                    && nonces.insert(&grant.challenge)
                    && pids.insert(req.pid)
                    && sandboxes.insert(req.sandbox),
                format!("spawn and compiler receipt disagree at {}", rule.primary),
            )?;
            directories.accept(
                req.device,
                req.inode,
                entry.accepted_ns,
                entry
                    .closed_ns
                    .ok_or_else(|| bad("missing compiler shutdown"))?,
            )?;
            failures += usize::from(entry.completion.exit != 0);
        }
        let allowed = if library {
            (4, 1, 0)
        } else {
            (0, 0, i32::from(run.code == 0))
        };
        require(
            (utilities, generators, publishes) == allowed
                && seen.len() == self.commands.len()
                && ((run.code == 0 && failures == 0 && seen.len() == plan.rules.len())
                    || (!library && run.code == 1 && failures > 0))
                && file_digest(&run.output)? == *official,
            "missing, repeated or changed executions",
        )
    }
}
