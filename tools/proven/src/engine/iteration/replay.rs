//! Repeat every event and execution audit on the original input map for
//! each build. Only the authenticated first upstream invocation is reused.
use super::*;
use capture::{Mode, command, record};

#[derive(Default)]
pub(super) struct Chain {
    compiler: peer::CompilerChain,
    audit: Audit,
    upstream: Option<Upstream>,
    restore: Snapshot,
}

pub(super) struct Analyzed {
    logs: Digests,
    mode: Mode,
}

impl Chain {
    pub fn new(history: &History) -> Self {
        Self {
            audit: Audit::new(history.warm_graph),
            ..Self::default()
        }
    }

    pub fn graph(
        &mut self,
        build: &Build<'_>,
        profile: &LinkedProfile,
        row: &Receipt,
        mode: Mode,
    ) -> io::Result<Analyzed> {
        require(row.role == Role::Graph, "no program graph")?;
        let root = build.evidence;
        let mut logs = command(root, row, mode, None)?;
        let folder = root.join("graph");
        self.audit.analyze(row, &folder, profile)?;
        let sha = record(&root.join("inputs.json"), build.inputs, Mode::Replay)?;
        logs.insert("inputs.json".into(), sha);
        Ok(Analyzed { logs, mode })
    }
    pub fn library(
        &mut self,
        build: &Build<'_>,
        profile: &LinkedProfile,
        view: &Analyzed,
        r: &Receipt,
    ) -> io::Result<()> {
        require(
            r.role == Role::Upstream && r.sequence == 2,
            "no cold upstream record",
        )?;
        let root = build.evidence;
        let logs = command(root, r, view.mode, Some(&mut self.restore))?;
        let folder = root.join("upstream");
        let authority = super::program(build)?;
        let mut products = None;
        if self.upstream.is_none() {
            let invocation = self.audit.advance(r, &folder, profile)?;
            let (receipt, verified) = upstream::reconcile_peer(
                build,
                self.audit.plan()?,
                invocation,
                logs,
                &mut self.restore,
                authority.as_ref().map(|auth| (auth, r)),
            )?;
            products = verified;
            require(
                receipt.reused == 56 && receipt.executed == 0,
                "unexpected dedicated upstream execution",
            )?;
            self.upstream = Some(receipt);
        } else {
            require(self.library_ref()?.logs == logs, "different library input")?;
        }
        if let Some(auth) = &authority {
            self.compiler
                .restore(auth, self.audit.plan()?, r, products)?;
        }
        record(&folder.join("receipt.json"), self.library_ref()?, view.mode)?;
        Ok(())
    }
    fn library_ref(&self) -> io::Result<&Upstream> {
        self.upstream.as_ref().ok_or_else(|| bad("missing library"))
    }
    pub fn complete(
        &mut self,
        build: &Build<'_>,
        profile: &LinkedProfile,
        view: Analyzed,
        history: &[Receipt],
    ) -> io::Result<Decision> {
        let row = history
            .last()
            .ok_or_else(|| bad("missing program record"))?;
        require(
            history.len() >= 3 && row.role == Role::Program && history.len() as u64 == row.sequence,
            "incomplete command history",
        )?;
        let root = build.evidence;
        let grant = super::program(build)?;
        if let Some(auth) = &grant {
            let at = if history.len() == 3 {
                0
            } else {
                history.len() - 2
            };
            self.compiler
                .audit(auth, self.audit.plan()?, &history[at], row)?;
        } else {
            require(
                row.files.len() == 4 && history[1].files.len() == 4,
                "compiler receipt outside authorized enrollment",
            )?;
        }
        let selector = capture::origin(
            root,
            row,
            self.audit.origin(),
            &history[2],
            &history[1],
            view.mode,
            grant.as_ref(),
        )?;
        let mut logs = view.logs;
        let mut program = Snapshot::default();
        logs.extend(command(root, row, view.mode, Some(&mut program))?);
        logs.insert("iteration.json".into(), selector);
        logs.insert(
            "upstream/receipt.json".into(),
            capture::raw(&root.join("upstream/receipt.json"))?,
        );
        self.audit.advance(row, &root.join("program"), profile)?;
        let outcome = self.audit.decide(root, profile, row, logs, program)?;
        if let Decision::Failed(e) = &outcome {
            e.check_invocation(
                &self.library_ref()?.invocation,
                &row.invocation,
                &row.start,
                &row.end,
            )?;
        }
        capture::commit(root, row, &outcome, view.mode)?;
        Ok(outcome)
    }
    pub fn take(self) -> io::Result<Upstream> {
        self.upstream
            .ok_or_else(|| bad("no authenticated upstream record"))
    }
    /// Historical frames use their own authorized inputs. Only the target
    /// production frame is eligible for comparison with the current source.
    pub fn recover(
        &mut self,
        build: &Build<'_>,
        history: &History,
        requested: bool,
        poll: Poll<'_>,
    ) -> io::Result<Option<Box<LinkedProgram>>> {
        let mut result = None;
        let all = history.rows();
        let mut seen = BTreeSet::new();
        for end in (2..all.len()).step_by(2) {
            poll()?;
            let row = &all[end];
            let link = capture::resolve(build.evidence, row)?;
            require(seen.insert(link.clone()), "reused build evidence path")?;
            let file = link.join("inputs.json");
            capture::raw(&file)?;
            let inputs: Inputs = serde_json::from_slice(&fs::read(&file)?)?;
            let earlier = Build {
                evidence: &link,
                inputs: &inputs,
                ..*build
            };
            let profile = earlier.profile(&inputs)?;
            let graph = if end == 2 { 0 } else { end - 1 };
            let view = self.graph(&earlier, &profile, &all[graph], Mode::Replay)?;
            self.library(&earlier, &profile, &view, &all[1])?;
            let decision = self.complete(&earlier, &profile, view, &all[..=end])?;
            let target = link == build.evidence;
            match &decision {
                Decision::Built(program) => {
                    let expected = serde_json::json!({"kind":"BUILT","program":program,"tests":null,
                        "upstream":self.library_ref()?});
                    // Compare serialized structure. The actual engine writes
                    // a Rust struct with its own order, not a Value map.
                    let file = link.join("engine.json");
                    capture::raw(&file)?;
                    require(
                        serde_json::from_slice::<serde_json::Value>(&fs::read(file)?)? == expected,
                        "changed accepted program ledger",
                    )?;
                }
                Decision::Failed(failure) => {
                    let file = link.join("program/diagnostics.json");
                    capture::raw(&file)?;
                    let saved: serde_json::Value = serde_json::from_slice(&fs::read(file)?)?;
                    require(
                        saved["failure"] == serde_json::json!(failure)
                            && saved["upstreamReceiptSha256"]
                                == capture::raw(&link.join("upstream/receipt.json"))?
                            && saved["diagnostics"]
                                .as_array()
                                .is_some_and(|a| !a.is_empty()),
                        "changed rejection ledger",
                    )?;
                    absent(&link.join("engine.json"))?;
                }
            }
            if target {
                require(
                    requested && inputs == *build.inputs,
                    "unauthorized run or new program input map",
                )?;
                let Decision::Built(proof) = decision else {
                    return Err(bad("attempted to publish a failed build"));
                };
                result = Some(proof);
            }
        }
        require(requested == result.is_some(), "missing enrolled program")?;
        Ok(result)
    }
}
