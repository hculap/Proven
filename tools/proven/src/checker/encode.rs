//! Single invocation, single injective table. A token is only meaningful in
//! the context of this table and the request to which the operator binds it.
use super::model::*;
use super::{Challenge, Failure, Kind};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

pub(super) const MAX_BYTES: usize = 16_777_216;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase")]
enum Sort {
    Project,
    Profile,
    Input,
    Revision,
    Run,
    Verdict,
    Publication,
    Executable,
    Policy,
    Specification,
    Permissions,
    Roots,
    Checker,
    Operation,
    Object,
    Item,
    Formula,
    Symbol,
    Arguments,
    Dependencies,
    Source,
    Effect,
    Log,
}

#[derive(Debug, Serialize)]
pub(super) struct Identity<'a> {
    token: u64,
    kind: Sort,
    value: &'a str,
}

pub(super) struct Frame<'a> {
    pub line: Vec<u8>,
    pub map: Vec<Identity<'a>>,
}

#[derive(Default)]
struct Encoder<'a> {
    line: String,
    table: BTreeMap<(Sort, &'a str), u64>,
    records: Vec<Identity<'a>>,
}

fn malformed(message: &'static str) -> Failure {
    Failure::new(Kind::Malformed, message)
}

fn evidence(message: &'static str) -> Failure {
    Failure::new(Kind::Evidence, message)
}

impl<'a> Encoder<'a> {
    fn token(&mut self, kind: Sort, value: &'a str) -> Result<u64, Failure> {
        if let Some(token) = self.table.get(&(kind, value)) {
            return Ok(*token);
        }
        let token = u64::try_from(self.records.len())
            .ok()
            .and_then(|n| n.checked_add(1))
            .ok_or_else(|| malformed("checker identity space exhausted"))?;
        self.table.insert((kind, value), token);
        self.records.push(Identity { token, kind, value });
        Ok(token)
    }

    fn word(&mut self, n: u64) -> Result<(), Failure> {
        if !self.line.is_empty() {
            self.line.push(' ');
        }
        write!(self.line, "{n}").map_err(|_| malformed("word encoding failed"))?;
        if self.line.len() >= MAX_BYTES {
            return Err(malformed("checker request exceeds the v1 byte limit"));
        }
        Ok(())
    }

    fn count(&mut self, count: usize) -> Result<(), Failure> {
        // At least one decimal and one separator per element.
        if count > (MAX_BYTES - self.line.len()) / 2 {
            return Err(malformed("checker vector exceeds the v1 byte limit"));
        }
        self.word(u64::try_from(count).map_err(|_| malformed("unrepresentable count"))?)
    }

    fn label(&mut self, kind: Sort, label: &'a Label) -> Result<(), Failure> {
        let n = self.token(kind, label.as_str())?;
        self.word(n)
    }

    fn digest(&mut self, kind: Sort, digest: &'a Digest) -> Result<(), Failure> {
        let n = self.token(kind, digest.as_str())?;
        self.word(n)
    }

    fn log(&mut self, value: Option<&'a Digest>) -> Result<(), Failure> {
        match value {
            Some(digest) => self.digest(Sort::Log, digest),
            None => self.word(0),
        }
    }

    fn scope(&mut self, scope: &'a Scope) -> Result<(), Failure> {
        self.label(Sort::Project, &scope.project)?;
        self.label(Sort::Profile, &scope.profile)?;
        self.digest(Sort::Input, &scope.inputs)?;
        self.label(Sort::Revision, &scope.revision)?;
        self.label(Sort::Run, &scope.run)
    }

    fn seal(&mut self, seal: &'a Seal) -> Result<(), Failure> {
        self.digest(Sort::Verdict, &seal.verdict)?;
        self.digest(Sort::Publication, &seal.publication)?;
        self.digest(Sort::Executable, &seal.verdict_bytes)?;
        self.digest(Sort::Executable, &seal.published_bytes)?;
        self.digest(Sort::Executable, &seal.elf)
    }

    fn bound(&mut self, bound: &'a Bound) -> Result<(), Failure> {
        self.scope(&bound.scope)?;
        self.seal(&bound.seal)
    }

    fn trust(&mut self, trust: &'a Trust) -> Result<(), Failure> {
        self.label(Sort::Project, &trust.project)?;
        self.label(Sort::Profile, &trust.profile)?;
        self.digest(Sort::Policy, &trust.policy)?;
        self.digest(Sort::Specification, &trust.specification)?;
        self.digest(Sort::Permissions, &trust.permissions)?;
        self.digest(Sort::Roots, &trust.roots)?;
        self.digest(Sort::Checker, &trust.checker)?;
        self.word(trust.scheme as u64)?;
        self.word(trust.transport as u64)?;
        self.word(trust.overlay as u64)
    }

    fn node(&mut self, node: &'a Node) -> Result<(), Failure> {
        self.label(Sort::Item, &node.key)?;
        self.word(node.role as u64)?;
        self.label(Sort::Operation, &node.operation)?;
        self.digest(Sort::Formula, &node.formula)?;
        self.label(Sort::Symbol, &node.target)?;
        self.digest(Sort::Arguments, &node.arguments)?;
        self.digest(Sort::Dependencies, &node.edges)?;
        self.digest(Sort::Source, &node.source)?;
        self.digest(Sort::Effect, &node.effects)
    }

    fn world(&mut self, world: &'a World) -> Result<(), Failure> {
        self.trust(&world.trust)?;
        self.count(world.protected.len())?;
        for node in &world.protected {
            self.node(node)?;
        }
        self.count(
            world
                .classes
                .len()
                .checked_add(1)
                .ok_or_else(|| malformed("too many object classes"))?,
        )?;
        self.word(0)?;
        for access in world.classes.values() {
            self.word(access.map_or(0, |a| a as u64))?;
        }
        self.count(world.extra.len())?;
        for key in &world.extra {
            self.word(*key)?;
        }
        self.count(world.insertions.len())?;
        for x in &world.insertions {
            self.word(x.index)?;
            self.label(Sort::Item, &x.key)?;
            self.label(Sort::Operation, &x.operation)?;
        }
        Ok(())
    }

    fn effects(&mut self, effects: &'a [Effect]) -> Result<(), Failure> {
        self.count(effects.len())?;
        for effect in effects {
            self.label(Sort::Object, &effect.target)?;
            self.word(effect.access as u64)?;
        }
        Ok(())
    }

    fn common(
        &mut self,
        grant: &'a Authority,
        proposal: &'a Proposal,
        ids: Challenge,
    ) -> Result<(), Failure> {
        let base = &grant.baseline;
        // Only objects occupy the initial ID range. Slot zero is denied.
        // Never reconstruct the observed object order from class numbers.
        if base.classes.len() > MAX_BYTES / 4
            || !base.classes.keys().eq(proposal.measured.classes.keys())
        {
            return Err(Failure::new(
                Kind::Authority,
                "object identity table changed or unrepresentable",
            ));
        }
        for object in base.classes.keys() {
            self.token(Sort::Object, object.as_str())?;
        }
        // The authority fixes the key order. Seen keys reuse the same token.
        // Extra and duplicate rows remain visible to the Rattle scan.
        self.word(1)?;
        self.word(grant.stage as u64)?;
        self.word(ids.nonce)?;
        self.word(ids.request)?;
        self.world(base)?;
        self.trust(&grant.grant)?;
        self.scope(&grant.live)?;
        if let Some(reviewed) = &grant.reviewed {
            self.scope(reviewed)?;
        } else {
            for _ in 0..5 {
                self.word(0)?;
            }
        }
        self.word(grant.active.into())?;
        self.word(grant.isolated.into())?;
        self.effects(&grant.rights)?;
        self.word(proposal.stage as u64)?;
        self.scope(&proposal.scope)?;
        self.word(ids.request)?;
        self.effects(&proposal.effects)?;
        self.world(&proposal.measured)
    }

    fn build(&mut self, build: &'a Build, expected: &ProofInputs) -> Result<(), Failure> {
        self.scope(&build.before)?;
        self.scope(&build.after)?;
        self.bound(&build.verdict)?;
        self.bound(&build.published)?;
        self.word(build.transport as u64)?;
        self.count(build.obligations.len())?;
        for row in &build.obligations {
            if row
                .log
                .as_ref()
                .is_some_and(|log| expected.logs.get(&row.node.key) != Some(log))
            {
                return Err(evidence("proof log is not authenticated for this key"));
            }
            self.node(&row.node)?;
            self.bound(&row.bound)?;
            self.word(row.status as u64)?;
            self.word(row.full.into())?;
            self.word(row.executed.into())?;
            self.word(row.production.into())?;
            self.log(row.log.as_ref())?;
        }
        Ok(())
    }

    fn assessment(&mut self, report: &'a Assessment) -> Result<(), Failure> {
        self.bound(&report.live)?;
        self.digest(Sort::Executable, &report.tested)?;
        self.log(report.transcript.as_ref())?;
        self.scope(&report.final_scope)?;
        self.count(report.checks.len())?;
        for row in &report.checks {
            self.word(row.key)?;
            self.bound(&row.parent)?;
            self.bound(&row.subject)?;
            self.digest(Sort::Executable, &row.payload)?;
            self.word(row.passed.into())?;
            self.word(row.full.into())?;
            self.word(row.executed.into())?;
            self.log(row.log.as_ref())?;
        }
        Ok(())
    }

    fn primary(&mut self, grant: &'a Authority, proof: &'a ProofInputs) -> Result<(), Failure> {
        self.scope(&grant.live)?;
        self.seal(&proof.seal)
    }

    fn links(
        &mut self,
        grant: &'a Authority,
        proof: &'a ProofInputs,
        links: &'a Links,
    ) -> Result<(), Failure> {
        let baseline = &grant.baseline;
        let prefix: &[u64] = match (grant.stage, baseline.trust.scheme, &links.subjects) {
            (Stage::Strict, Scheme::Standalone, Subjects::Standalone) => {
                for _ in 0..4 {
                    self.primary(grant, proof)?;
                }
                &[]
            }
            (Stage::Strict, Scheme::B15, Subjects::B15 { probe }) => {
                self.bound(probe)?;
                for _ in 0..3 {
                    self.primary(grant, proof)?;
                }
                &ALL_ROLES[..12]
            }
            (
                Stage::NativeRelease | Stage::PublicRelease,
                Scheme::B15,
                Subjects::Release(trials),
            ) => {
                // Both canonical input sets must be the frozen ones. ELF
                // bytes and run IDs are independent for clean reproduction.
                if !same_revision(&grant.live, &trials.reproduction.scope)
                    || !same_revision(&trials.extension.scope, &trials.replay.scope)
                {
                    return Err(evidence(
                        "reproduction or replay uses different canonical inputs",
                    ));
                }
                self.bound(&trials.probe)?;
                self.bound(&trials.extension)?;
                self.bound(&trials.reproduction)?;
                self.bound(&trials.replay)?;
                if grant.stage == Stage::NativeRelease {
                    &ALL_ROLES[..21]
                } else {
                    ALL_ROLES
                }
            }
            _ => {
                return Err(evidence(
                    "wrong required subjects for independent stage and scheme",
                ));
            }
        };
        // Wire traces carry only their identity. Authenticate the key at
        // every position before erasing the key from the transmitted vector.
        let keys = prefix.iter().chain(&baseline.extra);
        if !keys.eq(links.traces.iter().map(|t| &t.key)) {
            return Err(evidence("incomplete or misordered trusted role mapping"));
        }
        self.digest(Sort::Log, &links.transcript)?;
        self.count(links.traces.len())?;
        let mut seen = BTreeSet::new();
        for trace in &links.traces {
            if !seen.insert(&trace.digest) {
                return Err(evidence(
                    "one authenticated trace was reused for several roles",
                ));
            }
            self.digest(Sort::Log, &trace.digest)?;
        }
        Ok(())
    }
}

fn same_revision(expected: &Scope, actual: &Scope) -> bool {
    expected.project == actual.project
        && expected.profile == actual.profile
        && expected.revision == actual.revision
        && expected.inputs == actual.inputs
}

const ALL_ROLES: &[u64] = &[
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 114, 101, 102, 103, 104, 105, 106, 107, 108,
    109, 201, 202, 203, 204, 205, 206, 301, 302, 303, 304, 305, 306, 401, 402, 403, 404, 405,
];

fn validate_proof(base: &World, proof: &ProofInputs) -> Result<(), Failure> {
    let mut records = BTreeSet::new();
    if proof.logs.len() != base.protected.len()
        || base
            .protected
            .iter()
            .any(|row| match proof.logs.get(&row.key) {
                None => true,
                Some(digest) => !records.insert(digest),
            })
    {
        return Err(evidence("missing, duplicate or unbound proof record"));
    }
    Ok(())
}

pub(super) fn project<'a>(
    input: &Invocation<'a>,
    checker: &Digest,
    ids: Challenge,
) -> Result<Frame<'a>, Failure> {
    let auth = input.authority;
    let base = &auth.baseline;
    let proposal = input.proposal;
    if &base.trust.checker != checker || &auth.grant.checker != checker {
        return Err(Failure::new(
            Kind::Checker,
            "checker differs from the trusted binding",
        ));
    }
    if auth.action != proposal.action
        || auth.rights.first().map(|e| &e.target) != Some(&auth.action.primary)
        || proposal.effects.first().map(|e| &e.target) != Some(&proposal.action.primary)
    {
        return Err(Failure::new(
            Kind::Authority,
            "action, caller or primary object mismatch",
        ));
    }
    let mut operations = BTreeSet::new();
    if base
        .insertions
        .iter()
        .any(|x| !operations.insert(&x.operation))
    {
        return Err(Failure::new(
            Kind::Authority,
            "duplicate operation in trusted insertion set",
        ));
    }

    let mut e = Encoder::default();
    e.common(auth, proposal, ids)?;
    match (input.trusted, input.observed) {
        (TrustedEvidence::Preflight, Observations::Preflight) => e.word(0)?,
        (TrustedEvidence::Artifact { proof }, Observations::Artifact { build }) => {
            validate_proof(base, proof)?;
            e.word(1)?;
            e.seal(&proof.seal)?;
            e.build(build, proof)?;
        }
        (TrustedEvidence::Suite { proof, links }, Observations::Suite { build, report }) => {
            validate_proof(base, proof)?;
            e.word(2)?;
            e.seal(&proof.seal)?;
            e.links(auth, proof, links)?;
            e.build(build, proof)?;
            e.assessment(report)?;
        }
        _ => {
            return Err(evidence(
                "trusted and observed evidence have different shapes",
            ));
        }
    }
    e.line.push('\n');
    Ok(Frame {
        line: e.line.into_bytes(),
        map: e.records,
    })
}
