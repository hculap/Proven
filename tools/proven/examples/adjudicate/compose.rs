//! Build a release invocation from external approvals and four authenticated,
//! consumed strict results. Neither the trial nor its report can set the stage.
use super::{Result, approval, ck, ensure, json_line, strict::Prior};
use serde_json::{Value, json};
use std::collections::BTreeMap as Map;

pub struct Decision {
    pub data: Prior,
    pub traces: Map<u64, Vec<u8>>,
}

fn sequence(public: bool) -> Vec<u64> {
    let mut keys: Vec<u64> = (1..=12).chain([13, 14, 114]).chain(101..=106).collect();
    if public {
        keys.extend(107..=109);
        keys.extend(201..=206);
        keys.extend(301..=306);
        keys.extend(401..=405);
    }
    keys
}

fn subject<'a>(parent: &'a ck::Bound, children: &'a ck::Trials, key: u64) -> &'a ck::Bound {
    match key {
        8 => &children.probe,
        13 => &children.extension,
        14 => &children.reproduction,
        114 => &children.replay,
        _ => parent,
    }
}

fn base_rows(base: &Prior) -> Result<Map<u64, (&ck::Trace, &ck::Check)>> {
    let expected = (1..=12).chain(base.authority.baseline.extra.iter().copied());
    let traces = &base.links.traces;
    let checks = &base.report.checks;
    ensure(
        expected.clone().eq(traces.iter().map(|t| t.key))
            && expected.eq(checks.iter().map(|r| r.key)),
        "incomplete B15 roles",
    )?;
    let mut rows = Map::new();
    for (trace, check) in traces.iter().zip(checks) {
        ensure(
            check.log.as_ref() == Some(&trace.digest)
                && check.executed
                && check.passed
                && check.full
                && check.payload == check.subject.seal.elf
                && check.parent == base.report.live
                && rows.insert(trace.key, (trace, check)).is_none(),
            "unverified or duplicate B15 link",
        )?;
    }
    Ok(rows)
}

pub fn evaluate(a: &approval::Audits, pin: &str, public: bool) -> Result<Decision> {
    let base = &a.runs["base"].prior;
    let parent = &base.report.live;
    let ck::Subjects::B15 { probe } = &base.links.subjects else {
        return Err("missing original probe identity".into());
    };
    let trials = ck::Trials {
        probe: *probe.clone(),
        extension: a.runs["extension"].prior.report.live.clone(),
        reproduction: a.runs["reproduction"].prior.report.live.clone(),
        replay: a.runs["replay"].prior.report.live.clone(),
    };
    let stage = if public {
        ck::Stage::PublicRelease
    } else {
        ck::Stage::NativeRelease
    };
    let mut keys = sequence(public);
    // Closed public and native operator rosters must match their role vectors.
    let mut required = Map::new();
    for (id, hash) in &a.inputs.records {
        if let Some(key) = approval::code(id) {
            ensure(
                required.insert(key, (id, hash)).is_none(),
                "ambiguous criterion",
            )?;
        }
    }
    ensure(
        keys.len() == required.len() && keys.iter().all(|k| required.contains_key(k)),
        "different authenticated role set",
    )?;
    keys.extend(&base.authority.baseline.extra);
    let b15 = base_rows(base)?;
    let mut traces = Map::new();
    let mut links = Vec::new();
    let mut checks = Vec::new();
    for key in keys {
        let linked = subject(parent, &trials, key);
        let receipt = b15.get(&key);
        let reviewed = required.get(&key);
        let mut observation = if let Some((_, row)) = receipt {
            ensure(row.subject == *linked, "B15 subject mismatch")?;
            (*row).clone()
        } else {
            let (id, _) = reviewed.ok_or("no review for role")?;
            let entry = &a.records[*id];
            let sub = match key {
                13 => "extension",
                14 => "reproduction",
                114 => "replay",
                _ => "base",
            };
            let measured = &a.runs[sub];
            ensure(
                !matches!(key, 13 | 14 | 114)
                    || (entry.run_id == measured.report.run.run_id
                        && entry.revision == measured.report.run.commit),
                "review names a different trial or clean reproduction",
            )?;
            ck::Check {
                key,
                parent: parent.clone(),
                subject: measured.prior.report.live.clone(),
                payload: ck::Digest::parse(
                    measured
                        .report
                        .build
                        .executed_sha256
                        .as_ref()
                        .ok_or("missing execution identity")?,
                )?,
                passed: entry.status == "VERIFIED",
                full: entry.gaps.is_empty(),
                executed: !entry.evidence.is_empty() && !entry.command.is_empty(),
                log: None,
            }
        };
        let row: Value = json!({
            "format":"proven.release.role.v1",
            "stage":stage,"key":key,"docketSha256":pin,
            "parent":parent,"subject":linked,"payload":linked.seal.elf,
            "review": reviewed, "b15":receipt,
            "measured":observation, "measurements":a.inputs.inputs,
        });
        let bytes = json_line(&row)?;
        let hash = ck::Digest::of(&bytes);
        links.push(ck::Trace {
            key,
            digest: hash.clone(),
        });
        observation.log = Some(hash);
        checks.push(observation);
        ensure(traces.insert(key, bytes).is_none(), "repeated release role")?;
    }
    let identity = ck::Action {
        primary: ck::Label::new("service")?,
        caller: ck::Digest::parse(&a.inputs.operator_sha256)?,
        command: ck::Digest::parse(pin)?,
    };
    let mut authority = base.authority.clone();
    authority.stage = stage;
    authority.action = identity.clone();
    let mut proposal = base.proposal.clone();
    proposal.stage = stage;
    proposal.action = identity;
    let mut report = base.report.clone();
    report.checks = checks;
    let data = Prior {
        authority,
        proposal,
        proof: base.proof.clone(),
        links: ck::Links {
            transcript: base.links.transcript.clone(),
            subjects: ck::Subjects::Release(Box::new(trials)),
            traces: links,
        },
        build: base.build.clone(),
        report,
    };
    Ok(Decision { data, traces })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    #[test]
    fn exact_checker_vector() {
        for public in [false, true] {
            let all = approval::roster(public);
            let actual: BTreeSet<_> = all.iter().filter_map(|id| approval::code(id)).collect();
            let keys = sequence(public);
            assert_eq!(keys.len(), if public { 41 } else { 21 });
            assert_eq!(actual, keys.iter().copied().collect());
            assert_eq!(&keys[12..15], &[13, 14, 114]);
            assert_eq!(all.len(), if public { 118 } else { 78 });
        }
    }
}
