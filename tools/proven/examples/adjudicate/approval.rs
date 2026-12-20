//! Intake for sealed role records from a release operator outside the application.
//! Trust in the supplied pin is external. A record here cannot issue a grant.
use super::{Audited, Result, audit, ck, direct, ensure, json_line, rep, reproduction};
use proven::integrity::{digest, file_digest, is_digest};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap as Map, BTreeSet as Set};
use std::fs;
use std::path::{Path, PathBuf};

#[cfg(test)]
#[path = "approval_tests.rs"]
mod tests;

pub const ARMS: [&str; 4] = ["base", "extension", "reproduction", "replay"];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Record {
    pub id: String,
    pub status: String,
    pub reviewer: String,
    pub reason: String,
    pub revision: String,
    pub run_id: String,
    pub command: Vec<String>,
    pub locations: Vec<String>,
    pub evidence: Map<String, String>,
    pub gaps: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Subject {
    pub files_sha256: String,
    pub report_sha256: String,
    pub record_sha256: String,
    pub run_id: String,
    pub workspace: String,
    pub acquisition_sha256: String,
    pub acquisition: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Docket {
    format: String,
    pub scope: String,
    pub controller: String,
    pub reviewer: String,
    pub inputs: Map<String, Subject>,
    pub records: Map<String, String>,
    pub bootstrap_ms: u64,
    pub recheck_ms: u64,
    pub differences: Map<String, String>,
    pub checker_sha256: String,
    pub operator_sha256: String,
}

pub struct Audits {
    pub inputs: Docket,
    pub runs: Map<String, Audited>,
    pub records: Map<String, Record>,
    pub comparisons: Map<String, Value>,
}

/// Hash every file under a private acquisition directory. The hash includes
/// names and bytes even for raw logs not shown in the Markdown view.
pub fn tree(root: &Path) -> Result<Map<String, String>> {
    ensure(
        root.is_absolute() && root.canonicalize()? == root,
        "indirect archive",
    )?;
    let mut pending = vec![root.to_path_buf()];
    let mut files = Map::new();
    while let Some(dir) = pending.pop() {
        for item in fs::read_dir(dir)? {
            let p = item?.path();
            let ty = p.symlink_metadata()?.file_type();
            let key = p
                .strip_prefix(root)?
                .to_str()
                .ok_or("non-UTF8 archive path")?;
            ensure(
                !key.chars().any(char::is_control),
                "control character in evidence name",
            )?;
            if ty.is_dir() {
                pending.push(p);
            } else {
                ensure(ty.is_file(), "unexpected file type in evidence")?;
                files.insert(key.to_string(), file_digest(&p)?);
            }
        }
    }
    ensure(!files.is_empty(), "empty tree")?;
    Ok(files)
}

pub fn code(id: &str) -> Option<u64> {
    if id == "T14-replay" {
        return Some(114);
    }
    for (prefix, offset) in [("T", 0), ("G", 100), ("SDK", 200), ("AG", 300), ("SI", 400)] {
        if let Some(s) = id.strip_prefix(prefix) {
            return s.parse::<u64>().ok().map(|n| n + offset);
        }
    }
    None
}

pub fn roster(expanded: bool) -> Set<String> {
    let mut ids = Set::from(["T14-replay".into()]);
    for (name, n) in [("F", 15), ("N", 7), ("B", 18), ("T", 14), ("V", 11)] {
        ids.extend((1..=n).map(|k| format!("{name}{k:02}")));
    }
    ids.extend((0..=5).map(|n| format!("M{n}")));
    ids.extend((1..=if expanded { 9 } else { 6 }).map(|n| format!("G{n}")));
    if expanded {
        for (name, n) in [
            ("U", 4),
            ("SDK", 6),
            ("AG", 6),
            ("AIV", 6),
            ("AI", 10),
            ("SI", 5),
        ] {
            ids.extend((1..=n).map(|k| format!("{name}{k:02}")));
        }
    }
    ids
}

fn valid(name: &str) -> bool {
    !name.is_empty()
        && !matches!(name, "." | "..")
        && name.len() <= 160
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
}

pub fn portable(name: &str) -> bool {
    name.split('/').all(valid)
}

fn file(base: &Path, reference: &str, pin: &str) -> Result<PathBuf> {
    ensure(
        portable(reference) && is_digest(pin),
        "invalid evidence path or digest",
    )?;
    let path = base.join(reference);
    ensure(
        path.canonicalize()? == path && file_digest(&path)? == pin,
        "changed evidence",
    )?;
    Ok(path)
}

fn parse<T: serde::de::DeserializeOwned>(doc: &[u8]) -> Result<T> {
    let v: Value = serde_json::from_slice(doc)?;
    ensure(
        json_line(&v)? == doc,
        "noncanonical or duplicate review data",
    )?;
    Ok(serde_json::from_value(v)?)
}

fn present(x: &str) -> bool {
    !x.trim().is_empty() && !x.contains('\0')
}

fn pins(d: &Docket, public: bool) -> Result<()> {
    ensure(
        d.format == "proven.release.docket.v1"
            && d.scope == if public { "public" } else { "native" }
            && d.controller.len() == 40
            && d.controller
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && present(&d.reviewer)
            && d.checker_sha256 == super::pinned()?.as_str()
            && d.operator_sha256 == file_digest(&std::env::current_exe()?.canonicalize()?)?
            && d.bootstrap_ms > 0
            && d.recheck_ms > 0,
        "untrusted or incomplete release docket",
    )?;
    ensure(
        d.inputs.keys().map(String::as_str).collect::<Set<_>>() == Set::from(ARMS),
        "missing or unexpected participant",
    )?;
    ensure(
        d.records.keys().cloned().collect::<Set<_>>() == roster(public)
            && d.records.values().all(|v| is_digest(v)),
        "incomplete release criteria",
    )?;
    let mut ids = Set::new();
    let mut spaces = Set::new();
    let mut receipts = Set::new();
    let mut acquisitions = Set::new();
    let mut paths = Set::new();
    let mut archives = Set::new();
    let mut reports = Set::new();
    for row in d.inputs.values() {
        ensure(
            valid(&row.run_id)
                && ids.insert(&row.run_id)
                && valid(&row.workspace)
                && spaces.insert(&row.workspace)
                && receipts.insert(&row.record_sha256)
                && portable(&row.acquisition)
                && paths.insert(&row.acquisition)
                && is_digest(&row.acquisition_sha256)
                && acquisitions.insert(&row.acquisition_sha256)
                && archives.insert(&row.files_sha256)
                && reports.insert(&row.report_sha256)
                && is_digest(&row.files_sha256)
                && is_digest(&row.record_sha256)
                && is_digest(&row.report_sha256),
            "reused or malformed run, workspace, acquisition or receipt",
        )?;
    }
    Ok(())
}

pub fn run_shape(a: &Audited, extension: bool) -> Result<()> {
    let b = &a.report;
    let scope = &a.prior.report.live.scope;
    let last = if extension { 11 } else { 10 };
    let mut names = Set::from(["get_inventory", "reserve", "health", "openapi"]);
    if extension {
        names.insert("can_reserve");
    }
    ensure(
        scope.project.as_str() == "inventory"
            && b.run.profile == if extension { "extension" } else { "base" }
            && b.run.scope
                == if extension {
                    rep::Scope::Standalone
                } else {
                    rep::Scope::Pr
                }
            && b.operations.len() == names.len()
            && b.operations
                .iter()
                .map(|o| o.operation_id.as_str())
                .collect::<Set<_>>()
                == names
            && b.checks.required == (1..=last).map(|i| format!("V{i:02}")).collect::<Vec<_>>()
            && b.checks.original == rep::Outcome::NotRun
            && b.checks.expanded == rep::TestStatus::NotRun
            && b.checks
                .assumptions
                .iter()
                .map(|v| v.id.clone())
                .collect::<Set<_>>()
                .is_superset(&(1..=6).map(|i| format!("A{i:02}")).collect()),
        "application scope, assumptions, route or obligations differ",
    )?;
    ensure(
        a.prior.authority.grant.scheme
            == if extension {
                ck::Scheme::Standalone
            } else {
                ck::Scheme::B15
            }
            && a.prior.authority.grant.overlay
                == if extension {
                    ck::Overlay::Approved
                } else {
                    ck::Overlay::Frozen
                }
            && b.checks
                .mutations
                .iter()
                .map(|m| m.id.as_str())
                .collect::<Set<_>>()
                == Set::from([
                    "M-UNCHANGED",
                    "M-EXACT",
                    "M-SYNTAX",
                    "M-BIND",
                    "M-GUARD",
                    "M-DEADLINE",
                ]),
        "wrong verification scope or mutation roster",
    )?;
    let required = if extension { "can_reserve" } else { "reserve" };
    ensure(
        b.properties.iter().any(|p| {
            p.required
                && p.operation_id == required
                && p.proof_status == rep::ProofStatus::Proved
                && (!extension || p.property_id == "V11")
        }),
        "unverified business contract",
    )
}

pub fn load(root: &Path, pin: &str, public: bool) -> Result<Audits> {
    ensure(
        root.is_absolute() && root.canonicalize()? == root,
        "provide a direct immutable acquisition root",
    )?;
    let bytes = direct(&root.join("docket.json"))?;
    ensure(digest(&bytes) == pin, "unapproved release inputs")?;
    let inputs: Docket = parse(&bytes)?;
    pins(&inputs, public)?;
    let support = root.join("support");
    let mut runs = Map::new();
    for (name, id) in &inputs.inputs {
        let dir = root.join("runs").join(name);
        let receipt = file(&support, &id.acquisition, &id.acquisition_sha256)?;
        ensure(fs::metadata(receipt)?.len() > 0, "empty acquisition record")?;
        ensure(
            digest(&json_line(&tree(&dir)?)?) == id.files_sha256,
            "run evidence changed",
        )?;
        let verified = audit(&dir, &id.report_sha256, &id.record_sha256)?;
        ensure(
            verified.report.run.run_id == id.run_id,
            "different run in signed review",
        )?;
        run_shape(&verified, matches!(name.as_str(), "extension" | "replay"))?;
        runs.insert(name.clone(), verified);
    }
    ensure(
        runs["base"].report.run.commit == inputs.controller,
        "release points to another base",
    )?;
    let mut records = Map::new();
    for (k, v) in &inputs.records {
        let doc = file(&root.join("records"), &format!("{k}.json"), v)?;
        let r: Record = parse(&direct(&doc)?)?;
        ensure(
            r.id == *k
                && r.status == "VERIFIED"
                && present(&r.reason)
                && present(&r.reviewer)
                && !r.command.is_empty()
                && r.command.iter().all(|x| present(x))
                && !r.locations.is_empty()
                && r.locations.iter().all(|x| present(x))
                && valid(&r.run_id)
                && present(&r.revision)
                && !r.evidence.is_empty()
                && r.gaps.is_empty(),
            &format!("unverified criterion {k}"),
        )?;
        for (name, pin) in &r.evidence {
            let path = file(&support, name, pin)?;
            ensure(fs::metadata(path)?.len() > 0, "empty criterion evidence")?;
        }
        records.insert(k.to_owned(), r);
    }
    let mut comparisons = Map::new();
    let mut affected = Set::new();
    for (a, b) in [("base", "reproduction"), ("extension", "replay")] {
        let diff = reproduction::compare(
            (&root.join("runs").join(a), &runs[a]),
            (&root.join("runs").join(b), &runs[b]),
        )?;
        if diff["differentExecutable"] == true {
            affected.insert(b.to_string());
            ensure(
                inputs.differences.get(b).is_some_and(|s| present(s)),
                "unexplained binary difference",
            )?;
        }
        comparisons.insert(b.into(), diff);
    }
    ensure(
        inputs.differences.keys().cloned().collect::<Set<_>>() == affected,
        "spurious ELF difference",
    )?;
    Ok(Audits {
        inputs,
        runs,
        records,
        comparisons,
    })
}

pub fn lineage(e: &Audits) -> Value {
    json!({"controller":e.inputs.controller,"scope":e.inputs.scope,"reviewer":e.inputs.reviewer,
        "measurements":e.runs.iter().map(|(k,r)|(k,&r.prior.report.live)).collect::<Map<_,_>>(),
        "comparisons":e.comparisons,"differences":e.inputs.differences})
}
