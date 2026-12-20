//! Write a negative release assessment without manufacturing a trial,
//! a checker receipt or a positive decision. The parent stays immutable.
use super::{Result, approval, direct, ensure, json_line, pinned, record, release, rep};
use proven::{
    diagnostic::Diagnostic,
    integrity::{digest, is_digest},
};
use serde::Deserialize;
use std::collections::BTreeMap as Map;
use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Refusal {
    format: String,
    reviewer: String,
    scope: String,
    parent_run: String,
    parent_files_sha256: String,
    parent_report_sha256: String,
    earliest: String,
    retry: String,
    failures: Map<String, String>,
    evidence: Map<String, String>,
}

fn present(value: &str) -> bool {
    !value.trim().is_empty() && !value.contains('\0')
}

fn decisions(mut report: rep::Report, problem: &Refusal) -> Result<rep::Report> {
    let expanded = problem.scope == "public";
    let original = report.run.scope == rep::Scope::NativeRelease;
    let known = approval::roster(expanded);
    let native = approval::roster(false);
    ensure(
        problem.format == "proven.release.refusal.v1"
            && report.run.run_id == problem.parent_run
            && report.run.profile == "base"
            && report.run.transport == rep::Transport::Native
            && (expanded || problem.scope == "native")
            && present(&problem.reviewer)
            && present(&problem.retry)
            && present(&problem.earliest)
            && !problem.failures.is_empty()
            && problem
                .failures
                .iter()
                .all(|(id, reason)| known.contains(id) && present(reason))
            && !problem.evidence.is_empty()
            && problem
                .evidence
                .iter()
                .all(|(name, hash)| approval::portable(name) && is_digest(hash)),
        "unclassified release failure or foreign parent",
    )?;
    if original {
        ensure(
            expanded
                && report.run.status == rep::Status::Full
                && report.checks.original == rep::Outcome::Full
                && problem.failures.keys().all(|k| !native.contains(k)),
            "changed original decision",
        )?;
    } else {
        ensure(
            report.run.scope == rep::Scope::Pr
                && matches!(report.run.status, rep::Status::Rejected | rep::Status::Pass)
                && problem.failures.keys().any(|k| native.contains(k)),
            "need failed native criteria or a separately accepted native parent",
        )?;
        report.checks.original = rep::Outcome::Fail;
        // An existing receipt authenticates the parent PR only.
        report.checks.checker_receipt = None;
    }
    report.run.scope = if expanded {
        rep::Scope::PublicRelease
    } else {
        rep::Scope::NativeRelease
    };
    report.run.status = rep::Status::Fail;
    report.run.reason = format!(
        "{} Retry instructions follow in the diagnostics.",
        problem.earliest
    );
    if expanded {
        report.checks.expanded = rep::TestStatus::Fail;
    }
    let evidence: Vec<_> = std::iter::once("refusal/decision.json".to_string())
        .chain(
            problem
                .evidence
                .keys()
                .map(|k| format!("refusal/evidence/{k}")),
        )
        .collect();
    if !original {
        for id in ["T13", "T14"] {
            ensure(
                !report.checks.required_tests.iter().any(|v| v == id),
                "unexpected PR test roster",
            )?;
            report.checks.required_tests.push(id.into());
            let mut observed = rep::Test {
                id: id.into(),
                reason: "No accepted release observation.".into(),
                ..rep::Test::default()
            };
            if let Some(reason) = problem.failures.get(id) {
                observed.status = rep::TestStatus::Fail;
                observed.reason = reason.clone();
                observed.evidence = evidence.clone();
            }
            report.checks.tests.push(observed);
        }
    }
    for (id, reason) in &problem.failures {
        if let Some(row) = report
            .checks
            .gates
            .get_mut(id)
            .or_else(|| report.checks.additions.get_mut(id))
        {
            row.status = rep::GateStatus::Fail;
            row.reason = reason.clone();
            row.evidence = evidence.clone();
        }
        if let Some(review) = report.checks.reviews.iter_mut().find(|r| r.id == *id) {
            review.status = rep::GateStatus::Fail;
            review.gap = Some(reason.clone());
            review.evidence = evidence.clone();
            review.reviewer = Some(problem.reviewer.clone());
        }
        let mut failure = Diagnostic::error(
            3,
            "release",
            "UNMET_REQUIREMENT",
            format!("{id} — {reason}"),
            &problem.retry,
        );
        failure.log_ref = Some(evidence[0].clone());
        report.diagnostics.push(failure);
    }
    Ok(report)
}

pub fn emit(root: &Path, dossier: &Path, pin: &str, out: &Path) -> Result<()> {
    for input in [root, dossier] {
        ensure(
            input.canonicalize()? == input && input.is_absolute() && !out.starts_with(input),
            "indirect or overlapping input",
        )?;
    }
    let raw = direct(&dossier.join("decision.json"))?;
    let value: serde_json::Value = serde_json::from_slice(&raw)?;
    ensure(
        pin == digest(&raw) && json_line(&value)? == raw,
        "stale or noncanonical refusal",
    )?;
    let refusal: Refusal = serde_json::from_value(value)?;
    let parent = approval::tree(root)?;
    ensure(
        digest(&json_line(&parent)?) == refusal.parent_files_sha256
            && parent.get("report.json") == Some(&refusal.parent_report_sha256)
            && out.parent()
                == Some(
                    out.parent()
                        .ok_or("missing output parent")?
                        .canonicalize()?
                        .as_path(),
                )
            && out.file_name().and_then(|f| f.to_str()) == Some(&refusal.parent_run)
            && approval::tree(&dossier.join("evidence"))? == refusal.evidence,
        "stale acquisition, support files or run ID",
    )?;
    let original = rep::Report::parse(&direct(&root.join("report.json"))?)
        .map_err(|why| format!("cannot open parent: {why:?}"))?;
    original
        .verify_links(root)
        .map_err(|why| format!("unresolved parent evidence: {why:?}"))?;
    let views = original
        .render()
        .map_err(|why| format!("invalid parent: {why:?}"))?;
    ensure(
        direct(&root.join("report.md"))? == views.markdown
            && direct(&root.join("inputs.json"))? == views.inputs
            && direct(&root.join("diagnostics.jsonl"))? == views.diagnostics,
        "altered parent views",
    )?;
    if original.run.scope == rep::Scope::NativeRelease {
        let path = "release/checker/receipt.json";
        let receipt = record(&root.join(path))?;
        let consumed = record(&root.join("release/checker/final.json"))?;
        ensure(
            original.checks.checker_receipt.as_deref() == Some(path)
                && receipt["stage"] == "nativeRelease"
                && receipt["checker"] == pinned()?.as_str()
                && receipt["record"] == parent["release/checker/final.json"]
                && consumed["status"] == "consumed"
                && consumed["challenge"] == receipt["challenge"]
                && consumed["failure"].is_null(),
            "unrecognized original native decision",
        )?;
    }
    let report = decisions(original, &refusal)?;
    let result = report
        .render()
        .map_err(|why| format!("refusal view: {why:?}"))?;
    fs::DirBuilder::new().mode(0o700).create(out)?;
    for (name, hash) in &parent {
        ensure(!name.starts_with("refusal/"), "reserved failure path")?;
        let path = if matches!(
            name.as_str(),
            "inputs.json" | "report.json" | "report.md" | "diagnostics.jsonl"
        ) {
            out.join("refusal/parent").join(name)
        } else {
            out.join(name)
        };
        release::copy(&root.join(name), &path, hash)?;
    }
    release::new_file(&out.join("refusal/decision.json"), &raw)?;
    for (name, hash) in &refusal.evidence {
        release::copy(
            &dossier.join("evidence").join(name),
            &out.join("refusal/evidence").join(name),
            hash,
        )?;
    }
    ensure(
        approval::tree(root)? == parent
            && digest(&direct(&dossier.join("decision.json"))?) == pin
            && approval::tree(&dossier.join("evidence"))? == refusal.evidence,
        "evidence changed during refusal",
    )?;
    report
        .verify_links(out)
        .map_err(|why| format!("missing refusal evidence: {why:?}"))?;
    release::new_file(&out.join("inputs.json"), &result.inputs)?;
    release::new_file(&out.join("diagnostics.jsonl"), &result.diagnostics)?;
    release::new_file(&out.join("report.md"), &result.markdown)?;
    release::new_file(&out.join("report.json"), &result.json)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn actual_refusal_is_distinct_from_a_verdict() {
        let dir = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("proven-refusal-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let base = dir.join("prior");
        let incident = dir.join("denied");
        let name = "p-old-incomplete";
        let target = dir.join(name);
        let mut r = rep::Report::rejected(
            name.into(),
            "e".repeat(40),
            "base".into(),
            "offline-test".into(),
            vec![Diagnostic::policy(
                "EARLY_FAILURE",
                "Inert rejection control.",
            )],
        );
        r.run.scope = rep::Scope::Pr;
        let v = r.render().unwrap();
        for (k, b) in [
            ("report.json", v.json.clone()),
            ("inputs.json", v.inputs),
            ("report.md", v.markdown),
            ("diagnostics.jsonl", v.diagnostics),
        ] {
            release::new_file(&base.join(k), &b).unwrap();
        }
        let inputs = approval::tree(&base).unwrap();
        release::new_file(&incident.join("evidence/stop.txt"), b"No tester ran.\n").unwrap();
        let mut control = json!({
            "format":"proven.release.refusal.v1","scope":"native","reviewer":"negative-control",
            "earliest":"T11 was interrupted.","retry":"Reproduce T11 before starting T13.",
            "parentRun":name,"parentReportSha256":digest(&v.json),"parentFilesSha256":digest(&json_line(&inputs).unwrap()),
            "failures":{"T11":"No decision.","G4":"Missing T11."},
            "evidence":approval::tree(&incident.join("evidence")).unwrap(),
        });
        let file = incident.join("decision.json");
        let original = json_line(&control).unwrap();
        fs::write(&file, &original).unwrap();
        assert!(emit(&base, &incident, "bad", &target).is_err());
        control["failures"] = json!({});
        let changed = json_line(&control).unwrap();
        fs::write(&file, &changed).unwrap();
        assert!(emit(&base, &incident, &digest(&changed), &target).is_err());
        assert!(!target.exists());
        fs::write(file, &original).unwrap();
        emit(&base, &incident, &digest(&original), &target).unwrap();
        let v = rep::Report::parse(&direct(&target.join("report.json")).unwrap()).unwrap();
        assert_eq!(v.run.status, rep::Status::Fail);
        assert_eq!(v.checks.original, rep::Outcome::Fail);
        assert_eq!(v.checks.expanded, rep::TestStatus::NotRun);
        assert_eq!(v.checks.gates["G4"].status, rep::GateStatus::Fail);
        assert!(v.checks.checker_receipt.is_none());
        assert!(v.verify_links(&target).is_ok());
        assert_eq!(approval::tree(&base).unwrap(), inputs);
        fs::remove_dir_all(dir).unwrap();
    }
}
