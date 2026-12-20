//! Only the external operator on an isolated guest can supply the docket pin,
//! authenticated acquisition directories and persistent private checker state.
//! The installed executable has no release switch.
use super::{Result, approval, ck, compose, direct, ensure, json_line, pinned, rep};
use proven::integrity::{digest, file_digest};
use serde_json::json;
use std::collections::BTreeMap as Map;
use std::fs;
use std::io::Write;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::time::Duration;

pub struct Operator<'a> {
    pub source: &'a Path,
    pub pin: &'a str,
    pub checker: &'a Path,
    pub binding: &'a Path,
    pub state: &'a Path,
    pub output: &'a Path,
}

pub(super) fn new_file(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::create_dir_all(path.parent().ok_or("no parent")?)?;
    let mut f = fs::File::create_new(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

pub(super) fn copy(src: &Path, dest: &Path, expected: &str) -> Result<()> {
    ensure(
        src.canonicalize()? == src && src.is_file(),
        "indirect source",
    )?;
    fs::create_dir_all(dest.parent().ok_or("no parent")?)?;
    let mut f = fs::File::create_new(dest)?;
    std::io::copy(&mut fs::File::open(src)?, &mut f)?;
    f.sync_all()?;
    ensure(
        file_digest(dest)? == expected,
        "copy changed during receipt",
    )
}

fn evidence(r: &approval::Record) -> Vec<String> {
    let mut refs = vec![format!("release/records/{}.json", r.id)];
    refs.extend(
        r.evidence
            .keys()
            .map(|name| format!("release/support/{name}")),
    );
    refs
}

fn report(a: &approval::Audits, public: bool, receipt: &ck::Receipt) -> Result<rep::Report> {
    ensure(
        receipt.stage()
            == if public {
                ck::Stage::PublicRelease
            } else {
                ck::Stage::NativeRelease
            }
            && receipt.checker_identity() == &pinned()?,
        "unrelated release decision",
    )?;
    let mut r = a.runs["base"].report.clone();
    r.run.scope = if public {
        rep::Scope::PublicRelease
    } else {
        rep::Scope::NativeRelease
    };
    r.run.status = rep::Status::Full;
    r.run.reason = if public {
        "All original native gates and the separately assessed public SDK gates passed."
    } else {
        "Original native G1 through G6 passed. Expanded scope requires a separate decision."
    }
    .into();
    r.run.timings.bootstrap_ms = Some(a.inputs.bootstrap_ms);
    r.run.timings.recheck_ms = Some(a.inputs.recheck_ms);
    let c = &mut r.checks;
    c.original = rep::Outcome::Full;
    if public {
        c.expanded = rep::TestStatus::Pass;
    }
    c.checker_receipt = Some("release/checker/receipt.json".into());
    for (name, kind) in [
        ("extension", rep::LinkKind::Extension),
        ("reproduction", rep::LinkKind::Reproduction),
        ("replay", rep::LinkKind::Reproduction),
    ] {
        let linked = &a.inputs.inputs[name];
        r.run.linked_runs.push(rep::LinkedRun {
            kind,
            run_id: linked.run_id.clone(),
            report_sha256: linked.report_sha256.clone(),
            evidence: format!("release/runs/{name}/report.json"),
        });
    }
    for key in ["T13", "T14"] {
        let rec = &a.records[key];
        let mut paths = evidence(rec);
        if key == "T14" {
            paths.extend(evidence(&a.records["T14-replay"]));
            paths.push("release/lineage.json".into());
        }
        let arm = if key == "T13" {
            "extension"
        } else {
            "reproduction"
        };
        let target = &a.runs[arm].prior.report.live;
        paths.push(format!("release/runs/{arm}/report.json"));
        c.required_tests.push(key.into());
        c.tests.push(rep::Test {
            id: key.into(),
            status: rep::TestStatus::Pass,
            // Child executables are identified in the authenticated linked
            // reports. Neither is evidence for execution of the parent.
            executed_sha256: None,
            probe_sha256: None,
            evidence: paths,
            reason: format!(
                "{} Linked run {} executed {}.",
                rec.reason,
                target.scope.run.as_str(),
                target.seal.elf.as_str()
            ),
        });
    }
    for (id, g) in c.gates.iter_mut().chain(&mut c.additions) {
        if let Some(record) = a.records.get(id) {
            g.status = rep::GateStatus::Pass;
            g.reason = record.reason.clone();
            g.evidence = evidence(record);
        }
    }
    if public {
        for row in &mut c.reviews {
            let item = &a.records[&row.id];
            row.status = rep::GateStatus::Pass;
            row.reviewer = Some(item.reviewer.clone());
            row.command = item.command.clone();
            row.revision = Some(item.revision.clone());
            row.run_id = Some(item.run_id.clone());
            row.evidence = evidence(item);
            row.gap = None;
        }
    }
    Ok(r)
}

impl Operator<'_> {
    fn stage(&self, a: &approval::Audits) -> Result<()> {
        let output = self.output;
        let release = output.join("release");
        copy(
            &self.source.join("docket.json"),
            &release.join("docket.json"),
            self.pin,
        )?;
        let mut support = Map::new();
        for (name, info) in &a.inputs.inputs {
            let original = self.source.join("runs").join(name);
            let files = approval::tree(&original)?;
            ensure(
                digest(&json_line(&files)?) == info.files_sha256,
                "changed participant archive",
            )?;
            for (file, pin) in files {
                let view = matches!(
                    file.as_str(),
                    "inputs.json" | "report.json" | "report.md" | "diagnostics.jsonl"
                );
                let dest = if name == "base" && !view {
                    ensure(!file.starts_with("release/"), "reserved release path")?;
                    output.join(&file)
                } else {
                    release.join("runs").join(name).join(&file)
                };
                copy(&original.join(&file), &dest, &pin)?;
            }
            support.insert(&info.acquisition, &info.acquisition_sha256);
        }
        for (name, hash) in &a.inputs.records {
            let path = format!("records/{name}.json");
            copy(&self.source.join(&path), &release.join(&path), hash)?;
            support.extend(&a.records[name].evidence);
        }
        for (name, hash) in support {
            copy(
                &self.source.join("support").join(name),
                &release.join("support").join(name),
                hash,
            )?;
        }
        new_file(
            &release.join("lineage.json"),
            &json_line(&approval::lineage(a))?,
        )
    }

    pub fn decide(&self, public: bool) -> Result<()> {
        let out = self.output;
        let parent = out.parent().ok_or("output parent")?;
        ensure(
            out.is_absolute()
                && parent.canonicalize()? == parent
                && !out.starts_with(self.source)
                && !out.starts_with(self.state)
                && !self.state.starts_with(self.source),
            "provide separate private roots",
        )?;
        let initial = approval::load(self.source, self.pin, public)?;
        let run = &initial.inputs.inputs["base"].run_id;
        ensure(
            out.file_name().and_then(|n| n.to_str()) == Some(run.as_str()),
            "expected the base run ID as output name",
        )?;
        let input = compose::evaluate(&initial, self.pin, public)?;
        let pin = ck::CheckerPin::from_binding(self.checker, pinned()?, &direct(self.binding)?)?;
        let controller = ck::Controller::open(pin, self.state, Duration::from_secs(300))?;
        fs::DirBuilder::new().mode(0o700).create(out)?;
        self.stage(&initial)?;
        let staged = approval::tree(out)?;
        let pending = controller.check(&input.data.invocation())?;
        let observed = approval::load(self.source, self.pin, public)?;
        let after = compose::evaluate(&observed, self.pin, public)?;
        ensure(
            staged == approval::tree(out)? && input.traces == after.traces,
            "release data changed during decision",
        )?;
        let receipt = pending.consume(&after.data.invocation())?;
        let release = out.join("release");
        for (key, bytes) in &after.traces {
            new_file(&release.join(format!("roles/{key}.json")), bytes)?;
        }
        let src = self
            .state
            .join("requests")
            .join(receipt.request().to_string());
        for (key, pin) in approval::tree(&src)? {
            if key == "final.json" {
                ensure(
                    pin == receipt.record_digest().as_str(),
                    "changed checker record",
                )?;
            }
            copy(&src.join(&key), &release.join("checker").join(&key), &pin)?;
        }
        let record = release.join("checker/final.json");
        ensure(
            file_digest(&record)? == receipt.record_digest().as_str(),
            "missing consumed checker record",
        )?;
        new_file(&release.join("checker/receipt.json"), &json_line(&receipt)?)?;
        let checked = report(&observed, public, &receipt)?;
        checked
            .verify_links(out)
            .map_err(|why| format!("Missing release evidence: {why:?}"))?;
        let views = checked
            .render()
            .map_err(|why| format!("Invalid release report: {why:?}"))?;
        rep::Report::parse(&views.json).map_err(|why| format!("Cannot reopen report: {why:?}"))?;
        new_file(&out.join("report.md"), &views.markdown)?;
        new_file(&out.join("diagnostics.jsonl"), &views.diagnostics)?;
        new_file(&out.join("inputs.json"), &views.inputs)?;
        // report.json is written last. Evidence assembled before a failed
        // decision remains useful for diagnostics but cannot award a pass.
        new_file(&out.join("report.json"), &views.json)?;
        println!(
            "{}",
            json!({"scope":checked.run.scope,"runId":run,"docketSha256":self.pin,
            "reportSha256":digest(&views.json),"receipt":receipt})
        );
        Ok(())
    }
}
