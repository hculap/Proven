//! Assemble the exact ordered role vector from sealed observations. Extra
//! checks on an independent project cannot count towards the PR profile.
use super::*;
use build::{Checked, Driver};
use model::{hash, pin};
use store::ResultRow;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct External {
    id: String,
    run_id: String,
    revision: String,
    inputs_sha256: String,
    elf_sha256: String,
    passed: bool,
    complete: bool,
    reason: String,
    logs: Map,
}

// The host supplies these only after the external qualification and
// adversarial checks. No request option, project or report selects a file.
fn outside(ctx: &Context, run: &Run, case: &testing::Case, elf: &str) -> Checks<ResultRow> {
    let id = &case.id;
    require(
        ctx.rules.b15 && safe_name(id),
        "EXTERNAL_ROLE",
        "Unknown external role",
    )?;
    let dir = ctx.plan.private.join("outside").join(run.id()).join(id);
    let observed: External = data(&dir, "result.json").map_err(|_| {
        deny(
            "EXTERNAL_RECORD",
            format!("Missing authenticated result for {id}"),
        )
    })?;
    let mut files = snapshot(&dir, &[])?;
    let result = files
        .remove("result.json")
        .ok_or_else(|| deny("EXTERNAL_RECORD", id))?;
    require(
        observed.id == *id
            && observed.run_id == run.id()
            && observed.revision == ctx.plan.revision
            && observed.inputs_sha256 == sha(&run.state.inputs)?
            && observed.elf_sha256 == elf
            && !observed.reason.is_empty()
            && !files.is_empty()
            && observed.logs == files,
        "EXTERNAL_SCOPE",
        format!("Invalid external evidence or logs for {id}"),
    )?;
    files.insert("result.json".into(), result);
    let dest = mkdirs(&run.directory, "outside")?.join(id);
    if dest.exists() {
        require(
            snapshot(&dest, &[])? == files,
            "EXTERNAL_DRIFT",
            "External evidence changed",
        )?;
    } else {
        copy(&dir, &dest, &files)?;
    }
    run.row(
        id,
        observed.passed,
        observed.complete,
        files
            .keys()
            .map(|name| format!("outside/{id}/{name}"))
            .collect(),
        observed.reason,
        json!({"elfSha256":elf,"external":true}),
    )
}

fn authenticated(run: &Run, row: &ResultRow) -> Checks<Map> {
    require(
        row.input_sha256 == sha(&run.state.inputs)?
            && row.run_id == run.id()
            && !row.evidence.is_empty(),
        "MIXED_EVIDENCE",
        format!("Unbound row {}", row.id),
    )?;
    let mut files = Map::new();
    for path in &row.evidence {
        require(
            files
                .insert(path.clone(), one(&run.directory, path)?)
                .is_none(),
            "DUPLICATE_LOG",
            path,
        )?;
    }
    Ok(files)
}

// A protected contract test needs both the checked, executed unit suites
// and the independent reviewer's proof-precondition and omission controls.
// Preserve the two results, and bind both sets of raw inputs to stage 4.
fn contract_observations(
    ctx: &Context,
    run: &mut Run,
    case: &testing::Case,
    elf: &str,
) -> Checks<()> {
    let evidence = outside(ctx, run, case, elf)?;
    let row = run.state.tests.get(&case.id).ok_or_else(|| {
        deny(
            "MISSING_UNIT",
            "The protected profile has no observed Rattle test suites",
        )
    })?;
    let mut logs = authenticated(run, row)?;
    require(
        case.kind == "unit" && row.detail["checkedSha256"] == elf,
        "UNIT_SUBJECT",
        "The Rattle suites must use the proved program",
    )?;
    let supplement = authenticated(run, &evidence)?;
    let mut merged = row.clone();
    for (name, pin) in supplement {
        if let Some(existed) = logs.insert(name.clone(), pin.clone()) {
            require(existed == pin, "EXTERNAL_DRIFT", &name)?;
        } else {
            merged.evidence.push(name);
        }
    }
    merged.passed &= evidence.passed;
    merged.complete &= evidence.complete;
    merged.detail["sensitivity"] = json!({
        "passed": evidence.passed, "complete": evidence.complete,
        "reason": evidence.reason, "logs": evidence.evidence
    });
    run.state.tests.insert(case.id.clone(), merged);
    Ok(())
}

pub fn assess(driver: &Driver<'_>, run: &mut Run, checked: &Checked) -> Checks<()> {
    let ctx = driver.ctx;
    let parent = &checked.bound;
    let elf = parent.seal.elf.as_str();
    let cases = testing::roster(ctx)?;
    let mut errors = Vec::new();
    for case in &cases {
        if ctx.rules.b15 && case.key == 3 {
            if let Err(mut why) = contract_observations(ctx, run, case, elf) {
                errors.append(&mut why);
            }
        } else if case.kind == "outside" {
            match outside(ctx, run, case, elf) {
                Ok(result) => {
                    run.state.tests.insert(case.id.clone(), result);
                }
                Err(mut why) => errors.append(&mut why),
            }
        }
    }
    if run.state.subset.is_some() || !run.state.verified_tests || !run.state.verified_mutations {
        errors.extend(deny(
            "INCOMPLETE_STAGES",
            "The current run requires full tests and mutations after its checked build",
        ));
    }
    if let Err(mut why) = mutations::verify(ctx, run) {
        errors.append(&mut why);
    }
    let ids = cases.iter().map(|c| &c.id).collect::<BTreeSet<_>>();
    let actual = run.state.tests.keys().collect::<BTreeSet<_>>();
    if ids != actual {
        errors.extend(deny(
            "TEST_COVERAGE",
            format!(
                "Missing or extra test roles: {:?}",
                ids.symmetric_difference(&actual).collect::<Vec<_>>()
            ),
        ));
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    let probe = if ctx.rules.b15 {
        Some(testing::replay_probe(driver, run)?)
    } else {
        None
    };
    let mut transcripts = Vec::new();
    let mut checks = Vec::new();
    let mut traces = Vec::new();
    for case in &cases {
        let row = run
            .state
            .tests
            .get(&case.id)
            .ok_or_else(|| deny("TEST_COVERAGE", &case.id))?;
        let logs = authenticated(run, row)?;
        let key = case.key;
        let subject = if key == 8 {
            let item = probe
                .as_ref()
                .ok_or_else(|| deny("PROBE_REQUIRED", "Missing instrumented program"))?;
            require(
                row.detail["probeSha256"] == item.bound.seal.elf.as_str(),
                "PROBE_DRIFT",
                "Instrumented observation has a different identity",
            )?;
            &item.bound
        } else {
            parent
        };
        if let Some(tested) = row.detail["executedSha256"].as_str() {
            require(
                tested == elf,
                "OTHER_ELF",
                "Test used a different published executable",
            )?;
            transcripts.push((case.id.clone(), pin(tested)?, hash(&logs)?));
        }
        let trace = hash(&(ck::Stage::Strict, key, parent, subject, case, row, &logs))?;
        traces.push(ck::Trace {
            key,
            digest: trace.clone(),
        });
        checks.push(ck::Check {
            key,
            parent: parent.clone(),
            subject: subject.clone(),
            payload: subject.seal.elf.clone(),
            passed: row.passed,
            full: row.complete,
            executed: !logs.is_empty(),
            log: Some(trace),
        });
    }
    let tested = transcripts
        .first()
        .ok_or_else(|| {
            deny(
                "LIVE_TEST_REQUIRED",
                "No live test of the actual published ELF",
            )
        })?
        .1
        .clone();
    let subjects = if let Some(inst) = probe {
        ck::Subjects::B15 {
            probe: Box::new(inst.bound),
        }
    } else {
        ck::Subjects::Standalone
    };
    let links = ck::Links {
        subjects,
        transcript: hash(&(parent, transcripts))?,
        traces,
    };
    let after = run.remeasure(ctx)?;
    let report = ck::Assessment {
        live: parent.clone(),
        tested,
        transcript: Some(links.transcript.clone()),
        final_scope: ctx.scope(run.id(), &after)?,
        checks,
    };
    let receipt = ctx.decide(
        gate::Use {
            command: driver.request,
            step: "strict-report",
            run: run.id(),
            generated: Some(&run.state.generated),
            stage: ck::Stage::Strict,
            trusted: ck::TrustedEvidence::Suite {
                proof: &checked.proof,
                links: &links,
            },
            observed: ck::Observations::Suite {
                build: &checked.evidence,
                report: &report,
            },
        },
        driver.control,
    )?;
    let path = run.record(ctx, &receipt)?;
    json(
        &run.directory,
        &format!("strict/{}.json", receipt.request()),
        &json!({"receipt":path,"observations":report,"links":links}),
    )?;
    require(
        run.state.diagnostics.is_empty(),
        "UNRESOLVED_DIAGNOSTICS",
        "The run still has unresolved failures",
    )
}
