//! Exercise the verified publication and independently checked variants.
//! The installed SDK uses the Rust probe client. Protected CI profiles
//! additionally launch the independently maintained acceptance suites.
use super::*;
use build::{Activity, Checked, Driver};
use std::process::Stdio;
use store::{Proof, ResultRow};

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub key: u64,
    pub id: String,
    pub kind: String,
    #[serde(default)]
    pub probes: Vec<live::Exchange>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Roster {
    cases: Vec<Case>,
}

pub fn roster(ctx: &Context) -> Checks<Vec<Case>> {
    let input: Roster = data(&ctx.plan.bundle, &ctx.rules.tests)?;
    let mut keys: Vec<u64> = if ctx.rules.b15 {
        (1..=12).collect()
    } else {
        vec![]
    };
    keys.extend(&ctx.rules.required);
    let mut ids = BTreeSet::new();
    require(
        input.cases.iter().map(|x| x.key).eq(keys)
            && input.cases.iter().all(|c| {
                ids.insert(&c.id)
                    && safe_name(&c.id)
                    && (c.key > 1000 || c.id == format!("T{:02}", c.key))
                    && matches!(
                        c.kind.as_str(),
                        "unit" | "http" | "wire" | "operator" | "outside" | "mutation"
                    )
                    && (c.probes.is_empty() == (c.kind != "http"))
                    && (c.kind != "outside" || ctx.rules.b15)
            })
            && ["unit", "mutation"]
                .iter()
                .all(|kind| input.cases.iter().filter(|c| &c.kind == kind).count() == 1)
            && input
                .cases
                .iter()
                .any(|c| matches!(c.kind.as_str(), "http" | "wire")),
        "TEST_ROSTER",
        "Incomplete, unsupported or unordered protected test roster",
    )?;
    Ok(input.cases)
}

pub fn failure(reason: impl Into<String>) -> Vec<Diagnostic> {
    vec![Diagnostic::error(
        5,
        "test",
        "TEST_FAILURE",
        reason,
        "Review the observed failing case and repair the source or proof. Preserve the expected behavior.",
    )]
}

fn unchanged(
    driver: &Driver<'_>,
    run: &mut Run,
    checked: &Checked,
    case: &Case,
) -> Checks<ResultRow> {
    let rel = if run.state.subset.is_some() {
        "subset/unit"
    } else {
        "tests/unit"
    };
    let generated = run.directory.join("generated");
    let engine::Run::Built {
        program,
        tests: Some(actual),
        ..
    } = driver
        .drive(run, rel, &generated, Activity::Tests)?
        .full()?
    else {
        return Err(tool(
            "Executable tests did not return a program and observed suites",
        ));
    };
    let (observed, binding) = driver
        .ctx
        .replay(run, rel, &generated, Variant::Production)?;
    require(
        model::hash(&observed)? == model::hash(&program)?
            && program.archived_sha256 == checked.program.archived_sha256,
        "TEST_BUILD",
        "Rattle suites were compiled for a different program",
    )?;
    let outputs = run.state.generated.clone();
    let file = run
        .directory
        .join(rel)
        .join("link/products")
        .join(driver.ctx.program_name()?);
    let measured = driver
        .ctx
        .proof_evidence(run, rel, observed, &binding, &file, &outputs)?;
    let receipt = driver.attest(run, &measured, "unit-observations", &outputs)?;
    let detail = json!({"checkedSha256":program.archived_sha256,"observations":actual.suites,
        "programInvocation":program.invocation,"testInvocation":actual.invocation,"receipt":receipt});
    run.row(
        &case.id,
        true,
        true,
        vec![
            receipt,
            format!("{rel}/link/engine.json"),
            format!("{rel}/link/tests/launch.log"),
        ],
        "Rebuilt the identical publication and checked both explicit Rattle suites.".into(),
        detail,
    )
}

fn variant_label(run: &Run, mode: Variant) -> Checks<&'static str> {
    match mode {
        Variant::Counts if run.state.subset.is_some() => Ok("subset/counts"),
        Variant::Pressure if run.state.subset.is_some() => Ok("subset/pressure"),
        Variant::Counts => Ok("tests/counts"),
        Variant::Pressure => Ok("tests/pressure"),
        _ => Err(deny(
            "PROBE_KIND",
            "Production is separate from the checked probes",
        )),
    }
}
fn replay_variant(driver: &Driver<'_>, run: &mut Run, mode: Variant) -> Checks<(Checked, PathBuf)> {
    let rel = variant_label(run, mode)?;
    let generated = run.directory.join(rel).join("generated");
    let outputs = snapshot(&generated, &[])?;
    let (observed, receipt) = driver.ctx.replay(run, rel, &generated, mode)?;
    let file = run
        .directory
        .join(rel)
        .join("link/products")
        .join(driver.ctx.program_name()?);
    let measured = driver
        .ctx
        .proof_evidence(run, rel, observed, &receipt, &file, &outputs)?;
    driver.attest(run, &measured, "variant-observations", &outputs)?;
    Ok((measured, file))
}
pub fn replay_probe(driver: &Driver<'_>, run: &mut Run) -> Checks<Checked> {
    replay_variant(driver, run, Variant::Counts).map(|p| p.0)
}

fn variant(driver: &Driver<'_>, run: &mut Run, mode: Variant) -> Checks<Value> {
    let ctx = driver.ctx;
    let rel = variant_label(run, mode)?;
    let source = run.directory.join("source");
    let tree = ctx.generate(&source, mode)?;
    let dest = mkdirs(&run.directory, &format!("{rel}/generated"))?;
    tree.write(&dest)?;
    let files = snapshot(&dest, &[])?;
    let binding = ctx.verify_binding(&dest, &files, mode)?;
    json(&run.directory, &format!("{rel}/binding.json"), &binding)?;
    let engine::Run::Built { program, .. } =
        driver.drive(run, rel, &dest, Activity::Program)?.full()?
    else {
        return Err(tool("An instrumented build did not return a program"));
    };
    let (observed, elf) = replay_variant(driver, run, mode)?;
    require(
        model::hash(&observed.program)? == model::hash(&program)?
            && run
                .state
                .proof
                .as_ref()
                .is_some_and(|p| p.identity != program.archived_sha256),
        "VARIANT_MISMATCH",
        "Invalid variant identity",
    )?;
    executable(&elf)?;
    Ok(
        json!({"elf":elf,"sha256":observed.program.archived_sha256,"binding":format!("{rel}/binding.json"),
        "receipt":format!("{rel}/link/engine.json")}),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct External {
    run_id: String,
    inputs_sha256: String,
    elf_sha256: String,
    results: BTreeMap<String, Observation>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Observation {
    passed: bool,
    complete: bool,
    evidence: Vec<String>,
    reason: String,
    detail: Value,
}

fn launch(driver: &Driver<'_>, run: &mut Run, dir: &Path, request: &Value) -> Checks<i32> {
    use std::os::unix::process::CommandExt;
    let ctx = driver.ctx;
    let name = ctx.rules.operator.as_ref().ok_or_else(|| {
        deny(
            "OPERATOR_REQUIRED",
            "These independent tests require the protected CI operator",
        )
    })?;
    require(
        ctx.plan.prepared.is_some(),
        "OPERATOR_REQUIRED",
        "External suites are reserved for the protected host",
    )?;
    let external = checked_file(&ctx.plan.bundle, name)?;
    let receipt = ctx.authorize(
        driver.request,
        "external-suite",
        run.id(),
        Some(&run.state.generated),
        driver.control,
    )?;
    run.record(ctx, &receipt)?;
    json(dir, "request.json", request)?;
    let mut child = std::process::Command::new("/usr/bin/python3")
        .args(["-IB"])
        .arg(&external)
        .arg(dir.join("request.json"))
        .env_clear()
        .current_dir(dir)
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(live::stream(&dir.join("operator.stdout"))?)
        .stderr(live::stream(&dir.join("operator.stderr"))?)
        .spawn()
        .map_err(tool)?;
    let status = loop {
        if let Some(done) = child.try_wait().map_err(tool)? {
            break done;
        }
        if let Err(cause) = driver.control.check() {
            let _ = std::process::Command::new("/bin/kill")
                .env_clear()
                .args(["-KILL", "--", &format!("-{}", child.id())])
                .status();
            let _ = child.kill();
            let _ = child.wait();
            return Err(cause);
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    json(
        dir,
        "exit.json",
        &json!({"success":status.success(),"code":status.code()}),
    )?;
    run.remeasure(ctx)?;
    status.code().ok_or_else(|| tool("External suite crashed"))
}

fn independent(driver: &Driver<'_>, run: &mut Run, proof: &Proof, cases: &[&Case]) -> Checks<()> {
    let mut programs = BTreeMap::new();
    for (id, key, mode) in [
        ("T08", "instrumented", Variant::Counts),
        ("T07", "pressure", Variant::Pressure),
    ] {
        if cases.iter().any(|c| c.id == id && c.kind == "wire") {
            programs.insert(key, variant(driver, run, mode)?);
        }
    }
    let prefix = if run.state.subset.is_some() {
        "subset/independent"
    } else {
        "tests/independent"
    };
    let dir = mkdirs(&run.directory, prefix)?;
    let elf = checked_file(&run.directory, &proof.executable)?;
    let request = json!({"id":run.id(),"inputsSha256":sha(&run.state.inputs)?,"revision":driver.ctx.plan.revision,
        "suite":run.state.subset,"program":{"elf":elf,"sha256":proof.identity},"variants":programs,
        "openapi":run.directory.join("openapi.json"),"generated":run.directory.join("generated"),
        "app":run.directory.join("source"),"cases":cases,"profile":driver.ctx.rules.profile});
    live::check_identity(&elf, &proof.identity)?;
    let code = launch(driver, run, &dir, &request)?;
    live::check_identity(&elf, &proof.identity)?;
    if !matches!(code, 0 | 5) {
        return Err(tool(format!(
            "Independent suite exited {code}, inspect {prefix}/operator.stderr"
        )));
    }
    let result: External = data(&dir, "result.json")?;
    let wanted = cases.iter().map(|c| &c.id).collect::<BTreeSet<_>>();
    require(
        result.results.keys().eq(wanted.iter().copied())
            && result.run_id == run.id()
            && result.inputs_sha256 == proof.input_sha256
            && result.elf_sha256 == proof.identity
            && (code == 0)
                == result
                    .results
                    .values()
                    .all(|v| v.passed && v.complete == run.state.subset.is_none()),
        "EXTERNAL_RECORD",
        "Test invocation, scope or status mismatch",
    )?;
    for (key, row) in result.results {
        let mut files = vec![
            format!("{prefix}/result.json"),
            format!("{prefix}/request.json"),
        ];
        require(
            !row.evidence.is_empty() && !row.reason.is_empty(),
            "EXTERNAL_RECORD",
            "Missing observation or link",
        )?;
        for path in row.evidence {
            checked_file(&dir, &path)?;
            files.push(format!("{prefix}/{path}"));
        }
        if cases.iter().any(|c| c.id == key && c.kind == "wire") {
            if key == "T08" {
                require(
                    row.detail["probeSha256"] == programs["instrumented"]["sha256"],
                    "PROBE_DRIFT",
                    "Mismatched call-count observer",
                )?;
            } else {
                require(
                    row.detail["executedSha256"] == proof.identity,
                    "LIVE_IMAGE",
                    "Mismatched production observation",
                )?;
            }
        }
        let stored = run.row(
            &key,
            row.passed,
            row.complete && run.state.subset.is_none(),
            files,
            row.reason,
            row.detail,
        )?;
        run.state.tests.insert(key, stored);
    }
    Ok(())
}

pub fn exercise(
    driver: &Driver<'_>,
    run: &mut Run,
    checked: &Checked,
    suite: Option<&str>,
) -> Checks<()> {
    let ctx = driver.ctx;
    let cases = roster(ctx)?;
    // A diagnostic subset is never promoted into complete test evidence.
    // Preserve its sealed inputs and raw files, then rerun the entire roster
    // under the same unchanged publication in a disjoint directory.
    if suite.is_none()
        && let Some(previous) = &run.state.subset
        && run.state.tests.len() == 1
        && run
            .state
            .tests
            .get(previous)
            .is_some_and(|row| row.passed && !row.complete)
        && run.state.diagnostics.is_empty()
        && !run.state.verified_tests
        && run.state.mutations.is_empty()
    {
        json(&run.directory, "subset/diagnostic.json", &run.state.tests)?;
        run.state.tests.clear();
    }
    require(
        run.state.tests.is_empty()
            && run.state.mutations.is_empty()
            && run.state.diagnostics.is_empty(),
        "TEST_STAGE",
        "Start a new proved run before repeating or replacing a test record",
    )?;
    let selected = cases
        .iter()
        .filter(|c| {
            suite.is_none_or(|id| c.id == id) && !matches!(c.kind.as_str(), "mutation" | "outside")
        })
        .collect::<Vec<_>>();
    if selected.is_empty() {
        return Err(vec![Diagnostic::error(
            2,
            "test",
            "UNKNOWN_SUITE",
            "No runnable suite with this ID",
            "Use an ID in the project's test roster.",
        )]);
    }
    run.state.subset = suite.map(String::from);
    let proof = run
        .state
        .proof
        .clone()
        .ok_or_else(|| deny("MISSING_PROOF", "Missing publication"))?;
    let gate = ctx.authorize(
        driver.request,
        "test-ready",
        run.id(),
        Some(&run.state.generated),
        driver.control,
    )?;
    run.record(ctx, &gate)?;
    let mut operator = Vec::new();
    let mut errors = Vec::new();
    for case in &selected {
        driver.control.check()?;
        let result = match case.kind.as_str() {
            "unit" => unchanged(driver, run, checked, case),
            "http" => live::exercise(run, &proof, &case.id, &case.probes, driver.control),
            _ => {
                operator.push(*case);
                continue;
            }
        };
        match result {
            Ok(mut row) => {
                if suite.is_some() {
                    row.complete = false;
                }
                run.state.tests.insert(case.id.clone(), row);
            }
            Err(mut failure) => {
                let halt = exit_code(&failure) != 5;
                errors.append(&mut failure);
                if halt {
                    return Err(errors);
                }
            }
        }
    }
    if !operator.is_empty()
        && let Err(mut why) = independent(driver, run, &proof, &operator)
    {
        errors.append(&mut why);
    }
    for result in run.state.tests.values() {
        if !result.passed || (!result.complete && suite.is_none()) {
            let mut issue = failure(format!("{}: {}", result.id, result.reason));
            issue[0].log_ref = result.evidence.first().cloned();
            errors.extend(issue);
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    require(
        selected.iter().all(|c| run.state.tests.contains_key(&c.id)),
        "TEST_STAGE",
        "Hidden or missing tests",
    )?;
    run.state.verified_tests = suite.is_none();
    Ok(())
}
