//! Project the sealed run and the live, independently replayed program onto
//! the Appendix C model. A display record is never an authorization input.
use super::*;
use proven::report::{self as rep, MutationKind, ProofStatus, Report, TestStatus};
use store::ResultRow;

const PINS: &str = include_str!("../../../../toolchain/pins.env");
const SIDECARS: [&str; 4] = [
    "inputs.json",
    "diagnostics.jsonl",
    "report.md",
    "report.json",
];

fn decode<T: serde::de::DeserializeOwned>(v: &Value) -> Checks<T> {
    serde_json::from_value(v.clone()).map_err(|e| deny("REPORT_SOURCE", e.to_string()))
}

fn pin(key: &str) -> Checks<String> {
    let value = PINS
        .lines()
        .filter_map(|line| line.split_once('='))
        .find_map(|(k, v)| (k == key).then_some(v))
        .ok_or_else(|| tool(format!("Missing {key} toolchain pin")))?;
    Ok(value.into())
}

fn toolchain(ctx: &Context) -> Checks<rep::Toolchain> {
    let lock: Value = serde_json::from_slice(policy::LIBRARY).map_err(tool)?;
    let mut digests = Map::from([
        ("Proven CLI".into(), ctx.plan.cli_sha256.clone()),
        (
            "Proven policy".into(),
            one(&ctx.plan.bundle, &ctx.plan.rules)?,
        ),
        ("Rattle compiler".into(), decode(&lock["compilerSha256"])?),
        ("Upstream library receipt".into(), digest(policy::LIBRARY)),
        (
            "Upstream checkout tree inventory".into(),
            digest(include_bytes!("../../../../toolchain/upstream.sha256")),
        ),
        ("Bazel".into(), pin("BAZEL_SHA256")?),
        ("Rust manifest".into(), pin("RUST_MANIFEST_SHA256")?),
    ]);
    if let Some((_, hash)) = &ctx.sdk {
        digests.insert("Installed SDK".into(), hash.clone());
    }
    if let Some(prepared) = &ctx.plan.prepared {
        digests.insert("Prepared Bazel".into(), prepared.bazel_sha256.clone());
    }
    let upstream = pin("RATTLE_REV")?;
    Ok(rep::Toolchain {
        rattle: upstream.clone(),
        antt: upstream,
        bazel: pin("BAZEL")?,
        generator: format!("{} at {}", env!("CARGO_PKG_VERSION"), ctx.plan.revision),
        image: ctx.plan.image.clone(),
        versions: Map::from([
            ("Rust".into(), pin("RUST")?),
            ("Compiler target".into(), pin("MUSL")?),
        ]),
        digests,
    })
}

#[derive(Deserialize)]
struct Roster {
    cases: Vec<Case>,
}
#[derive(Deserialize)]
struct Case {
    id: String,
    kind: String,
}

fn roster(ctx: &Context, path: &str) -> Checks<Vec<Case>> {
    let rows: Roster = data(&ctx.plan.bundle, path)?;
    let mut ids = BTreeSet::new();
    require(
        !rows.cases.is_empty()
            && rows
                .cases
                .iter()
                .all(|c| !c.id.trim().is_empty() && ids.insert(&c.id)),
        "REPORT_ROSTER",
        format!("Missing or duplicate required case in {path}"),
    )?;
    Ok(rows.cases)
}

fn measured<'a>(
    run: &'a Run,
    rows: &'a BTreeMap<String, ResultRow>,
    id: &str,
    hash: &str,
) -> Checks<Option<&'a ResultRow>> {
    let Some(row) = rows.get(id) else {
        return Ok(None);
    };
    require(
        row.id == id
            && row.input_sha256 == hash
            && row.run_id == run.id()
            && !row.evidence.is_empty(),
        "REPORT_MIXED",
        format!("Case {id} has a different identity or missing evidence"),
    )?;
    Ok(Some(row))
}

fn test(id: &str, row: Option<&ResultRow>) -> Checks<rep::Test> {
    let Some(row) = row else {
        return Ok(rep::Test {
            id: id.into(),
            reason: "No test observation in this run.".into(),
            ..Default::default()
        });
    };
    let status = match (row.complete, row.passed) {
        (false, _) => TestStatus::Error,
        (true, false) => TestStatus::Fail,
        (true, true) => TestStatus::Pass,
    };
    Ok(rep::Test {
        id: id.into(),
        status,
        executed_sha256: decode(&row.detail["executedSha256"])?,
        probe_sha256: decode(&row.detail["probeSha256"])?,
        reason: row.reason.clone(),
        evidence: row.evidence.clone(),
    })
}

fn mutation(case: &Case, row: Option<&ResultRow>) -> Checks<rep::Mutation> {
    let kind: MutationKind = decode(&json!(case.kind))?;
    let Some(row) = row else {
        return Ok(rep::Mutation {
            id: case.id.clone(),
            kind,
            reason: "No mutation observation in this run.".into(),
            ..Default::default()
        });
    };
    let detail = &row.detail;
    require(
        detail["kind"] == case.kind,
        "REPORT_MUTATION",
        format!("Wrong mutation category for {}", case.id),
    )?;
    Ok(rep::Mutation {
        id: case.id.clone(),
        kind,
        status: decode(&detail["status"])?,
        goal: decode(&detail["goal"])?,
        property_id: decode(&detail["propertyId"])?,
        diff: decode(&detail["diff"])?,
        witness: if detail["witness"].is_null() {
            None
        } else {
            Some(
                detail["witness"]
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| detail["witness"].to_string()),
            )
        },
        evidence: row.evidence.clone(),
        reason: row.reason.clone(),
    })
}

fn observations(ctx: &Context, run: &Run, r: &mut Report) -> Checks<()> {
    let c = &mut r.checks;
    for case in roster(ctx, &ctx.rules.tests)? {
        let row = measured(run, &run.state.tests, &case.id, &r.inputs.sha256)?;
        c.tests.push(test(&case.id, row)?);
        c.required_tests.push(case.id);
    }
    for case in roster(ctx, &ctx.rules.mutations)? {
        let row = measured(run, &run.state.mutations, &case.id, &r.inputs.sha256)?;
        c.mutations.push(mutation(&case, row)?);
        c.required_mutations.push(case.id);
    }
    require(
        run.state
            .tests
            .keys()
            .all(|name| c.required_tests.contains(name))
            && run
                .state
                .mutations
                .keys()
                .all(|name| c.required_mutations.contains(name)),
        "REPORT_UNREVIEWED_CASE",
        "A result has no entry in the protected test or mutation roster",
    )?;
    let identities = c
        .tests
        .iter()
        .filter_map(|t| t.executed_sha256.clone())
        .collect::<BTreeSet<_>>();
    require(
        identities.len() <= 1,
        "REPORT_MIXED_ELF",
        "Test sessions executed different application binaries",
    )?;
    r.build.executed_sha256 = identities.into_iter().next();
    Ok(())
}

fn coverage(ids: &[String], rows: &[rep::Test]) -> Checks<(TestStatus, Vec<String>)> {
    let mut state = TestStatus::Pass;
    let mut links = BTreeSet::new();
    require(
        !ids.is_empty(),
        "REPORT_TEST_MAPPING",
        "Empty set of applicable tests",
    )?;
    for id in ids {
        let row = rows
            .iter()
            .find(|t| &t.id == id)
            .ok_or_else(|| deny("REPORT_TEST_MAPPING", format!("No reviewed test {id}")))?;
        links.extend(row.evidence.iter().cloned());
        use TestStatus::*;
        state = match (state, row.status) {
            (Error, _) | (_, Error) => Error,
            (Fail, _) | (_, Fail) => Fail,
            (NotRun, _) | (_, NotRun) => NotRun,
            (Pass, Pass) => Pass,
        };
    }
    Ok((state, links.into_iter().collect()))
}

fn scope(ctx: &Context) -> rep::Scope {
    if ctx.rules.b15 {
        rep::Scope::Pr
    } else {
        rep::Scope::Standalone
    }
}

fn unavailable(diagnostics: &[Diagnostic]) -> ProofStatus {
    if diagnostics.iter().any(|d| d.exit == 6) {
        ProofStatus::Error
    } else if diagnostics
        .iter()
        .any(|d| d.exit == 4 && d.property_id.is_some())
    {
        ProofStatus::Open
    } else {
        ProofStatus::Unverified
    }
}

fn projection(
    ctx: &Context,
    run: &Run,
    r: &mut Report,
) -> Checks<Option<action::binding::Receipt>> {
    let b = &mut r.build;
    let generated = run.directory.join("generated");
    let Some(proof) = &run.state.proof else {
        let status = unavailable(&r.diagnostics);
        b.type_status = status;
        b.safety_status = status;
        b.reason="No current, authenticated full-program publication. A development check or a partial build cannot supply it.".into();
        if run
            .directory
            .join("build/rejection.json")
            .try_exists()
            .map_err(tool)?
        {
            let failure: Value = data(&run.directory, "build/rejection.json")?;
            b.exit = decode(&failure["exitCode"])?;
            b.evidence.push("build/rejection.json".into());
            if let Some(message) = failure["message"].as_str() {
                b.reason.push(' ');
                b.reason.push_str(message)
            }
        }
        return if run.state.generated.is_empty() {
            Ok(None)
        } else {
            ctx.verify_binding(&generated, &run.state.generated, Variant::Production)
                .map(Some)
        };
    };
    let (program, receipt) = ctx.replay(run, &proof.directory, &generated, Variant::Production)?;
    let link = format!("{}/link", proof.directory);
    let publication: Value = data(&run.directory, "bin/publication.json")?;
    let verdict = format!("{link}/products/{}.verdict", proof.name);
    let published = format!("{link}/products/{}", proof.name);
    let output = one(&run.directory, &published)?;
    let checked = one(&run.directory, &verdict)?;
    require(
        proof.status == "PROVED"
            && proof.input_sha256 == r.inputs.sha256
            && publication == json!(proof)
            && checked == output
            && output == proof.identity
            && program.archived_sha256 == checked
            && program.target == r.run.target
            && one(&run.directory, &proof.executable)? == output
            && run.state.checker_receipts.contains(&proof.receipt),
        "REPORT_PUBLICATION",
        "Cannot reconcile the checked program, publication and run evidence",
    )?;
    let persistent = program.logs.contains_key("iteration.json");
    let (graph, command, metrics) = if persistent {
        let command = format!("{link}/program/command.json");
        let receipt: engine::peer::Receipt = data(&run.directory, &command)?;
        let memory = receipt
            .memory
            .ok_or_else(|| deny("REPORT_METRICS", "Missing server measurements"))?;
        require(
            receipt.code == 0
                && receipt.invocation == program.invocation.invocation_id
                && memory.samples > 0
                && memory.peak_kib > 0,
            "REPORT_METRICS",
            "Mismatched server process or samples",
        )?;
        r.run.timings.peak_kib = Some(memory.peak_kib);
        r.checks.limitations.push("This engineering session has no release credit. Memory samples cover the Bazel server process group. Only the current execution appears in the action list. The session record identifies the upstream invocation and any retained runtime dependencies.".into());
        let graph = match (
            program.logs.contains_key("graph/program.json"),
            program.logs.contains_key("graph/program.pb"),
        ) {
            (true, false) => "graph/program.json",
            (false, true) => "graph/program.pb",
            _ => {
                return Err(deny(
                    "REPORT_GRAPH",
                    "Missing or ambiguous authenticated graph",
                ));
            }
        };
        (
            format!("{link}/{graph}"),
            command,
            format!("{link}/iteration.json"),
        )
    } else {
        let metrics = format!("{link}/program/launch.metrics.json");
        let stats: Value = data(&run.directory, &metrics)?;
        require(
            stats["exitCode"] == 0
                && stats["timeout"] == false
                && stats["samples"].as_u64().is_some_and(|n| n > 0),
            "REPORT_METRICS",
            "The audited build has missing or contradictory process measurements",
        )?;
        r.run.timings.peak_kib = decode(&stats["processGroupPeakKiB"])?;
        (
            format!("{link}/program.json"),
            format!("{link}/program/launch.command.json"),
            metrics,
        )
    };
    r.run.timings.full_proof_ms = Some(proof.elapsed_ms);
    r.checks.limitations.push("Peak memory is the maximum sampled process-group RSS in KiB for the production Bazel build. Samples can miss short peaks or count shared pages more than once. Elapsed time spans the run and includes time between commands.".into());
    let spawns = format!("{link}/program/spawns.json");
    b.actions = program
        .actions
        .iter()
        .map(|a| rep::Action::from_execution(a, spawns.clone()))
        .collect();
    b.labels = b
        .actions
        .iter()
        .map(|a| a.target.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    b.exclusions = action::exclusions()
        .iter()
        .flat_map(|(name, exclusions)| exclusions.iter().map(move |x| format!("{name}/{x}")))
        .collect();
    b.exit = Some(0);
    b.verdict_sha256 = Some(checked);
    b.published_sha256 = Some(output);
    b.type_status = ProofStatus::Proved;
    b.safety_status = ProofStatus::Proved;
    b.reason="Full-program verification and publication replayed with pinned upstream proof exclusions. The upstream checked shortcut is disabled. Local theorem, verdict and publication executions are required.".into();
    if b.executed_sha256.is_none() {
        b.reason
            .push_str(" No execution of the published application has been recorded.");
    }
    b.evidence = vec![
        format!("{link}/engine.json"),
        graph,
        spawns,
        format!("{link}/program/launch.log"),
        command,
        format!("{link}/program/events.jsonl"),
        metrics,
        format!("{link}/upstream/receipt.json"),
        verdict,
        published,
        proof.executable.clone(),
        proof.receipt.clone(),
        "bin/publication.json".into(),
        "binding-audit.json".into(),
        "bindings.json".into(),
        "openapi.json".into(),
    ];
    Ok(Some(receipt))
}

fn operations(
    ctx: &Context,
    binding: Option<&action::binding::Receipt>,
    r: &mut Report,
) -> Checks<()> {
    let model: Value = data(&ctx.baseline, "policy/bindings.json")?;
    let invariant = decode::<String>(&model["invariant"])?;
    let mut required = BTreeSet::new();
    for route in ctx.routes(&ctx.baseline)? {
        let id = &route.operation_id;
        let edge = binding.and_then(|b| b.operations.iter().find(|e| &e.operation_id == id));
        let sites = edge
            .map(|e| {
                vec![format!(
                    "generated/app/src/main.rt:{} · {} calls {}({})",
                    e.line, e.caller, e.symbol, e.arguments
                )]
            })
            .unwrap_or_default();
        let access: rep::Access = decode(&json!(route.access))?;
        let model_ref = (access != rep::Access::None)
            .then(|| format!("source/policy/bindings.json#/operations/{id} ({invariant})"));
        required.extend(route.claims.iter().cloned());
        let tests = decode::<Vec<String>>(&route.binding["tests"])?;
        let assumptions = decode::<Vec<String>>(&route.binding["assumptions"])?;
        let (test_status, evidence) = coverage(&tests, &r.checks.tests)?;
        // Do not turn a verified typed return value into a proof about
        // bytes, even for an endpoint whose model is a constant.
        r.properties.push(rep::Property {
            property_id: "HTTP_CONTENT".into(),
            operation_id: id.clone(),
            symbol: route.symbol.clone(),
            clause: "Wire response".into(),
            scope: "HTTP bytes and framing".into(),
            proof_status: ProofStatus::Unverified,
            test_status,
            evidence,
            assumptions: assumptions.clone(),
            reason: "HTTP content is covered by execution tests only.".into(),
            ..Default::default()
        });
        r.operations.push(rep::Operation {
            operation_id: route.operation_id,
            method: decode(&json!(route.method))?,
            template: route.template,
            symbol: route.symbol,
            call_sites: sites,
            access,
            model_ref,
            tests,
            assumptions,
            properties: route.claims,
        });
    }
    r.checks.required = required.into_iter().collect();
    Ok(())
}

fn property_status(claim: &model::Claim, bound: bool, issues: &[Diagnostic]) -> ProofStatus {
    let matching = |d: &&Diagnostic| {
        d.property_id.as_ref() == Some(&claim.property_id)
            && d.operation_id.as_ref() == Some(&claim.operation_id)
    };
    if issues.iter().filter(matching).any(|d| d.exit == 6) {
        return ProofStatus::Error;
    }
    if issues.iter().filter(matching).any(|d| d.exit == 4) {
        return ProofStatus::Open;
    }
    if bound {
        return ProofStatus::Proved;
    }
    if issues.iter().any(|d| d.exit == 6) {
        return ProofStatus::Error;
    }
    ProofStatus::Unverified
}

fn claims(ctx: &Context, run: &Run, r: &mut Report) -> Checks<()> {
    let catalogue = ctx.catalogue()?;
    // The machines of the run count here, not the one that renders it.
    let mut limitations = catalogue.limitations;
    limitations.retain(|line| line != rep::NETWORKED);
    if run.state.networked {
        limitations.push(rep::NETWORKED.into());
    }
    r.checks.limitations.extend(limitations);
    for a in catalogue.assumptions {
        r.checks.assumptions.push(rep::Assumption {
            id: a.id,
            owner: a.owner,
            revision: a.revision,
            scope: a.scope,
            control: a.control,
            rationale: a.rationale,
        });
    }
    let theorem = r
        .build
        .actions
        .iter()
        .find(|a| a.target == r.run.target && a.mnemonic == "RattleTheorem");
    let proved = theorem.is_some() && r.build.type_status == ProofStatus::Proved;
    if proved {
        let bytes = read(&run.directory, "generated/app/src/main.rt")?;
        let source = std::str::from_utf8(&bytes).map_err(tool)?;
        let compact = source
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>();
        require(
            !compact.contains("#![dialect("),
            "REPORT_DIALECT",
            "Unrecognized dialect in the checked application module",
        )?;
    }
    for claim in catalogue.properties {
        let formula = claim.formula(ctx)?;
        let mut dependencies = Map::new();
        for path in formula
            .dependencies
            .iter()
            .chain(std::iter::once(&claim.source))
        {
            let sha = ctx.plan.bundle_files.get(path).ok_or_else(|| {
                deny(
                    "REPORT_DEPENDENCY",
                    format!("Missing formula dependency {path}"),
                )
            })?;
            dependencies.insert(format!("authority/{path}"), sha.clone());
        }
        let source = formula
            .source_span
            .as_ref()
            .map(|s| format!("authority/{}:{}:{}", s.path, s.line, s.column))
            .ok_or_else(|| deny("REPORT_CLAUSE", claim.key()))?;
        let (test_status, mut evidence) = coverage(&claim.tests, &r.checks.tests)?;
        let proof_status = property_status(&claim, proved, &r.diagnostics);
        let mut reason = claim.explanation.clone();
        let mut p = rep::Property {
            automatic: claim.proof == "automatic",
            operation_id: claim.operation_id.clone(),
            property_id: claim.property_id.clone(),
            symbol: claim.symbol,
            clause: claim.clause,
            scope: claim.scope,
            required: true,
            proof_status,
            test_status,
            assumptions: claim.assumptions,
            formula_source: source,
            clause_sha256: Some(formula.sha256),
            dependencies,
            ..Default::default()
        };
        if !p.automatic {
            relative(&claim.proof)?;
            require(
                claim.proof.starts_with("proofs/") && claim.proof.ends_with(".antt"),
                "REPORT_PROOF_FILE",
                format!("Invalid proof path for {}", p.property_id),
            )?;
            p.proof_file = Some(format!("generated/app/{}", claim.proof));
        }
        match proof_status {
            ProofStatus::Proved => {
                let proof = run
                    .state
                    .proof
                    .as_ref()
                    .ok_or_else(|| deny("REPORT_PUBLICATION", "Missing proof receipt"))?;
                p.action_id = theorem.map(|a| a.id.clone());
                p.dialect = Some("Plain Rattle in the typed application module".into());
                p.operator_semantics=Some("Ordinary integer addition, subtraction and multiplication require a proof of no overflow. A narrowing integer cast requires a proof of fit. See pinned rattle/docs/REFERENCE.md, Operators need a proof. Runtime I/O modules are outside this claim.".into());
                let path = format!("bodies/{}.rt", p.operation_id);
                let body = if ctx.sources.contains_key(&path) {
                    format!("source/{path}")
                } else {
                    "generated/app/src/main.rt".into()
                };
                p.checked_body = Some(body.clone());
                evidence.extend([
                    body,
                    "generated/app/src/main.rt".into(),
                    "binding-audit.json".into(),
                    proof.receipt.clone(),
                    format!("{}/link/engine.json", proof.directory),
                ]);
                if let Some(file) = &p.proof_file {
                    evidence.push(file.clone());
                }
                reason.push_str(" The shared application theorem covers the checked module. The reviewed clause mapping and call audit identify this property.");
            }
            ProofStatus::Error => {
                reason.push_str(" Verification evidence is unavailable after a tool failure.")
            }
            ProofStatus::Open => reason.push_str(" A matching proof obligation remains open."),
            ProofStatus::Unverified => {
                reason.push_str(" No current full-program theorem is available for this property.")
            }
            ProofStatus::Assumed => {
                return Err(deny(
                    "REPORT_ASSUMED",
                    "A required property cannot be discharged by assumption",
                ));
            }
        }
        evidence.extend(
            r.diagnostics
                .iter()
                .filter(|d| {
                    d.operation_id.as_ref() == Some(&p.operation_id)
                        && d.property_id.as_ref() == Some(&p.property_id)
                })
                .filter_map(|d| d.log_ref.clone()),
        );
        evidence.sort();
        evidence.dedup();
        p.evidence = evidence;
        p.reason = reason;
        r.properties.push(p);
    }
    r.properties
        .sort_by(|a, b| (&a.operation_id, &a.property_id).cmp(&(&b.operation_id, &b.property_id)));
    Ok(())
}

fn transcript(issues: &[Diagnostic]) -> Checks<Option<String>> {
    if issues.is_empty() {
        return Ok(None);
    }
    let mut text = String::new();
    for issue in issues {
        text.push_str(&serde_json::to_string(issue).map_err(tool)?);
        text.push('\n');
    }
    Ok(Some(text))
}

fn publish(root: &Path, r: &Report) -> Checks<Value> {
    direct(root)?;
    r.verify_links(root)?;
    let bytes = r.render()?;
    let payload: Value = serde_json::from_slice(&bytes.json).map_err(tool)?;
    for (name, data) in
        SIDECARS
            .into_iter()
            .zip([bytes.inputs, bytes.diagnostics, bytes.markdown, bytes.json])
    {
        put(root, name, &data)?;
    }
    Ok(payload)
}

pub fn render(
    ctx: &Context,
    run: &Run,
    strict: bool,
    accepted: bool,
    diagnostics: Vec<Diagnostic>,
) -> Checks<Value> {
    require(
        !accepted
            || strict
                && exit_code(&diagnostics) == 0
                && run.state.verified_tests
                && run.state.verified_mutations
                && run.state.subset.is_none(),
        "REPORT_INCOMPLETE",
        "Strict acceptance needs a complete successful decision over this run",
    )?;
    let target = format!("//app:{}", ctx.program_name()?);
    let mut r = if exit_code(&diagnostics) != 0 || strict && !accepted {
        Report::rejected(
            run.id().into(),
            ctx.plan.revision.clone(),
            ctx.rules.profile.clone(),
            target,
            diagnostics,
        )
    } else {
        let mut r = Report::new(
            run.id().into(),
            ctx.plan.revision.clone(),
            ctx.rules.profile.clone(),
            target,
        );
        r.diagnostics = diagnostics;
        r
    };
    if strict {
        r.run.scope = scope(ctx);
    }
    if accepted {
        r.run.status = rep::Status::Pass;
        r.run.reason =
            "The current strict profile passed. Release gates require their own linked evidence."
                .into();
    }
    r.run.toolchain = toolchain(ctx)?;
    r.run.invocation_id = Some(ctx.invocation.clone());
    r.inputs = rep::Inputs::new(run.state.inputs.clone(), run.remeasure(ctx)?);
    r.checks.checker_receipt = run.state.checker_receipts.last().cloned();
    r.checks.inline_log = transcript(&r.diagnostics)?;
    observations(ctx, run, &mut r)?;
    let binding = projection(ctx, run, &mut r)?;
    operations(ctx, binding.as_ref(), &mut r)?;
    claims(ctx, run, &mut r)?;
    r.run.timings.elapsed_ms = now()?.checked_sub(run.state.started);
    run.remeasure(ctx)?;
    publish(&run.directory, &r)
}

/// The rejected run's existing directory is never a write destination.
/// Preserve the subject ID inside a fresh, exclusive refusal directory.
/// It has no publication, trust anchor or consumed acceptance decision.
pub fn rejected(app: &Path, run_id: Option<&str>, causes: Vec<Diagnostic>) -> Reply {
    match write_refusal(app, run_id, causes.clone()) {
        Ok(reply) => reply,
        Err(errors) => {
            let mut all = causes;
            all.extend(errors);
            Reply::failure(all)
        }
    }
}

fn write_refusal(app: &Path, run_id: Option<&str>, mut causes: Vec<Diagnostic>) -> Checks<Reply> {
    direct(app)?;
    let canonical = app.canonicalize().map_err(tool)?;
    require(
        canonical.is_dir() && canonical.parent().is_some(),
        "PROJECT_PATH",
        "Missing or unsupported project directory",
    )?;
    let context = Context::open(&canonical);
    let ctx = context.as_ref().ok();
    // Without an independently identified project, refuse writes to
    // unrelated directories supplied as --app.
    if ctx.is_none() {
        checked_file(&canonical, "api.toml")?;
    }
    let subject = causes
        .iter()
        .filter(|d| d.code == "RUN_CONFLICT")
        .flat_map(|d| &d.facts)
        .find_map(|s| s.strip_prefix("--run-id="))
        .or(run_id)
        .filter(|id| {
            id.len() <= 128
                && id.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
                && id
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
        })
        .map(str::to_owned);
    let refusal = unique()?;
    let id = subject.as_ref().unwrap_or(&refusal).clone();
    let before = refusal::observe(&canonical, &context, subject.as_deref(), false);
    let parent = mkdirs(&canonical, "out")?.join(&refusal);
    fresh(&parent)?;
    let destination = mkdirs(&parent, "out")?.join(&id);
    fresh(&destination)?;
    let original = transcript(&causes)?;
    for issue in &mut causes {
        if let Some(log) = issue.log_ref.take() {
            issue
                .facts
                .push(format!("Unavailable prior log reference {log:?}"));
        }
        if let Some(requested) = run_id {
            issue.facts.push(format!("Requested run {requested:?}"));
        }
        if original.is_some() {
            issue.log_ref = Some("refusal.jsonl".into());
        }
    }
    if let Some(log) = &original {
        write(&destination, "refusal.jsonl", log.as_bytes())?;
    }
    let mut r = Report::rejected(
        id.clone(),
        ctx.map(|c| c.plan.revision.clone()).unwrap_or_default(),
        ctx.map(|c| c.rules.profile.clone()).unwrap_or_default(),
        ctx.and_then(|c| c.program_name().ok())
            .map(|s| format!("//app:{s}"))
            .unwrap_or_default(),
        causes,
    );
    r.run.invocation_id = Some(refusal.clone());
    let mut reply = Reply::failure(r.diagnostics.clone());
    reply.invocation_id = Some(refusal.clone());
    reply.data.insert(
        "refusalRoot".into(),
        json!(format!("out/{refusal}/out/{id}")),
    );
    if let Some(c) = ctx {
        r.run.scope = scope(c);
        r.run.invocation_id = Some(c.invocation.clone());
        r.run.timings.elapsed_ms = now()?.checked_sub(c.started);
        if let Ok(versions) = toolchain(c) {
            r.run.toolchain = versions;
        }
        reply.project_id = Some(c.rules.project.clone());
        reply.snapshot = c.source_id().ok();
        reply.invocation_id = Some(c.invocation.clone());
    }
    r.checks.inline_log = original;
    let after = refusal::observe(&canonical, &context, subject.as_deref(), true);
    refusal::attach(&mut r, before, after);
    let payload = publish(&destination, &r)?;
    reply.run_id = Some(id);
    reply.decision = Some("REJECTED".into());
    reply.complete = Some(false);
    reply.freshness = if run_id.is_some() {
        interface::Freshness::Stale
    } else {
        interface::Freshness::Unknown
    };
    reply.limitations = r.checks.limitations;
    reply.data.insert("report".into(), payload);
    for (path, sha256) in snapshot(&destination, &[])? {
        reply.artifacts.push(interface::Artifact { path, sha256 });
    }
    Ok(reply)
}

/// A prepared operator can exercise the diagnostic union on its own
/// *unpublished* standalone run. The original CLI transcripts and logs are
/// retained byte for byte. This input format has no positive decision.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct NegativeRegistry {
    run_id: String,
    revision: String,
    inputs_sha256: String,
    transcripts: Vec<String>,
    files: Map,
}

pub fn external_refusal(ctx: &Context, run: &mut Run) -> Checks<()> {
    let path = ctx
        .plan
        .private
        .join("outside")
        .join(run.id())
        .join("refusals");
    if !path.try_exists().map_err(tool)? && !path.is_symlink() {
        return Ok(());
    }
    require(
        ctx.plan.prepared.is_some()
            && !ctx.rules.b15
            && run.state.proof.is_none()
            && run.state.tests.is_empty()
            && run.state.mutations.is_empty()
            && run.state.diagnostics.is_empty(),
        "FORBIDDEN_FIXTURE",
        "Imported diagnostic observations require an independent unpublished pilot",
    )?;
    ctx.validate_review()?;
    let manifest: NegativeRegistry = data(&path, "manifest.json")?;
    let mut files = snapshot(&path, &[])?;
    let source = files
        .remove("manifest.json")
        .ok_or_else(|| deny("DIAGNOSTIC_MANIFEST", "Missing refusal manifest"))?;
    require(
        manifest.run_id == run.id()
            && manifest.revision == ctx.plan.revision
            && manifest.inputs_sha256 == sha(&run.remeasure(ctx)?)?
            && files == manifest.files
            && !manifest.transcripts.is_empty(),
        "DIAGNOSTIC_SCOPE",
        "The independent refusal observations differ from the operator record",
    )?;
    let mut causes = Vec::new();
    let mut logs = BTreeSet::new();
    let mut used = BTreeSet::new();
    for name in &manifest.transcripts {
        relative(name)?;
        require(
            name.starts_with("observed/") && files.contains_key(name) && used.insert(name),
            "DIAGNOSTIC_TRANSCRIPT",
            "Missing or repeated CLI transcript",
        )?;
        let event: Value = data(&path, name)?;
        let observed: Vec<Diagnostic> = decode(&event["diagnostics"])?;
        let exit = exit_code(&observed);
        require(
            event["schemaVersion"] == 1
                && event["exit"] == exit
                && exit != 0
                && observed.iter().any(|d| d.exit != 0)
                && observed.iter().all(|d| matches!(d.exit, 0 | 2..=6)),
            "DIAGNOSTIC_TRANSCRIPT",
            "Expected an original failing CLI result with classified causes",
        )?;
        for issue in observed {
            if let Some(log) = &issue.log_ref {
                relative(log)?;
                require(
                    files.contains_key(&format!("logs/{log}"))
                        && !run.directory.join(log).try_exists().map_err(tool)?,
                    "DIAGNOSTIC_LOG",
                    "Missing or colliding source log for observed failure",
                )?;
                logs.insert(log.clone());
            }
            causes.push(issue);
        }
    }
    files.insert("manifest.json".into(), source);
    copy(&path, &run.directory.join("observed-refusals"), &files)?;
    for log in logs {
        let bytes = read(&run.directory, &format!("observed-refusals/logs/{log}"))?;
        write(&run.directory, &log, &bytes)?;
    }
    run.state.diagnostics = causes.clone();
    Err(causes)
}
