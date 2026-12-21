//! CLI and MCP share this dispatcher. Mutable state is locked through
//! remeasurement, receipt consumption and the corresponding use.
use super::*;
use build::Driver;
use interface::{Artifact, Description, Freshness};
use std::os::unix::{fs::PermissionsExt, process::CommandExt};

type Events<'a> = &'a mut dyn FnMut(&Reply) -> std::io::Result<()>;

fn usage(reason: impl Into<String>) -> Vec<Diagnostic> {
    vec![Diagnostic::error(
        2,
        "arguments",
        "USAGE",
        reason,
        "Read the command help and select an existing name.",
    )]
}

pub(super) fn identified(ctx: &Context, result: impl Into<String>) -> Checks<Reply> {
    let mut reply = Reply::new(result);
    reply.project_id = Some(ctx.rules.project.clone());
    reply.snapshot = Some(ctx.source_id()?);
    reply.invocation_id = Some(ctx.invocation.clone());
    reply.limitations = ctx.catalogue()?.limitations;
    Ok(reply)
}

pub(super) fn review_scope(ctx: &Context, command: &Command) -> Checks<()> {
    require(
        !ctx.plan.development_only || diagnostic_command(command),
        "REVIEW_PENDING",
        "Only diagnostics are authorized while the application awaits independent review",
    )
}

fn diagnostic_command(command: &Command) -> bool {
    matches!(
        command,
        Command::Describe
            | Command::Contracts { .. }
            | Command::Goals { .. }
            | Command::Explain { .. }
            | Command::Check { .. }
            | Command::Openapi { check: false }
    )
}

fn create(r: &Request, name: &str, control: &Control) -> Checks<Reply> {
    direct(&r.app)?;
    require(safe_name(name), "PROJECT_NAME", "Use a single project name")?;
    let root = r.app.canonicalize().map_err(tool)?.join(name);
    let ctx = Context::create(&root)?;
    review_scope(&ctx, &r.command)?;
    let _lock = store::lock(&ctx)?;
    ctx.validate_review()?;
    let receipt = ctx.authorize(r, "copy-starter", &ctx.invocation, None, control)?;
    ctx.fresh()?;
    control.check()?;
    copy(&ctx.baseline, &root, &ctx.checked)?;
    for item in ctx.checked.keys() {
        fs::set_permissions(root.join(item), fs::Permissions::from_mode(0o600)).map_err(tool)?;
    }
    if ctx
        .custody
        .as_ref()
        .is_some_and(|session| session.is_sealed())
    {
        ctx.verify_installed()?;
    }
    let mut reply = identified(&ctx, "CREATED")?;
    reply.data.insert("projectPath".into(), json!(&root));
    reply
        .data
        .insert("request".into(), json!(receipt.request().to_string()));
    Ok(reply)
}

fn display(ctx: &Context, r: &Request, control: &Control) -> Checks<Reply> {
    let id = r.command.run_id().unwrap_or(&ctx.invocation);
    let receipt = ctx.display(r, id, control)?;
    let mut reply = identified(ctx, "READ")?;
    reply
        .data
        .insert("request".into(), json!(receipt.request().to_string()));
    let routes = ctx.routes(&ctx.baseline)?;
    match &r.command {
        Command::Describe => {
            reply.description = Some(Description {
                paths: ctx.sources.keys().cloned().collect(),
                operations: routes.iter().map(|x| x.operation_id.clone()).collect(),
                writable: ctx.rules.writable.iter().cloned().collect(),
                capabilities: ctx.plan.mcp.iter().cloned().collect(),
            });
            reply.data.insert("routes".into(), json!(routes));
        }
        Command::Contracts { operation_id } => {
            if let Some(op) = operation_id
                && !routes.iter().any(|r| &r.operation_id == op)
            {
                return Err(usage("Unknown operation ID"));
            }
            for claim in ctx.catalogue()?.properties {
                if operation_id
                    .as_ref()
                    .is_none_or(|op| op == &claim.operation_id)
                {
                    reply.contracts.push(claim.formula(ctx)?);
                }
            }
        }
        Command::Goals { .. } | Command::Explain { .. } | Command::ReadReport { .. } => {
            let run = Run::open(ctx, id)?;
            reply.run_id = Some(id.into());
            reply.freshness = if run.state.subset.is_some() {
                Freshness::Incomplete
            } else {
                Freshness::Current
            };
            links(&run, &mut reply, false)?;
            match &r.command {
                Command::Goals { .. } => {
                    reply.recorded = run
                        .state
                        .diagnostics
                        .iter()
                        .filter(|d| d.goal.is_some() || d.phase == "proof")
                        .cloned()
                        .collect();
                    reply.data.insert("goals".into(), json!(&reply.recorded));
                }
                Command::Explain { index, .. } => {
                    let d = run
                        .state
                        .diagnostics
                        .get(*index)
                        .ok_or_else(|| usage("No diagnostic at this index"))?;
                    reply.recorded.push(d.clone());
                    reply.data.insert("diagnostic".into(), json!(d));
                }
                _ => {
                    let v: Value = data(&run.directory, "report.json")?;
                    require(v["run"]["runId"] == id, "REPORT_SCOPE", "Wrong report")?;
                    let status = v["run"]["status"]
                        .as_str()
                        .ok_or_else(|| deny("REPORT_SCOPE", "Missing report decision"))?;
                    reply.decision = Some(status.to_owned());
                    reply.complete = Some(status == "PASS");
                    reply.data.insert("report".into(), v);
                }
            }
        }
        _ => return Err(usage("Unsupported read operation")),
    }
    ctx.fresh()?;
    Ok(reply)
}

pub(super) fn links(run: &Run, reply: &mut Reply, development: bool) -> Checks<()> {
    reply.run_id = Some(run.id().into());
    let mut links = vec![
        "diagnostics.jsonl",
        "bindings.json",
        "ir.json",
        "instance.json",
        "sources.json",
        "openapi.json",
        "inputs.json",
        "report.json",
        "report.md",
    ];
    if development {
        // State contains unique invocation, timestamp and checker identities.
        // Return its link separately from deterministic development outputs.
        reply.data.insert(
            "runRecord".into(),
            json!({
                "path": "state.json", "sha256": one(&run.directory, "state.json")?
            }),
        );
    } else {
        links.push("state.json");
    }
    if let Some(proof) = &run.state.proof {
        reply.elf = Some(format!("out/{}/{}", run.id(), proof.executable));
        reply.sha256 = Some(proof.identity.clone());
        reply.proof = Some(proof.status.clone());
        links.extend([
            proof.executable.as_str(),
            "bin/publication.json",
            proof.receipt.as_str(),
        ]);
    }
    for path in links {
        if run.directory.join(path).try_exists().map_err(tool)? {
            reply.artifacts.push(Artifact {
                path: path.to_owned(),
                sha256: one(&run.directory, path)?,
            });
        }
    }
    Ok(())
}

fn serve(
    ctx: &Context,
    run: &Run,
    mut reply: Reply,
    control: &Control,
    events: Events<'_>,
) -> Checks<Reply> {
    let proof = run
        .state
        .proof
        .as_ref()
        .ok_or_else(|| deny("MISSING_PROOF", "Dev requires a verified executable"))?;
    let program = checked_file(&run.directory, &proof.executable)?;
    let mode = program.metadata().map_err(tool)?.permissions().mode();
    require(
        mode & 0o777 == 0o500 && file_digest(&program).map_err(tool)? == proof.identity,
        "ELF_MISMATCH",
        "Refusing to start a replaced or writable executable",
    )?;
    reply.port = Some(8080);
    reply.address = Some("127.0.0.1:8080".into());
    control.check()?;
    run.remeasure(ctx)?;
    events(&reply).map_err(tool)?;
    // The Rust controller emits the only startup event, including the ELF
    // digest. Suppress the standalone application's plain address line.
    let e = std::process::Command::new(program)
        .current_dir(&ctx.app)
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .exec();
    Err(tool(e))
}

pub(super) fn execute(driver: &Driver<'_>, run: &mut Run, reply: &mut Reply) -> Checks<()> {
    let ctx = driver.ctx;
    let r = driver.request;
    let control = driver.control;
    control.check()?;
    match &r.command {
        Command::Openapi { check } => {
            ctx.prepare(run, r, control)?;
            let gate = ctx.authorize(
                r,
                "openapi-output",
                run.id(),
                Some(&run.state.generated),
                control,
            )?;
            run.record(ctx, &gate)?;
            let document = read(&run.directory, "openapi.json")?;
            if *check {
                if ctx
                    .path_root
                    .join("openapi.json")
                    .try_exists()
                    .map_err(tool)?
                {
                    require(
                        read(&ctx.path_root, "openapi.json")? == document,
                        "OPENAPI_DRIFT",
                        "The exported OpenAPI document differs from the checked reference",
                    )?;
                }
            } else {
                put(&ctx.path_root, "openapi.json", &document)?;
            }
            reply.data.insert("checked".into(), json!(check));
            reply.data.insert(
                "file".into(),
                json!(format!("out/{}/openapi.json", run.id())),
            );
            reply.result = if *check { "MATCH" } else { "GENERATED" }.into();
        }
        Command::Check { only } => {
            ctx.prepare(run, r, control)?;
            let d = incremental::check(driver, run, only.as_deref())?;
            reply.result = "CHECKED".into();
            if matches!(r.client, interface::Client::Cli) {
                let expected = format!(
                    "INFO: Running command line: bazel-bin/app/{}.dev",
                    ctx.program_name()?
                );
                for attempt in &d.attempts {
                    let path = format!("check/link/{}", attempt.log_ref.display());
                    let log = read(&run.directory, &path)?;
                    if String::from_utf8_lossy(&log)
                        .lines()
                        .any(|line| line == expected)
                    {
                        eprintln!("{expected}");
                    }
                }
            }
            reply.data.insert("development".into(), json!(d));
            reply.complete = Some(false);
            let issues = diagnostics::project(ctx, run, "check", &d.diagnostics)?;
            require(
                exit_code(&issues) == d.exit_code(),
                "DIAGNOSTIC_CLASS",
                "Inconsistent verifier classification",
            )?;
            if !issues.is_empty() {
                return Err(issues);
            }
        }
        Command::Build | Command::Prove | Command::Dev => {
            if matches!(r.command, Command::Dev) && run.state.proof.is_some() {
                driver.existing(run)?;
            } else {
                ctx.prepare(run, r, control)?;
                driver.prove(run)?;
            }
            reply.result = if matches!(r.command, Command::Dev) {
                "STARTING"
            } else {
                "PROVED"
            }
            .into();
        }
        Command::Test { suite, .. } => {
            let checked = driver.existing(run)?;
            testing::exercise(driver, run, &checked, suite.as_deref())?;
            reply.complete = Some(run.state.verified_tests);
            reply.result = if run.state.verified_tests {
                "TESTED"
            } else {
                "INCOMPLETE"
            }
            .into();
            reply.data.insert("tests".into(), json!(&run.state.tests));
        }
        Command::Mutate { .. } => {
            let checked = driver.existing(run)?;
            mutations::exercise(driver, run, &checked)?;
            reply.result = "MUTATIONS_CHECKED".into();
            reply.complete = Some(run.state.verified_mutations);
            reply
                .data
                .insert("mutations".into(), json!(&run.state.mutations));
        }
        Command::Report { strict: verify, .. } => {
            if *verify {
                presentation::external_refusal(ctx, run)?;
                if exit_code(&run.state.diagnostics) != 0 {
                    return Err(run.state.diagnostics.clone());
                }
                let checked = driver.existing(run)?;
                strict::assess(driver, run, &checked)?;
            } else {
                let r = ctx.display(r, run.id(), control)?;
                run.record(ctx, &r)?;
            }
            reply.decision = Some(if *verify { "PASS" } else { "WORKING" }.into());
            reply.result = "REPORTED".into();
        }
        _ => return Err(usage("Unsupported stage")),
    }
    control.check()
}

pub fn invoke(r: &Request, control: &Control, events: Events<'_>) -> Checks<Reply> {
    control.check()?;
    if std::env::var_os("PROVEN_SEALED_SDK").is_some() {
        require(
            matches!(r.client, interface::Client::Cli)
                && option_env!("PROVEN_SDK_DIGEST").is_some(),
            "SDK_MODE",
            "The sealed profile is exclusive to installed CLI commands",
        )?;
    }
    if let Command::New { name } = &r.command {
        return create(r, name, control);
    }
    if matches!(r.command, Command::Dev) && option_env!("PROVEN_SDK_DIGEST").is_some() {
        return watch::serve(r, control, events);
    }
    let ctx = if matches!(
        r.command,
        Command::Check { .. }
            | Command::Describe
            | Command::Background {
                action: interface::BackgroundAction::Start
                    | interface::BackgroundAction::Status(_)
                    | interface::BackgroundAction::Cancel(_)
            }
    ) {
        Context::diagnostic(&r.app)?
    } else {
        Context::open(&r.app)?
    };
    review_scope(&ctx, &r.command)?;
    let bounded = control.bounded(Duration::from_secs(ctx.plan.timeout_seconds));
    let control = &bounded;
    if let Command::Background { action } = &r.command {
        return background::invoke(&ctx, r, control, action);
    }
    let _lock =
        if ctx.sdk.is_some() && matches!(r.command, Command::Check { .. } | Command::Describe) {
            store::handle(&ctx)?
        } else {
            store::lock(&ctx)?
        };
    if matches!(
        r.command,
        Command::Describe
            | Command::Goals { .. }
            | Command::Explain { .. }
            | Command::ReadReport { .. }
            | Command::Contracts { .. }
    ) {
        return display(&ctx, r, control);
    }
    // Parse in the inert host before any generator, script or verifier.
    // Malformed input has no authority to alter the trusted declaration.
    if matches!(r.command, Command::Check { .. }) {
        let toml = String::from_utf8(read(&ctx.app, "api.toml")?)
            .map_err(|_| usage("Manifest must be UTF-8"))?;
        let catalogue = data(&ctx.baseline, "policy/catalogue.json")?;
        proven::manifest::parse(&toml, &catalogue)?;
    }
    if matches!(
        r.command,
        Command::Report { strict: true, .. } | Command::Test { .. } | Command::Mutate { .. }
    ) {
        ctx.validate_review()?;
    }
    let previous = match &r.command {
        Command::Dev => ctx.latest()?,
        cmd => cmd.run_id().map(String::from),
    };
    let mut run = if let Some(id) = previous {
        Run::open(&ctx, &id)?
    } else {
        Run::start(&ctx)?
    };
    let reply = stage(&ctx, r, control, &mut run)?;
    if reply.exit_code() == 0 && matches!(r.command, Command::Build | Command::Prove | Command::Dev)
    {
        ctx.mark_latest(&run)?;
        if matches!(r.command, Command::Dev) {
            return serve(&ctx, &run, reply, control, events);
        }
    }
    Ok(reply)
}

pub(super) fn stage(ctx: &Context, r: &Request, control: &Control, run: &mut Run) -> Checks<Reply> {
    let driver = Driver {
        ctx,
        request: r,
        control,
    };
    let mut reply = identified(ctx, "PENDING")?;
    let stage = execute(&driver, run, &mut reply);
    if let Err(errors) = stage {
        for d in errors {
            if !run.state.diagnostics.contains(&d) {
                run.state.diagnostics.push(d);
            }
        }
        reply.result = "REJECTED".into();
        reply.diagnostics = run.state.diagnostics.clone();
    }
    if let Command::Report { strict, .. } = r.command {
        if strict && !run.state.diagnostics.is_empty() {
            reply.diagnostics = run.state.diagnostics.clone();
            reply.result = "REJECTED".into();
            reply.decision = Some("REJECTED".into());
        }
        let accepted =
            strict && reply.decision.as_deref() == Some("PASS") && reply.exit_code() == 0;
        let view = presentation::render(ctx, run, strict, accepted, run.state.diagnostics.clone())?;
        reply.complete = Some(accepted);
        reply.data.insert("report".into(), view);
    }
    json(
        &run.directory,
        &format!("commands/{}.json", ctx.invocation),
        &json!({
            "command":r.command.name(),"invocation":ctx.invocation,"elapsedMs":ctx.start.elapsed().as_millis(),
            "runId":run.id(),"source":ctx.source_id()?,"inputs":sha(&run.state.inputs)?,"exit":reply.exit_code()
        }),
    )?;
    run.save(ctx)?;
    reply.freshness = if run.state.subset.is_some() {
        Freshness::Incomplete
    } else {
        Freshness::Current
    };
    links(run, &mut reply, matches!(r.command, Command::Check { .. }))?;
    // Saving and indexing the run, including large action records, can
    // outlast another edit. Never return CURRENT or activate that old run.
    run.remeasure(ctx)?;
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostic_grant_cannot_publish_or_execute() {
        for command in [
            Command::Prove,
            Command::Dev,
            Command::Build,
            Command::New { name: "app".into() },
            Command::Test {
                run_id: "r".into(),
                suite: None,
            },
            Command::Mutate { run_id: "r".into() },
            Command::Openapi { check: true },
            Command::ReadReport { run_id: "r".into() },
            Command::Report {
                run_id: "r".into(),
                strict: false,
            },
            Command::Report {
                run_id: "r".into(),
                strict: true,
            },
        ] {
            assert!(!diagnostic_command(&command));
        }
        assert!(diagnostic_command(&Command::Check { only: None }));
        assert!(diagnostic_command(&Command::Describe));
        assert!(diagnostic_command(&Command::Openapi { check: false }));
    }
}
