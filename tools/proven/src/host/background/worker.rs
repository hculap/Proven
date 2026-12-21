use super::*;
use build::Driver;
use ledger::{Locked, Pin, TRIAL};
use std::io::Read;
use std::sync::mpsc;
use std::thread;

const POLL: Duration = Duration::from_millis(150);

fn claim(ctx: &Context, ledger: &Ledger, id: &str) -> Checks<Job> {
    let lock = ledger.lock()?;
    let mut job = ledger.active(id)?;
    // Check the process identity before reading anything. A direct CLI
    // invocation can neither impersonate the worker nor hold up the queue.
    require(
        job.worker_pid == std::process::id()
            && process(job.worker_pid) == Some(job.worker_start)
            && job.result == Outcome::Queued,
        "WORKER_IDENTITY",
        "This command is reserved for an authenticated background worker",
    )?;
    let mut bytes = [0; 34];
    std::io::stdin().read_exact(&mut bytes).map_err(tool)?;
    job.begin(std::str::from_utf8(&bytes).map_err(tool)?, &ctx.invocation)?;
    if !job.matches(ctx)? {
        job.stop(Outcome::Stale, stale())?;
    }
    lock.save(&job)?;
    Ok(job)
}

fn watch(ctx: &Context, ledger: &Ledger, control: &Control, id: &str, stop: mpsc::Receiver<()>) {
    while matches!(
        stop.recv_timeout(POLL),
        Err(mpsc::RecvTimeoutError::Timeout)
    ) {
        if ledger.active(id).is_err() {
            control.cancel();
            break;
        }
        // Latch transient source drift even if the files are restored
        // before the next expensive build or checker boundary.
        if !inventory(&ctx.source_root, policy::APP_EXCLUDES).is_ok_and(|map| map == ctx.sources) {
            control.cancel();
            if let Ok(lock) = ledger.lock()
                && let Ok(mut job) = ledger.active(id)
                && job.stop(Outcome::Stale, stale()).is_ok()
            {
                let _ = lock.save(&job);
            }
            break;
        }
    }
}

fn record_command(ctx: &Context, run: &Run, job: &Job, errors: &[Diagnostic]) -> Checks<()> {
    json(
        &run.directory,
        &format!("commands/{}.json", ctx.invocation),
        &json!({
            "command":"prove", "argv":["prove","--worker",run.id(),"--json"],
            "invocation":ctx.invocation, "runId":run.id(), "workerPid":job.worker_pid,
            "elapsedMs":ctx.start.elapsed().as_millis(), "submittedAtMs":job.submitted_at_ms,
            "startedAtMs":job.started_at_ms, "finishedAtMs":now()?,
            "source":job.snapshot, "inputs":sha(&run.state.inputs)?, "exit":exit_code(errors),
        }),
    )
}

/// Bind the exact bytes that passed validation. A later re-read may
/// confirm this digest but must never choose a new one for the same job.
pub(super) fn trial_pin(
    root: &Path,
    run_id: &str,
    snapshot: &str,
    cli: &str,
    sdk: &str,
) -> Checks<Pin> {
    let bytes = read(root, TRIAL)?;
    let receipt: Value = serde_json::from_slice(&bytes).map_err(tool)?;
    let library: Value = serde_json::from_slice(policy::LIBRARY).map_err(tool)?;
    require(
        receipt["format"] == "proven.incremental.v1"
            && receipt["runId"] == run_id
            && receipt["sourceSha256"] == snapshot
            && receipt["cliSha256"] == cli
            && receipt["sdkSha256"] == sdk
            && receipt["compilerSha256"] == library["compilerSha256"]
            && matches!(receipt["mode"].as_str(), Some("COLD" | "WARM"))
            && receipt["units"]
                .as_array()
                .is_some_and(|units| !units.is_empty())
            && receipt["complete"] == false
            && receipt["strict"] == false,
        "INCREMENTAL_EVIDENCE",
        "Unrelated or unmeasured incremental theorem trial",
    )?;
    Ok(Pin {
        path: TRIAL.into(),
        sha256: digest(&bytes),
    })
}

fn incremental(driver: &Driver<'_>, run: &mut Run, ledger: &Ledger) -> Checks<()> {
    let ctx = driver.ctx;
    {
        let lock = ledger.lock()?;
        let mut job = ledger.active(run.id())?;
        require(
            job.phase == Phase::Preparing
                && job.submission_sha256 == one(&run.directory, SUBMISSION)?
                && job.inputs_sha256 == sha(&run.state.inputs)?
                && run.state.proof.is_none()
                && run.state.generated.is_empty(),
            "BACKGROUND_INPUTS",
            "Expected an unused proof run and its original submission",
        )?;
        job.phase = Phase::Incremental;
        lock.save(&job)?;
    }
    ctx.prepare(run, driver.request, driver.control)?;
    driver.control.check()?;
    let trial = incremental::check(driver, run, None)?;
    json(&run.directory, "background/trial.json", &trial)?;
    let (_, sdk) = ctx.sdk.as_ref().ok_or_else(|| tool("Missing SDK lock"))?;
    require(
        trial.only.is_none(),
        "INCREMENTAL_EVIDENCE",
        "An incremental proof requires an unfiltered theorem trial",
    )?;
    let issues = diagnostics::project(ctx, run, "check", &trial.diagnostics)?;
    require(
        exit_code(&issues) == trial.exit_code(),
        "DIAGNOSTIC_CLASS",
        "Incremental diagnostics disagree with the observed proof status",
    )?;
    // The diagnostic engine intentionally issues no transferable receipt
    // for a tool error or an unlaunched trial. Preserve its actual failure.
    if trial.status == engine::DevStatus::Error || trial.attempts.is_empty() {
        return Err(if issues.is_empty() {
            tool("No native theorem trial was observed")
        } else {
            issues
        });
    }
    let pin = trial_pin(
        &run.directory,
        run.id(),
        &ctx.source_id()?,
        &ctx.plan.cli_sha256,
        sdk,
    )?;
    let lock = ledger.lock()?;
    let mut job = ledger.active(run.id())?;
    job.incremental = Some(pin);
    if issues.is_empty() {
        job.phase = Phase::Strict;
        lock.save(&job)
    } else {
        lock.save(&job)?;
        Err(issues)
    }
}

/// Wait for a foreground transaction without holding the job lock.
/// A new submission or cancellation can still stop this worker. Keep
/// both guards through attestation, publication, sealing and completion.
fn publication<'a>(
    driver: &Driver<'_>,
    run: &Run,
    ledger: &'a Ledger,
) -> Checks<(fs::File, Locked<'a>)> {
    let ctx = driver.ctx;
    let global = loop {
        driver.control.check()?;
        match store::lock(ctx) {
            Ok(file) => break file,
            Err(e) if e.iter().all(|d| d.code == "RUN_BUSY") => thread::sleep(POLL),
            Err(e) => return Err(e),
        }
    };
    let lock = ledger.lock()?;
    let mut job = ledger.active(run.id())?;
    let latest = ctx.latest()?;
    if latest != job.latest_at_submission {
        job.supersede(
            latest
                .as_deref()
                .ok_or_else(|| deny("LATEST_DRIFT", "Missing prior active run"))?,
        )?;
        lock.save(&job)?;
        return Err(job.diagnostics);
    }
    driver.control.check()?;
    job.verify_trial(&run.directory)?;
    require(
        job.phase == Phase::Strict
            && job.matches(ctx)?
            && job.worker_invocation_id.as_ref() == Some(&ctx.invocation)
            && job.submission_sha256 == one(&run.directory, SUBMISSION)?
            && run.state.proof.is_none(),
        "BACKGROUND_INPUTS",
        "The background worker, inputs or trial evidence changed",
    )?;
    run.remeasure(ctx)?;
    Ok((global, lock))
}

fn execute(driver: &Driver<'_>, ledger: &Ledger, run: &mut Run) -> Checks<()> {
    incremental(driver, run, ledger)?;
    driver.control.check()?;
    // Always perform a complete build in a separate fresh workspace.
    let (_, (_global, lock)) = driver.prove_guarded(run, |r| publication(driver, r, ledger))?;
    let ctx = driver.ctx;
    let mut job = ledger.active(run.id())?;
    let receipt = run
        .state
        .proof
        .as_ref()
        .ok_or_else(|| tool("No strict publication"))?
        .receipt
        .clone();
    let verdict = Pin::capture(run, &receipt)?;
    driver.control.check()?;
    record_command(ctx, run, &job, &[])?;
    run.save(ctx)?;
    run.remeasure(ctx)?;
    job.verify_trial(&run.directory)?;
    verdict.verify(&run.directory, &receipt)?;
    driver.control.check()?;
    job.prove(verdict)?;
    // The operator's completion record is the commit point. If the worker
    // disappears before it, the old active run must still be usable. After
    // it, the new proof is valid by ID even if activation is interrupted.
    lock.save(&job)?;
    ctx.mark_latest(run)
}

fn failed(
    ctx: &Context,
    ledger: &Ledger,
    id: &str,
    run: Option<&mut Run>,
    mut errors: Vec<Diagnostic>,
) -> Checks<()> {
    let lock = ledger.lock()?;
    let mut job = ledger.get(id)?;
    if job.result == Outcome::Proved {
        // A failure updating the optional latest pointer cannot rewrite an
        // already sealed run or convert a completed proof into a failure.
        return Ok(());
    }
    let current = job.matches(ctx)? && ctx.fresh().is_ok();
    if !job.result.active() {
        errors.clone_from(&job.diagnostics);
    } else if !current {
        errors = stale();
    }
    if let Some(run) = run {
        run.state.diagnostics.clone_from(&errors);
        // A stopped or interrupted run never receives a proof anchor.
        if let Err(more) = record_command(ctx, run, &job, &errors) {
            errors.extend(more);
        }
        if current
            && run.state.proof.is_none()
            && let Err(more) = run.save(ctx)
        {
            errors.extend(more);
        }
    }
    if job.result.active() {
        job.stop(
            if current {
                Outcome::Failed
            } else {
                Outcome::Stale
            },
            errors,
        )?;
        lock.save(&job)?;
    }
    Ok(())
}

pub(super) fn run(
    ctx: &Context,
    r: &Request,
    control: &Control,
    ledger: &Ledger,
    id: &str,
) -> Checks<Reply> {
    let job = claim(ctx, ledger, id)?;
    if !job.result.active() {
        return Err(job.diagnostics);
    }
    let mut run = match Run::open(ctx, id) {
        Ok(run) => run,
        Err(errors) => {
            failed(ctx, ledger, id, None, errors.clone())?;
            return Err(errors);
        }
    };
    let driver = Driver {
        ctx,
        request: r,
        control,
    };
    let result = thread::scope(|s| {
        let (stop, rx) = mpsc::channel();
        s.spawn(move || watch(ctx, ledger, control, id, rx));
        let result = execute(&driver, ledger, &mut run);
        drop(stop);
        result
    });
    if let Err(errors) = result {
        failed(ctx, ledger, id, Some(&mut run), errors.clone())?;
        return Err(errors);
    }
    Ok(Reply::new("FINISHED"))
}
