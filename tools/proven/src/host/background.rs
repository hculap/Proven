//! Background proof jobs run in a separate invocation of the pinned CLI.
//! Each starts with a fresh run and a one-use private handoff. A warm
//! theorem trial can fail the job, but only Driver::prove_guarded may
//! produce a publication, after a separate full build and a fresh decision.
mod ledger;
#[cfg(test)]
mod tests;
mod worker;

use super::*;
use interface::{BackgroundAction, Freshness};
use ledger::{Job, Ledger, Outcome, Phase, SUBMISSION, validate_id};
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::process::{Child, Stdio};

fn interrupted(code: &str, message: &str) -> Vec<Diagnostic> {
    vec![Diagnostic::error(
        6,
        "background",
        code,
        message,
        "Inspect the retained job and request a new proof of the current reviewed inputs.",
    )]
}

fn stale() -> Vec<Diagnostic> {
    deny(
        "STALE_INPUTS",
        "The background request no longer matches the current source, grant or toolchain",
    )
}

// Field 22 in Linux /proc/PID/stat is a process start tick. Do not rely
// on the PID alone, or treat a zombie as an active verifier.
fn start_tick(stat: &str) -> Option<u64> {
    let (_, rest) = stat.rsplit_once(") ")?;
    let mut fields = rest.split_ascii_whitespace();
    if matches!(fields.next()?, "Z" | "X" | "x") {
        return None;
    }
    fields.nth(18)?.parse().ok()
}

fn process(pid: u32) -> Option<u64> {
    start_tick(&fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

fn launch(ctx: &Context, id: &str) -> Checks<Child> {
    ctx.fresh()?;
    let mut cmd = std::process::Command::new(&ctx.exe);
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C.UTF-8")
        .env("TZ", "UTC")
        .current_dir(&ctx.app)
        .args(["prove", "--worker", id, "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);
    if let Some(path) = &ctx.control_path {
        cmd.env("PROVEN_AUTHORITY", path)
            .env("PROVEN_AUTHORITY_SHA256", &ctx.authority);
    } else {
        // Resolve exactly the same private SDK cache home. Never pass
        // through a caller's arbitrary environment or project settings.
        let home = ctx
            .plan
            .private
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| tool("Missing installed cache home"))?;
        cmd.env("XDG_CACHE_HOME", home);
    }
    cmd.spawn().map_err(tool)
}

fn submit(ctx: &Context, r: &Request, control: &Control, ledger: &Ledger) -> Checks<(Job, String)> {
    ctx.validate_review()?;
    let mut run = Run::start(ctx)?;
    let id = run.id().to_owned();
    validate_id(&id)?;
    let gate = ctx.authorize(r, "background-submit", &id, None, control)?;
    let receipt = run.record(ctx, &gate)?;
    let snapshot = ctx.source_id()?;
    let inputs = sha(&run.state.inputs)?;
    let submitted = now()?;
    let record = json!({
        "format":"proven.background.submission.v1",
        "runId":id, "invocation":ctx.invocation, "command":"prove",
        "argv":["prove","--background"], "source":snapshot, "inputs":inputs,
        "cliSha256":ctx.plan.cli_sha256, "revision":ctx.plan.revision,
        "submittedAtMs":submitted, "authorization":receipt,
    });
    // Pin exactly the bytes issued here, before the public run can change.
    let mut bytes = serde_json::to_vec(&record).map_err(tool)?;
    bytes.push(b'\n');
    let submission_sha256 = digest(&bytes);
    write(&run.directory, SUBMISSION, &bytes)?;
    run.save(ctx)?;
    let challenge = unique()?;
    let lock = ledger.lock()?;
    control.check()?;
    let mut child = launch(ctx, &id)?;
    let pid = child.id();
    let mut job = Job {
        job_id: id,
        owner: ledger.owner.clone(),
        authority: ctx.authority.clone(),
        snapshot,
        revision: ctx.plan.revision.clone(),
        inputs_sha256: inputs,
        submission_sha256,
        latest_at_submission: ctx.latest()?,
        submitted_at_ms: submitted,
        started_at_ms: None,
        finished_at_ms: None,
        worker_pid: pid,
        worker_start: process(pid)
            .ok_or_else(|| tool("Background worker exited before registration"))?,
        worker_invocation_id: None,
        challenge: Some(digest(challenge.as_bytes())),
        phase: Phase::Queued,
        result: Outcome::Queued,
        superseded_by: None,
        incremental: None,
        verdict: None,
        diagnostics: Vec::new(),
    };
    lock.register(&job)?;
    let mut pipe = child
        .stdin
        .take()
        .ok_or_else(|| tool("Missing private worker pipe"))?;
    if let Err(e) = pipe.write_all(challenge.as_bytes()) {
        job.stop(Outcome::Failed, tool(e))?;
        lock.save(&job)?;
    }
    // The child owns its own process group and no CLI output pipes. Exiting
    // this short-lived CLI process must not wait for the background proof.
    drop(pipe);
    drop(child);
    Ok((job, gate.request().to_string()))
}

fn observe(
    ctx: &Context,
    r: &Request,
    control: &Control,
    ledger: &Ledger,
    id: &str,
    cancel: bool,
) -> Checks<(Job, String)> {
    validate_id(id)?;
    let gate = if cancel {
        ctx.authorize(r, "background-cancel", id, None, control)?
    } else {
        ctx.display(r, id, control)?
    };
    let request = gate.request().to_string();
    let lock = ledger.lock()?;
    let mut job = ledger.get(id)?;
    if !job.result.active() {
        require(
            !cancel,
            "JOB_FINISHED",
            "The requested proof job has already stopped",
        )?;
        return Ok((job, request));
    }
    if !job.matches(ctx)? {
        job.stop(Outcome::Stale, stale())?;
    } else if process(job.worker_pid) != Some(job.worker_start) {
        job.stop(
            Outcome::Failed,
            interrupted(
                "WORKER_LOST",
                "Proof worker exited without completing the job.",
            ),
        )?;
    } else if cancel {
        job.stop(
            Outcome::Cancelled,
            interrupted("CANCELLED", "The background proof was cancelled."),
        )?;
    } else {
        return Ok((job, request));
    }
    lock.save(&job)?;
    Ok((job, request))
}

fn response(ctx: &Context, job: &Job, cancel: bool) -> Checks<Reply> {
    let current = job.matches(ctx)?;
    let result = if !current
        && (job.result.active() || matches!(job.result, Outcome::Proved | Outcome::Failed))
    {
        Outcome::Stale
    } else {
        job.result
    };
    let mut reply = Reply::new(result.label());
    reply.run_id = Some(job.job_id.clone());
    reply.invocation_id = Some(ctx.invocation.clone());
    reply.project_id = Some(ctx.rules.project.clone());
    reply.snapshot = Some(ctx.source_id()?);
    reply.freshness = if !current || result == Outcome::Stale {
        Freshness::Stale
    } else if result == Outcome::Proved {
        Freshness::Current
    } else {
        Freshness::Incomplete
    };
    reply.complete = Some(result == Outcome::Proved);
    reply.limitations = ctx.catalogue()?.limitations;
    if result == Outcome::Proved {
        // A private job record alone never authorizes proof reuse.
        let (sdk, pin) = ctx
            .sdk
            .as_ref()
            .ok_or_else(|| tool("Missing installed SDK"))?;
        integrity::Manifest::verify(sdk, pin).map_err(|e| deny("SDK_PIN", e.to_string()))?;
        let run = Run::open(ctx, &job.job_id)?;
        require(
            run.state.proof.is_some(),
            "MISSING_PROOF",
            "No authenticated publication",
        )?;
        workflow::links(&run, &mut reply, false)?;
    } else if result == Outcome::Stale {
        reply.diagnostics = stale();
    } else if !(cancel && result == Outcome::Cancelled) {
        if result == Outcome::Failed
            && job.incremental.is_some()
            && exit_code(&job.diagnostics) == 4
        {
            // Failed proofs may still expose goals. Verify their source,
            // transcripts and receipt before attributing the diagnostics.
            let run = Run::open(ctx, &job.job_id)?;
            job.verify_trial(&run.directory)?;
            require(
                run.state.proof.is_none() && run.state.diagnostics == job.diagnostics,
                "EVIDENCE_DRIFT",
                "Failed proof and recorded diagnostics disagree",
            )?;
            workflow::links(&run, &mut reply, false)?;
        }
        reply.diagnostics = job.diagnostics.clone();
    }
    reply.data.insert(
        "background".into(),
        json!({
            "format":"proven.background.v1","jobId":job.job_id,
            "phase":job.phase,"snapshot":job.snapshot, "revision":job.revision,
            "inputsSha256":job.inputs_sha256, "submissionSha256":job.submission_sha256,
            "submittedAtMs":job.submitted_at_ms, "startedAtMs":job.started_at_ms,
            "finishedAtMs":job.finished_at_ms, "workerPid":job.worker_pid,
            "workerInvocationId":job.worker_invocation_id, "supersededBy":job.superseded_by,
            "activePublication":result == Outcome::Proved && ctx.latest()?.as_deref()==Some(&job.job_id),
            "incremental":job.incremental,
            "verdict":if result == Outcome::Proved {job.verdict.as_ref()} else {None},
        }),
    );
    ctx.fresh()?;
    Ok(reply)
}

pub(super) fn invoke(
    ctx: &Context,
    r: &Request,
    control: &Control,
    action: &BackgroundAction,
) -> Checks<Reply> {
    require(
        matches!(&r.client, interface::Client::Cli)
            && ctx.sdk.is_some()
            && !ctx.plan.development_only,
        "BACKGROUND_SCOPE",
        "Background proofs require a reviewed installed SDK project and the local CLI",
    )?;
    let ledger = Ledger::open(ctx)?;
    let (job, request) = match action {
        BackgroundAction::Start => submit(ctx, r, control, &ledger)?,
        BackgroundAction::Status(id) => observe(ctx, r, control, &ledger, id, false)?,
        BackgroundAction::Cancel(id) => observe(ctx, r, control, &ledger, id, true)?,
        BackgroundAction::Worker(id) => return worker::run(ctx, r, control, &ledger, id),
    };
    let mut reply = response(ctx, &job, matches!(action, BackgroundAction::Cancel(_)))?;
    reply.data.insert("request".into(), json!(request));
    Ok(reply)
}

/// Run::open calls this after its normal independent file and scope checks.
/// A crash after writing a receipt or a run anchor cannot turn a pending
/// background job into a reusable artifact.
pub(super) fn require_complete(ctx: &Context, id: &str) -> Checks<()> {
    let dir = ctx.path_root.join(id);
    if !dir.join(SUBMISSION).try_exists().map_err(tool)?
        && !ctx
            .plan
            .private
            .join("background")
            .join(format!("{id}.json"))
            .try_exists()
            .map_err(tool)?
    {
        return Ok(());
    }
    let job = Ledger::open(ctx)?.get(id)?;
    let receipt = job
        .verdict
        .as_ref()
        .ok_or_else(|| deny("JOB_INCOMPLETE", "Missing background decision"))?;
    let proof: store::Proof = data(&dir, "bin/publication.json")?;
    job.verify_trial(&dir)?;
    receipt.verify(&dir, &proof.receipt)?;
    require(
        job.result == Outcome::Proved
            && job.matches(ctx)?
            && job.submission_sha256 == one(&dir, SUBMISSION)?,
        "JOB_INCOMPLETE",
        "Publication has no matching completed background job",
    )
}
