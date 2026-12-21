//! State tests use synthetic pins. No test creates a proof or executes a
//! verifier. The installed-SDK observations separately exercise the worker.
use super::*;
use ledger::{Pin, TRIAL};

struct Scratch(Ledger);

impl Scratch {
    fn new() -> Self {
        let root = std::env::temp_dir().join(unique().unwrap());
        fresh(&root).unwrap();
        Self(Ledger {
            root,
            owner: digest(b"project"),
        })
    }

    fn queue(&self) -> Job {
        let job = Job {
            job_id: unique().unwrap(),
            owner: self.0.owner.clone(),
            authority: digest(b"review"),
            snapshot: digest(b"same sources"),
            revision: "a".repeat(40),
            inputs_sha256: digest(b"measured"),
            submission_sha256: digest(b"request"),
            latest_at_submission: None,
            submitted_at_ms: now().unwrap(),
            started_at_ms: None,
            finished_at_ms: None,
            worker_pid: std::process::id(),
            worker_start: process(std::process::id()).unwrap(),
            worker_invocation_id: None,
            challenge: Some(digest(b"one use")),
            phase: Phase::Queued,
            result: Outcome::Queued,
            superseded_by: None,
            incremental: None,
            verdict: None,
            diagnostics: vec![],
        };
        self.0.lock().unwrap().register(&job).unwrap();
        job
    }

    fn pending(&self) -> Job {
        let mut job = self.queue();
        let lock = self.0.lock().unwrap();
        job.begin("one use", "worker").unwrap();
        lock.save(&job).unwrap();
        job.phase = Phase::Incremental;
        lock.save(&job).unwrap();
        job.incremental = Some(pin("trial"));
        job.phase = Phase::Strict;
        lock.save(&job).unwrap();
        job
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0.root).unwrap();
    }
}

fn pin(name: &str) -> Pin {
    Pin {
        path: name.into(),
        sha256: digest(name.as_bytes()),
    }
}

#[test]
fn malformed_job_ids_and_dead_or_recycled_workers() {
    for bad in [
        "",
        "p-.",
        "p-../x",
        "../private",
        &format!("p-{}", "g".repeat(32)),
    ] {
        assert!(validate_id(bad).is_err());
    }
    validate_id(&unique().unwrap()).unwrap();
    let tail = (4..=23)
        .map(|k| k.to_string())
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(start_tick(&format!("8 (p) worker) S {tail}")), Some(22));
    assert_eq!(start_tick(&format!("8 (worker) Z {tail}")), None);
    assert_eq!(start_tick("8 (worker) R 1"), None);
    assert!(process(std::process::id()).is_some());
}

#[test]
fn only_the_issued_challenge_can_start_a_job_once() {
    let s = Scratch::new();
    let mut job = s.queue();
    assert!(job.begin("wrong", "worker").is_err());
    let lock = s.0.lock().unwrap();
    assert!(lock.register(&job).is_err());
    job.begin("one use", "worker").unwrap();
    lock.save(&job).unwrap();
    assert!(job.challenge.is_none());
    assert!(job.begin("one use", "other").is_err());
    assert!(job.prove(pin("strict")).is_err());
    job.phase = Phase::Strict;
    job.incremental = Some(pin("copied"));
    assert!(lock.save(&job).is_err());
}

#[test]
fn newer_submission_on_identical_input_revokes_late_publication() {
    let s = Scratch::new();
    let mut previous = s.pending();
    let next = s.queue();
    assert_eq!(previous.snapshot, next.snapshot);
    previous.prove(pin("strict")).unwrap();
    assert!(s.0.lock().unwrap().save(&previous).is_err());
    assert!(s.0.active(&previous.job_id).is_err());
    let stopped = s.0.get(&previous.job_id).unwrap();
    assert_eq!(stopped.result, Outcome::Superseded);
    assert_eq!(stopped.superseded_by, Some(next.job_id.clone()));
    assert!(stopped.verdict.is_none());
    assert_eq!(s.0.active(&next.job_id).unwrap().result, Outcome::Queued);
}

#[test]
fn stopped_or_broken_jobs_cannot_be_revived_by_late_results() {
    for reason in [Outcome::Cancelled, Outcome::Failed, Outcome::Stale] {
        let s = Scratch::new();
        let mut late = s.pending();
        let mut aborted = s.0.get(&late.job_id).unwrap();
        let lock = s.0.lock().unwrap();
        aborted.stop(reason, interrupted("ABORT", "test")).unwrap();
        lock.save(&aborted).unwrap();
        assert!(aborted.prove(pin("strict")).is_err());
        late.prove(pin("strict")).unwrap();
        assert!(lock.save(&late).is_err());
        let sealed = s.0.get(&late.job_id).unwrap();
        assert_eq!(sealed.result, reason);
        assert!(sealed.verdict.is_none());
        assert!(sealed.incremental.is_some());
    }
}

#[test]
fn drift_in_request_authority_or_trial_receipt_fails_closed() {
    let s = Scratch::new();
    let pending = s.pending();
    let lock = s.0.lock().unwrap();
    for field in [
        "snapshot",
        "authority",
        "inputs",
        "worker",
        "trial",
        "invocation",
        "started",
        "revision",
    ] {
        let mut job = s.0.get(&pending.job_id).unwrap();
        match field {
            "snapshot" => job.snapshot = digest(b"other"),
            "authority" => job.authority = digest(b"other"),
            "inputs" => job.inputs_sha256 = digest(b"other"),
            "worker" => job.worker_start += 1,
            "trial" => job.incremental = Some(pin("stale")),
            "invocation" => job.worker_invocation_id = Some("different".into()),
            "started" => job.started_at_ms = Some(0),
            "revision" => job.revision = "b".repeat(40),
            _ => unreachable!(),
        }
        job.prove(pin("strict")).unwrap();
        assert!(lock.save(&job).is_err(), "{field}");
    }
    let other = Ledger {
        root: s.0.root.clone(),
        owner: digest(b"unrelated project"),
    };
    assert!(other.get(&pending.job_id).is_err());
}

#[test]
fn concurrent_cancellation_closes_the_gate_to_publication() {
    let s = Scratch::new();
    let ledger = &s.0;
    let mut racing = s.pending();
    let mut cancelled = ledger.active(&racing.job_id).unwrap();
    std::thread::scope(|scope| {
        let lock = ledger.lock().unwrap();
        let (ready, wait) = std::sync::mpsc::sync_channel(0);
        let runner = scope.spawn(move || {
            racing.prove(pin("strict")).unwrap();
            ready.send(()).unwrap();
            ledger.lock().unwrap().save(&racing)
        });
        wait.recv().unwrap();
        cancelled
            .stop(Outcome::Cancelled, interrupted("CANCELLED", "test"))
            .unwrap();
        lock.save(&cancelled).unwrap();
        drop(lock);
        assert!(runner.join().unwrap().is_err());
    });
    let stopped = ledger.get(&cancelled.job_id).unwrap();
    assert_eq!(stopped.result, Outcome::Cancelled);
    assert!(stopped.verdict.is_none());
}

#[test]
fn incremental_record_cannot_change_identity_or_claim_a_verdict() {
    let s = Scratch::new();
    let root = &s.0.root;
    let job = s.queue();
    let cli = digest(b"installed");
    let sdk = digest(b"sdk");
    let tools: Value = serde_json::from_slice(policy::LIBRARY).unwrap();
    let initial = json!({
        "format": "proven.incremental.v1", "runId": job.job_id, "mode":"COLD",
        "sourceSha256":job.snapshot, "cliSha256":cli, "sdkSha256":sdk,
        "compilerSha256":tools["compilerSha256"], "units":[{"target":"synthetic"}],
        "strict":false, "complete":false
    });
    json(root, TRIAL, &initial).unwrap();
    let read = || worker::trial_pin(root, &job.job_id, &job.snapshot, &cli, &sdk);
    let pin = read().unwrap();
    pin.verify(root, TRIAL).unwrap();
    for (field, value) in [
        ("format", json!("foreign")),
        ("mode", json!("UNKNOWN")),
        ("runId", json!(unique().unwrap())),
        ("sourceSha256", json!(digest(b"changed"))),
        ("cliSha256", json!(digest(b"changed"))),
        ("sdkSha256", json!(digest(b"changed"))),
        ("compilerSha256", json!(digest(b"changed"))),
        ("units", json!([])),
        ("strict", json!(true)),
        ("complete", json!(true)),
    ] {
        let mut changed = initial.clone();
        changed[field] = value;
        json(root, TRIAL, &changed).unwrap();
        assert!(read().is_err(), "{field}");
        assert!(pin.verify(root, TRIAL).is_err(), "{field}");
    }
}

#[test]
fn completed_proof_requires_its_own_trial_and_remains_distinct() {
    let s = Scratch::new();
    let mut finished = s.pending();
    finished.prove(pin("strict")).unwrap();
    s.0.lock().unwrap().save(&finished).unwrap();
    assert!(
        finished
            .stop(Outcome::Cancelled, interrupted("CANCELLED", "test"))
            .is_err()
    );
    let later = s.queue();
    assert!(later.verdict.is_none());
    assert_eq!(
        s.0.get(&finished.job_id).unwrap().verdict,
        Some(pin("strict"))
    );
}
