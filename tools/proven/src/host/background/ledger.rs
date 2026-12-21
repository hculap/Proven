//! Only the external operator's private directory controls the job state.
//! The job lock is independent of the run lock. It is never held while
//! compiling or waiting for the run lock.
use super::*;
use std::os::unix::fs::OpenOptionsExt;

pub(super) const SUBMISSION: &str = "background/submission.json";
pub(super) const TRIAL: &str = "check/incremental.json";

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(super) enum Phase {
    Queued,
    Preparing,
    Incremental,
    Strict,
    Done,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(super) enum Outcome {
    Queued,
    Running,
    Proved,
    Failed,
    Cancelled,
    Superseded,
    Stale,
}

impl Outcome {
    pub fn active(self) -> bool {
        matches!(self, Self::Queued | Self::Running)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Queued => "QUEUED",
            Self::Running => "RUNNING",
            Self::Proved => "PROVED",
            Self::Failed => "FAILED",
            Self::Cancelled => "CANCELLED",
            Self::Superseded => "SUPERSEDED",
            Self::Stale => "STALE",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Pin {
    pub path: String,
    pub sha256: String,
}

impl Pin {
    pub fn capture(run: &Run, path: &str) -> Checks<Self> {
        Ok(Self {
            path: path.into(),
            sha256: one(&run.directory, path)?,
        })
    }

    pub fn verify(&self, root: &Path, path: &str) -> Checks<()> {
        require(
            self.path == path && self.sha256 == one(root, path)?,
            "EVIDENCE_DRIFT",
            format!("Background evidence changed at {path}"),
        )
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Job {
    pub job_id: String,
    pub owner: String,
    pub authority: String,
    pub snapshot: String,
    pub revision: String,
    pub inputs_sha256: String,
    pub submission_sha256: String,
    pub latest_at_submission: Option<String>,
    pub submitted_at_ms: u64,
    pub started_at_ms: Option<u64>,
    pub finished_at_ms: Option<u64>,
    pub worker_pid: u32,
    pub worker_start: u64,
    pub worker_invocation_id: Option<String>,
    pub challenge: Option<String>,
    pub phase: Phase,
    pub result: Outcome,
    pub superseded_by: Option<String>,
    pub incremental: Option<Pin>,
    pub verdict: Option<Pin>,
    pub diagnostics: Vec<Diagnostic>,
}

impl Job {
    fn consistent(&self) -> bool {
        let terminal = !self.result.active();
        let started = self.started_at_ms.is_some();
        terminal == self.finished_at_ms.is_some()
            && terminal == (self.phase == Phase::Done)
            && (self.result == Outcome::Queued) == (self.phase == Phase::Queued)
            && (self.result == Outcome::Queued) == self.challenge.is_some()
            && started == self.worker_invocation_id.is_some()
            && (self.result != Outcome::Queued || !started)
            && (self.result != Outcome::Running || started)
            && (self.phase != Phase::Strict || self.incremental.is_some())
            && (self.incremental.is_none()
                || (started
                    && matches!(self.phase, Phase::Incremental | Phase::Strict | Phase::Done)))
            && (self.result == Outcome::Proved) == self.verdict.is_some()
            && (self.result == Outcome::Superseded) == self.superseded_by.is_some()
            && (terminal && self.result != Outcome::Proved) == (exit_code(&self.diagnostics) != 0)
            && (self.result != Outcome::Proved
                || (self.incremental.is_some() && self.worker_invocation_id.is_some()))
    }

    fn follows(&self, before: &Self) -> bool {
        let phase = match self.result {
            Outcome::Queued => false,
            Outcome::Running => match (before.phase, self.phase) {
                (Phase::Queued, Phase::Preparing) | (Phase::Preparing, Phase::Incremental) => true,
                (Phase::Incremental, Phase::Strict | Phase::Incremental) => {
                    before.incremental.is_none() && self.incremental.is_some()
                }
                _ => false,
            },
            Outcome::Proved => before.phase == Phase::Strict,
            Outcome::Cancelled | Outcome::Superseded | Outcome::Failed | Outcome::Stale => true,
        };
        phase
            && self.consistent()
            && before.result.active()
            && self.job_id == before.job_id
            && self.owner == before.owner
            && self.worker_pid == before.worker_pid
            && self.worker_start == before.worker_start
            && self.authority == before.authority
            && self.snapshot == before.snapshot
            && self.inputs_sha256 == before.inputs_sha256
            && self.submission_sha256 == before.submission_sha256
            && self.revision == before.revision
            && self.submitted_at_ms == before.submitted_at_ms
            && (before.started_at_ms.is_none() || self.started_at_ms == before.started_at_ms)
            && self.latest_at_submission == before.latest_at_submission
            && (before.worker_invocation_id.is_none()
                || self.worker_invocation_id == before.worker_invocation_id)
            && (before.incremental.is_none() || self.incremental == before.incremental)
    }

    pub fn matches(&self, ctx: &Context) -> Checks<bool> {
        Ok(self.authority == ctx.authority
            && self.revision == ctx.plan.revision
            && self.snapshot == ctx.source_id()?
            && self.inputs_sha256 == sha(&ctx.world_inputs(&ctx.sources, None)?)?)
    }

    pub fn verify_trial(&self, root: &Path) -> Checks<()> {
        self.incremental
            .as_ref()
            .ok_or_else(|| deny("JOB_INCOMPLETE", "Missing incremental evidence"))?
            .verify(root, TRIAL)
    }

    pub fn begin(&mut self, challenge: &str, invocation: &str) -> Checks<()> {
        require(
            self.result == Outcome::Queued
                && self.phase == Phase::Queued
                && self.challenge.as_ref() == Some(&digest(challenge.as_bytes())),
            "WORKER_IDENTITY",
            "Unknown, consumed or invalid background worker request",
        )?;
        self.started_at_ms = Some(now()?);
        self.worker_invocation_id = Some(invocation.into());
        self.challenge = None;
        self.phase = Phase::Preparing;
        self.result = Outcome::Running;
        Ok(())
    }

    pub fn stop(&mut self, reason: Outcome, diagnostics: Vec<Diagnostic>) -> Checks<()> {
        require(
            self.result.active()
                && !reason.active()
                && reason != Outcome::Proved
                && exit_code(&diagnostics) != 0,
            "JOB_STATE",
            "Invalid background stop transition",
        )?;
        self.finished_at_ms = Some(now()?);
        self.phase = Phase::Done;
        self.result = reason;
        self.challenge = None;
        self.diagnostics = diagnostics;
        Ok(())
    }

    pub fn supersede(&mut self, newer: &str) -> Checks<()> {
        require(
            newer != self.job_id,
            "JOB_STATE",
            "A job cannot replace itself",
        )?;
        self.stop(
            Outcome::Superseded,
            interrupted("SUPERSEDED", "A newer proof replaced this job."),
        )?;
        self.superseded_by = Some(newer.to_owned());
        Ok(())
    }

    pub fn prove(&mut self, verdict: Pin) -> Checks<()> {
        require(
            self.result == Outcome::Running
                && self.phase == Phase::Strict
                && self.incremental.is_some()
                && self.diagnostics.is_empty(),
            "JOB_STATE",
            "Proof requires the active strict stage of this job",
        )?;
        self.finished_at_ms = Some(now()?);
        self.verdict = Some(verdict);
        self.phase = Phase::Done;
        self.result = Outcome::Proved;
        Ok(())
    }
}

pub(super) fn validate_id(id: &str) -> Checks<()> {
    require(
        id.len() == 34 && id.starts_with("p-") && id[2..].bytes().all(|b| b.is_ascii_hexdigit()),
        "RUN_ID",
        "Expected the run ID returned by prove --background",
    )
}

pub(super) struct Ledger {
    pub root: PathBuf,
    pub owner: String,
}

pub(super) struct Locked<'a> {
    ledger: &'a Ledger,
    _lock: fs::File,
}

impl Ledger {
    pub fn open(ctx: &Context) -> Checks<Self> {
        let root = ctx.plan.private.join("background");
        private(&root)?;
        Ok(Self {
            root,
            owner: sha(&(&ctx.app, &ctx.rules.project, &ctx.rules.profile))?,
        })
    }

    pub fn lock(&self) -> Checks<Locked<'_>> {
        let path = self.root.join("state.lock");
        require(!path.is_symlink(), "STATE_LOCK", "Indirect background lock")?;
        let file = fs::OpenOptions::new()
            .mode(0o600)
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&path)
            .map_err(tool)?;
        checked_file(&self.root, "state.lock")?;
        file.lock().map_err(tool)?;
        Ok(Locked {
            ledger: self,
            _lock: file,
        })
    }

    pub fn get(&self, id: &str) -> Checks<Job> {
        validate_id(id)?;
        let job: Job = data(&self.root, &format!("{id}.json")).map_err(|_| {
            deny(
                "UNKNOWN_JOB",
                "No authenticated background job with this ID",
            )
        })?;
        require(
            job.job_id == id && job.owner == self.owner && job.consistent(),
            "JOB_STATE",
            "Background record has a different scope or inconsistent outcome",
        )?;
        Ok(job)
    }

    fn head(&self) -> String {
        format!("head-{}.json", self.owner)
    }

    pub fn active(&self, id: &str) -> Checks<Job> {
        let job = self.get(id)?;
        let latest: String = data(&self.root, &self.head())?;
        require(
            job.result.active() && latest == id,
            "JOB_INACTIVE",
            "Stopped or superseded background job",
        )?;
        Ok(job)
    }
}

impl Locked<'_> {
    pub fn register(&self, job: &Job) -> Checks<()> {
        let ledger = self.ledger;
        let head = ledger.head();
        let name = format!("{}.json", job.job_id);
        validate_id(&job.job_id)?;
        require(
            job.owner == ledger.owner && job.result == Outcome::Queued && job.consistent(),
            "JOB_STATE",
            "Invalid background submission",
        )?;
        let mut bytes = serde_json::to_vec(job).map_err(tool)?;
        bytes.push(b'\n');
        write(&ledger.root, &name, &bytes)?;
        if ledger.root.join(&head).try_exists().map_err(tool)? {
            let old_id: String = data(&ledger.root, &head)?;
            let mut older = ledger.get(&old_id)?;
            if older.result.active() {
                older.supersede(&job.job_id)?;
                self.save(&older)?;
            }
        }
        json(&ledger.root, &head, &job.job_id)
    }

    pub fn save(&self, job: &Job) -> Checks<()> {
        let active = self.ledger.active(&job.job_id)?;
        require(
            job.follows(&active),
            "JOB_STATE",
            "Background worker or input identity changed",
        )?;
        json(&self.ledger.root, &format!("{}.json", job.job_id), job)
    }
}
