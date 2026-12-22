//! Operator-side stage gate for the verified Rattle acceptance checker.
//! See README.md for the authority split, artifact format and obligations
//! of the caller. A serialized trace can never reopen a consumed grant.
mod archive;
mod encode;
mod model;
mod pin;
mod process;

pub use model::*;
pub use pin::CheckerPin;

use archive::Trace as Archive;
use pin::Executable;
use serde::Serialize;
use std::fmt;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[repr(u8)]
pub enum Reason {
    Authority = 1,
    Shape = 2,
    Build = 3,
    Tests = 4,
}

/// Only Refused contains a completed negative checker decision.
/// Every other variant also blocks this action without a decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", tag = "cause", content = "reason")]
pub enum Kind {
    Checker,
    Malformed,
    Authority,
    Evidence,
    Protocol,
    Transport,
    Timeout,
    Storage,
    Stale,
    Refused(Reason),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Failure {
    pub kind: Kind,
    pub message: &'static str,
    pub request: Option<u64>,
}

impl Failure {
    fn new(kind: Kind, message: &'static str) -> Self {
        Self {
            kind,
            message,
            request: None,
        }
    }

    fn at(mut self, request: u64) -> Self {
        self.request = Some(request);
        self
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(self.message)
    }
}

impl std::error::Error for Failure {}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
struct Challenge {
    nonce: u64,
    request: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Session<'a> {
    version: u8,
    stage: Stage,
    challenge: Challenge,
    operator_unix_micros: u128,
    timeout_micros: u128,
    checker: &'a CheckerPin,
}

/// The sole process launcher for checker decisions. The application cannot
/// select the executable, authorize its own request or provide a response.
pub struct Controller {
    pin: CheckerPin,
    root: PathBuf,
    timeout: Duration,
}

impl Controller {
    pub fn open(
        pin: CheckerPin,
        private_state: impl Into<PathBuf>,
        timeout: Duration,
    ) -> Result<Self, Failure> {
        if timeout.as_micros() == 0 || Instant::now().checked_add(timeout).is_none() {
            return Err(Failure::new(Kind::Malformed, "invalid checker deadline"));
        }
        let root = private_state.into();
        Executable::open(&pin)?;
        archive::prepare(&root)?;
        Ok(Self { pin, root, timeout })
    }

    pub fn checker_identity(&self) -> &Digest {
        self.pin.identity()
    }

    /// The caller must enforce trust review, revocation and the machine policy
    /// of that review before any candidate execution. Checking a proposal starts only the pinned
    /// checker. A returned Pending must still be consumed on a fresh snapshot.
    pub fn check(&self, input: &Invocation<'_>) -> Result<Pending<'_>, Failure> {
        let mut archive = Archive::begin(&self.root)?;
        let result = self.submit(input, &mut archive);
        match result {
            Ok(binding) => Ok(Pending {
                controller: self,
                archive,
                binding,
                stage: input.authority.stage,
                received: Instant::now(),
            }),
            Err(error) => Err(close_denied(&mut archive, error)),
        }
    }

    fn submit(&self, input: &Invocation<'_>, archive: &mut Archive) -> Result<Digest, Failure> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Failure::new(Kind::Storage, "invalid operator clock"))?;
        let stage = input.authority.stage;
        archive.record(
            "session.json",
            &Session {
                version: 1,
                stage,
                challenge: archive.ids,
                operator_unix_micros: now.as_micros(),
                timeout_micros: self.timeout.as_micros(),
                checker: &self.pin,
            },
        )?;
        let binding = archive.record("invocation.json", input)?;
        let frame = encode::project(input, self.pin.identity(), archive.ids)?;
        archive.record("identities.json", &frame.map)?;
        archive.bytes("stdin", &frame.line)?;
        archive.verify()?;

        let mut checker = Executable::open(&self.pin)?;
        let result = process::run(&checker, &archive.work(), &frame.line, self.timeout)?;
        archive.bytes("stdout", &result.stdout)?;
        archive.bytes("stderr", &result.stderr)?;
        archive.record("process.json", &result)?;
        checker.verify()?;
        process::response(&result, stage, archive.ids)?;
        archive.verify()?;
        Ok(binding)
    }
}

fn close_denied(archive: &mut Archive, error: Failure) -> Failure {
    let refusal = error.at(archive.ids.request);
    match archive.finalize(Some(&refusal)) {
        Ok(_) => refusal,
        Err(storage) => storage.at(archive.ids.request),
    }
}

/// Single-use, time-bounded result. Neither cloneable nor deserializable.
/// A dropped Pending leaves a trace without a successful final record.
#[must_use = "consume the checker decision against fresh operator inputs before acting"]
pub struct Pending<'a> {
    controller: &'a Controller,
    archive: Archive,
    binding: Digest,
    stage: Stage,
    received: Instant,
}

impl Pending<'_> {
    pub fn request(&self) -> u64 {
        self.archive.ids.request
    }

    /// Re-read all grants, snapshot identities and observations before
    /// calling. Keep the checked snapshot locked until the action completes.
    pub fn consume(mut self, fresh: &Invocation<'_>) -> Result<Receipt, Failure> {
        if let Err(error) = self.revalidate(fresh) {
            return Err(close_denied(&mut self.archive, error));
        }
        let record = self
            .archive
            .finalize(None)
            .map_err(|e| e.at(self.archive.ids.request))?;
        Ok(Receipt {
            stage: self.stage,
            challenge: self.archive.ids,
            invocation: self.binding,
            checker: self.controller.pin.identity().clone(),
            record,
        })
    }

    fn revalidate(&self, fresh: &Invocation<'_>) -> Result<(), Failure> {
        if fresh.authority.stage != self.stage || archive::identity(fresh)? != self.binding {
            return Err(Failure::new(
                Kind::Stale,
                "authorization, evidence or snapshot changed",
            ));
        }
        self.archive.verify()?;
        Executable::open(&self.controller.pin)?;
        if self.received.elapsed() >= self.controller.timeout {
            return Err(Failure::new(
                Kind::Stale,
                "pending checker decision expired",
            ));
        }
        Ok(())
    }
}

/// Evidence for this exact completed stage, never an input to another gate.
#[derive(Debug, Serialize)]
#[must_use = "retain the receipt with the run and its exact stage"]
pub struct Receipt {
    stage: Stage,
    challenge: Challenge,
    invocation: Digest,
    checker: Digest,
    record: Digest,
}

impl Receipt {
    pub fn stage(&self) -> Stage {
        self.stage
    }

    pub fn request(&self) -> u64 {
        self.challenge.request
    }

    pub fn invocation_digest(&self) -> &Digest {
        &self.invocation
    }

    pub fn checker_identity(&self) -> &Digest {
        &self.checker
    }

    pub fn record_digest(&self) -> &Digest {
        &self.record
    }
}

#[cfg(test)]
mod tests;
