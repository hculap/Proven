//! Borrowed operator views for the private v1 protocol.
//!
//! Deliberately no Deserialize on an authority, checker pin or receipt.
//! Construct each view at the authenticated boundary described in README.md.
use super::{Failure, Kind};
use crate::integrity;
use serde::Serialize;
use std::collections::BTreeMap;

/// A canonical lower-case SHA-256, with all bits retained in the identity map.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct Digest(String);

impl Digest {
    pub fn parse(hex: impl Into<String>) -> Result<Self, Failure> {
        let hex = hex.into();
        if !integrity::is_digest(&hex) {
            return Err(Failure::new(Kind::Malformed, "invalid SHA-256 identity"));
        }
        Ok(Self(hex))
    }

    pub fn of(bytes: &[u8]) -> Self {
        Self(integrity::digest(bytes))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A non-secret, canonical operator label. Never put a host path or
/// unfiltered source text here. Use an authenticated object identity.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct Label(String);

impl Label {
    pub fn new(value: impl Into<String>) -> Result<Self, Failure> {
        let value = value.into();
        if value.trim().is_empty() || value.chars().any(char::is_control) || value.starts_with('/')
        {
            return Err(Failure::new(Kind::Malformed, "invalid identity label"));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[repr(u64)]
pub enum Stage {
    Authorize = 1,
    Display = 2,
    Prove = 3,
    Strict = 4,
    NativeRelease = 5,
    PublicRelease = 6,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[repr(u64)]
pub enum Scheme {
    Standalone = 1,
    B15 = 2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[repr(u64)]
pub enum Transport {
    Native = 1,
    Bridge = 2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[repr(u64)]
pub enum Overlay {
    Frozen = 1,
    Approved = 2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[repr(u64)]
pub enum Role {
    Proof = 1,
    Structural = 2,
    Insertion = 3,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[repr(u64)]
pub enum Access {
    Read = 1,
    Execute = 2,
    Body = 3,
    Proof = 4,
    Test = 5,
    ApprovedDeclaration = 6,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[repr(u64)]
pub enum Status {
    Missing = 0,
    Proved = 1,
    Structural = 2,
    Open = 3,
    Assumed = 4,
    Partial = 5,
    Error = 6,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Scope {
    pub project: Label,
    pub profile: Label,
    pub inputs: Digest,
    pub revision: Label,
    pub run: Label,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Seal {
    pub verdict: Digest,
    pub publication: Digest,
    pub verdict_bytes: Digest,
    pub published_bytes: Digest,
    pub elf: Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Bound {
    pub scope: Scope,
    pub seal: Seal,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Trust {
    pub project: Label,
    pub profile: Label,
    pub policy: Digest,
    pub specification: Digest,
    pub permissions: Digest,
    pub roots: Digest,
    /// Digest of the authenticated checker binding, including its executable.
    pub checker: Digest,
    pub scheme: Scheme,
    pub transport: Transport,
    pub overlay: Overlay,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Node {
    pub key: Label,
    pub role: Role,
    pub operation: Label,
    pub formula: Digest,
    pub target: Label,
    pub arguments: Digest,
    pub edges: Digest,
    pub source: Digest,
    pub effects: Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Insertion {
    pub index: u64,
    pub key: Label,
    pub operation: Label,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct World {
    pub trust: Trust,
    /// Exact reviewed order. Indices in insertions are zero-based.
    pub protected: Vec<Node>,
    /// Canonical object identities. None means explicitly denied.
    pub classes: BTreeMap<Label, Option<Access>>,
    pub extra: Vec<u64>,
    pub insertions: Vec<Insertion>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Effect {
    pub target: Label,
    pub access: Access,
}

/// Identifies the precise caller, command and primary object for this
/// action. A user-provided request ID cannot substitute for these values.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Action {
    pub caller: Digest,
    pub command: Digest,
    pub primary: Label,
}

/// Obtained exclusively from the operator, never from a submitted project.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Authority {
    pub baseline: World,
    pub grant: Trust,
    pub stage: Stage,
    pub action: Action,
    pub live: Scope,
    pub reviewed: Option<Scope>,
    pub active: bool,
    /// Whether the machine satisfies the selected review. A grant demands
    /// loopback only. The review of an installed SDK accepts a network, so
    /// this value alone does not show that there was none.
    pub isolated: bool,
    pub rights: Vec<Effect>,
}

/// Measured on that machine. No permission, active bit or approval field.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Proposal {
    pub stage: Stage,
    pub action: Action,
    pub scope: Scope,
    pub effects: Vec<Effect>,
    pub measured: World,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Evidence {
    pub node: Node,
    pub bound: Bound,
    pub status: Status,
    pub full: bool,
    pub executed: bool,
    pub production: bool,
    pub log: Option<Digest>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Build {
    pub before: Scope,
    pub after: Scope,
    pub verdict: Bound,
    pub published: Bound,
    pub transport: Transport,
    pub obligations: Vec<Evidence>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Check {
    pub key: u64,
    pub parent: Bound,
    pub subject: Bound,
    pub payload: Digest,
    pub passed: bool,
    pub full: bool,
    pub executed: bool,
    pub log: Option<Digest>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Assessment {
    pub live: Bound,
    pub tested: Digest,
    pub transcript: Option<Digest>,
    pub final_scope: Scope,
    pub checks: Vec<Check>,
}

/// Independent parent seal and protected, role-specific proof references.
/// Each digest refers to the authenticated record for that node. Raw logs
/// can be shared by multiple records.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProofInputs {
    pub seal: Seal,
    pub logs: BTreeMap<Label, Digest>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Trials {
    pub probe: Bound,
    pub extension: Bound,
    pub reproduction: Bound,
    pub replay: Bound,
}

/// The mandatory child subjects depend on the independent stage and scheme.
/// Inapplicable roles have no field and are filled canonically by the encoder.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", tag = "profile", content = "subjects")]
pub enum Subjects {
    Standalone,
    B15 { probe: Box<Bound> },
    Release(Box<Trials>),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Trace {
    pub key: u64,
    pub digest: Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Links {
    pub subjects: Subjects,
    pub transcript: Digest,
    pub traces: Vec<Trace>,
}

/// Required authentic observations are separate from submitted evidence.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase", tag = "shape")]
pub enum TrustedEvidence<'a> {
    Preflight,
    Artifact {
        proof: &'a ProofInputs,
    },
    Suite {
        proof: &'a ProofInputs,
        links: &'a Links,
    },
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase", tag = "shape")]
pub enum Observations<'a> {
    Preflight,
    Artifact {
        build: &'a Build,
    },
    Suite {
        build: &'a Build,
        report: &'a Assessment,
    },
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct Invocation<'a> {
    pub authority: &'a Authority,
    pub proposal: &'a Proposal,
    pub trusted: TrustedEvidence<'a>,
    pub observed: Observations<'a>,
}
