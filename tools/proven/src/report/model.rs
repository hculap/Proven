//! Appendix C v1. Scope is distinct from the project-defined profile.
//! Defaults describe absent evidence. No default can authorize a run.
use crate::diagnostic::Diagnostic;
use crate::integrity::digest;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub type Map = BTreeMap<String, String>;
pub const VERSION: u8 = 1;

macro_rules! states {
    ($name:ident { $first:ident $(,$other:ident)* $(,)? }) => {
        #[derive(Clone,Copy,Debug,Default,PartialEq,Eq,Serialize,Deserialize)]
        #[serde(rename_all="SCREAMING_SNAKE_CASE")]
        pub enum $name { #[default] $first, $($other),* }
    };
}

states!(Scope {
    Working,
    Standalone,
    Pr,
    NativeRelease,
    PublicRelease
});
states!(Status {
    Working,
    Rejected,
    Pass,
    Full,
    Partial,
    Fail
});
states!(Outcome {
    NotRun,
    Full,
    Partial,
    Fail
});
states!(ProofStatus {
    Unverified,
    Proved,
    Assumed,
    Open,
    Error
});
states!(TestStatus {
    NotRun,
    Pass,
    Fail,
    Error
});
states!(GateStatus {
    Pending,
    Pass,
    Fail,
    Blocked
});
states!(MutationStatus {
    NotRun,
    Killed,
    Survived,
    Invalid,
    Error,
    Passed,
    Rejected
});
states!(MutationKind {
    Semantic,
    Binding,
    Guard,
    Syntax,
    Infrastructure,
    Unchanged
});
states!(ReviewKind {
    HumanReview,
    FormalProof,
    ExecutionTest,
    Timing,
    Distribution
});
states!(Method { Get, Post });
states!(LinkKind {
    Extension,
    Reproduction,
    Parent,
    Trial,
    Distribution,
    Benchmark
});

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    #[default]
    Native,
    Bridge,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    #[default]
    None,
    Read,
    Transition,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Toolchain {
    pub rattle: String,
    pub antt: String,
    pub bazel: String,
    pub generator: String,
    pub image: String,
    pub versions: Map,
    pub digests: Map,
}

impl Default for Toolchain {
    fn default() -> Self {
        Self {
            rattle: "unavailable".into(),
            antt: "unavailable".into(),
            bazel: "unavailable".into(),
            generator: "unavailable".into(),
            image: "unavailable".into(),
            versions: Map::new(),
            digests: Map::new(),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Timings {
    pub bootstrap_ms: Option<u64>,
    pub full_proof_ms: Option<u64>,
    pub recheck_ms: Option<u64>,
    pub elapsed_ms: Option<u64>,
    pub peak_kib: Option<u64>,
    pub queue_ms: Option<u64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Run {
    pub schema_version: u8,
    pub run_id: String,
    pub commit: String,
    pub profile: String,
    pub scope: Scope,
    pub transport: Transport,
    pub target: String,
    pub toolchain: Toolchain,
    pub timings: Timings,
    pub status: Status,
    pub reason: String,
    pub invocation_id: Option<String>,
    pub linked_runs: Vec<LinkedRun>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct LinkedRun {
    pub kind: LinkKind,
    pub run_id: String,
    pub report_sha256: String,
    pub evidence: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Inputs {
    pub files: Map,
    pub sha256: String,
    pub after: Map,
    pub after_sha256: String,
}

pub(super) fn map_digest(files: &Map) -> String {
    digest(&serde_json::to_vec(files).expect("canonical string map"))
}

impl Inputs {
    pub fn new(files: Map, after: Map) -> Self {
        Self {
            sha256: map_digest(&files),
            after_sha256: map_digest(&after),
            files,
            after,
        }
    }
}

impl Default for Inputs {
    fn default() -> Self {
        Self::new(Map::new(), Map::new())
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Action {
    pub id: String,
    pub target: String,
    pub mnemonic: String,
    pub inputs_sha256: String,
    pub outputs: Map,
    pub exit: i32,
    pub log_ref: String,
}

impl Action {
    /// Project an already audited action. The containing engine receipt
    /// retains execution metrics, command details and the action graph.
    pub fn from_execution(action: &crate::action::FailureAction, log_ref: String) -> Self {
        Self {
            id: action.action_key.clone(),
            target: action.target.clone(),
            mnemonic: action.mnemonic.clone(),
            inputs_sha256: action.inputs_sha256.clone(),
            outputs: action.outputs.clone(),
            exit: action.exit_code,
            log_ref,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Build {
    pub actions: Vec<Action>,
    pub labels: Vec<String>,
    pub axioms: Vec<String>,
    pub exclusions: Vec<String>,
    pub exit: Option<i32>,
    pub verdict_sha256: Option<String>,
    pub published_sha256: Option<String>,
    pub executed_sha256: Option<String>,
    pub type_status: ProofStatus,
    pub safety_status: ProofStatus,
    pub reason: String,
    pub evidence: Vec<String>,
}

impl Default for Build {
    fn default() -> Self {
        Self {
            actions: vec![],
            labels: vec![],
            axioms: vec![],
            exclusions: vec![],
            exit: None,
            verdict_sha256: None,
            published_sha256: None,
            executed_sha256: None,
            type_status: ProofStatus::Unverified,
            safety_status: ProofStatus::Unverified,
            reason: "Build evidence unavailable.".into(),
            evidence: vec![],
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Operation {
    pub operation_id: String,
    pub method: Method,
    pub template: String,
    pub symbol: String,
    pub call_sites: Vec<String>,
    pub access: Access,
    pub model_ref: Option<String>,
    pub properties: Vec<String>,
    pub assumptions: Vec<String>,
    pub tests: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Property {
    pub operation_id: String,
    pub property_id: String,
    pub symbol: String,
    pub clause: String,
    pub scope: String,
    pub required: bool,
    pub proof_status: ProofStatus,
    pub test_status: TestStatus,
    pub assumptions: Vec<String>,
    pub evidence: Vec<String>,
    pub reason: String,
    pub formula_source: String,
    pub clause_sha256: Option<String>,
    pub dependencies: Map,
    pub action_id: Option<String>,
    pub proof_file: Option<String>,
    pub automatic: bool,
    pub dialect: Option<String>,
    pub operator_semantics: Option<String>,
    pub checked_body: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Test {
    pub id: String,
    pub status: TestStatus,
    /// Populated only by tests that executed the published application.
    pub executed_sha256: Option<String>,
    /// A separately built instrumented executable cannot stand in for it.
    pub probe_sha256: Option<String>,
    pub evidence: Vec<String>,
    pub reason: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Mutation {
    pub id: String,
    pub kind: MutationKind,
    pub status: MutationStatus,
    pub goal: Option<String>,
    pub property_id: Option<String>,
    pub diff: Option<String>,
    pub witness: Option<String>,
    pub evidence: Vec<String>,
    pub reason: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Assumption {
    pub id: String,
    pub owner: String,
    pub revision: String,
    pub scope: String,
    pub control: String,
    pub rationale: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Gate {
    pub status: GateStatus,
    pub reason: String,
    pub evidence: Vec<String>,
}

impl Default for Gate {
    fn default() -> Self {
        Self {
            status: GateStatus::Pending,
            reason: "Awaiting release evidence.".into(),
            evidence: vec![],
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Review {
    pub id: String,
    pub kind: ReviewKind,
    pub status: GateStatus,
    pub reviewer: Option<String>,
    pub command: Vec<String>,
    pub revision: Option<String>,
    pub run_id: Option<String>,
    pub evidence: Vec<String>,
    pub gap: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Bridge {
    pub native_failure: String,
    pub clean_repeat_failure: String,
    pub reason: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Checks {
    pub tests: Vec<Test>,
    pub mutations: Vec<Mutation>,
    pub required: Vec<String>,
    pub required_tests: Vec<String>,
    pub required_mutations: Vec<String>,
    pub present: Vec<String>,
    pub missing: Vec<String>,
    pub unexpected: Vec<String>,
    pub assumptions: Vec<Assumption>,
    pub limitations: Vec<String>,
    pub gates: BTreeMap<String, Gate>,
    pub additions: BTreeMap<String, Gate>,
    pub reviews: Vec<Review>,
    pub checker_receipt: Option<String>,
    pub bridge: Option<Bridge>,
    pub original: Outcome,
    pub expanded: TestStatus,
    pub inline_log: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Report {
    pub run: Run,
    pub inputs: Inputs,
    pub build: Build,
    pub operations: Vec<Operation>,
    pub properties: Vec<Property>,
    pub checks: Checks,
    pub diagnostics: Vec<Diagnostic>,
}
