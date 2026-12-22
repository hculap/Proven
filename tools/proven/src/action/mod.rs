//! Strict evidence checks for pinned single-program and linked Bazel builds.
//!
//! The caller owns the reviewed source snapshot, compiler pin, tools, library
//! receipts and immutable logs. Parse the configured graph with [Plan::parse]
//! and call [Plan::sources] before running the build. Retain the returned map
//! as `sources.json`. [audit] repeats these checks after the build and binds
//! the fresh executions to the two archived files. [Plan::execution] alone
//! does not authenticate a build, its invocation or the files on disk.
//!
//! Keep the [Binding] and raw logs under the trusted outer run seal. Compare
//! the checked logic, source and library projections on [Execution] to the
//! independently reviewed library receipt before using a cached dependency.
//! See [Plan::program] for the actual inputs, module names and full argv of
//! every mandatory action. This layer checks no source-level proof semantics.
//! For the linked app/runtime build, see [LinkedProfile], [audit_linked],
//! [audit_linked_tests] and [audit_linked_failure].

mod archive;
pub mod binding;
mod execution;
mod failure;
mod graph;
mod linked;
pub(crate) use failure::{ProgramFailure, memory_notice};
pub(crate) use linked::persistent;
mod plan;
pub(crate) mod progress;

pub use archive::{Binding, Invocation, audit};
pub use execution::{Executed, Execution, Metrics, Projection};
pub use failure::{
    ExpectedDiagnostic, FailureAction, FailureClass, FailureExpectation, FailureLibrary,
    PlannedEdit, Rejection, audit_failure,
};
pub use graph::{Action, exclusions};
pub use linked::{
    LinkedPlan, LinkedProfile, LinkedProgram, LinkedTests, TestReceipt, audit_linked,
    audit_linked_failure, audit_linked_tests,
};
pub use plan::Plan;

use crate::integrity::{digest, is_digest};
use serde::Serialize;
use std::collections::BTreeMap;
use std::io;
use std::path::Path;

/// Relative artifact name to lowercase SHA-256.
pub type Digests = BTreeMap<String, String>;

const BIN: &str = "bazel-out/k8-fastbuild/bin/";
const TOOLS: &str = "bazel-out/k8-fastbuild/bin/external/rattle+/";
const COMPILER: &str = "bazel-out/k8-fastbuild/bin/external/rattle+/rattle";
const MALLOC: &str =
    "glibc.malloc.top_pad=67108864:glibc.malloc.hugetlb=1:glibc.malloc.tcache_count=1000";

fn bad(reason: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason.into())
}

fn check(condition: bool, reason: impl Into<String>) -> io::Result<()> {
    if condition { Ok(()) } else { Err(bad(reason)) }
}

fn direct_file(path: &Path) -> io::Result<std::fs::File> {
    check(
        path.symlink_metadata()?.is_file(),
        format!("expected direct file {}", path.display()),
    )?;
    std::fs::File::open(path)
}

fn component(s: &str) -> bool {
    !matches!(s, "" | "." | "..") && !s.contains(['/', '\\']) && !s.chars().any(char::is_control)
}

fn external(path: &str) -> bool {
    path.starts_with("external/") || path.starts_with("bazel-out/k8-fastbuild/bin/external/")
}

fn hash_json(value: &impl Serialize) -> io::Result<String> {
    Ok(digest(&serde_json::to_vec(value)?))
}

fn flags<'a>(args: &'a [String], key: &'a str) -> impl Iterator<Item = &'a str> {
    args.windows(2)
        .filter_map(move |pair| (pair[0] == key).then_some(pair[1].as_str()))
}
