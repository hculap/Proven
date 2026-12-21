//! Strict operator-selected two-crate verification with Rattle test harnesses.
mod capture;
mod events;
mod execute;
mod grammar;
pub(crate) mod persistent;
pub(super) mod persistent_events;
mod profile;
mod resident;
mod runner;
#[cfg(test)]
mod tests;

use super::{Digests, Invocation, bad, check};
pub use grammar::Graph as LinkedPlan;
pub use profile::LinkedProfile;
pub use runner::TestReceipt;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;

use crate::action::{
    BIN, FailureAction,
    archive::{self, Outcome},
    hash_json,
};
use serde::Serialize;

/// Keep application names such as "program" distinct from log directories.
/// The calibration archive placed both ELF files directly under link/.
fn products_dir(link: &Path, name: &str) -> io::Result<&'static str> {
    let reserved = matches!(
        name,
        "program" | "tests" | "products" | "testlogs" | "upstream"
    );
    match link.join("products").symlink_metadata() {
        Ok(meta) => check(meta.is_dir(), "indirect linked product directory")?,
        Err(e) if e.kind() == io::ErrorKind::NotFound && !reserved => return Ok(""),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    for suffix in ["", ".verdict", ".verdict.axioms"] {
        match link.join(format!("{name}{suffix}")).symlink_metadata() {
            Ok(meta) if reserved && suffix.is_empty() && meta.is_dir() => (),
            Ok(_) => return Err(bad("ambiguous linked product location")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
    }
    Ok("products/")
}

fn check_absent(link: &Path, file: &str) -> io::Result<()> {
    match link.join(file).symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
        Ok(_) => Err(bad(format!("unexpected linked artifact {file}"))),
    }
}

/// A linked program receipt accounts for all actual application and runtime
/// products including the checked runtime typing bridge and both validations.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkedProgram {
    pub invocation: Invocation,
    pub target: String,
    pub compiler_sha256: String,
    pub library_lock_sha256: String,
    pub cache_archive_sha256: Option<String>,
    pub archived_sha256: String,
    pub sources: Digests,
    pub actions: Vec<FailureAction>,
    /// Non-tree output digests keyed by execution-root relative path.
    pub products: Digests,
    /// Consumer output to local input files and measured SHA-256 digests.
    pub edges: BTreeMap<String, Digests>,
    pub logs: Digests,
    #[serde(skip)]
    seal: String,
}

/// Check the actual paired runtime and application build. The optional
/// original pair is (worker workspace, worker link bundle), independent
/// of the command files under review. The live workspace must be immutable.
pub fn audit_linked(
    root: &Path,
    link: &Path,
    profile: &LinkedProfile,
    original: Option<(&Path, &Path)>,
) -> io::Result<LinkedProgram> {
    let capture = capture::capture(root, link, profile, original, false, Outcome::Success)?;
    events::audit(
        &link.join("program"),
        &capture.invocation,
        &mut BTreeMap::new(),
        &BTreeMap::new(),
    )?;
    let observed = execute::observe(
        &link.join("program/spawns.json"),
        &capture,
        profile,
        None,
        None,
    )?;
    program_receipt(link, profile, capture, observed)
}

fn program_receipt(
    link: &Path,
    profile: &LinkedProfile,
    capture: capture::Capture,
    observed: execute::Observed,
) -> io::Result<LinkedProgram> {
    Ok(program_receipt_with_plan(link, profile, capture, observed)?.0)
}

// Keep the already checked plan available for runtime origin issuance.
// The ordinary batch path discards it immediately.
fn program_receipt_with_plan(
    link: &Path,
    profile: &LinkedProfile,
    capture: capture::Capture,
    observed: execute::Observed,
) -> io::Result<(LinkedProgram, LinkedPlan)> {
    check(
        observed.runners.is_empty(),
        "unexpected tests in linked program build",
    )?;
    let base = format!("{BIN}app/{}", profile.name);
    let archived_sha256 = observed
        .products
        .get(&base)
        .ok_or_else(|| bad("missing published program"))?
        .clone();
    let mut logs = capture.logs;
    let folder = products_dir(link, &profile.name)?;
    for suffix in ["", ".verdict"] {
        let name = format!("{folder}{}{suffix}", profile.name);
        archive::archive_elf(&link.join(&name), &archived_sha256)?;
        logs.insert(name, archived_sha256.clone());
    }
    check_absent(link, &format!("{folder}{}.verdict.axioms", profile.name))?;
    let mut binding = LinkedProgram {
        invocation: capture.invocation,
        target: profile.target(),
        compiler_sha256: profile.compiler.clone(),
        library_lock_sha256: profile.lock.clone(),
        cache_archive_sha256: profile.cache.clone(),
        archived_sha256,
        sources: capture.sources,
        actions: observed.actions,
        products: observed.products,
        edges: observed.edges,
        logs,
        seal: String::new(),
    };
    binding.seal = hash_json(&binding)?;
    Ok((binding, capture.graph))
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkedTests {
    pub invocation: Invocation,
    pub program_invocation: String,
    pub program_elf_sha256: String,
    pub program_receipt_sha256: String,
    pub suites: BTreeMap<String, TestReceipt>,
    pub actions: Vec<FailureAction>,
    pub products: Digests,
    pub edges: BTreeMap<String, Digests>,
    pub logs: Digests,
}

/// Audit two Rattle tests and both checked harnesses per target against the
/// preceding program receipt. Use externally reviewed fully qualified test
/// names keyed by the exact target labels returned by LinkedProfile.
pub fn audit_linked_tests(
    root: &Path,
    link: &Path,
    profile: &LinkedProfile,
    program: &LinkedProgram,
    required: &BTreeMap<String, BTreeSet<String>>,
    original: Option<(&Path, &Path)>,
) -> io::Result<LinkedTests> {
    use crate::integrity::file_digest;
    check(
        hash_json(program)? == program.seal
            && profile.target() == program.target
            && profile.compiler == program.compiler_sha256
            && profile.lock == program.library_lock_sha256
            && profile.cache == program.cache_archive_sha256
            && profile.sources() == program.sources,
        "stale or different program receipt",
    )?;
    check(
        link.symlink_metadata()?.is_dir() && link.join("program").symlink_metadata()?.is_dir(),
        "indirect retained program directory",
    )?;
    let folder = products_dir(link, &profile.name)?;
    check_absent(link, &format!("{folder}{}.verdict.axioms", profile.name))?;
    check(
        program
            .logs
            .contains_key(&format!("{folder}{}", profile.name)),
        "changed linked product location",
    )?;
    for (name, hash) in &program.logs {
        check(
            file_digest(&link.join(name))? == *hash,
            format!("changed program evidence {name}"),
        )?;
    }
    let capture = capture::capture(root, link, profile, original, true, Outcome::Success)?;
    check(
        capture.invocation.invocation_id != program.invocation.invocation_id
            && capture.invocation.workspace == program.invocation.workspace
            && archive::utc(&program.invocation.finish)?
                <= archive::utc(&capture.invocation.start)?,
        "tests require a preceding application build",
    )?;
    let observed = execute::observe(
        &link.join("tests/spawns.json"),
        &capture,
        profile,
        Some(&program.products),
        None,
    )?;
    let mut suites = runner::audit(
        observed.runners,
        &capture.invocation,
        &observed.products,
        profile,
    )?;
    for (label, suite) in &suites {
        let subject = label.trim_start_matches("//").replace(':', "/");
        let base = subject
            .strip_suffix("_test")
            .ok_or_else(|| bad("unexpected test name"))?;
        for path in [
            format!("{BIN}{subject}_harness"),
            format!("{BIN}{subject}_io_harness"),
            format!("{BIN}{base}.tests.test-list"),
        ] {
            let producer = observed
                .actions
                .iter()
                .find(|action| action.output == path)
                .ok_or_else(|| bad("missing harness or list producer"))?;
            check(
                archive::utc(&producer.metrics.start_time)?
                    <= archive::utc(&suite.execution.start_time)?,
                "test started before its input producer",
            )?;
        }
    }
    events::audit(
        &link.join("tests"),
        &capture.invocation,
        &mut suites,
        required,
    )?;
    let mut logs = capture.logs;
    // The graph-calibration probe retained per-target hashes in the XML
    // spawn log. When the original files are archived verify those too.
    match link.join("testlogs").symlink_metadata() {
        Ok(meta) => {
            check(meta.is_dir(), "indirect test logs")?;
            for suite in suites.values() {
                let package = suite.label.trim_start_matches("//").replace(':', "/");
                let dir = link.join("testlogs").join(&package);
                check(
                    dir.symlink_metadata()?.is_dir()
                        && dir
                            .parent()
                            .is_some_and(|p| p.symlink_metadata().is_ok_and(|m| m.is_dir())),
                    "indirect test log directory",
                )?;
                for (file, sha) in [
                    ("test.log", &suite.log_sha256),
                    ("test.xml", &suite.xml_sha256),
                ] {
                    check(
                        file_digest(&dir.join(file))? == *sha,
                        "changed archived test output",
                    )?;
                    logs.insert(format!("testlogs/{package}/{file}"), sha.clone());
                }
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => (),
        Err(err) => return Err(err),
    }
    Ok(LinkedTests {
        invocation: capture.invocation,
        program_invocation: program.invocation.invocation_id.clone(),
        program_elf_sha256: program.archived_sha256.clone(),
        program_receipt_sha256: program.seal.clone(),
        suites,
        actions: observed.actions,
        products: observed.products,
        edges: observed.edges,
        logs,
    })
}

/// Check a separate failed two-crate build, requiring fresh app and runtime
/// actions from the same authorized library and baseline input set.
pub fn audit_linked_failure(
    root: &Path,
    link: &Path,
    profile: &LinkedProfile,
    expected: &crate::action::FailureExpectation<'_>,
    original: Option<(&Path, &Path)>,
) -> io::Result<crate::action::Rejection> {
    use crate::action::failure::{FailedBuild, attribute};
    check(
        expected.target == profile.target()
            && expected.compiler_sha256 == profile.compiler
            && *expected.sources == profile.sources()
            && *expected.library.products == profile.library.products
            && *expected.library.logic == profile.library.logic
            && *expected.library.sources == profile.library.sources
            && (expected.edit.path.starts_with("app/src/")
                || (matches!(
                    expected.diagnostic,
                    crate::action::ExpectedDiagnostic::ProofRecord { .. }
                ) && expected.edit.path.starts_with("app/proofs/"))),
        "different baseline, compiler or library on linked rejection",
    )?;
    let capture = capture::capture(root, link, profile, original, false, Outcome::Failure)?;
    let folder = products_dir(link, &profile.name)?;
    for suffix in ["", ".verdict", ".verdict.axioms"] {
        check_absent(link, &format!("{folder}{}{suffix}", profile.name))?;
    }
    let program = link.join("program");
    let observed = execute::observe(
        &program.join("spawns.json"),
        &capture,
        profile,
        None,
        Some(&expected.diagnostic),
    )?;
    let failed = FailedBuild {
        actions: observed.actions,
        invocation: capture.invocation,
        logs: capture.logs,
        sources: capture.sources,
        graph: &capture.graph.actions,
        checksum: &capture.graph.checksum,
        logfile: "launch.log",
    };
    attribute(root, &program, expected, failed)
}

impl LinkedProfile {
    /// Ordinary failed program. Unlike the controlled mutation reader
    /// this requires exact equality to all preflight inputs, including
    /// every application proof and handler.
    pub(crate) fn failed_program(
        &self,
        root: &Path,
        link: &Path,
    ) -> io::Result<crate::action::failure::ProgramFailure> {
        use crate::action::failure::{FailedBuild, ordinary};
        self.verify_inputs(root, link)?;
        let capture = capture::capture(root, link, self, None, false, Outcome::Failure)?;
        check(
            capture.sources == self.sources(),
            "ordinary rejection input drift",
        )?;
        let folder = products_dir(link, &self.name)?;
        for suffix in ["", ".verdict", ".verdict.axioms"] {
            check_absent(link, &format!("{folder}{}{suffix}", self.name))?;
        }
        let program = link.join("program");
        let observed = execute::failed_program(&program.join("spawns.json"), &capture, self)?;
        let failed = FailedBuild {
            actions: observed.actions,
            invocation: capture.invocation,
            logs: capture.logs,
            sources: capture.sources,
            graph: &capture.graph.actions,
            checksum: &capture.graph.checksum,
            logfile: "launch.log",
        };
        ordinary(&program, &self.target(), &self.compiler, failed)
    }
}
