//! Appendix C v1 reports. Only the trusted host constructs the evidence.
//! Reading a report is never a substitute for reauthorization, fresh
//! execution observations or the independent checker's consumed decision.
mod markdown;
mod model;
#[cfg(test)]
mod tests;
mod validate;

use crate::diagnostic::{Diagnostic, exit_code};
pub use model::*;
use serde::Serialize;
use std::collections::BTreeSet;
use std::path::Path;

pub type Result<T> = std::result::Result<T, Vec<Diagnostic>>;

pub struct Rendered {
    pub json: Vec<u8>,
    pub markdown: Vec<u8>,
    pub inputs: Vec<u8>,
    pub diagnostics: Vec<u8>,
}

fn error(code: &str, message: impl Into<String>) -> Diagnostic {
    Diagnostic::error(
        3,
        "report",
        code,
        message,
        "Consult the retained evidence. Restore the authorized inputs and repeat each affected stage.",
    )
}

fn encoding(cause: serde_json::Error) -> Vec<Diagnostic> {
    vec![Diagnostic::error(
        6,
        "report",
        "REPORT_ENCODING",
        cause.to_string(),
        "Inspect the source evidence and the versioned report schema.",
    )]
}

fn line<T: Serialize>(record: &T) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(record).map_err(encoding)?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn diagnostics(rows: &[Diagnostic]) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    for row in rows {
        bytes.extend(line(row)?);
    }
    Ok(bytes)
}

fn additions() -> Vec<String> {
    [
        ("SDK", 6),
        ("U", 4),
        ("AG", 6),
        ("AIV", 6),
        ("AI", 10),
        ("SI", 5),
    ]
    .into_iter()
    .flat_map(|(prefix, count)| (1..=count).map(move |i| format!("{prefix}{i:02}")))
    .collect()
}

fn review_kinds() -> [ReviewKind; 5] {
    use ReviewKind::*;
    [HumanReview, FormalProof, HumanReview, Distribution, Timing]
}

/// The checker is told only that the machine satisfies the selected review.
/// This line keeps the difference visible in replies, runs and reports.
pub const NETWORKED: &str = "Proven ran on a machine with other network interfaces than loopback, which the review of an installed SDK accepts. The tools are told to download nothing, but Proven cannot tell whether a build step was cut off from that network. A checked program listens only on 127.0.0.1.";

const LIMITS: &[&str] = &[
    "Local research prototype. It lacks authentication and tenant isolation.",
    "Protocol bytes, parsing, serialization, socket behavior and delivery rely on tests. Typed contracts start at the modeled values.",
    "The Rust generator, diagnostic adapter, policy, evidence machinery and operating environment are trusted at the boundaries outside AnTT.",
    "The proof assumes authentic input identities, the pinned kernel and compiler, and the stated machine model. It gives no availability, durability or resource guarantee.",
];

impl Report {
    pub fn new(run_id: String, commit: String, profile: String, target: String) -> Self {
        let checks = Checks {
            gates: (1..=9)
                .map(|id| (format!("G{id}"), Gate::default()))
                .collect(),
            additions: additions()
                .into_iter()
                .map(|id| (id, Gate::default()))
                .collect(),
            reviews: review_kinds()
                .into_iter()
                .enumerate()
                .map(|(index, kind)| Review {
                    id: format!("SI{:02}", index + 1),
                    kind,
                    gap: Some("Awaiting external review evidence.".into()),
                    ..Review::default()
                })
                .collect(),
            limitations: LIMITS.iter().map(|s| s.to_string()).collect(),
            ..Checks::default()
        };
        Self {
            run: Run {
                schema_version: VERSION,
                run_id,
                commit,
                profile,
                target,
                reason: "Working view of the current evidence.".into(),
                ..Run::default()
            },
            checks,
            ..Self::default()
        }
    }

    /// Safe failure record even when the original evidence cannot be read.
    /// The caller supplies its own run and revision, never an untrusted ID
    /// taken from a rejected file. Lost links remain recorded as data.
    pub fn rejected(
        run_id: String,
        commit: String,
        profile: String,
        target: String,
        mut causes: Vec<Diagnostic>,
    ) -> Self {
        let available = |s: String| {
            if s.trim().is_empty() {
                "unavailable".into()
            } else {
                s
            }
        };
        let mut report = Self::new(
            run_id,
            available(commit),
            available(profile),
            available(target),
        );
        let mut bad_links = Vec::new();
        for issue in &mut causes {
            if issue
                .log_ref
                .as_deref()
                .is_some_and(|path| !validate::relative(path))
            {
                let path = issue.log_ref.take().expect("invalid path observed");
                issue
                    .facts
                    .push(format!("Unsafe log link omitted ({path})."));
                bad_links.push(error(
                    "REPORT_LINK",
                    "A diagnostic named a log outside the current run.",
                ));
            }
        }
        causes.extend(bad_links);
        if exit_code(&causes) == 0 {
            causes.push(error(
                "NO_TRUSTED_REPORT",
                "No trusted report or complete evidence is available.",
            ));
        }
        let status = exit_code(&causes);
        let reason = causes
            .iter()
            .find(|d| d.exit == status)
            .map(|d| d.message.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("Evidence unavailable.");
        report.run.reason = reason.into();
        report.run.status = Status::Rejected;
        report.diagnostics = causes;
        report
    }

    /// Derived set from the observed mandatory claims. The expected roster
    /// is independent and supplied by the approved host policy.
    pub fn compare_required(&mut self) {
        let required: BTreeSet<_> = self.checks.required.iter().cloned().collect();
        let present: BTreeSet<_> = self
            .properties
            .iter()
            .filter(|v| v.required)
            .map(|v| v.property_id.clone())
            .collect();
        self.checks.missing = required.difference(&present).cloned().collect();
        self.checks.unexpected = present.difference(&required).cloned().collect();
        self.checks.present = present.into_iter().collect();
    }

    pub fn render(&self) -> Result<Rendered> {
        let mut report = self.clone();
        report.compare_required();
        validate::check(&report)?;
        Ok(Rendered {
            json: line(&report)?,
            markdown: markdown::write(&report).into_bytes(),
            inputs: line(&report.inputs)?,
            diagnostics: diagnostics(&report.diagnostics)?,
        })
    }

    /// Require exactly the closed canonical representation written by render.
    /// This also catches duplicate map keys, missing nullable fields and
    /// attempts to rewrite the derived required-set comparison.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let report: Self = serde_json::from_slice(bytes).map_err(|_| {
            vec![error(
                "REPORT_FORMAT",
                "The report does not match the v1 record types.",
            )]
        })?;
        let rendered = report.render()?;
        if rendered.json != bytes {
            return Err(vec![error(
                "REPORT_CHANGED",
                "The report bytes or required-set comparison changed.",
            )]);
        }
        Ok(report)
    }

    /// Check direct files below a private run directory, refusing symlinks
    /// in every descendant component. The host authenticates file digests
    /// and protects the directory against concurrent replacement.
    pub fn verify_links(&self, root: &Path) -> Result<()> {
        validate::files(self, root)
    }
}
