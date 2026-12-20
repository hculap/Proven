use super::*;
use crate::integrity::is_digest;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;

fn present(s: &str) -> bool {
    !s.trim().is_empty()
}
fn values(v: &[String]) -> bool {
    !v.is_empty() && v.iter().all(|s| present(s))
}
fn hashes(map: &Map) -> bool {
    map.iter().all(|(k, v)| present(k) && is_digest(v))
}
fn unique(v: &[String]) -> bool {
    v.iter().all(|s| present(s)) && v.iter().collect::<BTreeSet<_>>().len() == v.len()
}
fn identity(id: &str) -> bool {
    id.len() <= 128
        && id.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

pub(super) fn relative(link: &str) -> bool {
    !link
        .chars()
        .any(|c| c.is_control() || matches!(c, '\\' | ':' | '?' | '#' | '%'))
        && link.split('/').all(|c| !matches!(c, "" | "." | ".."))
}

pub(super) fn links(r: &Report) -> BTreeSet<&str> {
    let c = &r.checks;
    let mut list = BTreeSet::new();
    list.extend(r.build.evidence.iter().map(String::as_str));
    list.extend(r.build.actions.iter().map(|a| a.log_ref.as_str()));
    list.extend(
        r.properties
            .iter()
            .flat_map(|p| p.evidence.iter().map(String::as_str)),
    );
    list.extend(r.diagnostics.iter().filter_map(|d| d.log_ref.as_deref()));
    list.extend(r.run.linked_runs.iter().map(|l| l.evidence.as_str()));
    list.extend(
        c.tests
            .iter()
            .flat_map(|t| t.evidence.iter().map(String::as_str)),
    );
    list.extend(c.mutations.iter().flat_map(|m| {
        m.evidence
            .iter()
            .map(String::as_str)
            .chain(m.diff.as_deref())
    }));
    list.extend(
        c.gates
            .values()
            .chain(c.additions.values())
            .flat_map(|g| g.evidence.iter().map(String::as_str)),
    );
    list.extend(
        c.reviews
            .iter()
            .flat_map(|e| e.evidence.iter().map(String::as_str)),
    );
    list.extend(c.checker_receipt.as_deref());
    if let Some(bridge) = &c.bridge {
        list.extend([
            bridge.native_failure.as_str(),
            bridge.clean_repeat_failure.as_str(),
        ]);
    }
    list
}

pub(super) fn files(r: &Report, root: &Path) -> Result<()> {
    let direct = |p: &Path, last: bool| {
        fs::symlink_metadata(p).is_ok_and(|meta| if last { meta.is_file() } else { meta.is_dir() })
    };
    if !direct(root, false) {
        return Err(vec![error(
            "REPORT_ROOT",
            "The evidence root must be a direct directory.",
        )]);
    }
    let mut issues = Vec::new();
    for link in links(r) {
        let mut path = root.to_owned();
        let mut parts = link.split('/').peekable();
        let mut safe = relative(link);
        while safe && let Some(part) = parts.next() {
            path.push(part);
            safe = direct(&path, parts.peek().is_none());
        }
        if !safe {
            issues.push(error(
                "REPORT_LINK",
                format!("Evidence is missing, indirect or outside this run ({link})."),
            ));
        }
    }
    if issues.is_empty() {
        Ok(())
    } else {
        Err(issues)
    }
}

#[derive(Default)]
struct Audit(Vec<Diagnostic>);

impl Audit {
    fn require(&mut self, ok: bool, code: &str, reason: impl Into<String>) {
        if !ok {
            self.0.push(error(code, reason));
        }
    }

    fn envelope(&mut self, r: &Report) {
        let info = &r.run;
        let c = &r.checks;
        self.require(
            info.schema_version == VERSION
                && identity(&info.run_id)
                && [
                    &info.commit,
                    &info.profile,
                    &info.target,
                    &info.reason,
                    &r.build.reason,
                ]
                .iter()
                .all(|s| present(s)),
            "REPORT_IDENTITY",
            "Missing or malformed run identity, target, reason or format.",
        );
        self.require(
            values(&c.limitations),
            "REPORT_LIMITS",
            "Missing limitations.",
        );
        self.require(
            matches!(
                (info.scope, info.status),
                (_, Status::Rejected)
                    | (Scope::Working, Status::Working)
                    | (Scope::Pr | Scope::Standalone, Status::Pass)
                    | (
                        Scope::NativeRelease | Scope::PublicRelease,
                        Status::Full | Status::Fail
                    )
                    | (Scope::NativeRelease, Status::Partial)
            ),
            "REPORT_SCOPE",
            "A decision cannot be awarded at the requested scope.",
        );
        let release = matches!(info.scope, Scope::NativeRelease | Scope::PublicRelease);
        self.require(
            if release {
                match info.status {
                    Status::Full => c.original == Outcome::Full,
                    Status::Partial => c.original == Outcome::Partial,
                    Status::Fail => {
                        c.original == Outcome::Fail
                            || info.scope == Scope::PublicRelease && c.original == Outcome::Full
                    }
                    Status::Rejected => matches!(c.original, Outcome::NotRun | Outcome::Fail),
                    _ => false,
                }
            } else {
                c.original == Outcome::NotRun
            },
            "REPORT_ORIGINAL",
            "The recorded original outcome conflicts with the report scope.",
        );
        self.require(
            if info.scope == Scope::PublicRelease && info.status != Status::Rejected {
                match info.status {
                    Status::Full => c.expanded == TestStatus::Pass,
                    Status::Fail => matches!(c.expanded, TestStatus::Fail | TestStatus::Error),
                    _ => false,
                }
            } else {
                c.expanded == TestStatus::NotRun
            },
            "REPORT_PUBLIC",
            "A public acceptance decision needs the public release profile.",
        );
        let exit = exit_code(&r.diagnostics);
        if matches!(info.status, Status::Rejected | Status::Fail) {
            self.require(
                exit != 0,
                "REPORT_NO_CAUSE",
                "A refusal needs at least one classified error.",
            );
        }
        if matches!(info.status, Status::Pass | Status::Full | Status::Partial) {
            self.require(
                exit == 0,
                "REPORT_ERRORS",
                "A passing decision cannot contain errors.",
            );
        }
        for d in &r.diagnostics {
            let span = |s: &crate::diagnostic::Span| {
                present(&s.path)
                    && s.line > 0
                    && s.column > 0
                    && (s.line, s.column) <= (s.end_line, s.end_column)
                    && s.end_column > 0
            };
            self.require(
                matches!(d.exit, 0 | 2..=6)
                    && matches!(d.severity.as_str(), "error" | "warning" | "note" | "info")
                    && [&d.phase, &d.code, &d.message, &d.suggested_action]
                        .iter()
                        .all(|s| present(s))
                    && d.generated_span.as_ref().is_none_or(span)
                    && d.source_span.as_ref().is_none_or(span)
                    && !(d.exit == 0 && d.severity == "error"),
                "REPORT_DIAGNOSTIC",
                format!(
                    "Unclassified diagnostic or invalid source mapping ({}).",
                    d.code
                ),
            );
        }
        for link in links(r) {
            self.require(
                relative(link),
                "REPORT_LINK",
                format!("Evidence must identify a relative path within this run ({link})."),
            );
        }
        let mut related = BTreeSet::new();
        for link in &info.linked_runs {
            self.require(
                identity(&link.run_id)
                    && link.run_id != info.run_id
                    && is_digest(&link.report_sha256)
                    && related.insert(&link.run_id),
                "REPORT_RELATED",
                "Run links need distinct run IDs and report digests.",
            );
        }
        let inputs = &r.inputs;
        self.require(
            inputs.sha256 == map_digest(&inputs.files)
                && inputs.after_sha256 == map_digest(&inputs.after)
                && hashes(&inputs.files)
                && hashes(&inputs.after)
                && inputs
                    .files
                    .keys()
                    .chain(inputs.after.keys())
                    .all(|k| relative(k)),
            "REPORT_INPUTS",
            "Invalid canonical input map, path or digest.",
        );
        self.require(
            hashes(&info.toolchain.digests)
                && info.toolchain.versions.keys().all(|k| present(k))
                && [
                    &r.build.verdict_sha256,
                    &r.build.published_sha256,
                    &r.build.executed_sha256,
                ]
                .iter()
                .all(|v| v.as_deref().is_none_or(is_digest)),
            "REPORT_DIGEST",
            "Malformed tool or application digest.",
        );
        self.require(
            unique(&c.required) && unique(&c.required_tests) && unique(&c.required_mutations),
            "REPORT_ROSTER",
            "Empty or duplicated required identifiers.",
        );
        let mut actions = BTreeSet::new();
        for a in &r.build.actions {
            self.require(
                present(&a.id)
                    && actions.insert(&a.id)
                    && present(&a.target)
                    && present(&a.mnemonic)
                    && is_digest(&a.inputs_sha256)
                    && hashes(&a.outputs),
                "REPORT_ACTION",
                format!("Invalid or duplicate action record ({}).", a.id),
            );
        }
        for p in &r.properties {
            self.require(
                hashes(&p.dependencies)
                    && p.clause_sha256.as_deref().is_none_or(is_digest)
                    && !(p.automatic && p.proof_file.is_some())
                    && p.proof_file.as_deref().is_none_or(relative)
                    && (p.proof_status != ProofStatus::Assumed
                        || values(&p.assumptions)
                            && p.assumptions
                                .iter()
                                .all(|id| c.assumptions.iter().any(|a| a.id == *id)))
                    && present(&p.operation_id)
                    && present(&p.property_id)
                    && present(&p.reason),
                "REPORT_PROPERTY",
                format!("Invalid proof metadata for {}.", p.property_id),
            );
        }
        self.require(
            r.operations.iter().all(|op| {
                present(&op.operation_id) && present(&op.symbol) && present(&op.template)
            }),
            "REPORT_OPERATION",
            "Missing operation ID, symbol or template.",
        );
        self.require(
            c.tests.iter().all(|t| {
                present(&t.id)
                    && present(&t.reason)
                    && t.executed_sha256.as_deref().is_none_or(is_digest)
                    && t.probe_sha256.as_deref().is_none_or(is_digest)
            }) && c
                .mutations
                .iter()
                .all(|m| present(&m.id) && present(&m.reason)),
            "REPORT_OBSERVATION",
            "A test or mutation is missing its ID or reason.",
        );
        self.require(
            c.assumptions.iter().all(|a| {
                [
                    &a.id,
                    &a.revision,
                    &a.owner,
                    &a.scope,
                    &a.rationale,
                    &a.control,
                ]
                .iter()
                .all(|s| present(s))
            }),
            "REPORT_ASSUMPTIONS",
            "An assumption needs a scope, revision, owner, rationale and control.",
        );
        self.require(
            c.bridge.as_ref().is_none_or(|b| present(&b.reason))
                && (info.transport == Transport::Bridge || c.bridge.is_none()),
            "REPORT_BRIDGE",
            "An adapter exception requires its actual profile and an explanation.",
        );
        self.require(
            (1..=9).all(|n| c.gates.contains_key(&format!("G{n}")))
                && c.gates.len() == 9
                && additions().iter().all(|id| c.additions.contains_key(id))
                && c.additions.len() == additions().len(),
            "REPORT_GATES",
            "Missing or unrecognized gate or addition.",
        );
        for (id, gate) in c.gates.iter().chain(&c.additions) {
            self.require(
                present(&gate.reason)
                    && (gate.status != GateStatus::Pass || values(&gate.evidence)),
                "REPORT_GATE",
                format!("Missing reason or evidence for {id}."),
            );
        }
        for (index, kind) in review_kinds().into_iter().enumerate() {
            let id = format!("SI{:02}", index + 1);
            let mut rows = c.reviews.iter().filter(|row| row.id == id);
            let review = rows.next();
            self.require(
                review.is_some_and(|row| {
                    row.kind == kind
                        && Some(row.status) == c.additions.get(&id).map(|g| g.status)
                        && if row.status == GateStatus::Pass {
                            row.reviewer.as_deref().is_some_and(present)
                                && row.revision.as_deref().is_some_and(present)
                                && row.run_id.as_deref().is_some_and(identity)
                                && row.gap.is_none()
                                && values(&row.evidence)
                                && values(&row.command)
                        } else {
                            row.gap.as_deref().is_some_and(present)
                        }
                }) && rows.next().is_none(),
                "REPORT_REVIEW",
                format!("Incomplete or inconsistent review ({id})."),
            );
        }
        self.require(c.reviews.len() == 5, "REPORT_REVIEW", "Unknown review ID.");
    }

    fn proof(&mut self, r: &Report) {
        let b = &r.build;
        let c = &r.checks;
        self.require(
            !r.inputs.files.is_empty() && r.inputs.files == r.inputs.after,
            "REPORT_STALE",
            "Proof credit requires complete and unchanged source observations.",
        );
        self.require(b.type_status==ProofStatus::Proved&&b.safety_status==ProofStatus::Proved
            && b.exit==Some(0) && b.axioms.is_empty() && b.verdict_sha256.is_some() && b.published_sha256==b.verdict_sha256
            && b.executed_sha256.as_ref().is_none_or(|v|Some(v)==b.verdict_sha256.as_ref()),
            "REPORT_BUILD","Proof credit requires the same checked, published and observed executable with no new axioms.");
        let target = b
            .actions
            .iter()
            .find(|a| {
                a.mnemonic == "RattleVerdict"
                    && a.outputs
                        .values()
                        .any(|s| Some(s) == b.verdict_sha256.as_ref())
            })
            .map(|a| &a.target);
        let same_target = |a: &Action| Some(&a.target) == target;
        self.require(
            target.is_some_and(|label| b.labels.contains(label))
                && b.actions
                    .iter()
                    .all(|a| a.exit == 0 && !a.outputs.is_empty())
                && b.actions.iter().any(|a| {
                    same_target(a)
                        && a.mnemonic == "RattlePublish"
                        && a.outputs
                            .values()
                            .any(|s| Some(s) == b.verdict_sha256.as_ref())
                })
                && b.actions
                    .iter()
                    .any(|a| same_target(a) && a.mnemonic == "RattleTheorem"),
            "REPORT_BINDING",
            "Missing executed theorem, verdict or matching publication for the checked target.",
        );
        let actions: BTreeSet<_> = b
            .actions
            .iter()
            .filter(|a| same_target(a) && a.mnemonic == "RattleTheorem")
            .map(|a| &a.id)
            .collect();
        let premises: BTreeSet<_> = c.assumptions.iter().map(|a| &a.id).collect();
        let mut active = BTreeSet::new();
        for p in r
            .properties
            .iter()
            .filter(|p| p.proof_status == ProofStatus::Proved)
        {
            self.require(
                p.action_id.as_ref().is_some_and(|id| actions.contains(id))
                    && (p.automatic ^ p.proof_file.is_some())
                    && !p.dependencies.is_empty()
                    && p.clause_sha256.is_some()
                    && values(&p.evidence)
                    && values(&p.assumptions)
                    && p.assumptions.iter().all(|id| premises.contains(id))
                    && [&p.symbol, &p.clause, &p.scope, &p.formula_source]
                        .iter()
                        .all(|s| present(s))
                    && active.insert((&p.operation_id, &p.property_id, &p.clause)),
                "REPORT_UNBOUND",
                format!(
                    "The claim {} has no unique, complete binding to the program theorem.",
                    p.property_id
                ),
            );
        }
    }

    fn acceptance(&mut self, r: &Report) {
        let run = &r.run;
        let c = &r.checks;
        let tools = &run.toolchain;
        let release = matches!(run.scope, Scope::NativeRelease | Scope::PublicRelease);
        self.require(
            c.checker_receipt.is_some() && run.invocation_id.as_deref().is_some_and(present),
            "REPORT_DECISION",
            "Acceptance requires the consumed decision receipt for this invocation.",
        );
        self.require(
            (run.commit.len() == 40 || run.commit.len() == 64)
                && run.commit.bytes().all(|c| c.is_ascii_hexdigit())
                && [
                    &run.profile,
                    &run.target,
                    &tools.rattle,
                    &tools.antt,
                    &tools.bazel,
                    &tools.generator,
                    &tools.image,
                ]
                .iter()
                .all(|s| present(s) && s.as_str() != "unavailable")
                && !tools.digests.is_empty(),
            "REPORT_TOOLCHAIN",
            "Acceptance needs identified inputs, tool versions, image and digests.",
        );
        let time = &run.timings;
        self.require(
            time.full_proof_ms.is_some()
                && time.elapsed_ms.is_some()
                && time.peak_kib.is_some_and(|v| v > 0)
                && (!release || time.bootstrap_ms.is_some() && time.recheck_ms.is_some()),
            "REPORT_MEASUREMENTS",
            "Required timing or peak memory observations are unavailable.",
        );
        self.require(
            r.build.executed_sha256.is_some()
                && r.build.executed_sha256 == r.build.published_sha256
                && c.tests
                    .iter()
                    .any(|t| t.executed_sha256 == r.build.executed_sha256)
                && c.tests.iter().all(|t| {
                    t.executed_sha256
                        .as_ref()
                        .is_none_or(|d| Some(d) == r.build.executed_sha256.as_ref())
                        && t.probe_sha256 != r.build.executed_sha256
                })
                && values(&r.build.evidence),
            "REPORT_EXECUTION",
            "The tested ELF must match the published program and have execution evidence.",
        );
        self.require(
            !c.required.is_empty() && c.missing.is_empty() && c.unexpected.is_empty(),
            "REPORT_REQUIRED_SET",
            "The mandatory claim set differs from the independent profile.",
        );
        let premises: BTreeSet<_> = c.assumptions.iter().map(|a| &a.id).collect();
        self.require(
            (1..=6).all(|n| premises.contains(&format!("A{n:02}")))
                && premises.len() == c.assumptions.len()
                && c.assumptions.iter().all(|a| {
                    [
                        &a.id,
                        &a.revision,
                        &a.owner,
                        &a.scope,
                        &a.rationale,
                        &a.control,
                    ]
                    .iter()
                    .all(|s| present(s))
                }),
            "REPORT_ASSUMPTIONS",
            "Required trust premises need owners, scope, revision, rationale and controls.",
        );
        let ops: BTreeMap<_, _> = r.operations.iter().map(|o| (&o.operation_id, o)).collect();
        self.require(
            !ops.is_empty() && ops.len() == r.operations.len(),
            "REPORT_OPERATIONS",
            "Missing or duplicate operation.",
        );
        for op in &r.operations {
            self.require(
                present(&op.operation_id)
                    && present(&op.symbol)
                    && op.template.starts_with('/')
                    && values(&op.call_sites)
                    && values(&op.assumptions)
                    && op.assumptions.iter().all(|id| premises.contains(id))
                    && values(&op.tests)
                    && op.tests.iter().all(|id| c.required_tests.contains(id))
                    && (op.access == Access::None
                        || op.model_ref.as_deref().is_some_and(present) && values(&op.properties))
                    && op.properties.iter().all(|id| {
                        r.properties.iter().any(|p| {
                            p.operation_id == op.operation_id && p.property_id == *id && p.required
                        })
                    }),
                "REPORT_OPERATION",
                format!("Incomplete or unbound operation ({}).", op.operation_id),
            );
        }
        for p in &r.properties {
            self.require(
                !matches!(p.test_status, TestStatus::Fail | TestStatus::Error)
                    && (!p.required
                        || p.proof_status == ProofStatus::Proved
                            && p.test_status == TestStatus::Pass
                            && ops
                                .get(&p.operation_id)
                                .is_some_and(|o| o.properties.contains(&p.property_id))),
                "REPORT_CLAIM",
                format!(
                    "Missing, unbound, unproved or untested claim ({}).",
                    p.property_id
                ),
            );
        }
        self.require(
            !c.required_tests.is_empty()
                && c.tests.len() == c.required_tests.len()
                && c.required_tests.iter().all(|id| {
                    c.tests.iter().any(|t| {
                        t.id == *id
                            && t.status == TestStatus::Pass
                            && values(&t.evidence)
                            && present(&t.reason)
                    })
                }),
            "REPORT_TESTS",
            "A complete matching and passing test roster is required.",
        );
        if run.scope != Scope::Standalone {
            let count = if release { 14 } else { 12 };
            self.require(
                (1..=count).all(|n| c.required_tests.contains(&format!("T{n:02}")))
                    && c.tests.iter().any(|t|t.id=="T08" && t.probe_sha256.is_some()),
                "REPORT_TEST_SCOPE",
                "The PR or release test roster omits a required suite or the instrumentation identity.",
            );
        }
        self.require(
            !c.required_mutations.is_empty()
                && c.required_mutations.len() == c.mutations.len()
                && c.required_mutations
                    .iter()
                    .all(|id| c.mutations.iter().any(|m| m.id == *id)),
            "REPORT_MUTATIONS",
            "A complete matching mutation roster is required.",
        );
        for m in &c.mutations {
            use MutationKind::*;
            let status = match m.kind {
                Semantic => {
                    m.status == MutationStatus::Killed
                        && m.goal.as_deref().is_some_and(present)
                        && m.property_id
                            .as_ref()
                            .is_some_and(|id| c.required.contains(id))
                        && m.witness.as_deref().is_some_and(present)
                        && m.diff.is_some()
                }
                Binding => m.status == MutationStatus::Rejected && m.diff.is_some(),
                Guard => {
                    m.diff.is_some()
                        && (m.status == MutationStatus::Rejected
                            || m.status == MutationStatus::Killed
                                && m.goal.as_deref().is_some_and(present)
                                && m.property_id
                                    .as_ref()
                                    .is_some_and(|id| c.required.contains(id))
                                && m.witness.as_deref().is_some_and(present))
                }
                Syntax => m.status == MutationStatus::Invalid && m.diff.is_some(),
                Infrastructure => m.status == MutationStatus::Error,
                Unchanged => m.status == MutationStatus::Passed && m.diff.is_none(),
            };
            self.require(
                status && values(&m.evidence) && present(&m.reason),
                "REPORT_MUTANT",
                format!("Incorrect or unsubstantiated outcome for {}.", m.id),
            );
        }
        if run.scope != Scope::Standalone {
            use MutationKind::*;
            self.require(
                [Semantic, Binding, Guard, Syntax, Infrastructure, Unchanged]
                    .iter()
                    .all(|kind| c.mutations.iter().any(|m| m.kind == *kind)),
                "REPORT_CONTROLS",
                "A required category of mutation or control was omitted.",
            );
        }
        self.require(
            LIMITS
                .iter()
                .all(|limit| c.limitations.iter().any(|line| line == limit)),
            "REPORT_LIMITS",
            "The report omits a framework trust boundary.",
        );
        self.require(match run.transport {
            Transport::Native=>c.bridge.is_none()&&run.status!=Status::Partial,
            Transport::Bridge=>run.status==Status::Partial && c.bridge.as_ref().is_some_and(|b|
                b.native_failure!=b.clean_repeat_failure&&present(&b.reason)),
        },"REPORT_TRANSPORT","The selected decision is unavailable for this transport or lacks a reproduced transport exception.");
        if release {
            let limit = if c.expanded == TestStatus::Pass { 9 } else { 6 };
            self.require(
                (1..=limit).all(|i| {
                    c.gates.get(&format!("G{i}")).is_some_and(|g| {
                        g.status == GateStatus::Pass
                            || run.status == Status::Partial
                                && matches!(i, 1 | 2 | 6)
                                && g.status == GateStatus::Blocked
                                && values(&g.evidence)
                    })
                }),
                "REPORT_RELEASE_GATES",
                "Open or failed mandatory release gate.",
            );
            self.require(
                [LinkKind::Extension, LinkKind::Reproduction]
                    .iter()
                    .all(|kind| run.linked_runs.iter().any(|l| l.kind == *kind)),
                "REPORT_LINKED_RUNS",
                "The trial and reproduction require independent linked runs.",
            );
            if c.expanded == TestStatus::Pass {
                self.require(c.additions.values().all(|g|g.status==GateStatus::Pass)
                    && c.reviews.iter().all(|row|row.status==GateStatus::Pass),
                    "REPORT_EXPANSION","Expanded acceptance needs the SDK, framework, safety, benchmark and review evidence.");
            }
        }
    }
}

pub(super) fn check(r: &Report) -> Result<()> {
    let mut audit = Audit::default();
    audit.envelope(r);
    let accepted = matches!(r.run.status, Status::Pass | Status::Full | Status::Partial)
        || r.checks.original == Outcome::Full;
    if accepted
        || r.properties
            .iter()
            .any(|p| p.proof_status == ProofStatus::Proved)
        || r.build.type_status == ProofStatus::Proved
        || r.build.safety_status == ProofStatus::Proved
    {
        audit.proof(r);
    }
    if accepted {
        audit.acceptance(r);
    }
    if audit.0.is_empty() {
        Ok(())
    } else {
        Err(audit.0)
    }
}
