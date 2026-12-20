//! Reviewer attribution, frozen edit permissions and bounded author input.
//! Digests authenticate bytes. The external operator authenticates people's
//! identities and their authorization before pinning the review record.
use super::*;

pub(super) fn review(spec: &Issue, pin: &str, scope: &Scope, app: &Path) -> Check<Review> {
    let files = snapshot(&spec.review, false)?;
    let raw = get(&spec.review, &files, "review.json")?;
    require(
        digest(&raw) == spec.pin,
        "REVIEW_PIN",
        "Unrecognized review digest",
    )?;
    let item: Review = data(&raw)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(host)?
        .as_nanos();
    require(
        item.format == "proven.review.v1" && item.scope_sha256 == pin && item.project_path == app,
        "REVIEW_SCOPE",
        "Review belongs to another application or policy",
    )?;
    require(
        item.reviewed_at_ns > 0
            && item.reviewed_at_ns <= item.frozen_at_ns
            && u128::from(item.frozen_at_ns) <= now
            && item
                .trial_start_ns
                .is_none_or(|s| item.frozen_at_ns < s && u128::from(s) <= now),
        "REVIEW_TIME",
        "Invalid chronology or freeze after measurement began",
    )?;
    let mut names = BTreeSet::new();
    let mut evidence = BTreeSet::new();
    let mut used = BTreeSet::from(["review.json".to_owned()]);
    for (role, row, target) in [
        (
            "domainOwner",
            &item.domain_owner,
            scope.intent_sha256.as_str(),
        ),
        ("verificationReviewer", &item.verification_reviewer, pin),
        ("executionReviewer", &item.execution_reviewer, pin),
    ] {
        require(
            component(&row.reviewer)
                && (role == "executionReviewer" || names.insert(row.reviewer.to_ascii_lowercase()))
                && evidence.insert(&row.sha256)
                && used.insert(row.evidence.clone()),
            "REVIEW_INDEPENDENCE",
            "The domain and verification decisions require independent reviewers and evidence",
        )?;
        let document = get(&spec.review, &files, &row.evidence)?;
        require(digest(&document) == row.sha256, "REVIEW_EVIDENCE", role)?;
        let text = std::str::from_utf8(&document).map_err(|e| deny("REVIEW_TEXT", e))?;
        let decision = if role == "domainOwner" {
            "INTENT_ONLY"
        } else {
            "APPROVE"
        };
        for (key, value) in [
            ("role", role),
            ("reviewer", &row.reviewer),
            ("decision", decision),
            ("target", target),
        ] {
            let entries: Vec<_> = text
                .lines()
                .filter_map(|s| s.strip_prefix(&format!("{key}=")))
                .collect();
            require(
                entries == [value],
                "REVIEW_DECISION",
                format!("Missing or conflicting {key} for {role}"),
            )?;
        }
        if role == "domainOwner" {
            let statements = text
                .lines()
                .filter_map(|s| s.strip_prefix("statement="))
                .collect::<Vec<_>>();
            require(
                matches!(statements.as_slice(),[statement] if !statement.trim().is_empty()),
                "OWNER_INTENT",
                "Preserve the exact statement of intent",
            )?;
        }
    }
    require(
        used.iter().eq(files.keys()),
        "REVIEW_EXTRA",
        "Unexpected file in reviewer directory",
    )?;
    require(
        scope.kind != Kind::Development || item.changes == Changes::Bounded,
        "DEVELOPMENT_REVIEW",
        "Development needs a separately reviewed bounded input policy",
    )?;
    Ok(item)
}

fn module(path: &str, prefix: &str, suffix: &str) -> bool {
    path.strip_prefix(prefix)
        .and_then(|v| v.strip_suffix(suffix))
        .is_some_and(proven::manifest::identifier)
}
pub(super) fn implementation(path: &str) -> bool {
    module(path, "bodies/", ".rt")
        || (module(path, "proofs/", ".antt") && !path.eq_ignore_ascii_case("proofs/Impls.antt"))
        || module(path, "tests/additional/", ".rt")
}
fn development(path: &str) -> bool {
    matches!(
        path,
        "api.toml"
            | "policy/documentation.json"
            | "policy/catalogue.json"
            | "policy/bindings.json"
            | "policy/unit.json"
            | "specs/Imports.antt"
            | "specs/Contract.antt"
            | "specs/Models.antt"
            | "specs/Preservation.antt"
            | "specs/Witnesses.antt"
            | "proofs/Lib.antt"
            | "tests/caller.rt"
    ) || module(path, "bodies/", ".rt")
        || module(path, "state/", ".rt")
}
pub(super) fn allowed_selector(path: &str, kind: Kind) -> bool {
    if kind == Kind::Development {
        development(path) || matches!(path, "bodies/*.rt" | "state/*.rt")
    } else {
        implementation(path)
    }
}
pub(super) fn matches_selector(scope: &Scope, path: &str) -> bool {
    scope.editable.iter().any(|key| {
        key == path
            || match key.as_str() {
                "bodies/*.rt" => module(path, "bodies/", ".rt"),
                "state/*.rt" => module(path, "state/", ".rt"),
                _ => false,
            }
    })
}

pub(super) fn edits(
    scope: &Scope,
    rule: &ReviewRule,
    before: &Map,
    after: &Map,
    approval: Option<&Review>,
) -> Check<Vec<String>> {
    let draft = scope.kind == Kind::Development;
    let changes = before
        .keys()
        .chain(after.keys())
        .filter(|p| before.get(*p) != after.get(*p))
        .cloned()
        .collect::<BTreeSet<_>>();
    let mut explicit = false;
    for variant in &rule.approved_edits {
        let mut allowed = before.clone();
        require(
            !variant.is_empty()
                && variant.iter().all(|(name, pin)| {
                    is_digest(pin)
                        && rule.writable.contains(name)
                        && before.get(name).is_some_and(|h| h != pin)
                }),
            "EXPLICIT_EDIT",
            "An approved variant changes a protected or absent file",
        )?;
        allowed.extend(variant.clone());
        explicit |= allowed == *after;
    }
    let exact = approval.is_some_and(|r| r.changes == Changes::Exact);
    for path in &changes {
        require(
            matches_selector(scope, path)
                && if draft {
                    development(path)
                } else {
                    (!exact || explicit)
                        && rule.writable.contains(path)
                        && implementation(path)
                        && after.contains_key(path)
                },
            "PROTECTED_EDIT",
            format!("Unapproved addition, removal or change at {path}"),
        )?;
    }
    Ok(changes.into_iter().collect())
}

pub(super) fn examine(path: &str, raw: &[u8]) -> Check<()> {
    let text = std::str::from_utf8(raw).map_err(|e| deny("SOURCE_ENCODING", e))?;
    require(
        !text.chars().any(|c| {
            (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
                || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'|'\u{feff}')
        }),
        "SOURCE_ENCODING",
        path,
    )?;
    if path.ends_with(".json") {
        data::<Value>(raw)?;
        return Ok(());
    }
    if path.ends_with(".toml") {
        return Ok(());
    }
    if path.ends_with(".antt") {
        // No opaque imported policy, postulates, additional modules or
        // assumption pragmas. Standard and local typed references only.
        for line in text.lines() {
            let code = line.split_once("--").map_or(line, |(left, _)| left).trim();
            let words: Vec<_> = code.split_whitespace().collect();
            if words.is_empty() {
                continue;
            }
            let tokens = code.split(|c: char| !(c.is_alphanumeric() || c == '_'));
            for token in tokens {
                require(
                    !matches!(
                        token,
                        "axiom"
                            | "postulate"
                            | "unsafe"
                            | "foreign"
                            | "assume"
                            | "admit"
                            | "include"
                            | "primitive"
                    ),
                    "LOGIC_ESCAPE",
                    format!("Unsupported {token} in {path}"),
                )?;
            }
            if words.contains(&"mod") {
                require(
                    path == "proofs/Lib.antt"
                        && code == "mod proofs ⦃this_target : ThisTarget⦄ where",
                    "LOGIC_MODULE",
                    path,
                )?;
            }
            let start = if words[0] == "pub" { 1 } else { 0 };
            if words.contains(&"use") || words.contains(&"from") || words.contains(&"import") {
                let prefix = words.get(start).copied();
                let target = words.get(start + 1).copied().unwrap_or("");
                require(
                    matches!(prefix, Some("from" | "use"))
                        && !target.contains("..")
                        && !code.contains([';', '/', '\\', '#'])
                        && target.split('.').all(|part| {
                            !part.is_empty()
                                && part.chars().all(|c| c.is_alphanumeric() || c == '_')
                        })
                        && matches!(
                            target.split('.').next(),
                            Some(
                                "Prim"
                                    | "std"
                                    | "native"
                                    | "Rattle"
                                    | "RattleGenerated"
                                    | "RattleIntegers"
                            )
                        ),
                    "LOGIC_IMPORT",
                    format!("Unsupported import in {path}"),
                )?;
            }
            require(
                !["{-#", "#-}", "@compile"].iter().any(|x| code.contains(x)),
                "LOGIC_PRAGMA",
                path,
            )?;
        }
        return Ok(());
    }
    require(path.ends_with(".rt"), "SOURCE_KIND", path)?;
    // Deny effectful language facilities outside the framework. Handler
    // blocks also pass the generator's separate structural validator.
    for token in text.split(|c: char| !(c.is_alphanumeric() || c == '_')) {
        require(
            !matches!(
                token,
                "unsafe"
                    | "extern"
                    | "unproved"
                    | "unconfined"
                    | "assuming"
                    | "asm"
                    | "global_asm"
                    | "include"
                    | "include_str"
                    | "include_bytes"
                    | "macro_rules"
                    | "macro"
                    | "transmute"
                    | "runtime"
                    | "std"
                    | "core"
                    | "libc"
                    | "process"
                    | "env"
                    | "option_env"
                    | "socket"
                    | "spawn"
                    | "thread"
                    | "ffi"
                    | "link"
                    | "link_name"
                    | "no_mangle"
                    | "use"
                    | "mod"
                    | "crate"
                    | "super"
            ),
            "RATTLE_ESCAPE",
            format!("Unsupported {token} in {path}"),
        )?;
    }
    if path.starts_with("bodies/") {
        return Ok(());
    }
    for line in text.lines() {
        let cleaned = line.split_once("//").map_or(line, |(left, _)| left).trim();
        if cleaned.contains('#') {
            require(
                matches!(cleaned, "#[total]" | "#[test]" | "#[derive(Clone, Copy)]"),
                "RATTLE_ATTRIBUTE",
                path,
            )?;
        }
    }
    if path.starts_with("state/") {
        require(
            text.matches("pub fn initial(").count() == 1
                && text
                    .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                    .filter(|word| *word == "fn")
                    .count()
                    == 1
                && text.contains("#[total]")
                && text.contains("ensures "),
            "STATE_SOURCE",
            path,
        )?;
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Roster<T> {
    cases: Vec<T>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Test {
    key: u64,
    id: String,
    kind: String,
    #[serde(default)]
    probes: Vec<Probe>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Probe {
    method: String,
    target: String,
    content: Option<String>,
    status: u16,
    body: Option<Value>,
    document: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mutation {
    id: String,
    kind: String,
    edit: Option<Edit>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Edit {
    path: String,
    before: String,
    after: String,
    operation_id: String,
    property_id: String,
    goal: Option<Value>,
    column: Option<u64>,
    message: Option<String>,
}

pub(super) fn rosters(
    rule: &ReviewRule,
    tests: &[u8],
    mutations: &[u8],
    draft: bool,
) -> Check<BTreeSet<String>> {
    let checks: Roster<Test> = data(tests)?;
    let controls: Roster<Mutation> = data(mutations)?;
    if draft {
        require(
            checks.cases.is_empty() && controls.cases.is_empty() && rule.required.is_empty(),
            "DRAFT_CREDIT",
            "No execution roster is accepted for diagnostics",
        )?;
        return Ok(BTreeSet::new());
    }
    let mut ids = BTreeSet::new();
    require(
        checks
            .cases
            .iter()
            .map(|row| row.key)
            .eq(rule.required.iter().copied())
            && ["unit", "mutation"]
                .iter()
                .all(|kind| checks.cases.iter().filter(|row| &row.kind == kind).count() == 1)
            && checks.cases.iter().any(|row| row.kind == "http"),
        "TEST_ROSTER",
        "The profile requires exact ordered unit, HTTP and mutation observations",
    )?;
    for test in checks.cases {
        require(
            component(&test.id)
                && ids.insert(test.id.clone())
                && matches!(test.kind.as_str(), "unit" | "http" | "mutation")
                && (test.kind == "http") == !test.probes.is_empty(),
            "TEST_KIND",
            &test.id,
        )?;
        for p in test.probes {
            require(
                matches!(p.method.as_str(), "GET" | "POST")
                    && p.target.starts_with('/')
                    && p.target.bytes().all(|b| b.is_ascii_graphic())
                    && (p.method == "POST") == p.content.is_some()
                    && (100..600).contains(&p.status)
                    && p.document == p.body.is_none()
                    && (!p.document || (p.status == 200 && p.method == "GET")),
                "HTTP_EXPECTATION",
                &test.id,
            )?;
        }
    }
    let mut mutants = BTreeSet::new();
    require(
        controls
            .cases
            .iter()
            .filter(|c| c.kind == "UNCHANGED")
            .count()
            == 1
            && controls.cases.iter().any(|c| c.edit.is_some()),
        "MUTATION_COVERAGE",
        "Require the unchanged control and at least one approved edit",
    )?;
    for case in controls.cases {
        let no_edit = matches!(case.kind.as_str(), "UNCHANGED" | "INFRASTRUCTURE");
        require(
            component(&case.id)
                && mutants.insert(case.id.clone())
                && (no_edit
                    || matches!(
                        case.kind.as_str(),
                        "SEMANTIC" | "GUARD" | "BINDING" | "SYNTAX"
                    ))
                && no_edit == case.edit.is_none(),
            "MUTATION_KIND",
            &case.id,
        )?;
        if let Some(e) = case.edit {
            relative(&e.path)?;
            require(
                e.path.starts_with("app/src/")
                    && e.path.ends_with(".rt")
                    && !e.before.is_empty()
                    && e.before != e.after
                    && !e.before.contains(['\n', '\r'])
                    && !e.after.contains(['\n', '\r'])
                    && component(&e.operation_id)
                    && component(&e.property_id)
                    && (case.kind == "SEMANTIC") == e.goal.is_some()
                    && e.column.is_none_or(|x| x > 0)
                    && e.message.is_none_or(|s| !s.is_empty()),
                "MUTATION_EDIT",
                &case.id,
            )?;
        }
    }
    Ok(ids)
}

pub(super) fn claims(
    c: &Catalogue,
    routes: &[proven::action::binding::Route],
    tests: &BTreeSet<String>,
    tree: &proven::generation::Tree,
    read: impl Fn(&str) -> Check<Vec<u8>>,
    draft: bool,
) -> Check<()> {
    let mut assumptions = BTreeSet::new();
    for a in &c.assumptions {
        require(
            component(&a.id)
                && assumptions.insert(&a.id)
                && [&a.scope, &a.owner, &a.revision, &a.rationale, &a.control]
                    .iter()
                    .all(|s| !s.trim().is_empty()),
            "ASSUMPTION",
            &a.id,
        )?;
    }
    require(
        !assumptions.is_empty() && !c.limitations.is_empty(),
        "ASSUMPTIONS",
        "Missing assumptions or limitations",
    )?;
    let mut required = routes
        .iter()
        .flat_map(|op| op.claims.iter().map(|id| (&op.operation_id, id)))
        .collect::<BTreeSet<_>>();
    let generated = ["app/src/main.rt", "app/specs/Lib.antt"].map(|p| {
        String::from_utf8(package::generated(tree, p)?).map_err(|e| deny("PROGRAM_ENCODING", e))
    });
    let [main, spec] = generated;
    let (main, spec) = (main?, spec?);
    for claim in &c.properties {
        require(
            required.remove(&(&claim.operation_id, &claim.property_id))
                && component(&claim.property_id)
                && !claim.clause.is_empty()
                && !claim.scope.trim().is_empty()
                && !claim.explanation.trim().is_empty()
                && !claim.proof.is_empty()
                && !claim.tests.is_empty()
                && no_duplicates(&claim.tests)
                && claim
                    .tests
                    .iter()
                    .all(|t| component(t) && (draft || tests.contains(t)))
                && !claim.assumptions.is_empty()
                && no_duplicates(&claim.assumptions)
                && claim.assumptions.iter().all(|a| assumptions.contains(a))
                && !claim.symbol.trim().is_empty()
                && !claim.anchor.trim().is_empty(),
            "CLAIM_COVERAGE",
            format!(
                "Unmapped claim {}.{}",
                claim.operation_id, claim.property_id
            ),
        )?;
        let source =
            String::from_utf8(read(&claim.source)?).map_err(|e| deny("CLAIM_ENCODING", e))?;
        let mut places = source.match_indices(&claim.anchor);
        let at = places
            .next()
            .ok_or_else(|| deny("CLAIM_ANCHOR", &claim.property_id))?
            .0;
        let text = source[at..].split("\n\n").next().unwrap_or("").trim_end();
        require(
            places.next().is_none() && main.matches(text).count() + spec.matches(text).count() == 1,
            "CLAIM_BINDING",
            format!("No unique reviewed clause for {}", claim.property_id),
        )?;
    }
    require(
        required.is_empty(),
        "MISSING_CLAIM",
        "One or more declared properties have no reviewed claim",
    )
}
