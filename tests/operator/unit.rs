//! Structural controls for the operator. They exercise the real generation
//! path but cannot grant a verdict or substitute for installed observations.
use super::*;
use std::os::unix::fs::symlink;
use std::sync::atomic::{AtomicU64, Ordering};
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let parent = std::env::temp_dir();
        let dir = parent.join(format!(
            "prepare-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        create(&dir).unwrap();
        Self(dir)
    }
    fn copy(&self, source: &Path, target: &str) {
        let dir = self.0.join(target);
        fs::create_dir_all(&dir).unwrap();
        for (path, _) in snapshot(source, false).unwrap() {
            let dest = dir.join(&path);
            fs::create_dir_all(dest.parent().unwrap()).unwrap();
            fs::copy(source.join(&path), dest).unwrap();
        }
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn checkout() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
        .to_path_buf()
}
fn fixture(s: &Scratch) -> (Options, Scope) {
    let repo = checkout();
    s.copy(&repo.join("examples/hello"), "sdk/share/examples/hello");
    s.copy(&repo.join("examples/hello"), "project");
    for name in [
        "reviews/hello.json",
        "claims/hello.json",
        "mutations/hello.json",
        "checks/hello.json",
        "references/hello.json",
        "clauses/hello.txt",
    ] {
        let dest = s.0.join("sdk/share").join(name);
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        fs::copy(repo.join("toolchain/cli/inputs").join(name), dest).unwrap();
    }
    let opts = Options {
        sdk: s.0.join("sdk"),
        app: s.0.join("project"),
        scope: s.0.join("scope"),
        issue: None,
    };
    let scope = Scope {
        format: "proven.scope.v1".into(),
        id: "installed-unit".into(),
        project: "hello".into(),
        profile: "general-v1".into(),
        kind: Kind::Installed,
        rules: "reviews/hello.json".into(),
        sdk_lock_sha256: digest(b"fixture-only"),
        cli_sha256: digest(b"fixture-cli"),
        files: Map::new(),
        mcp: vec![],
        timeout_seconds: 300,
        editable: vec!["proofs/Lib.antt".into()],
        intent_sha256: digest(b"fixture intent"),
    };
    (opts, scope)
}
fn inspect_local(o: &Options, scope: &Scope) -> Check<package::Checked> {
    let share = snapshot(&o.sdk.join("share"), false)?;
    let registry = Registry {
        revision: "a".repeat(40),
        image: "test-only".into(),
        starter: "examples/hello".into(),
        policies: vec!["reviews/hello.json".into()],
    };
    package::check_scope(scope)?;
    package::inspect(o, scope, None, registry, share)
}
fn expect<T>(outcome: Check<T>, code: &str) {
    match outcome {
        Ok(_) => panic!("missing rejection {code}"),
        Err(errors) => assert!(errors.iter().any(|e| e.code == code), "{errors:?}"),
    }
}
fn draft_scope(mut scope: Scope) -> Scope {
    scope.id = "scratch-plan".into();
    scope.project = "scratch".into();
    scope.kind = Kind::Development;
    scope.mcp = vec!["check".into()];
    scope.rules = "reviews/scratch-plan.json".into();
    scope.editable = [
        "api.toml",
        "policy/catalogue.json",
        "policy/bindings.json",
        "policy/documentation.json",
        "policy/unit.json",
        "proofs/Lib.antt",
        "specs/Imports.antt",
        "specs/Models.antt",
        "specs/Contract.antt",
        "specs/Witnesses.antt",
        "bodies/*.rt",
        "state/*.rt",
        "tests/caller.rt",
    ]
    .map(String::from)
    .to_vec();
    scope
}

#[test]
fn command_paths_and_unknown_flags() {
    let parse = |s: &str| Options::parse(s.split_whitespace().map(str::to_owned));
    assert!(parse("inspect --app /w/a --scope /x --sdk /dist --json").is_ok());
    expect(
        parse("inspect --app /w/a --scope /w/a/policy --sdk /dist"),
        "OVERLAP",
    );
    expect(
        parse("inspect --app /w/a --scope /w/../policy --sdk /dist"),
        "UNSAFE_PATH",
    );
    expect(
        parse("inspect --app /app --scope /scope --sdk /sdk --sdk /other"),
        "USAGE",
    );
    expect(
        parse("inspect --app /app --scope /scope --sdk /sdk --program /bin/sh"),
        "USAGE",
    );
    expect(parse("issue --app /app --scope /scope --sdk /sdk"), "USAGE");
}
#[test]
fn reject_duplicate_members_and_indirect_inputs() {
    expect(
        data::<Value>(br#"{"known":1,"nested":{"a":1,"\u0061":2}}"#),
        "INVALID_JSON",
    );
    let s = Scratch::new();
    let direct_file = s.0.join("file");
    fs::write(&direct_file, b"single").unwrap();
    let link = s.0.join("loop");
    symlink(&direct_file, &link).unwrap();
    expect(snapshot(&s.0, false), "INDIRECT_INPUT");
    fs::remove_file(link).unwrap();
    fs::hard_link(&direct_file, s.0.join("extra")).unwrap();
    expect(snapshot(&s.0, false), "INDIRECT_INPUT");
}
#[test]
fn reviewed_starter_and_unchanged_generated_reference() {
    let s = Scratch::new();
    let (opts, scope) = fixture(&s);
    let ok = inspect_local(&opts, &scope).unwrap();
    assert_eq!(ok.summary["developmentOnly"], false);
    assert_eq!(ok.summary["ownerReview"], "NOT_ASSESSED");
    assert_eq!(ok.summary["operations"].as_array().unwrap().len(), 2);
    assert_eq!(
        ok.summary["openapiSha256"],
        ok.share["references/hello.json"]
    );
    assert!(ok.extra.is_empty());
    assert_eq!(ok.app, subset(&ok.share, "examples/hello"));
    fs::write(opts.sdk.join("share/references/hello.json"), "{}\n").unwrap();
    expect(inspect_local(&opts, &scope), "REFERENCE")
}
#[test]
fn development_projection_of_a_constant() {
    let s = Scratch::new();
    let (opts, scope) = fixture(&s);
    let draft = draft_scope(scope);
    let input = inspect_local(&opts, &draft).unwrap();
    assert_eq!(input.summary["developmentOnly"], true);
    let rule: ReviewRule = data(&input.extra[&draft.rules]).unwrap();
    assert!(rule.required.is_empty() && !rule.b15 && rule.operator.is_none());
    let claims: Catalogue = data(&input.extra[&rule.claims]).unwrap();
    assert_eq!(claims.properties[0].property_id, "ExactResponse");
    assert!(claims.properties[0].anchor.contains("g7-fixed-hello"));
    assert_eq!(
        data::<Value>(&input.extra[&rule.tests]).unwrap(),
        json!({"cases":[]})
    );
    assert_eq!(
        input.extra[&rule.reference],
        fs::read(opts.sdk.join("share/references/hello.json")).unwrap()
    );
}
#[test]
fn only_diagnostics_can_request_the_state_preservation_input() {
    let s = Scratch::new();
    let (opts, mut scope) = fixture(&s);
    let name = "specs/Preservation.antt";
    scope.editable.push(name.into());
    expect(package::check_scope(&scope), "EDIT_SCOPE");
    let mut draft = draft_scope(scope);
    draft.editable.push(name.into());
    let checked = inspect_local(&opts, &draft).unwrap();
    assert_eq!(checked.summary["developmentOnly"], true);
    assert!(policy::matches_selector(&draft, name));
    for path in [
        "specs/*.antt",
        "specs/Impls.antt",
        "specs/Preservation/Lib.antt",
    ] {
        assert!(!policy::allowed_selector(path, draft.kind));
    }
    for kind in [Kind::Installed, Kind::New, Kind::Extension] {
        assert!(!policy::allowed_selector(name, kind));
    }
}
#[test]
fn development_projection_of_a_handler() {
    let s = Scratch::new();
    let (opts, scope) = fixture(&s);
    s.copy(&checkout().join("examples/echo"), "project");
    let draft = draft_scope(scope);
    let input = inspect_local(&opts, &draft).unwrap();
    let rule: ReviewRule = data(&input.extra[&draft.rules]).unwrap();
    assert!(rule.writable.contains(&"bodies/echo.rt".to_string()));
    let claims: Catalogue = data(&input.extra[&rule.claims]).unwrap();
    assert_eq!(claims.properties.len(), 1);
    let row = &claims.properties[0];
    assert_eq!(row.operation_id, "echo");
    assert_eq!(row.clause, "exact");
    assert_eq!(row.anchor, "ensures exact { specs.EchoEqual a.now result }");
    let original = fs::read_to_string(opts.app.join("bodies/echo.rt")).unwrap();
    fs::write(
        opts.app.join("bodies/echo.rt"),
        original.replace("a.r.clone()", "std::process::exit()"),
    )
    .unwrap();
    expect(inspect_local(&opts, &draft), "RATTLE_ESCAPE")
}
#[test]
fn no_local_approval_or_command_escalation() {
    let s = Scratch::new();
    let (opts, scope) = fixture(&s);
    let mut draft = draft_scope(scope);
    draft.mcp.push("prove".into());
    expect(inspect_local(&opts, &draft), "CAPABILITY");
    draft.mcp.clear();
    draft.editable.push("policy/approved.json".into());
    expect(inspect_local(&opts, &draft), "EDIT_SCOPE");
    draft.editable.pop();
    fs::write(
        opts.app.join("policy/approved.json"),
        r#"{"approved":true}"#,
    )
    .unwrap();
    expect(inspect_local(&opts, &draft), "PROTECTED_EDIT")
}
#[test]
fn reject_privileged_source_forms() {
    for (p, s, code) in [
        (
            "proofs/Lib.antt",
            "postulate ordinary : False",
            "LOGIC_ESCAPE",
        ),
        (
            "proofs/Lib.antt",
            "{-# OPTIONS --unsafe #-}",
            "LOGIC_PRAGMA",
        ),
        (
            "specs/Imports.antt",
            "from Other.Project use unsafe_fact",
            "LOGIC_IMPORT",
        ),
        ("state/Foo.rt", "#[unconfined]", "RATTLE_ESCAPE"),
        (
            "tests/caller.rt",
            "#[path = \"../test\"]",
            "RATTLE_ATTRIBUTE",
        ),
        ("proofs/Lib.antt", "mod Impls where", "LOGIC_MODULE"),
    ] {
        expect(policy::examine(p, s.as_bytes()), code)
    }
}
#[test]
fn review_rejects_late_or_replayed_digest() {
    let s = Scratch::new();
    let (opts, scope) = fixture(&s);
    let record = s.0.join("review");
    create(&record).unwrap();
    let row = json!({"reviewer":"fixture","evidence":"none","sha256":digest(b"absent")});
    let binding = digest(b"scope");
    let document = encode(&json!({
        "format":"proven.review.v1","scopeSha256":binding,"projectPath":opts.app,
        "reviewedAtNs":100,"frozenAtNs":110,"trialStartNs":109,
        "domainOwner":row,"verificationReviewer":row,"executionReviewer":row,
        "changes":"exact",
    }))
    .unwrap();
    put(&record, "review.json", &document, 0o400).unwrap();
    let item = Issue {
        out: s.0.join("issued"),
        review: record,
        pin: digest(&document),
    };
    expect(
        policy::review(&item, &binding, &scope, &opts.app),
        "REVIEW_TIME",
    );
    expect(
        policy::review(&item, &digest(b"other"), &scope, &opts.app),
        "REVIEW_SCOPE",
    );
    assert!(!item.out.exists());
}

#[test]
fn no_detached_member_can_enter_an_installed_namespace() {
    let s = Scratch::new();
    let (opts, scope) = fixture(&s);
    let mut draft = draft_scope(scope);
    draft.id = "hello".into();
    draft.rules = "reviews/hello.json".into();
    expect(inspect_local(&opts, &draft), "PROJECT_COLLISION");
    draft.id = "empty".into();
    draft.rules = "reviews/empty.json".into();
    fs::create_dir_all(opts.sdk.join("share/examples/empty")).unwrap();
    fs::write(opts.sdk.join("share/examples/empty/protected"), b"frozen").unwrap();
    expect(inspect_local(&opts, &draft), "EXAMPLE_COLLISION")
}
#[test]
fn undeclared_body_cannot_be_authorized_by_the_wildcard() {
    let s = Scratch::new();
    let (opts, scope) = fixture(&s);
    let draft = draft_scope(scope);
    fs::create_dir_all(opts.app.join("bodies")).unwrap();
    fs::write(opts.app.join("bodies/unused.rt"), "0\n").unwrap();
    expect(inspect_local(&opts, &draft), "UNBOUND_HANDLER")
}
#[test]
fn independent_bundle_requires_a_distinct_closed_namespace() {
    let s = Scratch::new();
    let (opts, mut scope) = fixture(&s);
    let installed = opts.sdk.join("share");
    let ext = opts.scope.join("bundle");
    let name = "detached";
    s.copy(&opts.app, "scope/bundle/examples/detached");
    for folder in [
        "reviews",
        "claims",
        "checks",
        "mutations",
        "references",
        "clauses",
    ] {
        fs::create_dir_all(ext.join(folder)).unwrap();
        let suffix = if folder == "clauses" { "txt" } else { "json" };
        let filename = format!("{folder}/hello.{suffix}");
        let mut bytes = fs::read(installed.join(&filename)).unwrap();
        if folder == "reviews" {
            let mut r: ReviewRule = data(&bytes).unwrap();
            r.project = name.into();
            r.baseline = "examples/detached".into();
            r.reference = "references/detached.json".into();
            r.claims = "claims/detached.json".into();
            r.tests = "checks/detached.json".into();
            r.mutations = "mutations/detached.json".into();
            bytes = encode(&r).unwrap();
        }
        if folder == "claims" {
            let mut c: Catalogue = data(&bytes).unwrap();
            c.properties[0].source = "clauses/detached.txt".into();
            bytes = encode(&c).unwrap();
        }
        fs::write(ext.join(format!("{folder}/{name}.{suffix}")), bytes).unwrap();
    }
    scope.id = name.into();
    scope.project = name.into();
    scope.kind = Kind::New;
    scope.rules = "reviews/detached.json".into();
    scope.files = snapshot(&ext, false).unwrap();
    let input = inspect_local(&opts, &scope).unwrap();
    assert_eq!(input.extra.len(), scope.files.len());
    assert_eq!(input.summary["project"], name);
    assert_eq!(input.summary["developmentOnly"], false);
    fs::write(ext.join("claims/other.json"), "{}\n").unwrap();
    scope.files = snapshot(&ext, false).unwrap();
    expect(inspect_local(&opts, &scope), "EXTRA_PACKAGE_FILE");
    fs::remove_file(ext.join("claims/other.json")).unwrap();
    let path = ext.join(&scope.rules);
    let mut rule: ReviewRule = data(&fs::read(&path).unwrap()).unwrap();
    rule.b15 = true;
    fs::write(path, encode(&rule).unwrap()).unwrap();
    scope.files = snapshot(&ext, false).unwrap();
    expect(inspect_local(&opts, &scope), "RULE_SCOPE")
}
#[test]
fn reviewed_snapshot_requires_exact_variant_or_bounded_permission() {
    let s = Scratch::new();
    let (opts, scope) = fixture(&s);
    let rule: ReviewRule =
        data(&fs::read(opts.sdk.join("share").join(&scope.rules)).unwrap()).unwrap();
    let baseline = snapshot(&opts.app, true).unwrap();
    let mut changed = baseline.clone();
    changed.insert("proofs/Lib.antt".into(), digest(b"changed"));
    let row = json!({"reviewer":"fixture","evidence":"none","sha256":digest(b"absent")});
    let mut review: Review = serde_json::from_value(json!({
        "format":"proven.review.v1","scopeSha256":"unit","projectPath":opts.app,
        "reviewedAtNs":100,"frozenAtNs":110,"trialStartNs":null,
        "domainOwner":row,"verificationReviewer":row,"executionReviewer":row,"changes":"exact",
    }))
    .unwrap();
    expect(
        policy::edits(&scope, &rule, &baseline, &changed, Some(&review)),
        "PROTECTED_EDIT",
    );
    review.changes = Changes::Bounded;
    assert_eq!(
        policy::edits(&scope, &rule, &baseline, &changed, Some(&review)).unwrap(),
        ["proofs/Lib.antt"]
    );
    changed.insert("specs/Contract.antt".into(), digest(b"forbidden"));
    expect(
        policy::edits(&scope, &rule, &baseline, &changed, Some(&review)),
        "PROTECTED_EDIT",
    );
}
