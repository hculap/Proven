use super::*;
use std::fs;
use std::os::unix::fs::symlink;

fn failure() -> Report {
    let mut cause = Diagnostic::error(
        4,
        "proof",
        "OPEN_TERM",
        "Open obligation.",
        "Inspect the typed operation and available lemmas.",
    );
    cause.operation_id = Some("operation".into());
    cause.property_id = Some("P01".into());
    cause.goal = Some("actual-goal".into());
    cause.log_ref = Some("logs/proof.log".into());
    let mut r = Report::rejected(
        "example-run".into(),
        "a".repeat(40),
        "example".into(),
        "test-host".into(),
        vec![cause],
    );
    r.run.scope = Scope::Standalone;
    r.checks.required = vec!["P01".into(), "P02".into()];
    r.properties.push(Property {
        property_id: "P01".into(),
        operation_id: "operation".into(),
        symbol: "operation".into(),
        clause: "rule".into(),
        scope: "typed-result".into(),
        required: true,
        proof_status: ProofStatus::Open,
        test_status: TestStatus::NotRun,
        reason: "Open obligation.".into(),
        ..Property::default()
    });
    r
}

#[test]
fn rejection_keeps_ids_goals_and_unknowns() {
    let files = failure().render().unwrap();
    let loaded = Report::parse(&files.json).unwrap();
    assert_eq!(loaded.checks.present, ["P01"]);
    assert_eq!(loaded.checks.missing, ["P02"]);
    let md = String::from_utf8(files.markdown).unwrap();
    assert!(
        md.contains("example-run")
            && md.contains("P01 | OPEN | NOT_RUN")
            && md.contains("actual-goal")
    );
    let raw: Diagnostic = serde_json::from_slice(&files.diagnostics).unwrap();
    assert_eq!(raw, loaded.diagnostics[0]);
    assert!(loaded.build.verdict_sha256.is_none());
    assert_eq!(loaded.inputs.sha256, map_digest(&Map::new()));
    let record = Report::rejected(
        "new-failure".into(),
        String::new(),
        String::new(),
        String::new(),
        vec![],
    );
    let minimal = record.render().unwrap();
    assert_eq!(
        Report::parse(&minimal.json).unwrap().run.status,
        Status::Rejected
    );
}

#[test]
fn parse_requires_canonical_comparisons_and_fields() {
    let encoded = String::from_utf8(failure().render().unwrap().json).unwrap();
    for change in [
        encoded.replace("\"P02\"],\"unexpected\"", "],\"unexpected\""),
        encoded.replace("\"missing\":[\"P02\"]", "\"missing\":[]"),
        encoded.replace("\"proofStatus\":\"OPEN\"", "\"proofStatus\":\"SUCCESS\""),
        encoded.replace(
            "\"reason\":\"Open obligation.\"",
            "\"reason\":\"Open obligation.\",\"approved\":true",
        ),
        encoded.replacen("\"files\":{}", "\"files\":{},\"files\":{}", 1),
        encoded.replace("\"sourceSpan\":null,", ""),
    ] {
        assert_ne!(change, encoded);
        assert!(Report::parse(change.as_bytes()).is_err());
    }
}

#[test]
fn no_acceptance_from_incomplete_or_stale_rows() {
    let mut r = failure();
    r.run.status = Status::Pass;
    r.inputs = Inputs::new(
        Map::from([("app/body.rt".into(), "a".repeat(64))]),
        Map::new(),
    );
    let errors = r.render().err().unwrap();
    for expected in [
        "REPORT_ERRORS",
        "REPORT_STALE",
        "REPORT_BUILD",
        "REPORT_BINDING",
        "REPORT_REQUIRED_SET",
        "REPORT_DECISION",
        "REPORT_CLAIM",
        "REPORT_MUTATIONS",
        "REPORT_TESTS",
    ] {
        assert!(errors.iter().any(|d| d.code == expected), "{expected}");
    }
    r.run.status = Status::Full;
    assert!(
        r.render()
            .err()
            .unwrap()
            .iter()
            .any(|d| d.code == "REPORT_SCOPE")
    );
}

#[test]
fn links_are_local_and_direct() {
    let mut r = failure();
    let root = std::env::temp_dir().join(format!("proven-report-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    fs::create_dir(root.join("logs")).unwrap();
    fs::write(root.join("logs/proof.log"), b"fixture").unwrap();
    r.verify_links(&root).unwrap();
    symlink("logs", root.join("alias")).unwrap();
    r.diagnostics[0].log_ref = Some("alias/proof.log".into());
    assert!(r.verify_links(&root).is_err());
    for invalid in [
        "/tmp/log",
        "../x",
        "a/../x",
        "a//x",
        "a/./x",
        "a\\b",
        "x%2fy",
        "x?y",
        "https://invalid",
    ] {
        r.diagnostics[0].log_ref = Some(invalid.into());
        assert!(r.render().is_err());
    }
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn markdown_keeps_diagnostic_data_inert() {
    let mut r = failure();
    r.diagnostics[0].message = "<img src=x> | [go](unsafe)\n# false heading".into();
    let md = String::from_utf8(r.render().unwrap().markdown).unwrap();
    assert!(!md.contains("<img") && !md.contains("[go]") && !md.contains("\n# false heading"));
    assert!(md.contains("&lt;img") && md.contains("&#124;") && md.contains("&#91;go"));
}

/// Separate schema preflight over an explicitly rejected record. This
/// creates no program, proof, checker receipt or acceptance evidence.
#[test]
#[ignore = "writes an isolated rejection sample for the independent schema validator"]
fn refusal_for_validator() {
    let root = std::env::var_os("PROVEN_REPORT_FIXTURE")
        .map(std::path::PathBuf::from)
        .unwrap();
    assert!(root.is_absolute());
    fs::create_dir(&root).unwrap();
    fs::create_dir(root.join("logs")).unwrap();
    fs::write(
        root.join("logs/proof.log"),
        "Artificial open-goal diagnostic for the schema validator.\n",
    )
    .unwrap();
    let mut r = failure();
    r.inputs = Inputs::new(
        Map::from([("app/body.rt".into(), "a".repeat(64))]),
        Map::new(),
    );
    r.checks.tests.push(Test {
        id: "T01".into(),
        status: TestStatus::NotRun,
        reason: "No test execution in schema fixtures.".into(),
        ..Test::default()
    });
    r.operations.push(Operation {
        operation_id: "operation".into(),
        method: Method::Get,
        template: "/sample".into(),
        symbol: "operation".into(),
        properties: vec!["P01".into()],
        ..Operation::default()
    });
    r.checks.mutations.push(Mutation {
        id: "control".into(),
        status: MutationStatus::NotRun,
        reason: "No mutation execution in schema fixtures.".into(),
        ..Mutation::default()
    });
    r.verify_links(&root).unwrap();
    let files = r.render().unwrap();
    for (name, data) in [
        ("report.json", files.json),
        ("report.md", files.markdown),
        ("inputs.json", files.inputs),
        ("diagnostics.jsonl", files.diagnostics),
    ] {
        fs::write(root.join(name), data).unwrap();
    }
}
