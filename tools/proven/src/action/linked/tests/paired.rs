//! M2's single-package control exposes an actual pair of rejected theorem
//! actions. Exercise shared action and diagnostic checks here. It cannot
//! qualify a linked program or establish a mutation decision.
use super::*;
use crate::action::{
    ExpectedDiagnostic, FailureClass, FailureExpectation, Plan, PlannedEdit,
    failure::{FailedBuild, attribute, ordinary},
};

#[test]
#[ignore = "requires authenticated M2 swap and M0 library projection"]
fn hosted_paired_goal() {
    let dir = Path::new("../../out/input/50558184756/review");
    let sums = fs::read_to_string(dir.join("checksums.txt")).unwrap();
    assert_eq!(
        digest(sums.as_bytes()),
        "7360e01e2060a20f8b94813f54b857cb9557fe9acb80904a8f9d8d20a8277e83"
    );
    let mut logs = Digests::new();
    for line in sums.lines() {
        let (sha, path) = line.split_once("  ").unwrap();
        if path.starts_with("evidence/m2/swap/") || path.starts_with("evidence/m2/inputs/") {
            assert_eq!(crate::integrity::file_digest(&dir.join(path)).unwrap(), sha);
            logs.insert(path.to_owned(), sha.to_owned());
        }
    }
    let bundle = dir.join("evidence/m2/swap");
    let inputs = dir.join("evidence/m2/inputs");
    let target = "//swap:inventory";
    let p = reviewed_profile(RECORD_REVIEW, RECORD_SUMS);
    let sources: Digests =
        serde_json::from_slice(&fs::read(bundle.join("sources.json")).unwrap()).unwrap();
    let mut baseline = Digests::new();
    for (name, sha) in &sources {
        assert_eq!(
            crate::integrity::file_digest(&inputs.join(name)).unwrap(),
            *sha
        );
        let prior = name.replacen("swap/", "app/", 1);
        baseline.insert(
            name.clone(),
            crate::integrity::file_digest(&inputs.join(prior)).unwrap(),
        );
    }
    let expected = FailureExpectation {
        target,
        compiler_sha256: &p.compiler,
        sources: &baseline,
        operation_id: "get_inventory",
        property_id: "V08",
        edit: PlannedEdit {
            path: "swap/src/main.rt",
            line: 179,
            before: "                let o = get_inventory(s, id);",
            after: "                let o = get_inventory(s, if id == 1 { 2 } else { 1 });",
        },
        diagnostic: ExpectedDiagnostic::Goal {
            function: "dispatch",
            line: 170,
            column: 1,
            clause: "step",
            goal: "returns-clause-step",
            goal_line: 194,
            statement: "⟦specs.Step s cmd result⟧ where s = args.s, cmd = args.cmd, result = match-cmd.value",
        },
        library: p.failure_library(),
    };
    let plan = Plan::parse(&fs::read(bundle.join("aquery.json")).unwrap(), target).unwrap();
    let checksum = plan.configuration_sha256().to_owned();
    let again = || {
        archive::events(
            &bundle.join("events.jsonl"),
            &archive::Request {
                command: "build",
                targets: &[target.to_owned()],
                checksum: &checksum,
                cache: Some(&format!("{WORKER}/upstream-cache")),
            },
            &Path::new(WORKER).join("evidence/m2/swap"),
            Outcome::Failure,
        )
        .unwrap()
    };
    let cap = capture::Capture {
        invocation: again(),
        graph: grammar::Graph {
            required: plan.program().map(|n| n.primary.clone()).into(),
            binary: plan.binary().to_owned(),
            checksum: checksum.clone(),
            actions: plan.actions,
        },
        logs,
        sources,
    };
    let spawns = bundle.join("spawns.json");
    let bad = Scratch::new();
    for name in ["events.jsonl", "build.log"] {
        let original = fs::read_to_string(bundle.join(name)).unwrap();
        assert_eq!(original.matches("this-call : ThisCall").count(), 2);
        fs::write(
            bad.0.join(name),
            original.replacen("this-call : ThisCall", "other-call : ThisCall", 1),
        )
        .unwrap();
    }
    let observed = execute::observe(&spawns, &cap, &p, None, Some(&expected.diagnostic)).unwrap();
    let loose = execute::failed_program(&spawns, &cap, &p).unwrap();
    let build = |actions, invocation| FailedBuild {
        actions,
        invocation,
        logs: cap.logs.clone(),
        sources: cap.sources.clone(),
        graph: &cap.graph.actions,
        checksum: &cap.graph.checksum,
        logfile: "build.log",
    };
    let result = attribute(
        &inputs,
        &bundle,
        &expected,
        build(observed.actions, again()),
    )
    .unwrap();
    assert_eq!(result.class, FailureClass::Eligible);
    assert_eq!(result.diagnostics.len(), 2);
    let ordinary_result =
        ordinary(&bundle, target, &p.compiler, build(loose.actions, again())).unwrap();
    assert!(!ordinary_result.body_failed && ordinary_result.validation_failed);
    let disagree =
        attribute(&inputs, &bad.0, &expected, build(result.actions, again())).unwrap_err();
    assert!(
        disagree.to_string().contains("conflicting program"),
        "{disagree}"
    );
    let disagree = ordinary(
        &bad.0,
        target,
        &p.compiler,
        build(
            execute::failed_program(&spawns, &cap, &p).unwrap().actions,
            again(),
        ),
    )
    .unwrap_err();
    assert!(
        disagree.to_string().contains("conflicting ordinary"),
        "{disagree}"
    );
    println!(
        "paired action {} {:?}",
        result.invocation.invocation_id, result.goal
    );
}
