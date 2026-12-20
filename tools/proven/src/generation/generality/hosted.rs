//! Independent, fail-closed review of samples built in a private guest.
//! The operator supplies frozen inputs and separately generated output trees.
//! Never reuse a candidate's own metadata as its required file projection.
use crate::action::{self, binding};
use crate::generation::{Project, Variant};
use crate::integrity::{digest, file_digest};
use serde::Deserialize;
use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Stage {
    trusted: PathBuf,
    generated: PathBuf,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Build {
    workspace: PathBuf,
    folder: PathBuf,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    stages: Vec<Stage>,
    output: PathBuf,
    build: Option<Build>,
}

fn read(root: &Path, file: &str) -> Vec<u8> {
    let path = root.join(file);
    assert!(path.symlink_metadata().unwrap().is_file());
    fs::read(path).unwrap()
}

fn review(stages: &[Stage], i: usize, projects: &[Project]) -> binding::Receipt {
    let Stage { trusted, generated } = &stages[i];
    let expected = projects[i]
        .extending(Variant::Production, &projects[..i])
        .unwrap();
    let files = expected
        .files
        .iter()
        .map(|(key, data)| (key.to_str().unwrap().to_owned(), digest(data)))
        .collect();
    let declaration = read(trusted, "api.toml");
    let routes = binding::routes(
        &declaration,
        &read(trusted, "policy/catalogue.json"),
        &read(trusted, "policy/bindings.json"),
    )
    .unwrap();
    let mut bodies = action::Digests::new();
    if trusted.join("bodies").exists() {
        for entry in fs::read_dir(trusted.join("bodies")).unwrap() {
            let e = entry.unwrap();
            assert!(e.file_type().unwrap().is_file());
            let name = format!("bodies/{}", e.file_name().to_str().unwrap());
            assert!(
                bodies
                    .insert(name, file_digest(&e.path()).unwrap())
                    .is_none()
            );
        }
    }
    let authority = binding::Authority {
        declaration: &declaration,
        files: &files,
        bodies: &bodies,
        routes: &routes,
    };
    binding::audit(generated, &authority).unwrap()
}

fn verify(build: &Build, name: &str, current: &binding::Receipt) -> Value {
    let lock = include_bytes!("../../../../../toolchain/library.lock.json");
    let pin: Value = serde_json::from_slice(lock).unwrap();
    let workspace = &build.workspace;
    let capture = build.folder.join("link");
    let profile = action::LinkedProfile::pinned(
        name,
        pin["compilerSha256"].as_str().unwrap(),
        lock,
        pin["cacheSha256"].as_str(),
        serde_json::from_slice(&read(&build.folder, "inputs.json")).unwrap(),
    )
    .unwrap();
    profile.verify_inputs(workspace, &capture).unwrap();
    let program = action::audit_linked(workspace, &capture, &profile, None).unwrap();
    current.check_program(&program).unwrap();
    let suites = serde_json::from_slice(&read(&build.folder, "expected-tests.json")).unwrap();
    let tests =
        action::audit_linked_tests(workspace, &capture, &profile, &program, &suites, None).unwrap();
    json!({"program":program,"tests":tests})
}

#[test]
#[ignore = "requires PROVEN_HISTORY_REQUEST and separately staged operator snapshots"]
fn authorized() {
    let path = std::env::var_os("PROVEN_HISTORY_REQUEST").unwrap();
    let request: Request = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert!(request.stages.len() >= 2);
    let projects = request
        .stages
        .iter()
        .map(|s| Project::load(&s.trusted, &s.trusted).unwrap())
        .collect::<Vec<_>>();
    let receipts = (0..request.stages.len())
        .map(|i| review(&request.stages, i, &projects))
        .collect::<Vec<_>>();
    let mut controls = Vec::new();
    for (i, current) in receipts.iter().enumerate() {
        let previous = receipts[..i].iter().collect::<Vec<_>>();
        current.check_history(&previous).unwrap();
        if i > 0 {
            let missing = current.check_history(&previous[1..]).unwrap_err();
            let mut swapped = previous;
            swapped[i - 1] = current;
            let newer = current.check_history(&swapped).unwrap_err();
            assert_eq!(missing.kind, binding::Kind::Evidence);
            assert_eq!(newer.kind, binding::Kind::Evidence);
            controls.push(json!({"stage":i,"missing":missing,"substituted":newer}));
        }
    }
    let current = receipts.last().unwrap();
    let name = &projects.last().unwrap().catalogue.crate_name;
    let build = request.build.as_ref().map(|b| verify(b, name, current));
    let report = json!({"name":name,"receipts":receipts,"controls":controls,"build":build});
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(request.output)
        .unwrap();
    serde_json::to_writer_pretty(&mut file, &report).unwrap();
    file.write_all(b"\n").unwrap();
    file.sync_all().unwrap();
}
