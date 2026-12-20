//! Operator-only source comparison. No unapproved application binary is
//! launched here. Both the clean regeneration and its sealed input policy
//! come from the disposable guest's read-only reviewed checkout.
use super::{Digests, PathBuf, approved, file_digest, fs, write_json};
use crate::action::{self, binding};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    trusted: PathBuf,
    reference: PathBuf,
    candidate: PathBuf,
    files: PathBuf,
    output: PathBuf,
    workspace: Option<PathBuf>,
}

#[test]
#[ignore = "requires an authenticated disposable guest and PROVEN_COMPARISON_REQUEST"]
fn authorized_comparison() {
    let path = PathBuf::from(std::env::var_os("PROVEN_COMPARISON_REQUEST").unwrap());
    let request: Request = serde_json::from_slice(&approved(&path)).unwrap();
    let read = |file: &str| approved(&request.trusted.join(file));
    let declaration = read("api.toml");
    let routes = binding::routes(
        &declaration,
        &read("policy/catalogue.json"),
        &read("policy/bindings.json"),
    )
    .unwrap();
    let mut bodies = Digests::new();
    for row in fs::read_dir(request.trusted.join("bodies")).unwrap() {
        let entry = row.unwrap();
        assert!(entry.file_type().unwrap().is_file());
        let name = format!("bodies/{}", entry.file_name().to_str().unwrap());
        assert!(
            bodies
                .insert(name, file_digest(&entry.path()).unwrap())
                .is_none()
        );
    }
    let files: Digests = serde_json::from_slice(&approved(&request.files)).unwrap();
    let authority = binding::Authority {
        declaration: &declaration,
        files: &files,
        bodies: &bodies,
        routes: &routes,
    };
    let control = binding::audit(&request.reference, &authority).unwrap();
    control.check_history(&[]).unwrap();
    let candidate = binding::audit(&request.candidate, &authority);
    let detail = match &candidate {
        Ok(measured) => {
            assert_eq!(measured.files, control.files);
            Value::Null
        }
        Err(cause) => serde_json::to_value(cause).unwrap(),
    };
    let program = request.workspace.map(|workspace| {
        let receipt = candidate.unwrap();
        let name = receipt.target.strip_prefix("//app:").unwrap();
        let folder = request.output.parent().unwrap();
        let capture = folder.join("link");
        let lock = include_bytes!("../../../../../toolchain/library.lock.json");
        let info: Value = serde_json::from_slice(lock).unwrap();
        let inputs = serde_json::from_slice(&approved(&folder.join("inputs.json"))).unwrap();
        let profile = action::LinkedProfile::pinned(
            name,
            info["compilerSha256"].as_str().unwrap(),
            lock,
            info["cacheSha256"].as_str(),
            inputs,
        )
        .unwrap();
        let built = action::audit_linked(&workspace, &capture, &profile, None).unwrap();
        receipt.check_program(&built).unwrap();
        let required =
            serde_json::from_slice(&approved(&folder.join("expected-tests.json"))).unwrap();
        let tested =
            action::audit_linked_tests(&workspace, &capture, &profile, &built, &required, None)
                .unwrap();
        json!({"program":built, "tests":tested})
    });
    write_json(
        &request.output,
        &json!({
            "reference":control, "violation":detail, "build":program,
        }),
    )
    .unwrap();
}
