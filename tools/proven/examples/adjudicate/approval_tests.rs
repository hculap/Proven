//! Intake-only rejection controls. These records have no reports, grants,
//! executable or verifier output and cannot close any release requirement.
use super::*;
use std::os::unix::fs::symlink;

fn packet(expanded: bool) -> Value {
    let inputs: Map<_, _> = ARMS
        .into_iter()
        .map(|role| {
            let hash = |what: &str| digest(format!("{role}/{what}").as_bytes());
            (
                role,
                json!({
                    "filesSha256": hash("archive"), "reportSha256":hash("view"),
                    "recordSha256":hash("strict"), "runId":format!("run-{role}"),
                    "workspace":format!("guest-{role}"), "acquisitionSha256":hash("inventory"),
                    "acquisition":format!("acquisition/{role}.json")
                }),
            )
        })
        .collect();
    let criteria: Map<_, _> = roster(expanded)
        .into_iter()
        .map(|k| (k.clone(), digest(k.as_bytes())))
        .collect();
    json!({
        "format":"proven.release.docket.v1", "scope": if expanded {"public"} else {"native"},
        "controller":"a".repeat(40), "reviewer":"inert-control",
        "inputs": inputs, "records":criteria, "bootstrapMs":1, "recheckMs":1,
        "differences": {}, "checkerSha256":super::super::pinned().unwrap().as_str(),
        "operatorSha256":file_digest(&std::env::current_exe().unwrap().canonicalize().unwrap()).unwrap(),
    })
}

fn header(v: &Value, expanded: bool) -> Result<()> {
    pins(&parse(&json_line(v)?)?, expanded)
}

#[test]
fn separate_scopes_and_protected_docket() {
    for expanded in [false, true] {
        let v = packet(expanded);
        header(&v, expanded).unwrap();
        assert!(header(&v, !expanded).is_err());
        for key in ["checkerSha256", "operatorSha256", "controller", "reviewer"] {
            let mut other = v.clone();
            other[key] = json!("");
            assert!(header(&other, expanded).is_err(), "{key}");
        }
        let mut removed = v.clone();
        removed["records"]
            .as_object_mut()
            .unwrap()
            .remove("T14-replay");
        assert!(header(&removed, expanded).is_err());
        let mut mixed = v.clone();
        mixed["records"]["G1"] = json!("not a pin");
        assert!(header(&mixed, expanded).is_err());
        let mut extra = v.clone();
        extra["inputs"]["candidate"] = v["inputs"]["base"].clone();
        assert!(header(&extra, expanded).is_err());
        let mut unknown = v.clone();
        unknown["approved"] = json!(true);
        assert!(header(&unknown, expanded).is_err());
    }
}

#[test]
fn no_reused_acquisition_or_run_component() {
    let v = packet(false);
    for column in v["inputs"]["base"].as_object().unwrap().keys() {
        let mut other = v.clone();
        other["inputs"]["reproduction"][column] = v["inputs"]["base"][column].clone();
        assert!(header(&other, false).is_err(), "{column}");
    }
    for path in [
        "",
        ".",
        "..",
        "/absolute",
        "a//b",
        "a/../b",
        "./x",
        "a\\b",
        "file\nname",
    ] {
        let mut other = v.clone();
        other["inputs"]["extension"]["acquisition"] = json!(path);
        assert!(header(&other, false).is_err(), "{path:?}");
    }
}

#[test]
fn canonical_record_and_bytes() {
    assert!(parse::<Value>(b"{\"x\":\"ok\"}\n").is_ok());
    for bytes in [
        "{\"x\":1,\"x\":1}\n",
        "{\"y\":0,\"x\":1}\n",
        "{\"x\":1}\n\n",
        "{\"x\":1}",
    ] {
        assert!(parse::<Value>(bytes.as_bytes()).is_err());
    }
    let base = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("proven-release-input-{}", std::process::id()));
    fs::create_dir(&base).unwrap();
    let path = base.join("item");
    let wrong = base.join("substitute");
    fs::write(&path, b"evidence").unwrap();
    let index = tree(&base).unwrap();
    let expected = &index["item"];
    assert_eq!(file(&base, "item", expected).unwrap(), path);
    symlink(&path, &wrong).unwrap();
    assert!(tree(&base).is_err());
    assert!(file(&base, "substitute", expected).is_err());
    fs::remove_file(wrong).unwrap();
    fs::write(&path, b"evidencE").unwrap();
    assert_ne!(tree(&base).unwrap(), index);
    assert!(file(&base, "item", expected).is_err());
    fs::remove_file(path).unwrap();
    assert!(tree(&base).is_err());
    fs::remove_dir(base).unwrap();
}
