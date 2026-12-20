//! Generator checks on a synthetic, application-independent constant service.
//! These check the construction and guards. The Rattle verifier separately
//! checks the terms and the execution path on actual generated projects.
use super::super::{Registry, typed::Generation};
use super::*;
use crate::manifest::{self, Catalogue};
use std::fs;
use std::path::{Path, PathBuf};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("proven-g7-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        fs::create_dir(path.join("state")).unwrap();
        fs::create_dir(path.join("specs")).unwrap();
        fs::write(path.join("state/EmptyState.rt"),
            "#[derive(Clone, Copy)]\npub struct EmptyState {}\n#[total]\npub fn initial() -> EmptyState\n    ensures valid { specs.Same result }\n{ EmptyState {} }\n").unwrap();
        fs::write(
            path.join("specs/Contract.antt"),
            "abbrev pub Same : EmptyState → Type 0\nSame x = x ≡ record {}\n",
        )
        .unwrap();
        fs::write(
            path.join("specs/Witnesses.antt"),
            "pub example : Same (record {})\nexample = refl\n",
        )
        .unwrap();
        Self(path)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        for file in [
            "specs/Witnesses.antt",
            "specs/Contract.antt",
            "state/EmptyState.rt",
        ] {
            fs::remove_file(self.0.join(file)).unwrap();
        }
        for dir in ["state", "specs", ""] {
            fs::remove_dir(self.0.join(dir)).unwrap();
        }
    }
}

fn service<'a>(root: &'a Path, ids: &[&str]) -> Project<'a> {
    let mut source = String::from(
        r#"format = 2
title = "Notice board"
wire = "general-v1"
version = "1.0"
openapi = "/schema"
[model.Notice]
index = "u32"
label = "string"
signed = { optional = "i64" }
scores = { list = "i32", max = 2 }
"#,
    );
    let mut catalogue: Catalogue = serde_json::from_value(json!({
        "format":2, "wire":"general-v1","profile":"general-v1",
        "crateName":"board","contracts":{},"properties":{"openapi":[]},"reserved":[]
    }))
    .unwrap();
    let mut registry: Registry = serde_json::from_value(json!({
        "invariant":"Same","evidenceOrder":[],
        "operations":{"openapi":{"kind":"schema","tests":["schema"],"assumptions":["A02"]}}
    }))
    .unwrap();
    for id in ids {
        writeln!(
            source,
            "\n[route.{id}]\nget = \"/{id}\"\nok = \"Notice\"\naccess = \"none\""
        )
        .unwrap();
        catalogue
            .properties
            .insert((*id).into(), vec!["Published".into()]);
        registry.operations.insert(
            (*id).into(),
            serde_json::from_value(json!({
                "kind":"constant","tests":["exact"],"assumptions":["A02"],
                "value":{"index":2,"label":id,"scores":[-5,10]}
            }))
            .unwrap(),
        );
    }
    let declaration = manifest::parse(&source, &catalogue).unwrap();
    let project = Project {
        root,
        declaration,
        catalogue,
        registry,
    };
    project.validate().unwrap();
    project
}

fn typed(project: &Project) -> String {
    let mut emitter = Generation::new(project);
    emitter.typed().unwrap();
    emitter.rt
}

#[test]
fn historical_requires_every_insertion_and_unchanged_typed_records() {
    let fixture = Fixture::new();
    let old = service(&fixture.0, &[]);
    let mid = service(&fixture.0, &["west"]);
    let latest = service(&fixture.0, &["west", "east"]);
    let old_source = typed(&old);
    let mid_source = typed(&mid);
    let latest_source = typed(&latest);
    let prior = [
        Prior {
            project: &old,
            typed: &old_source,
        },
        Prior {
            project: &mid,
            typed: &mid_source,
        },
    ];
    let result = generate(&latest, &latest_source, false, &prior).unwrap();
    assert_eq!(
        result.bindings["shared"],
        json!(["U01", "U02", "U03", "U04"])
    );
    let snapshots = &result.bindings["predecessors"];
    assert_eq!(snapshots[0]["inserted"], "west");
    assert_eq!(snapshots[0]["before"], json!(["openapi"]));
    assert_eq!(snapshots[1]["inserted"], "east");
    assert_eq!(snapshots[1]["after"], json!(["openapi", "west"]));
    for (i, p) in prior.iter().enumerate() {
        let replay = &result.files[&format!("specs/G7Prior{i}.antt")];
        assert_eq!(snapshots[i]["typed"], digest(p.typed.as_bytes()));
        assert_eq!(snapshots[i]["bindings"], digest(replay.as_bytes()));
        assert!(result.spec.contains(&format!("G.historical g7-embed-{i}")));
        assert!(result.spec.contains(&format!("g7-historical-{i} s")));
    }
    assert!(
        result
            .spec
            .contains("g7-changes s = (g7-historical-0 s, g7-historical-1 s)")
    );
    assert!(
        result
            .rt
            .contains("ensures extensions { specs.G7Changes result }")
    );
    assert!(result.proofs.contains("specs.g7-changes"));
    assert!(generate(&latest, &latest_source, false, &prior[..1]).is_err());
    // A second constant using the same model changes the declaration
    // while leaving the pre-dispatch type block identical.
    assert_eq!(old_source, mid_source);
    assert_ne!(snapshots[0]["declaration"], snapshots[1]["declaration"]);
    let wrong_bytes = mid_source.replace("pub struct Notice", "pub struct Other");
    assert_ne!(wrong_bytes, mid_source);
    let wrong = [Prior {
        project: &mid,
        typed: &wrong_bytes,
    }];
    assert!(generate(&latest, &latest_source, false, &wrong).is_err());
    let mut altered = service(&fixture.0, &["west", "east"]);
    altered
        .registry
        .operations
        .get_mut("west")
        .unwrap()
        .value
        .as_mut()
        .unwrap()["index"] = json!(3);
    assert!(generate(&altered, &latest_source, false, &prior).is_err());
    let mut route = service(&fixture.0, &["west", "east"]);
    route.declaration.ir.operations.last_mut().unwrap().method = "POST".into();
    assert!(generate(&route, &latest_source, false, &prior).is_err());
}

#[test]
fn literal_declarations_respect_closed_values_and_optional_absence() {
    let mut p = service(Path::new("."), &["notice"]);
    let initial = definitions(&p).unwrap();
    assert!(initial.spec.contains("signed = g7-none;"));
    assert!(initial.rt.contains("signed: None"));
    let ok =
        json!({"index":4294967295u64,"label":"now","signed":i64::MIN,"scores":[i32::MIN,i32::MAX]});
    let value =
        |p: &mut Project, data| p.registry.operations.get_mut("notice").unwrap().value = Some(data);
    value(&mut p, ok.clone());
    let exact = definitions(&p).unwrap();
    assert!(exact.spec.contains("g7-negsuc 9223372036854775807"));
    for (key, bad) in [
        ("signed", json!(null)),
        ("scores", json!([1, 2, 3])),
        ("scores", json!([2147483648u64])),
        ("index", json!(4294967296u64)),
        ("index", json!(-1)),
        ("label", json!("é".repeat(129))),
        ("other", json!(true)),
    ] {
        let mut data = ok.clone();
        data[key] = bad;
        value(&mut p, data);
        assert!(definitions(&p).is_err(), "{key}");
    }
}
