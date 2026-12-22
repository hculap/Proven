use super::*;
use serde_json::json;

fn canonical(v: &Value) -> Vec<u8> {
    let mut bytes = serde_json::to_vec(v).unwrap();
    bytes.push(b'\n');
    bytes
}

fn control() -> (Enrollment, Value) {
    let mut library = serde_json::from_slice::<Value>(PRISTINE).unwrap()["library"].clone();
    let target = library["proof-edges.json"][0]["producer"]
        .as_str()
        .unwrap()
        .to_owned();
    library["logic.json"][&target]["sha256"] = json!(digest(b"separate logic"));
    let logic = library["logic.json"][&target].clone();
    for row in library["proof-edges.json"].as_array_mut().unwrap() {
        if row["producer"] == target {
            row["value"] = logic.clone()
        }
    }
    let record = json!({
        "format":"proven.worker-library.v1","releaseCredit":false,
        "workerSha256":COMPONENT_PIN, "compilerSha256":commission::DRIVER,
        "engineSha256":commission::ENGINE, "cacheSha256":digest(b"archive"),
        "cacheManifestSha256":digest(b"manifest"), "upstreamProjectionSha256":digest(b"different"),
        "coldReceiptSha256":digest(b"cold"), "restoreReceiptSha256":digest(b"restore"),
        "librarySha256":digest(&serde_json::to_vec(&library).unwrap()), "library":library
    });
    let grant = Enrollment {
        format: "proven.worker-program.v1".into(),
        signed: false,
        release_credit: false,
        immutable_library: true,
        engine_sha256: commission::ENGINE.into(),
        client_sha256: commission::DRIVER.into(),
        components_sha256: COMPONENT_PIN.into(),
        library_lock_sha256: digest(&canonical(&record)),
        cache_manifest_sha256: digest(b"manifest"),
        upstream_projection_sha256: digest(b"different"),
        cold_receipt_sha256: digest(b"cold"),
        restore_receipt_sha256: digest(b"restore"),
    };
    (grant, record)
}

#[test]
fn separate_grant_requires_two_receipts_and_a_canonical_library() {
    let (a, r) = control();
    let bytes = canonical(&r);
    let sealed = Authority::validate(a.clone(), bytes.clone()).unwrap();
    assert_eq!(sealed.bytes(), bytes);
    assert_eq!(sealed.client(), commission::DRIVER);
    assert_eq!(sealed.archive(), digest(b"archive"));
    assert_eq!(sealed.worker(), commission::ENGINE);
    assert_eq!(sealed.projection(), digest(b"different"));
    for mode in 0..12 {
        let (mut grant, mut record) = (a.clone(), r.clone());
        match mode {
            0 => grant.signed = true,
            1 => grant.immutable_library = false,
            2 => grant.release_credit = true,
            3 => grant.client_sha256 = digest(b"other"),
            4 => record["releaseCredit"] = json!(true),
            5 => record["extra"] = json!(true),
            6 => record["engineSha256"] = json!(digest(b"other")),
            7 => record["librarySha256"] = json!(digest(b"other")),
            8 => {
                grant.restore_receipt_sha256 = grant.cold_receipt_sha256.clone();
                record["restoreReceiptSha256"] = json!(grant.cold_receipt_sha256);
            }
            9 => {
                grant.upstream_projection_sha256 = crate::engine::upstream::PIN.into();
                record["upstreamProjectionSha256"] = json!(grant.upstream_projection_sha256);
            }
            10 => {
                record["cacheSha256"] = json!(digest(b""));
            }
            11 => {}
            _ => unreachable!(),
        }
        let mut b = canonical(&record);
        if mode == 11 {
            b.pop();
        }
        grant.library_lock_sha256 = digest(&b);
        assert!(Authority::validate(grant, b).is_err(), "condition {mode}");
    }
}

#[test]
fn resealing_must_not_rewrite_the_dependency_contract() {
    let (grant, record) = control();
    let pristine: Value = serde_json::from_slice(PRISTINE).unwrap();
    let original = &pristine["library"];
    compare(original, original).unwrap();
    assert_eq!(edges(original).unwrap().len(), 179);
    let library = &record["library"];
    let role = |k: &str| {
        library[k]
            .as_object()
            .unwrap()
            .keys()
            .next()
            .unwrap()
            .to_owned()
    };
    let logic = role("logic.json");
    let theorem = role("theorems.json");
    for i in 0..10 {
        let mut bad = record.clone();
        let data = &mut bad["library"];
        match i {
            0 => data["proof-edges.json"][1]["consumer"] = json!("another"),
            1 => data["proof-edges.json"][0]["value"] = json!({}),
            2 => data["logic-sources.json"] = json!([]),
            3 => data["theorems.json"][&theorem] = json!(digest(b"other")),
            4 => data["proof-products.json"][&theorem] = json!(""),
            5 => {
                data["proof-edges.json"].as_array_mut().unwrap().pop();
            }
            6 => {
                data["theorems.json"]
                    .as_object_mut()
                    .unwrap()
                    .remove(&theorem);
            }
            7 => data["proof-products.json"]["other"] = json!(digest(b"other")),
            8 | 9 => {
                let mut entry = data["logic.json"][&logic].clone();
                if i == 8 {
                    entry["count"] = json!(0)
                } else {
                    entry["sha256"] = json!(null)
                }
                data["logic.json"][&logic] = entry.clone();
                for row in data["proof-edges.json"].as_array_mut().unwrap() {
                    if row["producer"] == logic {
                        row["value"] = entry.clone()
                    }
                }
            }
            _ => unreachable!(),
        }
        bad["librarySha256"] = json!(digest(&serde_json::to_vec(data).unwrap()));
        let bytes = canonical(&bad);
        let mut g = grant.clone();
        g.library_lock_sha256 = digest(&bytes);
        assert!(Authority::validate(g, bytes).is_err(), "fault {i}");
    }
}

#[test]
fn program_never_enrolls_implicitly_or_alongside_commission() {
    assert!(Authority::read(&json!({"rustPeer":{}})).unwrap().is_none());
    for name in [
        "workerCommission",
        "workerRestoration",
        "rattleTicket",
        "rattleAction",
    ] {
        let mut plan = json!({"workerProgram":{}, "signed":false,"releaseCredit":false,
            "sealedSdk":{"format":"proven.sealed-sdk.v1","releaseCredit":false},
            "loopbackProbe":{"tools":{"worker_observer.py":digest(b"observer")}}
        });
        plan[name] = json!({});
        let error = Authority::read(&plan).unwrap_err();
        assert_eq!(error.to_string(), "incompatible worker enrollment");
    }
}

impl Authority {
    pub(in crate::engine) fn paired_test_authority() -> Self {
        let (grant, raw) = control();
        Self::validate(grant, canonical(&raw)).unwrap()
    }
}
