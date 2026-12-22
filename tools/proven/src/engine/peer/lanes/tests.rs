use super::*;

fn args(name: &str, role: &str) -> Vec<String> {
    let step = if role == "verdict" {
        "verdict"
    } else {
        "theorem"
    };
    let mut argv = vec![
        DRIVER.into(),
        step.into(),
        "--crate-name".into(),
        name.into(),
        "--output".into(),
        format!("bazel-out/k8-fastbuild/bin/app/{name}.{role}"),
    ];
    if role == "tests.theorem" {
        argv.push("--tests".into())
    }
    argv
}

#[test]
fn exact_vectors_for_all_three_roles() {
    for name in ["admit", "hello", "Any_project42"] {
        for role in ["theorem", "tests.theorem", "verdict"] {
            let lane = format!("{name}.{role}");
            let words = args(name, role);
            let worker = command(name, &lane, &words).unwrap();
            assert_eq!(worker[..2], [ENGINE, SESSION]);
            assert_eq!(worker[2..], words[1..]);
            assert_ne!(fingerprint(&worker).unwrap(), fingerprint(&words).unwrap());
            for n in 0..words.len() {
                let mut changed = words.clone();
                changed[n].push('x');
                assert!(command(name, &lane, &changed).is_err());
            }
            for extra in [
                "--tests",
                "--unproved",
                "--output",
                "--crate-name",
                SESSION,
                "\0",
            ] {
                let mut changed = words.clone();
                changed.push(extra.into());
                assert!(command(name, &lane, &changed).is_err());
            }
        }
    }
}

#[test]
fn same_target_is_not_the_same_action() {
    let (name, role) = ("hello", "hello.tests.theorem");
    let words = args(name, "tests.theorem");
    for other in [
        "hello.tests.linked-theorem",
        "hello.theorem",
        "hello.verdict",
        "hello.tests.theorem.cache",
        "other.tests.theorem",
        "../hello.tests.theorem",
    ] {
        assert!(command(name, other, &words).is_err());
    }
    let linked = args(name, "tests.linked-theorem");
    assert!(command(name, role, &linked).is_err());
    assert!(command(name, role, &[]).is_err());
    let mut huge = words;
    huge.push("x".repeat(ARGV_LIMIT));
    assert!(command(name, role, &huge).is_err());
}

#[test]
fn bounded_project_components() {
    for name in [
        "", "9crate", "_hidden", "a-b", "a.b", "a/b", "a..", "a\0", "a🦀", "runtime", "core", "std",
    ] {
        assert!(!project_name(name));
    }
    assert!(project_name(&"a".repeat(255)));
    assert!(!project_name(&"a".repeat(256)));
}

#[test]
fn exact_nonce_bytes() {
    let raw: [u8; 32] = std::array::from_fn(|i| i as u8 * 8);
    assert_eq!(decode(&encode(&raw)).unwrap(), raw);
    for text in [
        "0".repeat(63),
        "0".repeat(65),
        "f".repeat(62) + "é",
        "F".repeat(64),
        "g".repeat(64),
    ] {
        assert!(decode(&text).is_err());
    }
}

#[test]
fn strict_record_shape() {
    let msg = When {
        wall_ns: 1,
        elapsed_ns: 2,
    };
    let encoded = serde_json::to_string(&msg).unwrap();
    assert_eq!(encoded, r#"{"wallNs":1,"elapsedNs":2}"#);
    for raw in [
        r#"{"wallNs":1,"elapsedNs":2,"extra":false}"#,
        r#"{"wallNs":1,"wallNs":1,"elapsedNs":2}"#,
        r#"{"wallNs":1}"#,
        r#"{"wallNs":true,"elapsedNs":2}"#,
        r#"{"wallNs":1,"elapsedNs":-1}"#,
    ] {
        assert!(serde_json::from_str::<When>(raw).is_err());
    }
    assert!(ordered(&msg, &msg).is_err());
    assert!(
        ordered(
            &msg,
            &When {
                wall_ns: 0,
                elapsed_ns: 3
            }
        )
        .is_err()
    );
    assert!(
        ordered(
            &msg,
            &When {
                wall_ns: 2,
                elapsed_ns: 3
            }
        )
        .is_ok()
    );
}

#[test]
fn reject_ambiguous_proc_fields() {
    assert_eq!(boundary::field("Pid:\t7\nPPid:\t2\n", "Pid").unwrap(), "7");
    assert!(boundary::field("Pid:\t7\nPid:\t7\n", "Pid").is_err());
    assert!(boundary::field("PPid:\t7\n", "Pid").is_err());
}
