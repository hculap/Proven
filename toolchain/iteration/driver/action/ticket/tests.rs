use super::*;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};

#[test]
fn observe_the_actual_child_before_accepting_a_receipt() -> Result<()> {
    let image = Path::new("/usr/bin/sleep");
    let mut child = Command::new(image).arg("5").env_clear().spawn()?;
    let pid = child.id();
    let result = (|| -> Result<()> {
        let raw = fs::read_to_string(format!("/proc/{pid}/stat"))?;
        let (_, start, _) = guest::task(&raw, pid, false)?;
        require(observe_child(pid, start, image)?, "lost live child")?;
        require(
            observe_child(pid, start + 1, image).is_err(),
            "different start time accepted",
        )?;
        require(
            observe_child(pid, start, Path::new("/usr/bin/true")).is_err(),
            "different program accepted",
        )
    })();
    let _ = child.kill();
    child.wait()?;
    result
}
fn mkdir(p: &Path) {
    fs::DirBuilder::new().mode(0o700).create(p).unwrap();
}
fn seal(p: &Path, bytes: &[u8]) -> files::Stamp {
    fs::write(p, bytes).unwrap();
    fs::set_permissions(p, fs::Permissions::from_mode(0o400)).unwrap();
    files::measured(p, 1024, true).unwrap()
}
fn uid(p: &Path) -> (u32, u32) {
    let m = p.metadata().unwrap();
    (m.uid(), m.gid())
}
fn dummy_stamp() -> files::Stamp {
    files::Stamp::from(&fs::metadata("/tmp").unwrap())
}
fn anonymous() -> Seed {
    Seed {
        phase: "cold".into(),
        build: "443b025c-34f0-4779-aa8e-0b95030881d5".into(),
        receipt_sha256: digest(b"previous"),
        role: "hello.verdict".into(),
        files: Map::new(),
        excluded: Files::new(),
        root: dummy_stamp(),
        records: None,
    }
}

#[test]
fn positive_and_tampered_transfer() {
    let root = Path::new("/tmp").join(random().unwrap());
    mkdir(&root);
    let source = root.join("seed");
    mkdir(&source);
    let records = source.join("records");
    mkdir(&records);
    let user = uid(&root);
    let mut s = anonymous();
    let file = source.join("Program.oantt");
    let entry = records.join("Program.decls.oantt");
    s.files
        .insert("Program.oantt".into(), seal(&file, b"module"));
    s.files.insert(
        "records/Program.decls.oantt".into(),
        seal(&entry, b"declaration"),
    );
    s.excluded.insert("judged".into(), (digest(b"whole"), 5));
    s.root = cache::private(&source, user).unwrap();
    s.records = Some(cache::private(&records, user).unwrap());
    let to = root.join("destination");
    cache::copy(&source, &to, user, &s, true).unwrap();
    assert_eq!(fs::read(to.join("Program.oantt")).unwrap(), b"module");
    assert_eq!(
        fs::read(to.join("records/Program.decls.oantt")).unwrap(),
        b"declaration"
    );
    assert!(!to.join("judged").exists());
    cache::copy(&source, &to, user, &s, false).unwrap();
    assert!(cache::copy(&source, &to, user, &s, true).is_err());
    assert!(cache::copy(&source, &to, (user.0 + 1, user.1), &s, false).is_err());
    let expected = s.root.clone();
    s.root.device += 1;
    assert!(cache::copy(&source, &to, user, &s, false).is_err());
    s.root = expected;
    let original = s.files["Program.oantt"].clone();
    for field in 0..6 {
        let mut f = original.clone();
        match field {
            0 => f.sha256 = digest(b"incorrect"),
            1 => f.size += 1,
            2 => f.device += 1,
            3 => f.links = 2,
            4 => f.uid += 1,
            _ => f.inode += 1,
        };
        s.files.insert("Program.oantt".into(), f);
        assert!(cache::copy(&source, &to, user, &s, false).is_err());
    }
    s.files.insert("Program.oantt".into(), original);
    fs::rename(&file, root.join("old")).unwrap();
    seal(&file, b"module");
    s.root = cache::private(&source, user).unwrap();
    assert!(cache::copy(&source, &to, user, &s, false).is_err());
    fs::remove_file(&file).unwrap();
    symlink(root.join("old"), &file).unwrap();
    s.root = cache::private(&source, user).unwrap();
    assert!(cache::copy(&source, &to, user, &s, false).is_err());
    fs::remove_file(&file).unwrap();
    fs::rename(root.join("old"), &file).unwrap();
    s.files.insert(
        "Program.oantt".into(),
        files::measured(&file, 1024, true).unwrap(),
    );
    fs::hard_link(&file, root.join("duplicate")).unwrap();
    assert!(cache::copy(&source, &to, user, &s, false).is_err());
    fs::remove_file(root.join("duplicate")).unwrap();
    s.files.insert(
        "Program.oantt".into(),
        files::measured(&file, 1024, true).unwrap(),
    );
    seal(&source.join("judged"), b"whole");
    s.root = cache::private(&source, user).unwrap();
    assert!(cache::copy(&source, &to, user, &s, false).is_err());
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn rejects_path_substitutions_broken_roles_and_bounds() {
    let value = (digest(b"value"), 5);
    for invalid in [
        "",
        "records/trick.oantt",
        "fault",
        "records/../Program.oantt",
        "judge",
        "judged",
        "/Program.oantt",
        "Rattle-../Program.oantt",
        "records/Program.oantt",
        "x/y/Program.oantt",
        "Rattle-X.oantt\0",
        "Rattle-X.oantt.",
    ] {
        let out = Files::from([(format!("{APP}hello.theorem.cache/{invalid}"), value.clone())]);
        assert!(
            cache::partition("hello.theorem", &out).is_err(),
            "{invalid}"
        );
    }
    let file = format!("{APP}hello.theorem.cache/Rattle-X.oantt");
    for n in [0, 32 * 1024 * 1024 + 1] {
        let out = Files::from([(file.clone(), (digest(b"bytes"), n))]);
        assert!(cache::partition("hello.theorem", &out).is_err());
    }
    let many: Files = (0..513)
        .map(|i| {
            (
                format!("{APP}hello.theorem.cache/Rattle-{i}.oantt"),
                value.clone(),
            )
        })
        .collect();
    assert!(cache::partition("hello.theorem", &many).is_err());
    assert!(cache::partition("hello.rtb", &many).is_err());
    assert!(cache::partition("other.theorem", &many).is_err());
}

#[test]
fn exact_frames_and_disconnect() {
    let (mut a, mut b) = UnixStream::pair().unwrap();
    alive(&mut a).unwrap();
    send(&mut b, &json!({"n":1})).unwrap();
    assert_eq!(receive::<Value>(&mut a).unwrap(), json!({"n":1}));
    for raw in [br#"{"n":1,"n":1}"#.as_slice(), b" { }", b""] {
        b.write_all(&(raw.len() as u32).to_be_bytes()).unwrap();
        b.write_all(raw).unwrap();
        assert!(receive::<Value>(&mut a).is_err());
    }
    b.write_all(&u32::MAX.to_be_bytes()).unwrap();
    assert!(receive::<Value>(&mut a).is_err());
    drop(b);
    assert!(alive(&mut a).is_err());
}

#[test]
fn mount_substitution_and_sandbox() {
    let sdk = "18 17 0:44 / /sdk ro,nodev,nosuid unbindable - tmpfs tmpfs ro,size=1k";
    assert!(guest::mount(sdk, "/sdk").is_ok());
    for bad in [
        sdk.replace("ro,", "rw,"),
        sdk.replace("tmpfs", "ext4"),
        sdk.replace("unbindable", "shared:3"),
        format!("{sdk}\n{sdk}"),
        format!("{sdk}\n19 17 0:45 / /sdk/lib ro - tmpfs tmpfs ro"),
        format!("{sdk}\n19 17 0:44 / /work ro - tmpfs tmpfs ro"),
    ] {
        assert!(guest::mount(&bad, "/sdk").is_err());
    }
    let valid = "/work/guest/home/.cache/bazel/_bazel_tester/1234567890abcdef1234567890abcdef/sandbox/processwrapper-sandbox/17/execroot/_main";
    assert!(guest::sandbox(Path::new(valid)).is_ok());
    for v in [
        valid.replace("/17/", "/x/"),
        valid.replace("processwrapper", "linux"),
        valid.replace("_main", "other"),
        valid.replace("/17/", "/017/"),
    ] {
        assert!(guest::sandbox(Path::new(&v)).is_err());
    }
}

#[test]
fn explicit_profile_only() {
    let d = digest(b"pilot");
    let selected = digest(b"worker");
    let roster = digest(b"reviewed");
    let p = json!({"format":"proven.iteration.v1","signed":false,"releaseCredit":false,
       "sealedSdk":{"format":"proven.sealed-sdk.v1","releaseCredit":false},
       "loopbackProbe":{"format":"proven.loopback-probe.v1","releaseCredit":false,"tools":{"peer.py":d}},
       "rattleTicket":{"format":PROFILE,"project":"hello","releaseCredit":false,"driverSha256":d,
        "rosterSha256":roster,"compilerSha256":selected,"projectionSha256":PROJECTION,"pristineSha256":PRISTINE,"graphSha256":GRAPH},"inputs":{"experiment.txt":digest(b"ticket-02\n"),"pilot.json":roster,"observed":d,"worker":selected}});
    assert!(guest::valid(&p, &d, &selected, &roster));
    assert!(!guest::valid(&p, &d, PRISTINE, &roster));
    assert!(!guest::valid(&p, &d, &selected, ORIGINAL_ROSTER));
    assert!(!guest::profile(&p, &d));
    for ptr in [
        "/signed",
        "/releaseCredit",
        "/sealedSdk",
        "/inputs/experiment.txt",
        "/inputs/pilot.json",
        "/inputs/worker",
        "/rattleTicket/driverSha256",
        "/rattleTicket/pristineSha256",
        "/rattleTicket/projectionSha256",
        "/rattleTicket/compilerSha256",
        "/rattleTicket/releaseCredit",
        "/loopbackProbe/tools/peer.py",
        "/rattleTicket/project",
    ] {
        let mut changed = p.clone();
        *changed.pointer_mut(ptr).unwrap() = json!(true);
        assert!(!guest::valid(&changed, &d, &selected, &roster), "{ptr}");
    }
    let mut changed = p.clone();
    changed["rattleAction"] = Value::Null;
    assert!(!guest::valid(&changed, &d, &selected, &roster));
    let mut changed = p.clone();
    changed["rustPeer"] =
        json!({"format":"proven.rust-peer.v1","project":"hello","releaseCredit":false});
    assert!(!guest::valid(&changed, &d, &selected, &roster));
}

#[test]
fn replay_every_driver_invocation_and_tamper() {
    let raw = fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../ticket/pilot.json")).unwrap();
    assert_eq!(digest(&raw), ROSTER);
    let roster: Value = serde_json::from_slice(&raw).unwrap();
    let mut history: Map<Files> = Map::new();
    let mut total = 0;
    let mut warm = 0;
    let mut failures = 0;
    for phase in ["cold", "changed", "broken", "repair", "control"] {
        for row in roster["views"][phase]["actions"].as_array().unwrap() {
            if row["action"].is_null() {
                continue;
            }
            let mut s = row["action"].clone();
            for name in ["outputs", "listed", "mnemonic", "label", "exit"] {
                s[name] = row[name].clone();
            }
            let mut input = json!({});
            for id in row["inputs"].as_array().unwrap() {
                let pair = &roster["files"][id.as_u64().unwrap() as usize];
                input[pair[0].as_str().unwrap()] = pair[1].clone();
            }
            s["inputs"] = input;
            let scope: Scope = serde_json::from_value(s).unwrap();
            let raw = &roster["commands"][row["command"].as_str().unwrap()];
            let mut words: Vec<String> = serde_json::from_value(raw.clone()).unwrap();
            if scope.mnemonic == "RattleLogic" {
                words.splice(..4, [DRIVER.into()]);
            }
            assert_eq!(fingerprint(&words).unwrap(), scope.argv_sha256);
            let hello = json!({"argvSha256":scope.argv_sha256});
            let mut p = Permit {
                hello: hello.clone(),
                phase: phase.into(),
                build: "8789b429-f481-4619-bf07-75ea0f203af1".into(),
                graph_sha256: GRAPH.into(),
                scope,
                seed: None,
            };
            if !p.scope.role.is_empty() {
                let role = &p.scope.role;
                let (yes, no) = cache::partition(role, &p.scope.outputs).unwrap();
                if matches!(phase, "cold" | "changed") {
                    history.insert(
                        format!("{phase}:{role}"),
                        yes.into_iter().chain(no).collect(),
                    );
                }
                if matches!(phase, "changed" | "broken" | "repair") {
                    let mut source = anonymous();
                    source.phase = if phase == "changed" {
                        "cold"
                    } else {
                        "changed"
                    }
                    .into();
                    source.role = role.clone();
                    for (k, v) in &history[&format!("{}:{role}", source.phase)] {
                        if k == "judged" {
                            source.excluded.insert(k.clone(), v.clone());
                            continue;
                        }
                        let mut stamp = dummy_stamp();
                        stamp.sha256 = v.0.clone();
                        stamp.size = v.1;
                        stamp.mode = 0o100400;
                        stamp.links = 1;
                        source.files.insert(k.clone(), stamp);
                    }
                    assert!(p.validate(&hello, &words).is_err());
                    p.seed = Some(source);
                    warm += 1;
                }
            }
            p.validate(&hello, &words).unwrap();
            failures += p.scope.exit;
            let original = p.scope.role.clone();
            p.scope.role = "wrong".into();
            assert!(p.validate(&hello, &words).is_err());
            p.scope.role = original;
            let modified = vec!["proof".to_owned(), "--untracked".into()];
            assert!(p.validate(&hello, &modified).is_err());
            let mut altered = words.clone();
            altered.push("--extra".into());
            assert!(p.validate(&hello, &altered).is_err());
            if let Some(seed) = p.seed.as_mut() {
                seed.phase = "broken".into();
                assert!(p.validate(&hello, &words).is_err());
            } else {
                p.seed = Some(anonymous());
                assert!(p.validate(&hello, &words).is_err());
            }
            total += 1;
        }
    }
    assert_eq!((total, warm, failures), (69, 8, 2));
}
