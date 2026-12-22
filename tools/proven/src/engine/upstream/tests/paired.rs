//! Inert fixtures for the paired CLI reader. No live operator, compiler or plan.
use super::*;
use crate::engine::peer::{Identity, Listener};
use serde_json::{Value, json};
use std::os::unix::fs::symlink;

fn command(dir: &Path, data: &[u8]) -> Receipt {
    let identity = Identity {
        pid: 7,
        parent: 1,
        start: 5,
        uid: 1001,
        gid: 1001,
        network: "unit".into(),
        pid_namespace: "unit".into(),
        mount: "unit".into(),
        user_namespace: "unit".into(),
        exe: "unit".into(),
        exe_sha256: digest(b"unit"),
        device: 1,
        inode: 1,
    };
    Receipt {
        memory: None,
        sequence: 2,
        previous_sha256: Some(digest(b"graph")),
        files: ["events.jsonl", "spawns.json", "stderr", "stdout"]
            .map(|k| {
                (
                    k.into(),
                    digest(if k == "spawns.json" { data } else { b"" }),
                )
            })
            .into(),
        inputs_sha256: digest(b"inputs"),
        role: Role::Upstream,
        invocation: "unit".into(),
        name: "example".into(),
        directory: dir.into(),
        stdout: dir.join("stdout"),
        stderr: dir.join("stderr"),
        metadata: dir.join("command.json"),
        events: dir.join("events.jsonl"),
        output: dir.join("spawns.json"),
        argv: vec![],
        cwd: dir.into(),
        environment: BTreeMap::new(),
        code: 0,
        start: "unit".into(),
        end: "unit".into(),
        start_ns: 0,
        stop_ns: 1,
        elapsed_ns: 1,
        plan_sha256: digest(b"unit"),
        observer: identity.clone(),
        peer: identity.clone(),
        client: identity.clone(),
        command: identity.clone(),
        server: identity,
        listener: Listener {
            family: "tcp".into(),
            address: "127.0.0.1:1234".into(),
            inode: 4,
        },
    }
}

fn plan() -> LinkedPlan {
    LinkedPlan {
        actions: BTreeMap::new(),
        required: Default::default(),
        checksum: digest(b"unit"),
        binary: "unit".into(),
    }
}

#[test]
fn paired_requires_both_observations_and_the_exact_command() -> io::Result<()> {
    let root = Scratch::new();
    let data = b"recorded";
    let pin = digest(data);
    let r = command(&root.0, data);
    let copy = r.directory.join("archived");
    fs::write(&copy, data)?;
    fs::write(&r.output, data)?;
    let mut held = Snapshot::default();
    let accept = |_: &[u8]| Ok(());
    assert!(held.paired(&r, accept).is_err());
    let mut foreign = Snapshot::default();
    foreign.verify(&copy, &pin, Role::Program)?;
    assert!(foreign.paired(&r, accept).is_err());
    assert!(
        held.verify(&copy, &digest(b"wrong"), Role::Upstream)
            .is_err()
    );
    held.verify(&copy, &pin, Role::Upstream)?;
    held.paired(&r, accept)?;
    for mode in 0..8 {
        let mut changed = r.clone();
        match mode {
            0 => changed.role = Role::Graph,
            1 => changed.sequence = 4,
            2 => changed.code = 1,
            3 => {
                changed.files.remove("stdout");
            }
            4 => {
                changed.files.insert("extra".into(), pin.clone());
            }
            5 => {
                changed.files.insert("spawns.json".into(), digest(b"other"));
            }
            6 => {
                changed.files.remove("stdout");
                changed.files.insert("replacement".into(), pin.clone());
            }
            _ => changed.output = copy.clone(),
        }
        assert!(
            held.paired(&changed, accept).is_err(),
            "misbound input {mode}"
        );
    }
    fs::write(&r.output, b"altered!")?;
    assert!(
        held.paired(&r, |_| -> io::Result<()> {
            panic!("unverified source reached decoder")
        })
        .is_err()
    );
    fs::write(&r.output, data)?;
    for changed in [b"altered!".as_slice(), b"recorde", b"recorded!"] {
        assert!(held.paired(&r, |_| fs::write(&r.output, changed)).is_err());
        fs::write(&r.output, data)?;
    }
    assert!(
        held.paired(&r, |_| {
            let other = r.directory.join("replacement");
            fs::write(&other, data)?;
            fs::rename(other, &r.output)
        })
        .is_err()
    );
    assert!(
        held.paired(&r, |_| {
            fs::remove_file(&r.output)?;
            symlink(&copy, &r.output)
        })
        .is_err()
    );
    fs::remove_file(&r.output)?;
    fs::hard_link(&copy, &r.output)?;
    assert!(held.paired(&r, accept).is_err());
    fs::remove_file(&r.output)?;
    fs::write(&r.output, data)?;
    assert!(
        held.paired(&r, |_| Err::<(), _>(bad("audit failure")))
            .is_err()
    );
    held.paired(&r, accept)?;
    Ok(())
}

#[test]
fn oversized_streams_do_not_produce_a_snapshot() -> io::Result<()> {
    let root = Scratch::new();
    let p = root.0.join("oversized");
    fs::File::create(&p)?.set_len((64 << 20) + 1)?;
    let pin = file_digest(&p)?;
    let mut held = Snapshot::default();
    held.verify(&p, &pin, Role::Upstream)?;
    assert!(held.bytes(Role::Upstream, &pin)?.is_none());
    assert!(held.verify(&p, &digest(b"wrong"), Role::Upstream).is_err());
    Ok(())
}

#[test]
fn product_handoff_accepts_only_the_same_live_borrows() -> io::Result<()> {
    let a = ProgramAuthority::paired_test_authority();
    let b = a.clone();
    let r = command(Path::new("/unit"), b"fixture");
    let other = r.clone();
    let p = plan();
    let q = plan();
    let item = || VerifiedProducts {
        authority: &a,
        command: &r,
        plan: &p,
        files: Digests::from([("fixture".to_owned(), digest(b"fixture"))]),
    };
    assert!(item().take(&b, &p, &r).is_err());
    assert!(item().take(&a, &q, &r).is_err());
    assert!(item().take(&a, &p, &other).is_err());
    assert_eq!(item().take(&a, &p, &r)?.len(), 1);
    Ok(())
}

#[test]
fn paired_checks_both_ledger_and_restore_constraints() -> io::Result<()> {
    let start = "2026-12-22T00:00:00Z";
    let inv = Invocation {
        workspace: "/unit".into(),
        invocation_id: "unit".into(),
        bazel: "unit".into(),
        start: start.into(),
        finish: "2026-12-22T00:00:01Z".into(),
        status: "SUCCESS".into(),
    };
    let compiler = digest(b"fixture");
    let p = plan();
    // Inert utility records isolate the dedicated hit checks from Rattle's
    // separate action grammar. No fixtures grant a worker enrollment.
    let rows = (0..56)
        .map(|i| {
            let path = if i == 0 {
                COMPILER.to_owned()
            } else {
                format!("file-{i}")
            };
            json!({
                "targetLabel":"@@rattle+//unit", "mnemonic":"Action", "commandArgs":[],
                "environmentVariables":[], "listedOutputs":[path], "inputs":[],
                "actualOutputs":[{"path":path,"symlinkTargetPath":"",
                    "digest":{"hash":compiler,"hashFunctionName":"SHA-256"}}],
                "cacheHit":true, "runner":"disk cache hit", "exitCode":0, "status":"",
                "metrics":{"startTime":start}
            })
        })
        .collect::<Vec<_>>();
    let encode = |list: &[Value]| -> io::Result<Vec<u8>> {
        let mut data = Vec::new();
        for row in list {
            serde_json::to_writer(&mut data, row)?;
            data.push(b'\n');
        }
        Ok(data)
    };
    let parse = |data: &[u8]| Ledger::paired(data, &p, &compiler, &inv);
    let complete = encode(&rows)?;
    let observed = parse(&complete)?;
    let pin = observed.projection()?;
    assert_eq!(observed.restored_projection(&compiler, &pin)?, pin);
    assert!(
        observed
            .restored_projection(&digest(b"other compiler"), &pin)
            .is_err()
    );
    assert!(observed.restored_projection(&compiler, PIN).is_err());
    let short = parse(&encode(&rows[..55])?)?;
    assert!(
        short
            .restored_projection(&compiler, &short.projection()?)
            .is_err()
    );
    let tmp = Scratch::new();
    let path = tmp.0.join("spawns.json");
    fs::write(&path, &complete)?;
    let (stream_pin, stream_outputs) = restored_products(&path, &p, &compiler, &pin)?;
    assert_eq!(stream_pin, pin);
    assert_eq!(stream_outputs, observed.products);
    let mut too_many = complete;
    too_many.extend(encode(&rows[..1])?);
    assert!(parse(&too_many).is_err());
    assert!(parse(&encode(&[rows[0].clone(), rows[0].clone()])?).is_err());
    let mut invalid = encode(&rows[..1])?;
    invalid.push(b'?');
    assert!(parse(&invalid).is_err());
    for (field, val) in [
        ("cacheHit", json!(false)),
        ("runner", json!("local")),
        ("targetLabel", json!("//app:other")),
        ("exitCode", json!(1)),
        ("status", json!("FAILED")),
        ("metrics", json!({"startTime":"yesterday"})),
        ("mnemonic", json!("Different")),
        ("listedOutputs", json!([])),
    ] {
        let mut changed = rows[0].clone();
        changed[field] = val;
        assert!(parse(&serde_json::to_vec(&changed)?).is_err(), "{field}");
    }
    let mut changed = rows;
    changed[1]["actualOutputs"][0]["digest"]["hash"] = json!(digest(b"changed"));
    assert!(
        parse(&encode(&changed)?)?
            .restored_projection(&compiler, &pin)
            .is_err()
    );
    Ok(())
}
