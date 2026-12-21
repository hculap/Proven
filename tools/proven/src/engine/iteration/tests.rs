//! Data-only replay of first-generation loopback captures. Peer identity
//! and UTC envelope bounds here are synthetic fixtures. Live tests must
//! exercise the separate supervisor and enrolled transport.
use super::*;
use peer::{Identity, Listener};
use serde_json::Value;

fn envelope(dir: &Path, role: Role, input: &Inputs, seq: u64) -> io::Result<Receipt> {
    let command: Value = serde_json::from_slice(&fs::read(dir.join("command.json"))?)?;
    let transport: Value = serde_json::from_slice(&fs::read(dir.join("transport.json"))?)?;
    let argv: Vec<String> = serde_json::from_value(command["argv"].clone())?;
    let invocation = argv
        .iter()
        .find_map(|s| s.strip_prefix("--invocation_id="))
        .unwrap()
        .to_owned();
    let identity = Identity {
        pid: transport["server"]["server_pid"].as_u64().unwrap() as u32,
        start: 0,
        parent: 1,
        uid: 0,
        gid: 0,
        network: "unit".into(),
        pid_namespace: "unit".into(),
        mount: "unit".into(),
        user_namespace: "unit".into(),
        exe: "unit".into(),
        exe_sha256: digest(b"unit"),
        device: 0,
        inode: 0,
    };
    let output = if role == Role::Graph {
        "program.json"
    } else {
        "spawns.json"
    };
    let files = ["stdout", "stderr", "events.jsonl", output]
        .into_iter()
        .map(|k| Ok((k.into(), file_digest(&dir.join(k))?)))
        .collect::<io::Result<Digests>>()?;
    Ok(Receipt {
        sequence: seq,
        previous_sha256: None,
        files,
        inputs_sha256: digest(&serde_json::to_vec(input)?),
        role,
        invocation,
        name: "hello".into(),
        directory: Path::new("/result").join(dir.file_name().unwrap()),
        stdout: dir.join("stdout"),
        stderr: dir.join("stderr"),
        events: dir.join("events.jsonl"),
        output: dir.join(output),
        metadata: dir.join("command.json"),
        argv,
        cwd: MODULE.into(),
        environment: BTreeMap::new(),
        code: command["exit"].as_i64().unwrap() as i32,
        start: "2026-12-21T00:00:00Z".into(),
        end: "2026-12-21T23:59:59Z".into(),
        start_ns: 0,
        stop_ns: 0,
        elapsed_ns: 0,
        plan_sha256: digest(b"unit"),
        observer: identity.clone(),
        peer: identity.clone(),
        command: identity.clone(),
        server: identity.clone(),
        client: identity,
        listener: Listener {
            family: "unit".into(),
            address: transport["server"]["address"].as_str().unwrap().into(),
            inode: 0,
        },
        memory: None,
    })
}

fn stage(source: &Path, dest: &Path, files: &[&str]) -> io::Result<()> {
    directory(dest)?;
    for file in files {
        fs::copy(source.join(file), dest.join(file))?;
    }
    Ok(())
}

#[test]
#[ignore = "set PROVEN_RETAINED_CAPTURE to verified sealed loopback evidence/result"]
fn hosted() -> io::Result<()> {
    let source = PathBuf::from(std::env::var_os("PROVEN_RETAINED_CAPTURE").unwrap());
    let tmp = std::env::temp_dir().join(invoke::uuid()?);
    directory(&tmp)?;
    let mut audit = Audit::default();
    let mut changed_after_read = Audit::default();
    let mut seq = 1;
    let compiler = "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0";
    let library = include_bytes!("../../../../../toolchain/library.lock.json");
    let cache = "73224be9ac00616921adaba4f16662fdeb6af268c43043a68acbc4e3df792ef8";
    for view in ["baseline", "edited", "broken", "repair"] {
        let link = tmp.join(view);
        directory(&link)?;
        let graph = source.join(format!("{view}-graph"));
        let inputs: Inputs =
            serde_json::from_slice(&fs::read(source.join(format!("{view}.inputs.json")))?)?;
        let profile =
            LinkedProfile::pinned("hello", compiler, library, Some(cache), inputs.clone())?;
        stage(
            &graph,
            &link.join("graph"),
            &["program.json", "events.jsonl", "stdout", "stderr"],
        )?;
        let query = envelope(&graph, Role::Graph, &inputs, seq)?;
        if view == "edited" {
            // A valid envelope digest cannot turn a changed publication rule
            // into the previously authenticated parse.
            let mut altered: Value =
                serde_json::from_slice(&fs::read(graph.join("program.json"))?)?;
            let publish = altered["actions"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|a| a["mnemonic"] == "RattlePublish")
                .unwrap();
            publish["arguments"][2] = Value::String("true".into());
            let bytes = serde_json::to_vec(&altered)?;
            let dir = link.join("changed-rule");
            stage(&graph, &dir, &["events.jsonl", "stdout", "stderr"])?;
            fs::write(dir.join("program.json"), &bytes)?;
            let mut other = query.clone();
            other.files.insert("program.json".into(), digest(&bytes));
            assert!(audit.analyze(&other, &dir, &profile).is_err());

            // Identical graph bytes cannot substitute for a new file list.
            let mut added = inputs.clone();
            added
                .get_mut("app")
                .unwrap()
                .insert("src/extra.rt".into(), digest(b"extra"));
            let mut other = query.clone();
            other.inputs_sha256 = digest(&serde_json::to_vec(&added)?);
            let extra = LinkedProfile::pinned("hello", compiler, library, Some(cache), added)?;
            assert!(audit.analyze(&other, &graph, &extra).is_err());
        }
        let mut wrong = query.clone();
        wrong
            .files
            .insert("program.json".into(), digest(b"wrong command"));
        assert!(audit.analyze(&wrong, &graph, &profile).is_err());
        let mut wrong = query.clone();
        wrong.inputs_sha256 = digest(b"other project");
        assert!(audit.analyze(&wrong, &graph, &profile).is_err());
        assert!(audit.advance(&query, &graph, &profile).is_err());
        audit.analyze(&query, &graph, &profile)?;
        assert!(audit.analyze(&query, &graph, &profile).is_err());
        seq += 1;
        if view == "baseline" {
            let dir = source.join("upstream");
            let r = envelope(&dir, Role::Upstream, &inputs, seq)?;
            changed_after_read.analyze(&query, &link.join("graph"), &profile)?;
            changed_after_read.advance(&r, &dir, &profile)?;
            let invocation = audit.advance(&r, &dir, &profile)?;
            let b = Build {
                workspace: Path::new(MODULE),
                home: Path::new(HOME),
                evidence: &source,
                tools: Tools::Installed {
                    sdk: Path::new("/sdk"),
                    manifest_sha256: "fixture",
                },
                name: "hello",
                compiler_sha256: compiler,
                library_lock: library,
                cache_archive_sha256: Some(cache),
                inputs: &inputs,
            };
            let restored =
                upstream::reconcile(&b, audit.plan()?, invocation, Digests::new(), None)?;
            assert_eq!((restored.executed, restored.reused), (0, 56));
            seq += 1;
        }
        let dir = source.join(view);
        stage(
            &dir,
            &link.join("program"),
            &["events.jsonl", "spawns.json", "stderr", "stdout"],
        )?;
        if view != "broken" {
            stage(&dir, &link.join("products"), &["hello", "hello.verdict"])?;
        }
        let row = envelope(&dir, Role::Program, &inputs, seq)?;
        if view == "baseline" {
            changed_after_read.advance(&row, &link.join("program"), &profile)?;
            let path = link.join("graph/program.json");
            let original = fs::read(&path)?;
            let mut changed = original.clone();
            changed.push(b' ');
            fs::write(&path, changed)?;
            assert!(matches!(
                changed_after_read.decide(&link, &profile, &row, Digests::new(), Snapshot::default()),
                Err(e) if e.to_string().contains("graph changed after analysis")
            ));
            fs::write(path, original)?;
        }
        let mut changed_session = row.clone();
        changed_session.plan_sha256 = digest(b"other session");
        assert!(
            audit
                .advance(&changed_session, &link.join("program"), &profile)
                .is_err()
        );
        audit.advance(&row, &link.join("program"), &profile)?;
        match audit.decide(&link, &profile, &row, Digests::new(), Snapshot::default())? {
            Decision::Built(p) => {
                assert_ne!(view, "broken");
                assert_eq!(p.actions.len(), if view == "baseline" { 11 } else { 5 });
            }
            Decision::Failed(e) => {
                assert_eq!(view, "broken");
                assert!(e.transcript.contains("app/proofs/Lib.antt:9:41"));
            }
        }
        seq += 1;
    }
    fs::remove_dir_all(&tmp)
}
