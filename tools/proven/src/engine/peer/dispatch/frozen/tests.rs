//! Local inert files and synthetic records. These tests cannot create a
//! production Session and never address an installed SDK or live sandbox.
use super::*;
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt;

struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Sample {
    _temp: Temp,
    root: PathBuf,
    cwd: File,
    epoch: Epoch,
    req: Request,
    rule: Rule,
}

fn mode(path: &Path, mode: u32) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

fn command(
    e: &Enrollment,
    inode: u64,
    runtime: bool,
    suffix: &str,
    role: &str,
    kind: &str,
) -> io::Result<(Request, Rule)> {
    let (owner, out) = if runtime {
        ("//runtime:runtime", scope::RUNTIME)
    } else {
        ("//app:demo", "bazel-out/k8-fastbuild/bin/app/demo")
    };
    let tests = suffix == ".tests.theorem";
    let primary = format!("{out}{suffix}");
    let mut argv = vec![
        DRIVER.to_owned(),
        role.to_owned(),
        "--output".to_owned(),
        primary.clone(),
    ];
    if tests {
        argv.push("--tests".into());
    }
    let req = Request {
        protocol: 1,
        nonce: digest(b"nonce"),
        pid: 44,
        start: 112,
        sandbox: 7,
        device: e.work_device,
        inode,
        executable: DRIVER.into(),
        driver_sha256: commission::DRIVER.into(),
        peer_pid: e.peer_pid,
        peer_start: e.peer_start,
        argv: argv.clone(),
    };
    let mut inputs = BTreeMap::from([(DRIVER.into(), false)]);
    for path in names().filter(|n| !kind.is_empty() && n.ends_with(kind)) {
        inputs.insert(path, false);
    }
    let rule = Rule {
        owner: if tests {
            format!("{owner}.tests")
        } else {
            owner.into()
        },
        spawn_sha256: hash(&argv)?,
        primary: primary.clone(),
        mnemonic: format!("Rattle{}{}", role[..1].to_uppercase(), &role[1..]),
        argv,
        inputs,
        outputs: BTreeMap::from([(primary, false)]),
        action_sha256: digest(b"action"),
    };
    Ok((req, rule))
}

impl Sample {
    fn new() -> io::Result<Self> {
        let base = std::env::temp_dir().join(broker::nonce()?);
        fs::create_dir(&base)?;
        let _temp = Temp(base.clone());
        let root = base.join("view");
        fs::create_dir(&root)?;
        let cwd = File::open(&root)?;
        let m = cwd.metadata()?;
        // Both trees use the same test tmpfs. Production enrollment rejects
        // this layout. Exercise the private file and link primitives directly.
        let mut enrollment = Enrollment {
            plan_sha256: digest(b"plan"),
            upstream_sha256: digest(b"upstream"),
            engine_sha256: commission::ENGINE.into(),
            products_sha256: digest(b"products"),
            cas_sha256: digest(b"cas"),
            project: "demo".into(),
            peer_pid: 4,
            peer_start: 29,
            uid: m.uid(),
            gid: m.gid(),
            sdk_device: m.dev(),
            sdk_mount: mount(&cwd)?,
            work_device: m.dev(),
            work_mount: mount(&cwd)?,
            members: BTreeMap::new(),
        };
        let mut files = BTreeMap::new();
        for path in names() {
            let pin = digest(path.as_bytes());
            let original = base.join("producer").join(&path);
            let target = base.join(cas_key(&pin)?);
            for p in [&original, &target] {
                fs::create_dir_all(p.parent().unwrap())?;
                fs::write(p, &path)?;
                mode(p, 0o444)?;
            }
            if path.ends_with(".contracts") {
                let local = root.join(&path);
                fs::create_dir_all(local.parent().unwrap())?;
                symlink(&original, local)?;
            }
            let source = Source::open(original, target, &pin, &enrollment)?;
            enrollment
                .members
                .insert(path.clone(), source.member.clone());
            files.insert(path, Arc::new(source));
        }
        let (req, rule) = command(
            &enrollment,
            m.ino(),
            false,
            ".theorem",
            "theorem",
            ".contracts",
        )?;
        let epoch = Epoch {
            pin: hash(&enrollment)?,
            enrollment,
            files,
        };
        Ok(Self {
            _temp,
            root,
            cwd,
            epoch,
            req,
            rule,
        })
    }

    fn call(&self) -> io::Result<Call> {
        let names = self.epoch.enrollment.selected(&self.rule, &self.req)?;
        self.epoch
            .prepare(&self.req, &self.rule, &self.cwd, self.root.clone(), &names)
    }

    fn seen(&self, call: &Call) -> io::Result<Digests> {
        call.check(&self.root, &self.rule, commission::DRIVER)?;
        let mut inputs = BTreeMap::from([(DRIVER.to_owned(), commission::DRIVER.to_owned())]);
        for key in self.rule.inputs.keys() {
            if let Some((pin, m)) = call.input(key)? {
                assert_eq!(m.len(), key.len() as u64);
                inputs.insert(key.clone(), pin.to_owned());
            }
        }
        call.walked();
        Ok(inputs)
    }
}

#[test]
fn current_program_roles_only() -> io::Result<()> {
    let s = Sample::new()?;
    let e = s.epoch.enrollment();
    for (runtime, suffix, role, kind) in [
        (true, ".rti", "interface", ""),
        (true, ".rtb", "bodies", ""),
        (false, ".rtb", "bodies", ""),
        (true, ".contracts", "contracts", ".contracts"),
        (true, ".typing", "typing", ".contracts"),
        (true, ".theorem", "theorem", ".contracts"),
        (true, ".tests.theorem", "theorem", ".contracts"),
        (false, ".theorem", "theorem", ".contracts"),
        (false, ".tests.theorem", "theorem", ".contracts"),
        (false, ".verdict", "verdict", ".theorem"),
    ] {
        let (req, rule) = command(e, s.req.inode, runtime, suffix, role, kind)?;
        let selected = e.selected(&rule, &req)?;
        assert_eq!(selected.len(), if kind.is_empty() { 0 } else { 7 });
        for case in 0..8 {
            let (mut q, mut r) = (req.clone(), rule.clone());
            match case {
                0 => q.peer_start += 1,
                1 => q.device += 1,
                2 => q.argv.push("--tests".into()),
                3 => r.owner = "@@rattle+//library/core:core".into(),
                4 => r.primary.push_str(".extra"),
                5 => r.mnemonic.push_str("Publish"),
                6 => {
                    r.inputs.insert(names().next().unwrap(), true);
                }
                _ => r.spawn_sha256 = digest(b"other"),
            }
            assert!(e.selected(&r, &q).is_err(), "case {case}");
        }
    }
    Ok(())
}

#[test]
fn private_links_only_and_two_observations() -> io::Result<()> {
    let s = Sample::new()?;
    let call = s.call()?;
    let observed = s.seen(&call)?;
    assert_eq!(observed.len(), 8);
    assert_eq!(s.seen(&call)?, observed);
    assert!(s.seen(&call).is_err());
    assert!(call.input("app/Lib.rt")?.is_none());
    assert!(
        call.input(&format!("{LIBRARY}/core/core.tests.theorem"))?
            .is_none()
    );
    assert!(
        call.input(&format!("{LIBRARY}/core/core.theorem"))?
            .is_none()
    );
    assert!(s.call().is_err());
    let rows = call.complete(&s.epoch)?;
    assert_eq!(rows.len(), 7);
    for row in rows {
        assert_eq!(fs::read_link(s.root.join(&row.member))?, row.target);
        assert!(row.original.symlink_metadata()?.is_file());
        assert_eq!(file_digest(&row.original)?, row.sha256);
        assert_eq!(file_digest(&row.target)?, row.sha256);
        assert_eq!(row.active, row.after);
        assert_ne!(row.before.link.key(), row.active.link.key());
    }
    Ok(())
}

#[test]
fn reject_nonprivate_parents_and_preexisting_substitution_before_any_write() -> io::Result<()> {
    for case in 0..7 {
        let s = Sample::new()?;
        let first = names().next().unwrap();
        let victim = format!("{LIBRARY}/std/std.contracts");
        let p = s.root.join(&victim);
        let source = &s.epoch.files[&victim];
        match case {
            0 => mode(p.parent().unwrap(), 0o777)?,
            1 => {
                fs::remove_file(&p)?;
                symlink(&source.target, &p)?;
            }
            2 => {
                fs::remove_file(&p)?;
                fs::copy(&source.original, &p)?;
            }
            3 => {
                let parent = p.parent().unwrap();
                fs::remove_file(&p)?;
                fs::remove_dir(parent)?;
                symlink(source.original.parent().unwrap(), parent)?;
            }
            4 => fs::hard_link(&p, s.root.join("alias"))?,
            5 => {
                let second = s.root.join("alias");
                symlink(&source.original, &second)?;
                fs::remove_file(&p)?;
                symlink(second, &p)?;
            }
            _ => {
                fs::remove_file(&p)?;
                symlink(&s.epoch.files[&first].original, &p)?;
            }
        }
        assert!(s.call().is_err(), "case {case}");
        assert_eq!(
            fs::read_link(s.root.join(&first))?,
            s.epoch.files[&first].original
        );
        assert_eq!(file_digest(&source.original)?, source.member.sha256);
    }
    Ok(())
}

#[test]
fn changed_source_link_inode_parent_and_epoch_fail_closed() -> io::Result<()> {
    for case in 0..9 {
        let mut s = Sample::new()?;
        let first = names().next().unwrap();
        let call = s.call()?;
        s.seen(&call)?;
        let path = s.root.join(&first);
        let row = &s.epoch.files[&first];
        match case {
            0 => {
                fs::remove_file(&path)?;
                symlink(&row.target, &path)?;
            }
            1 => {
                fs::remove_file(&path)?;
                symlink(&row.original, &path)?;
            }
            2 => mode(&row.target, 0o644)?,
            3 => {
                fs::remove_file(&row.original)?;
                fs::copy(&row.target, &row.original)?;
            }
            4 => {
                fs::remove_file(&row.target)?;
                fs::copy(&row.original, &row.target)?;
            }
            5 => fs::hard_link(&row.target, s.root.join("alias"))?,
            6 => mode(path.parent().unwrap(), 0o777)?,
            7 => {
                s.seen(&call)?;
                s.epoch.pin = digest(b"other epoch");
            }
            _ => (),
        }
        if case < 7 {
            assert!(s.seen(&call).is_err(), "case {case}");
        }
        assert!(call.complete(&s.epoch).is_err(), "case {case}");
    }
    Ok(())
}

fn authority(e: &Enrollment) -> (Digests, Digests) {
    let mut cas = Digests::new();
    let mut products = Digests::new();
    for (name, member) in &e.members {
        products.insert(name.to_owned(), member.sha256.clone());
        cas.insert(cas_key(&member.sha256).unwrap(), member.sha256.clone());
    }
    (cas, products)
}

#[test]
fn explicit_unsigned_profile_and_both_receipts() -> io::Result<()> {
    let s = Sample::new()?;
    let (cas, products) = authority(s.epoch.enrollment());
    let data = json!({"signed":false,"releaseCredit":false,
    "sealedSdk":{"format":"proven.sealed-sdk.v1","releaseCredit":false},
    "rustPeer":{"format":"proven.rust-peer.v1","releaseCredit":false,"project":"demo"},
    "workerProgram":{"format":"proven.worker-program.v1","releaseCredit":false,"signed":false,
        "immutableLibrary":true,"engineSha256":commission::ENGINE,"clientSha256":commission::DRIVER,
        "cacheManifestSha256":digest(b"manifest"),"componentsSha256":digest(b"components"),
        "upstreamProjectionSha256":digest(b"projection"),"libraryLockSha256":digest(b"lock"),
        "coldReceiptSha256":digest(b"cold"),"restoreReceiptSha256":digest(b"restore")
    }});
    let plan = &data["workerProgram"];
    let library = json!({"format":"proven.worker-library.v1","releaseCredit":false,
        "workerSha256":plan["componentsSha256"],"compilerSha256":plan["clientSha256"],
        "cacheSha256":digest(b"archive"),"cacheManifestSha256":plan["cacheManifestSha256"],
        "engineSha256":plan["engineSha256"],"upstreamProjectionSha256":plan["upstreamProjectionSha256"],
        "coldReceiptSha256":plan["coldReceiptSha256"],"restoreReceiptSha256":plan["restoreReceiptSha256"],
        "library":{"proof-products.json":products}
    });
    let cache = json!({"archiveSha256":library["cacheSha256"],"files":cas});
    let valid = |data: &Value| profile(data, commission::ENGINE, "demo");
    valid(&data)?;
    authorized(plan, &cache, &library, &cas, &products)?;
    for key in [
        "signed",
        "releaseCredit",
        "sealedSdk",
        "rustPeer",
        "workerProgram",
    ] {
        let mut v = data.clone();
        v[key] = Value::Null;
        assert!(valid(&v).is_err(), "{key}");
    }
    for key in [
        "workerCommission",
        "workerRestoration",
        "rattleAction",
        "rattleTicket",
    ] {
        let mut v = data.clone();
        v[key] = Value::Null;
        assert!(valid(&v).is_err(), "{key}");
    }
    for key in plan.as_object().unwrap().keys() {
        let mut v = data.clone();
        v["workerProgram"][key] = Value::Null;
        assert!(valid(&v).is_err(), "{key}");
    }
    for key in library.as_object().unwrap().keys() {
        let mut v = library.clone();
        v[key] = Value::Null;
        assert!(
            authorized(plan, &cache, &v, &cas, &products).is_err(),
            "{key}"
        );
    }
    let mut stale = products.clone();
    stale.insert(names().next().unwrap(), digest(b"wrong"));
    assert!(authorized(plan, &cache, &library, &cas, &stale).is_err());
    let mut wrong = cas.clone();
    wrong.pop_first();
    assert!(authorized(plan, &cache, &library, &wrong, &products).is_err());
    Ok(())
}

#[test]
fn source_requires_exact_bytes_kind_mount_and_owner() -> io::Result<()> {
    let s = Sample::new()?;
    let source = s.epoch.files.values().next().unwrap();
    let check = |e: &Enrollment, pin: &str| {
        Source::open(source.original.clone(), source.target.clone(), pin, e)
    };
    let valid = s.epoch.enrollment();
    let pin = &source.member.sha256;
    assert!(check(valid, &digest(b"wrong")).is_err());
    for case in 0..6 {
        let mut e = valid.clone();
        match case {
            0 => e.sdk_device += 1,
            1 => e.work_device += 1,
            2 => e.sdk_mount += 1,
            3 => e.work_mount += 1,
            4 => e.uid += 1,
            _ => e.gid += 1,
        }
        assert!(check(&e, pin).is_err(), "case {case}");
    }
    mode(&source.target, 0o644)?;
    assert!(check(valid, pin).is_err());
    fs::write(
        &source.target,
        vec![b'x'; source.member.installed.bytes as usize],
    )?;
    mode(&source.target, 0o444)?;
    assert!(check(valid, pin).is_err());
    fs::remove_file(&source.target)?;
    symlink(&source.original, &source.target)?;
    assert!(check(valid, pin).is_err());
    Ok(())
}

#[test]
fn audit_requires_all_and_only_spent_bindings() -> io::Result<()> {
    let s = Sample::new()?;
    let call = s.call()?;
    let inputs = s.seen(&call)?;
    assert_eq!(s.seen(&call)?, inputs);
    let mut rows = call.complete(&s.epoch)?;
    // Convert temporary test paths to the exact recorded wire spelling.
    for row in &mut rows {
        row.original = custody::exec()?.join(&row.member);
        row.target = Path::new(CACHE).join(cas_key(&row.sha256)?);
        row.before.link.bytes = row.original.as_os_str().len() as u64;
        row.active.link.bytes = row.target.as_os_str().len() as u64;
        row.after = row.active.clone();
    }
    let audit = |r: &[Binding], files: &Digests| {
        audit_bindings(Some(s.epoch.enrollment()), &s.rule, &s.req, files, r)
    };
    audit(&rows, &inputs)?;
    let encoded = encode(&rows)?;
    assert_eq!(parse::<Vec<Binding>>(&encoded)?, rows);
    let mut extra = serde_json::to_value(&rows)?;
    extra[0]["after"]["unexpected"] = json!(true);
    assert!(serde_json::from_value::<Vec<Binding>>(extra).is_err());
    assert!(audit(&[], &inputs).is_err());
    assert!(audit_bindings(None, &s.rule, &s.req, &inputs, &rows).is_err());
    audit_bindings(None, &s.rule, &s.req, &inputs, &[])?;
    for case in 0..17 {
        let mut changed = rows.clone();
        let r = &mut changed[0];
        let mut files = inputs.clone();
        match case {
            0 => r.before.link.inode = r.active.link.inode,
            1 => r.after.link.inode += 1,
            2 => r.before.file.inode += 1,
            3 => r.active.file.inode += 1,
            4 => r.before.parent.mode |= 0o002,
            5 => r.target.push(".."),
            6 => r.original = r.target.clone(),
            7 => r.sha256 = digest(b"bad"),
            8 => r.epoch_sha256 = digest(b"bad"),
            9 => r.action_sha256 = digest(b"bad"),
            10 => r.request_sha256 = digest(b"bad"),
            11 => changed.swap(0, 1),
            12 => {
                changed.remove(1);
            }
            13 => changed.push(changed[0].clone()),
            14 => {
                files.remove(&r.member);
            }
            15 => {
                files.insert(r.member.clone(), digest(b"bad"));
            }
            _ => {
                files.insert(format!("{LIBRARY}/core/core.theorem"), digest(b"extra"));
            }
        }
        assert!(audit(&changed, &files).is_err(), "case {case}");
    }
    Ok(())
}

#[test]
fn epoch_is_bound_to_absolute_identity_full_maps_and_precise_run() -> io::Result<()> {
    use crate::engine::peer::{Identity, Listener};
    let mut e = Sample::new()?.epoch.enrollment;
    // Detached receipt replay needs no guest. Give the synthetic SDK a
    // separate device and mount, just as required of a real live epoch.
    e.sdk_device += 1;
    e.sdk_mount += 1;
    for member in e.members.values_mut() {
        member.installed.device = e.sdk_device;
    }
    let (mut cas, mut products) = authority(&e);
    let other = digest(b"unselected");
    cas.insert(cas_key(&other)?, other.clone());
    products.insert(
        "bazel-out/k8-fastbuild/bin/runtime/runtime.rti".into(),
        other,
    );
    e.cas_sha256 = commitment(&cas)?;
    e.products_sha256 = commitment(&products)?;
    let task = Identity {
        pid: e.peer_pid,
        start: e.peer_start,
        parent: 0,
        uid: e.uid,
        gid: e.gid,
        network: "net:[7]".into(),
        pid_namespace: "pid:[4]".into(),
        mount: "mnt:[2]".into(),
        user_namespace: "user:[8]".into(),
        exe: CLI.into(),
        exe_sha256: digest(b"test"),
        device: e.sdk_device,
        inode: 3,
    };
    // Unused fields are placeholders. The full command audit is separate.
    let upstream = Receipt {
        memory: None,
        sequence: 2,
        previous_sha256: Some(digest(b"previous")),
        files: Digests::from([("spawns.json".into(), digest(b"spawns"))]),
        inputs_sha256: digest(b"inputs"),
        role: Role::Upstream,
        invocation: "fixture".into(),
        name: e.project.clone(),
        directory: "test".into(),
        stdout: "stdout".into(),
        stderr: "stderr".into(),
        metadata: "metadata".into(),
        events: "events".into(),
        output: "spawns.json".into(),
        argv: vec![],
        cwd: "test".into(),
        environment: BTreeMap::new(),
        code: 0,
        start: "start".into(),
        end: "end".into(),
        start_ns: 1,
        stop_ns: 2,
        elapsed_ns: 1,
        plan_sha256: e.plan_sha256.clone(),
        observer: task.clone(),
        peer: task.clone(),
        client: task.clone(),
        command: task.clone(),
        server: task,
        listener: Listener {
            family: "tcp".into(),
            address: "127.0.0.1".into(),
            inode: 4,
        },
    };
    e.upstream_sha256 = upstream.stamp_hash()?;
    let plan = &e.plan_sha256;
    e.check(plan, &upstream, commission::ENGINE, &cas, &products)?;
    assert_eq!(parse::<Enrollment>(&encode(&e)?)?, e);
    for case in 0..15 {
        let (mut changed, mut cas, mut products, mut run) =
            (e.clone(), cas.clone(), products.clone(), upstream.clone());
        let entry = changed.members.values_mut().next().unwrap();
        match case {
            0 => changed.sdk_device = changed.work_device,
            1 => changed.sdk_mount = changed.work_mount,
            2 => entry.producer.inode = 0,
            3 => entry.installed.mode = 0o100644,
            4 => entry.installed.links = 2,
            5 => changed.uid += 1,
            6 => changed.peer_start += 1,
            7 => changed.upstream_sha256 = digest(b"stale"),
            8 => run.role = Role::Program,
            9 => run.invocation.push('x'),
            10 => {
                cas.remove(&cas_key(&digest(b"unselected"))?);
            }
            11 => {
                products.remove("bazel-out/k8-fastbuild/bin/runtime/runtime.rti");
            }
            12 => {
                changed.members.pop_first();
            }
            13 => entry.producer.bytes += 1,
            _ => changed.engine_sha256 = digest(b"changed"),
        }
        assert!(
            changed
                .check(plan, &run, commission::ENGINE, &cas, &products)
                .is_err(),
            "case {case}"
        );
    }
    Ok(())
}
