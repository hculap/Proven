use super::*;
fn fleet(name: &str) -> io::Result<Fleet> {
    let hash = digest(&fs::read(ENGINE)?);
    let guard = boundary::lab(&hash)?;
    assert!(
        Fleet::new(name, &hash, guard.user).is_err(),
        "an unenrolled owner must refuse"
    );
    Fleet::open(name, guard)
}
fn site(id: u32) -> io::Result<File> {
    let path = Path::new(BASE).join(format!("{id}/execroot/_main"));
    fs::create_dir_all(&path)?;
    File::open(path)
}
fn words(role: &str) -> Vec<String> {
    let name = role.split('.').next().unwrap();
    let mut args = vec![
        DRIVER.to_owned(),
        if role.ends_with(".verdict") {
            "verdict".into()
        } else {
            "theorem".into()
        },
        "--crate-name".into(),
        name.into(),
        "--output".into(),
        format!("bazel-out/k8-fastbuild/bin/app/{role}"),
    ];
    if role.ends_with(".tests.theorem") {
        args.push("--tests".into())
    }
    args
}
fn spin<T>(mut f: impl FnMut() -> io::Result<Option<T>>) -> io::Result<T> {
    let start = Instant::now();
    loop {
        if let Some(value) = f()? {
            return Ok(value);
        }
        assert!(
            start.elapsed() < Duration::from_secs(8),
            "observer never settled"
        );
        std::thread::sleep(Duration::from_micros(100));
    }
}
fn start(s: &mut Fleet, role: &str, n: u32) -> io::Result<Offer> {
    let ticket = s.ensure(role, &words(role))?;
    s.enter(&ticket, n, &site(n)?, &format!("{n:064x}"))?;
    let entered = spin(|| s.poll_entered(&ticket))?;
    assert_eq!(
        entered.answer,
        format!("504102{:02x}{n:064x}", ticket.ticket)
    );
    assert!(s.pids().contains(&entered.identity.pid));
    Ok(ticket)
}
fn result(s: &mut Fleet, offer: &Offer, empty: bool) -> io::Result<Trace> {
    s.release(offer)?;
    let value = spin(|| s.poll_returned(offer))?;
    let trace = s.finish(offer, empty)?;
    assert_eq!(trace.returned, value);
    assert_eq!(trace.offer, *offer);
    assert_eq!(
        trace.go,
        format!("504702{:02x}{}", offer.ticket, trace.nonce)
    );
    assert_eq!(
        trace.token,
        format!("{:02x}{:08x}{}", offer.ticket, trace.sandbox, trace.nonce)
    );
    let bytes = serde_json::to_vec(&trace)?;
    assert_eq!(serde_json::from_slice::<Trace>(&bytes)?, trace);
    Ok(trace)
}
fn one(s: &mut Fleet, role: &str, n: u32, empty: bool) -> io::Result<Trace> {
    let ticket = start(s, role, n)?;
    result(s, &ticket, empty)
}

fn baseline() -> io::Result<BTreeSet<u32>> {
    let id = std::process::id();
    assert!(
        fs::read_to_string(format!("/proc/self/task/{id}/children"))?
            .trim()
            .is_empty()
    );
    boundary::names(Path::new("/proc/self/fd"))
}
fn clean(before: &BTreeSet<u32>) -> io::Result<()> {
    assert_eq!(before, &baseline()?);
    for e in fs::read_dir(ROOT)? {
        let p = e?.path();
        if p.symlink_metadata()?.is_symlink() {
            fs::remove_file(p)?
        } else {
            fs::remove_dir_all(p)?
        }
    }
    Ok(())
}
fn chain() -> io::Result<()> {
    let mut s = fleet("hello")?;
    let mut previous = None;
    let mut identity = None;
    let name = "hello.theorem";
    for i in 1u32..=8 {
        let t = one(&mut s, name, i, false)?;
        assert_eq!(t.previous_sha256, previous);
        previous = Some(fingerprint(&t)?);
        if i == 1 {
            identity = Some(t.entered.identity.clone())
        }
        assert_eq!(t.offer.ticket, ((i - 1) % 7 + 1) as u8);
        assert_eq!(t.offer.generation, ((i - 1) / 7 + 1) as u64);
        assert_eq!(t.stopped.is_some(), i == 7);
        if i == 7 {
            assert!(s.idle()?.is_empty());
            assert!(s.pids().is_empty());
            assert_eq!(t.stopped.as_ref().unwrap().requests, 7);
            assert!(!Path::new(&format!("/proc/{}", t.entered.identity.pid)).exists());
        } else {
            let idle = s.idle()?;
            for (role, row) in &idle {
                let hash = digest(&fs::read(ENGINE)?);
                let project = role.split('.').next().unwrap();
                let same = |state: &Idle| {
                    witness(
                        std::process::id(),
                        s.guard.user,
                        project,
                        role,
                        state,
                        &hash,
                    )
                };
                same(row)?;
                for mode in 0..11 {
                    let mut changed = row.clone();
                    let id = &mut changed.identity;
                    match mode {
                        0 => id.thread += 77,
                        1 => id.pipes[0] += 1,
                        2 => id.start += 1,
                        3 => id.idle_fd = id.pid_fd,
                        4 => id.pid_fd = id.proc_fd,
                        5 => id.argv_sha256 = "b".repeat(64),
                        6 => id.compiler_sha256 = "c".repeat(64),
                        7 => id.owner_pid += 1,
                        8 => id.inode += 1,
                        9 => id.proc_fd = id.pid_fd,
                        10 => id.owner_fds.swap(0, 1),
                        _ => unreachable!(),
                    }
                    assert!(same(&changed).is_err(), "unexpected success {mode}");
                }
                println!(
                    "witness {role} {} {} 11 refusals",
                    row.generation, row.number
                );
            }

            assert_eq!(Some(idle[name].last_sha256.clone()), previous);
            assert_eq!(idle[name].identity == *identity.as_ref().unwrap(), i < 7);
        }
    }
    let stopped = s.retire()?;
    assert_eq!(stopped.len(), 1);
    assert_eq!(stopped[0].requests, 1);
    assert_eq!(stopped[0].exit, 0);
    assert!(s.idle()?.is_empty());
    println!("PASS 7 turns, retirement, fresh generation, trace chain and u8 zero stop");
    Ok(())
}
fn concurrent() -> io::Result<()> {
    let mut s = fleet("admit")?;
    let a = start(&mut s, "admit.theorem", 101)?;
    let b = start(&mut s, "admit.tests.theorem", 102)?;
    let c = start(&mut s, "admit.verdict", 103)?;
    assert_eq!(s.pids().len(), 3);
    for x in [&a, &b, &c] {
        s.release(x)?
    }
    for x in [&c, &a, &b] {
        let value = spin(|| s.poll_returned(x))?;
        let t = s.finish(x, false)?;
        assert_eq!(t.returned, value);
    }
    let idle = s.idle()?;
    for (role, row) in &idle {
        let hash = digest(&fs::read(ENGINE)?);
        let project = role.split('.').next().unwrap();
        let same = |state: &Idle| {
            witness(
                std::process::id(),
                s.guard.user,
                project,
                role,
                state,
                &hash,
            )
        };
        same(row)?;
        for mode in 0..11 {
            let mut changed = row.clone();
            let id = &mut changed.identity;
            match mode {
                0 => id.thread += 77,
                1 => id.pipes[0] += 1,
                2 => id.start += 1,
                3 => id.idle_fd = id.pid_fd,
                4 => id.pid_fd = id.proc_fd,
                5 => id.argv_sha256 = "b".repeat(64),
                6 => id.compiler_sha256 = "c".repeat(64),
                7 => id.owner_pid += 1,
                8 => id.inode += 1,
                9 => id.proc_fd = id.pid_fd,
                10 => id.owner_fds.swap(0, 1),
                _ => unreachable!(),
            }
            assert!(same(&changed).is_err(), "unexpected success {mode}");
        }
        println!(
            "witness {role} {} {} 11 refusals",
            row.generation, row.number
        );
    }

    let mut seen = BTreeSet::new();
    for state in idle.values() {
        let id = &state.identity;
        for fd in id
            .owner_fds
            .into_iter()
            .chain([id.pid_fd, id.idle_fd, id.proc_fd])
        {
            assert!(seen.insert(fd));
        }
    }
    assert_eq!(seen.len(), 18);
    let next = one(&mut s, "admit.tests.theorem", u32::MAX, true)?;
    assert!(next.empty_test && next.stopped.is_some());
    assert_eq!(s.idle()?.len(), 2);
    let after = one(&mut s, "admit.tests.theorem", 104, false)?;
    assert_eq!(after.offer.generation, 2);
    assert_eq!(after.previous_sha256, Some(fingerprint(&next)?));
    assert_ne!(after.entered.identity.pid, next.entered.identity.pid);
    assert_eq!(s.retire()?.len(), 3);
    println!(
        "PASS simultaneous independent roles, descriptor uniqueness, empty-test retirement and u32 maximum"
    );
    Ok(())
}
fn success(name: &str) -> io::Result<()> {
    let mut s = fleet(name)?;
    let role = format!("{name}.theorem");
    let r = one(&mut s, &role, 42, false)?;
    match name {
        "goodwarn" => assert_eq!(r.returned.stderr_hex, encode(b"real warning\n")),
        "failure" => {
            assert_eq!(r.returned.exit, 1);
            let bytes = b"pre\x00tail\xff\n";
            assert_eq!(r.returned.stderr_hex, encode(bytes));
            assert_eq!(r.stopped.unwrap().stderr_sha256, digest(bytes));
            assert!(s.pids().is_empty());
        }
        "limit" => assert_eq!(r.returned.stderr_hex.len(), 2 * DIAGNOSTIC_LIMIT),
        _ => assert!(r.returned.stderr_hex.is_empty()),
    }
    s.retire()?;
    println!("PASS positive {name}");
    Ok(())
}
fn negative(name: &str) -> io::Result<()> {
    let mut s = fleet(name)?;
    let role = format!("{name}.theorem");
    let mut attempt = || -> io::Result<()> {
        match name {
            "foreign_entry" => {
                std::os::unix::fs::symlink("/tmp", Path::new(ROOT).join(&role))?;
                s.ensure(&role, &words(&role))?;
            }
            "stale_idle" => {
                let d = Path::new(ROOT).join(&role);
                fs::create_dir(&d)?;
                fs::write(d.join("old"), b"stale")?;
                s.ensure(&role, &words(&role))?;
            }
            "changed_mode" => {
                use std::os::unix::fs::PermissionsExt;
                let d = Path::new(ROOT).join(&role);
                fs::create_dir(&d)?;
                fs::set_permissions(d, fs::Permissions::from_mode(0o755))?;
                s.ensure(&role, &words(&role))?;
            }
            "overlap" => {
                let _ = start(&mut s, &role, 41)?;
                let b = "overlap.tests.theorem";
                let x = s.ensure(b, &words(b))?;
                s.enter(&x, 41, &site(41)?, &"a".repeat(64))?;
            }
            "duplicate" => {
                let _ = s.ensure(&role, &words(&role))?;
                let _ = s.ensure(&role, &words(&role))?;
            }
            "before_entry" => {
                let t = s.ensure(&role, &words(&role))?;
                s.release(&t)?
            }
            "double_release" => {
                let t = start(&mut s, &role, 6)?;
                s.release(&t)?;
                s.release(&t)?
            }
            "live_idle" => {
                start(&mut s, &role, 6)?;
                s.idle()?;
            }
            "wrong_dir" => {
                let t = s.ensure(&role, &words(&role))?;
                s.enter(&t, 8, &site(9)?, &"c".repeat(64))?;
            }
            "bad_number" => {
                let t = s.ensure(&role, &words(&role))?;
                s.enter(&t, 0, &site(1)?, &"d".repeat(64))?;
            }
            "stale_offer" => {
                let mut t = start(&mut s, &role, 6)?;
                t.generation += 1;
                s.release(&t)?;
            }
            "changed_argv" => {
                one(&mut s, &role, 6, false)?;
                let mut w = words(&role);
                w.push("--different".into());
                s.ensure(&role, &w)?;
            }
            "replayed_nonce" => {
                one(&mut s, &role, 6, false)?;
                start(&mut s, &role, 6)?;
            }
            "empty_wrong" => {
                one(&mut s, &role, 6, true)?;
            }
            "exchanged" => {
                let t = start(&mut s, &role, 88)?;
                let p = Path::new(BASE).join("88/execroot/_main");
                fs::rename(&p, p.with_file_name("_old"))?;
                fs::create_dir(&p)?;
                s.release(&t)?;
            }
            "idle_mutation" => {
                let t = start(&mut s, &role, 9)?;
                let d = Path::new(ROOT).join(&role);
                fs::write(d.join("unknown"), b"extra")?;
                s.release(&t)?;
            }
            "spoof_image" => {
                let ticket = start(&mut s, &role, 9)?;
                fs::hard_link(ENGINE, "/sdk/shadow")?;
                let release = s.release(&ticket);
                fs::remove_file("/sdk/shadow")?;
                release?;
            }
            _ => {
                one(&mut s, &role, 78, false)?;
                s.retire()?;
            }
        }
        Ok(())
    };
    let observed = attempt().expect_err("negative control passed");
    let expected = match name {
        "badcwd" | "entry_fd" | "startup_fd" | "leak" | "no_return" | "residual_child" => {
            "worker retained children, files or cwd"
        }
        "entry_nonce" | "entry_version" | "entry_ticket" | "entry_truncated" | "entry_error" => {
            "partial or unrelated worker entry"
        }
        "wrong_nonce" | "wrong_code" => "unrelated worker answer",
        "partial" => "incomplete worker frame",
        "extra" | "oversize" | "lateout" => "oversized worker stream",
        "idle_file" | "idle_mutation" | "stale_idle" => {
            "worker retained idle files or directory changed"
        }
        "wrong_thread" => "worker did not join",
        "failure_exit" | "retire_status" => "unexpected terminal status or diagnostic",
        "failure_empty" => "missing worker refusal diagnostic",
        "late" => "late worker diagnostic",
        "overlap" => "worker sandbox already active",
        "duplicate" | "live_idle" => "unfinished worker ticket",
        "before_entry" | "double_release" => "worker release before validated entry",
        "wrong_dir" | "exchanged" => "foreign active sandbox",
        "bad_number" => "invalid active sandbox",
        "stale_offer" => "stale or foreign worker offer",
        "changed_argv" => "worker command changed or generation exhausted",
        "replayed_nonce" => "replayed worker challenge",
        "empty_wrong" => "unrecognized empty test output",
        "spoof_image" => "wrong worker executable, owner or mode",
        "foreign_entry" => "unrecognized worker directory",
        "changed_mode" => "non-private worker directory",
        _ => panic!("unnamed control"),
    };
    assert_eq!(observed.to_string(), expected, "wrong refusal for {name}");
    assert!(s.pids().is_empty() && s.idle().is_err());
    println!("REFUSE {name} {observed}");
    Ok(())
}
pub(crate) fn run() -> io::Result<()> {
    let before = baseline()?;
    let bad_digest = boundary::lab(&"0".repeat(64))
        .err()
        .expect("bad worker digest accepted");
    assert_eq!(bad_digest.to_string(), "worker digest or stamp changed");
    println!("REFUSE wrong_image {}", bad_digest);
    chain()?;
    clean(&before)?;
    concurrent()?;
    clean(&before)?;
    for role in ["split", "failure", "goodwarn", "limit", "Project_21"] {
        success(role)?;
        clean(&before)?;
    }
    for role in [
        "changed_mode",
        "stale_idle",
        "foreign_entry",
        "residual_child",
        "badcwd",
        "startup_fd",
        "entry_fd",
        "entry_nonce",
        "entry_version",
        "entry_ticket",
        "entry_error",
        "entry_truncated",
        "wrong_nonce",
        "wrong_code",
        "partial",
        "extra",
        "oversize",
        "leak",
        "idle_file",
        "no_return",
        "wrong_thread",
        "failure_exit",
        "failure_empty",
        "late",
        "lateout",
        "retire_status",
        "overlap",
        "duplicate",
        "before_entry",
        "double_release",
        "live_idle",
        "wrong_dir",
        "bad_number",
        "stale_offer",
        "changed_argv",
        "replayed_nonce",
        "empty_wrong",
        "exchanged",
        "idle_mutation",
        "spoof_image",
    ] {
        negative(role)?;
        clean(&before)?;
    }
    for explicit in [false, true] {
        let mut s = fleet("hang")?;
        let t = start(&mut s, "hang.theorem", 44)?;
        s.release(&t)?;
        if explicit {
            s.abort()
        }
        drop(s);
        clean(&before)?;
        println!("PASS in-flight teardown explicit={explicit}");
    }
    Ok(())
}
