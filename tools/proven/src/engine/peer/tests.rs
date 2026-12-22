//! No live process, child, network, guest, SDK or clock is needed.
use super::*;
use serde_json::json;

const ID: &str = "6821af26-0202-46ac-8457-effc4a0d4c96";

#[test]
fn volatile_descriptor_observations_require_a_complete_scan() {
    use std::cell::Cell;
    for outcome in [false, true] {
        let checks = Cell::new(0);
        let mut scans = [None, None, Some(outcome)].into_iter();
        let result = network::complete_census(
            || {
                checks.set(checks.get() + 1);
                Ok(())
            },
            || Ok(scans.next().unwrap()),
        );
        assert_eq!(result.unwrap(), outcome);
        assert_eq!(checks.get(), 6);
        assert!(scans.next().is_none());
    }
    let mut scans = 0;
    let result = network::complete_census(
        || Ok(()),
        || {
            scans += 1;
            Ok(None)
        },
    );
    assert!(result.is_err());
    assert_eq!(scans, 8);
}

#[test]
fn disappearing_tasks_and_non_transient_errors_are_terminal() {
    use std::cell::Cell;
    for fault in 0..4 {
        let checks = Cell::new(0);
        let result = network::complete_census(
            || {
                let i = checks.get();
                checks.set(i + 1);
                if i == fault {
                    Err(io::ErrorKind::NotFound.into())
                } else {
                    Ok(())
                }
            },
            || Ok((checks.get() >= 3).then_some(true)),
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::NotFound);
        assert_eq!(checks.get(), fault + 1);
    }
    for kind in [
        io::ErrorKind::NotFound,
        io::ErrorKind::PermissionDenied,
        io::ErrorKind::InvalidData,
    ] {
        let mut calls = 0;
        let result = network::complete_census(
            || Ok(()),
            || {
                calls += 1;
                Err(kind.into())
            },
        );
        assert_eq!(result.unwrap_err().kind(), kind);
        assert_eq!(calls, 1);
    }
}

#[test]
fn only_canonical_uuid_v4_frames() {
    for role in [Role::Graph, Role::Upstream, Role::Program] {
        let frame = Frame::new(role, ID).unwrap();
        let data = frame.encode();
        assert_eq!(Frame::parse(&data).unwrap(), frame);
        for size in 0..data.len() {
            assert!(Frame::parse(&data[..size]).is_err());
        }
        let mut extra = data.to_vec();
        extra.push(b'\n');
        assert!(Frame::parse(&extra).is_err());
        for (index, byte) in [
            (0, b'Q'),
            (0, 0),
            (1, b'/'),
            (1, 255),
            (9, b'0'),
            (15, b'1'),
            (20, b'7'),
            (20, b'c'),
            (35, b'A'),
        ] {
            let mut changed = data;
            changed[index] = byte;
            assert!(Frame::parse(&changed).is_err());
        }
    }
}

fn nth(role: Role, n: usize) -> Frame {
    Frame::new(role, &format!("{}{:012x}", &ID[..24], n)).unwrap()
}

#[test]
fn phase_order_and_global_no_reuse() {
    use Role::*;
    let mut order = serve::Schedule::default();
    assert!(!order.done());
    for (i, expected) in [Graph, Upstream, Program, Graph, Program, Graph, Program]
        .into_iter()
        .enumerate()
    {
        for denied in [Graph, Upstream, Program]
            .into_iter()
            .filter(|r| *r != expected)
        {
            assert!(order.admit(&nth(denied, i)).is_err());
        }
        if i != 0 {
            assert!(order.admit(&nth(expected, 0)).is_err());
        }
        order.admit(&nth(expected, i)).unwrap();
        assert_eq!(order.done(), expected == Program);
    }
}

#[test]
fn unambiguous_enrollment_no_options() {
    let digest = "ab".repeat(32);
    let valid = json!({
        "loopbackProbe":{"tools":{"run.py":digest,"handoff_observer.py":digest}},
        "rustPeer":{"format":"proven.rust-peer.v1","project":"Example_42","releaseCredit":false},
    });
    assert_eq!(identity::project(&valid).unwrap(), "Example_42");
    for name in [
        "", "runtime", "_hi", "--allow", "//evil", "a.b", "a/b", "a\n", "a\0b", "a:b", "a b", "a)",
        "a-1", "λ",
    ] {
        let mut wrong = valid.clone();
        wrong["rustPeer"]["project"] = json!(name);
        assert!(identity::project(&wrong).is_err(), "{name}");
    }
    for (key, value) in [
        ("releaseCredit", json!(0)),
        ("releaseCredit", json!(true)),
        ("format", json!("unknown")),
        ("argv", json!([])),
        ("env", json!({})),
        ("project", json!(7)),
    ] {
        let mut wrong = valid.clone();
        wrong["rustPeer"][key] = value;
        assert!(identity::project(&wrong).is_err());
    }
    for tools in [
        json!({}),
        json!({"run.py":digest}),
        json!({"run.py":digest,"handoff_observer.py":digest,"peer.py":digest}),
    ] {
        let mut wrong = valid.clone();
        wrong["loopbackProbe"]["tools"] = tools;
        assert!(identity::project(&wrong).is_err());
    }
}

#[test]
fn exact_argv_for_every_role() {
    use Role::*;
    for role in [Graph, Upstream, Program] {
        let frame = Frame::new(role, ID).unwrap();
        let dir = format!("/work/broker/requests/{ID}");
        let mut expected = vec![
            "/sdk/bin/bazel".to_owned(),
            "--nosystem_rc".into(),
            "--nohome_rc".into(),
            if role == Graph {
                "aquery".into()
            } else {
                "build".into()
            },
            "--define".into(),
            "checked=off".into(),
            "--lockfile_mode=error".into(),
            "--jobs=4".into(),
            "--spawn_strategy=sandboxed".into(),
            format!("--invocation_id={ID}"),
            format!("--build_event_json_file={dir}/events.jsonl"),
            "--disk_cache=/work/cache".into(),
        ];
        if role == Graph {
            expected.extend([
                "--include_commandline".into(),
                "--include_param_files".into(),
                "--output=jsonproto".into(),
                format!("--output_file={dir}/program.json"),
                "deps(//app:Example_42)".into(),
            ]);
        } else {
            expected.extend([
                format!("--execution_log_json_file={dir}/spawns.json"),
                "--noexecution_log_sort".into(),
            ]);
            if role == Program {
                expected.push("//app:Example_42".into());
            } else {
                expected.extend([
                    "@rattle//library/std".into(),
                    "@rattle//bazel:checked_linux_logic".into(),
                ]);
            }
        }
        assert_eq!(frame.argv("Example_42"), expected);
    }
    assert_eq!(
        protocol::shutdown(),
        ["/sdk/bin/bazel", "--nosystem_rc", "--nohome_rc", "shutdown"]
    );
    assert_eq!(
        serde_json::to_value(protocol::environment()).unwrap(),
        json!({
            "PATH":"/sdk/bin:/usr/bin:/bin","LANG":"C.UTF-8","LC_ALL":"C.UTF-8","TZ":"UTC","HOME":"/work/guest/home"
        })
    );
}

#[test]
fn inactive_or_reused_pids() {
    let row = "7 (name ) with spaces) S 1 7 7 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 300 31";
    assert_eq!(identity::stat(row, 7).unwrap(), (1, 7, 300));
    assert_ne!(
        identity::stat(&row.replace("300", "301"), 7).unwrap(),
        (1, 7, 300)
    );
    assert!(identity::stat(row, 8).is_err());
    for wrong in [
        row.replace(" S ", " T "),
        row.replace(" S ", " Z "),
        row.replace("300", "0"),
        row[..32].to_owned(),
    ] {
        assert!(identity::stat(&wrong, 7).is_err());
    }
}

#[test]
fn task_requires_same_uid_no_trace_zero_caps_and_exact_parent() {
    use crate::integrity::resident::peer_status;
    let status = "Tgid:\t7\nNStgid:\t7\nPid:\t7\nNSpid:\t7\nPPid:\t1\n\
        Uid:\t111 111 111 111\nGid:\t222 222 222 222\nGroups:\t222\n\
        NoNewPrivs:\t1\nTracerPid:\t0\nCapInh:\t0000000000000000\n\
        CapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n\
        CapAmb:\t0000000000000000\nCapBnd:\t0000000000000000\n";
    let ok = |s: &str| peer_status(s, (111, 222), 7, 1);
    assert!(ok(status));
    for field in [
        "Tgid",
        "NStgid",
        "Pid",
        "NSpid",
        "PPid",
        "Uid",
        "Gid",
        "Groups",
        "NoNewPrivs",
        "TracerPid",
        "CapInh",
        "CapPrm",
        "CapEff",
        "CapAmb",
        "CapBnd",
    ] {
        let fake = status.replace(&format!("{field}:\t"), &format!("{field}:\t9"));
        assert!(!ok(&fake), "{field}");
    }
    assert!(!ok(&format!("{status}Pid:\t7\n")));
    assert!(!peer_status(status, (111, 222), 7, 0));
    assert!(!peer_status(status, (111, 223), 7, 1));
}

#[test]
fn only_one_owned_local_listener() {
    let table = "Num RefCount Protocol Flags Type St Inode Path\n\
        00000000: 00000002 00000000 00010000 0001 01 63242 /work/broker/control\n\
        00000000: 00000003 00000000 00000000 0001 03 10495\n";
    assert_eq!(network::unix(table).unwrap(), 63242);
    for wrong in [
        table.replace("63242", "0"),
        table.replace("00010000", "00000000"),
        table.replace("0001 01", "0002 01"),
        table.replace("/control", "/test"),
        format!("{table}{}", table.lines().nth(1).unwrap()),
    ] {
        assert!(network::unix(&wrong).is_err());
    }
}

#[test]
fn tcp_tables_reject_non_loopback_foreign_uid_and_missing_socket() {
    for (v6, addr, endpoint) in [
        (true, "00000000000000000000000001000000", "[::1]:4321"),
        (false, "0100007F", "127.0.0.1:4321"),
    ] {
        let table = format!("sl local_address inode\n0: {addr}:10E1 0:0000 0A 0 0 0 111 0 800\n");
        let found = network::tcp(&table, v6, 111).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].address, endpoint);
        assert_eq!(found[0].inode, 800);
        assert!(network::tcp(&table, !v6, 111).is_err());
        assert!(network::tcp(&table, v6, 222).is_err());
        assert!(
            network::tcp(&table.replace(" 0A ", " 06 "), v6, 111)
                .unwrap()
                .is_empty()
        );
        for wrong in [
            table.replace("800", "0"),
            table.replace("10E1", "0000"),
            table.replace("10E1", "xyz"),
            table.replace(addr, &"0".repeat(addr.len())),
            table.replace(" 0A ", " -- "),
        ] {
            assert!(network::tcp(&wrong, v6, 111).is_err());
        }
    }
}

#[test]
fn interrupted_deadline_closed_or_contaminated_channels_are_terminal() {
    assert!(protocol::check_idle(Err(io::ErrorKind::WouldBlock.into())).is_ok());
    for read in [Ok(0), Ok(1), Err(io::ErrorKind::ConnectionReset.into())] {
        assert!(protocol::check_idle(read).is_err());
    }
    let interrupted = || Err(io::ErrorKind::Interrupted.into());
    let forbidden = || -> io::Result<()> { panic!("must not issue work") };
    assert_eq!(
        protocol::retry(MAXIMUM, &interrupted, forbidden)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Interrupted
    );
    assert_eq!(
        protocol::retry(Duration::ZERO, &|| Ok(()), forbidden)
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
}

#[test]
fn timestamps_have_explicit_utc_nanoseconds() {
    assert_eq!(
        protocol::stamp(1_000_000_001).unwrap(),
        "1970-01-01T00:00:01.000000001Z"
    );
    assert_eq!(protocol::nanos(Duration::new(1, 1)).unwrap(), 1_000_000_001);
}

#[test]
fn command_receipt_requires_the_live_identities_recipe_and_paths() {
    let task = |pid: u32, parent: u32, network: &str, exe: &str| Identity {
        pid,
        parent,
        uid: 111,
        gid: 222,
        network: network.into(),
        exe: exe.into(),
        start: u64::from(pid) * 10,
        exe_sha256: "a".repeat(64),
        device: 19,
        inode: 3,
        pid_namespace: "pid:[4]".into(),
        mount: "mnt:[2]".into(),
        user_namespace: "user:[8]".into(),
    };
    let ctx = Context {
        commission: None,
        program: None,
        plan: "b".repeat(64),
        warm_graph: GraphFormat::Json,
        name: "Example".into(),
        cli: "c".repeat(64),
        bazel: "a".repeat(64),
        owner: task(1, 0, "net:[7]", "observer"),
        here: task(6, 1, "net:[7]", CLI),
        sibling: false,
    };
    let frame = Frame::new(Role::Graph, ID).unwrap();
    let peer = task(5, 0, "net:[9]", CLI);
    let live = network::Live {
        server: task(8, 1, "net:[9]", identity::JAVA),
        listener: Listener {
            family: "tcp".into(),
            address: "127.0.0.1:1234".into(),
            inode: 42,
        },
    };
    let dir = frame.directory();
    let original = Receipt {
        memory: None,
        sequence: 1,
        previous_sha256: None,
        files: ["stdout", "stderr", "events.jsonl", "program.json"]
            .map(|k| (k.into(), "c".repeat(64)))
            .into(),
        inputs_sha256: "d".repeat(64),
        role: Role::Graph,
        invocation: ID.into(),
        name: ctx.name.clone(),
        argv: frame.argv(&ctx.name),
        cwd: WORKSPACE.into(),
        environment: protocol::environment(),
        code: 0,
        start: protocol::stamp(100).unwrap(),
        end: protocol::stamp(130).unwrap(),
        start_ns: 100,
        stop_ns: 130,
        elapsed_ns: 30,
        plan_sha256: ctx.plan.clone(),
        observer: ctx.owner.clone(),
        peer: peer.clone(),
        client: ctx.here.clone(),
        command: task(7, 5, "net:[9]", BAZEL),
        server: live.server.clone(),
        listener: live.listener.clone(),
        stdout: dir.join("stdout"),
        stderr: dir.join("stderr"),
        events: dir.join("events.jsonl"),
        output: frame.output(),
        metadata: dir.join("command.json"),
        directory: dir,
    };
    let check = |r: &Receipt| r.check(&ctx, &peer, &frame, &live, (19, 3));
    check(&original).unwrap();
    assert_eq!(
        serde_json::from_slice::<Receipt>(&original.encode().unwrap()).unwrap(),
        original
    );
    let raw = serde_json::to_value(&original).unwrap();
    for (field, alternative) in [
        ("/sequence", json!(0)),
        ("/previousSha256", json!("a".repeat(64))),
        ("/inputsSha256", json!("xyz")),
        ("/files/stderr", json!("unbound")),
        ("/role", json!("program")),
        ("/invocation", json!("x")),
        ("/name", json!("Other")),
        ("/stdout", json!("/other")),
        ("/stderr", json!("/other")),
        ("/metadata", json!("/other")),
        ("/directory", json!("/other")),
        ("/events", json!("/other")),
        ("/output", json!("/other")),
        ("/argv/0", json!("/other")),
        ("/argv/10", json!("--flag")),
        ("/cwd", json!("/other")),
        ("/environment/HOME", json!("/other")),
        ("/code", json!(-1)),
        ("/elapsedNs", json!(0)),
        ("/startNs", json!(141)),
        ("/stopNs", json!(0)),
        ("/planSha256", json!("x")),
        ("/observer/start", json!(1)),
        ("/peer/network", json!("net:[7]")),
        ("/client/pid", json!(4)),
        ("/command/parent", json!(6)),
        ("/command/start", json!(1)),
        ("/command/pid", json!(8)),
        ("/command/inode", json!(2)),
        ("/command/device", json!(99)),
        ("/command/exeSha256", json!("x")),
        ("/command/mount", json!("mnt:[3]")),
        ("/command/network", json!("net:[7]")),
        ("/server/start", json!(99)),
        ("/server/pidNamespace", json!("pid:[55]")),
        ("/listener/inode", json!(43)),
        ("/listener/address", json!("0.0.0.0:1234")),
    ] {
        let mut changed = raw.clone();
        *changed.pointer_mut(field).unwrap() = alternative;
        let changed: Receipt = serde_json::from_value(changed).unwrap();
        assert!(check(&changed).is_err(), "{field}");
    }
    let mut extra = raw;
    extra["approval"] = json!(true);
    assert!(serde_json::from_value::<Receipt>(extra).is_err());
}

#[test]
fn reload_uses_a_separate_live_project_and_observer_grant() {
    use serde_json::json;
    let digest = "d".repeat(64);
    let valid = json!({
        "signed": false,
        "releaseCredit": false,
        "loopbackProbe":{"tools":{
            "run.py":digest,"handoff_observer.py":digest,"rust_reload.py":digest
        }},
        "rustPeer":{"format":"proven.rust-peer.v1","project":"Example_42","releaseCredit":false},
        "reload":{"format":"proven.reload.v1","project":"Example_42","releaseCredit":false}
    });
    reload_profile(&valid).unwrap();
    for field in [
        "signed",
        "releaseCredit",
        "reload",
        "rustPeer",
        "loopbackProbe",
    ] {
        let mut wrong = valid.clone();
        wrong.as_object_mut().unwrap().remove(field);
        assert!(reload_profile(&wrong).is_err());
    }
    for (field, replacement) in [
        ("/signed", json!(true)),
        ("/releaseCredit", json!(0)),
        ("/reload/format", json!("proven.rust-peer.v1")),
        ("/reload/project", json!("Other")),
        ("/reload/releaseCredit", json!(true)),
        ("/rustPeer/project", json!("Other")),
        ("/loopbackProbe/tools/rust_reload.py", json!("wrong digest")),
    ] {
        let mut wrong = valid.clone();
        *wrong.pointer_mut(field).unwrap() = replacement;
        assert!(reload_profile(&wrong).is_err());
    }
    let mut extra = valid.clone();
    extra["reload"]["argv"] = json!([]);
    assert!(reload_profile(&extra).is_err());
    for name in ["rattleAction", "rattleTicket"] {
        let mut mixed = valid.clone();
        mixed[name] = json!(null);
        assert!(reload_profile(&mixed).is_err());
    }
}

#[test]
fn graph_transport_is_selected_by_enrollment_and_phase_only() {
    let digest = "d".repeat(64);
    let valid = json!({
        "signed": false, "releaseCredit": false,
        "sealedSdk":{"format":"proven.sealed-sdk.v1","releaseCredit":false},
        "loopbackProbe":{"tools":{
            "run.py":digest,"handoff_observer.py":digest,"graph_wire.py":digest
        }},
        "rustPeer":{"format":"proven.rust-peer.v1","project":"hello","releaseCredit":false},
        "warmGraphProto":{"format":"proven.warm-graph-proto.v1","releaseCredit":false}
    });
    let mode = identity::graph_format(&valid).unwrap();
    assert_eq!(mode, GraphFormat::Proto);
    assert_eq!(identity::project(&valid).unwrap(), "hello");
    let mut original = valid.clone();
    original.as_object_mut().unwrap().remove("warmGraphProto");
    original["loopbackProbe"]["tools"]
        .as_object_mut()
        .unwrap()
        .remove("graph_wire.py");
    assert_eq!(
        identity::graph_format(&original).unwrap(),
        GraphFormat::Json
    );
    for (field, replacement) in [
        ("/signed", json!(true)),
        ("/releaseCredit", json!(true)),
        ("/sealedSdk/releaseCredit", json!(0)),
        ("/warmGraphProto", json!(null)),
        (
            "/warmGraphProto/format",
            json!("proven.warm-graph-proto.v2"),
        ),
        ("/warmGraphProto/releaseCredit", json!(0)),
        ("/rustPeer/project", json!("Other")),
        ("/loopbackProbe/tools/graph_wire.py", json!("wrong")),
    ] {
        let mut wrong = valid.clone();
        *wrong.pointer_mut(field).unwrap() = replacement;
        assert!(identity::project(&wrong).is_err());
    }
    for key in ["rattleAction", "rattleTicket"] {
        let mut mixed = valid.clone();
        mixed[key] = json!(null);
        assert!(identity::project(&mixed).is_err());
    }
    let mut amended = valid.clone();
    amended["warmGraphProto"]["argv"] = json!([]);
    assert!(identity::project(&amended).is_err());
    for role in [Role::Graph, Role::Upstream, Role::Program] {
        let plain = Frame::new(role, ID).unwrap();
        let base = plain.argv("hello");
        for (enrollment, warm) in [
            (GraphFormat::Json, false),
            (GraphFormat::Json, true),
            (mode, false),
            (mode, true),
        ] {
            let frame = Frame::parse(&plain.encode())
                .unwrap()
                .select(enrollment, warm);
            let mut expected = base.clone();
            if warm && role == Role::Graph && enrollment == GraphFormat::Proto {
                let idx = expected
                    .iter()
                    .position(|v| v == "--output=jsonproto")
                    .unwrap();
                expected[idx] = "--output=proto".into();
                expected[idx + 1] = format!("--output_file={REQUESTS}/{ID}/program.pb");
                assert_eq!(frame.filename(), "program.pb");
            } else {
                assert_eq!(frame.output(), plain.output());
            }
            assert_eq!(frame.argv("hello"), expected);
            assert_eq!(frame.encode(), plain.encode());
        }
    }
    let mut changed = Frame::new(Role::Graph, ID).unwrap().encode();
    changed[0] = b'W';
    assert!(Frame::parse(&changed).is_err());
}
