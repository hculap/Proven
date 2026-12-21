use super::*;

const SDK_ROW: &str = "309 257 0:54 / /sdk ro,nosuid,nodev,relatime unbindable - tmpfs tmpfs ro,size=9460756k,nr_inodes=105182,mode=755,uid=1001,gid=1001,inode64";
const PROC_ROW: &str = "320 257 0:55 / /proc ro,nosuid,nodev,noexec,relatime - proc proc ro";
const SEAL_ROW: &str = "331 257 0:56 / /operator/lease ro,nosuid,nodev,noexec,relatime unbindable - tmpfs tmpfs ro,size=16k,nr_inodes=8";
const STATUS: &str = "Uid:\t1001 1001 1001 1001\nGid:\t1002 1002 1002 1002\nGroups:\t1002 \nTgid:\t1\nNStgid:\t1\nPPid:\t0\nNoNewPrivs:\t1\nTracerPid:\t0\nCapEff:\t0000000000000000\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapAmb:\t0000000000000000\nCapBnd:\t0000000000000000\n";

#[test]
fn no_implicit_or_ambiguous_activation() {
    assert!(!selected(None, false, false).unwrap());
    assert!(selected(Some(OsStr::new("1")), true, true).unwrap());
    for trigger in ["", "true", "00", "on", "01", "sealed-sdk-v1"] {
        assert!(selected(Some(OsStr::new(trigger)), true, true).is_err());
    }
    for (allowed, installed) in [(true, false), (false, true), (false, false)] {
        assert!(selected(Some(OsStr::new("1")), allowed, installed).is_err());
    }
}

#[test]
fn canonical_acknowledgment_only() {
    let pin = "a".repeat(64);
    let cli = "b".repeat(64);
    let original = serde_json::json!({"signed":false,"releaseCredit":false,"format":"proven.iteration.v1",
        "sdkLockSha256":pin,"cliSha256":cli,
        "sealedSdk":{"format":PROFILE,"releaseCredit":false},
        "loopbackProbe":{"format":"proven.loopback-probe.v1","releaseCredit":false}});
    assert!(profile(&original, &pin, &cli));
    assert!(!profile(&original, &cli, &pin));
    for path in [
        "/signed",
        "/releaseCredit",
        "/format",
        "/sdkLockSha256",
        "/cliSha256",
        "/sealedSdk",
        "/sealedSdk/format",
        "/sealedSdk/releaseCredit",
        "/loopbackProbe/format",
        "/loopbackProbe/releaseCredit",
    ] {
        for value in [
            serde_json::json!(true),
            serde_json::json!(0),
            serde_json::Value::Null,
        ] {
            let mut changed = original.clone();
            *changed.pointer_mut(path).unwrap() = value;
            assert!(!profile(&changed, &pin, &cli), "{path}");
        }
    }
    let mut extra = original;
    extra["sealedSdk"]["approval"] = serde_json::json!(true);
    assert!(!profile(&extra, &pin, &cli));
}

#[test]
fn immutable_mount_policies_are_distinct() {
    let table = format!("{SDK_ROW}\n{PROC_ROW}\n{SEAL_ROW}\n");
    for (path, id, line) in [
        (SDK, 309, SDK_ROW),
        ("/proc", 320, PROC_ROW),
        (DIRECTORY, 331, SEAL_ROW),
    ] {
        assert_eq!(row(&table, path, id).unwrap(), line);
        assert!(row(&table, path, id + 1).is_err());
        for mutation in [
            line.replace("ro,", "rw,"),
            line.replace("nosuid", "suid"),
            line.replace("nodev", "dev"),
            line.replace(" / /", " /subtree /"),
            line.replace(" - ", " shared:3 - "),
            line.replace("ro,", "ro,rw,"),
            line.replace("relatime", "relatime,rw"),
            line.replace(" - ", " master:3 - "),
            line.replace(path, "/other"),
            format!("{line}\n{line}"),
            format!("bad\n{line}"),
            format!("{line}\n222 4 0:77 / {path}/child ro - tmpfs tmpfs ro"),
            format!("{line}\n222 4 0:77 / {path} ro - tmpfs tmpfs ro"),
            format!(
                "{line}\n222 4 {} / /other ro - tmpfs tmpfs ro",
                line.split(' ').nth(2).unwrap()
            ),
        ] {
            assert!(row(&mutation, path, id).is_err(), "{mutation}");
        }
    }
    for (id, line, path) in [(309, SDK_ROW, SDK), (331, SEAL_ROW, DIRECTORY)] {
        for mutation in [
            line.replace(" unbindable", ""),
            line.replace("tmpfs tmpfs", "proc proc"),
            line.replace("tmpfs ro", "tmpfs rw"),
        ] {
            assert!(row(&mutation, path, id).is_err());
        }
    }
    assert!(row(&SDK_ROW.replace("nodev", "nodev,noexec"), SDK, 309).is_err());
    assert!(row(&SEAL_ROW.replace(",noexec", ""), DIRECTORY, 331).is_err());
    assert!(row(&PROC_ROW.replace(",noexec", ""), "/proc", 320).is_err());
    assert!(row(&PROC_ROW.replace("proc proc", "tmpfs tmpfs"), "/proc", 320).is_err());
}

#[test]
fn no_tracing_caps_group_drift_or_ambiguous_pid() {
    let user = (1001, 1002);
    assert!(status_ok(STATUS, user, 1, Some(0)));
    for changed in [
        STATUS.replace("1002", "0"),
        STATUS.replace("1001", "0"),
        STATUS.replace("1001 1001", "1002 1001"),
        STATUS.replace("Groups:\t1002", "Groups:\t1002 1003"),
        STATUS.replace("NoNewPrivs:\t1", "NoNewPrivs:\t0"),
        STATUS.replace("TracerPid:\t0", "TracerPid:\t91"),
        STATUS.replace("PPid:\t0", "PPid:\t1"),
        STATUS.replace("NStgid:\t1", "NStgid:\t3 1"),
        format!("{STATUS}CapBnd:\t{ZERO}\n"),
    ] {
        assert!(!status_ok(&changed, user, 1, Some(0)));
    }
    for cap in ["CapInh", "CapAmb", "CapPrm", "CapEff", "CapBnd"] {
        let changed = STATUS.replace(
            &format!("{cap}:\t{ZERO}"),
            &format!("{cap}:\t0000000000000001"),
        );
        assert!(!status_ok(&changed, user, 1, Some(0)));
    }
    assert!(!status_ok(STATUS, user, 1, None));
    assert!(status_ok(
        &STATUS.replace("PPid:\t0", "PPid:\t7"),
        user,
        1,
        None
    ));
    assert!(full_map("     0   0 4294967295\n"));
    for map in [
        "",
        "0 1000 1",
        "0 0 4294967295\n0 0 1",
        "0 0\n4294967295",
        "0 0 1",
    ] {
        assert!(!full_map(map));
    }
}

#[test]
fn exact_observer_pid_and_command() {
    let stat = format!("1 (python3.12) S 0 {} 15320 11 0", "0 ".repeat(17));
    assert_eq!(owner_start(&stat).unwrap(), 15320);
    for changed in [
        stat.replace(" S ", " Z "),
        stat.replace(" S ", " X "),
        stat.replace(" S 0", " S 2"),
        stat.replace("15320", "0"),
        stat.replace("1 (", "2 ("),
    ] {
        assert!(owner_start(&changed).is_err());
    }
    let pin = "b".repeat(64);
    for scope in ["endpoint", "domain"] {
        let argv = format!("{PYTHON}\0-IBS\0/operator/tools/run.py\0{scope}\0{pin}\0");
        assert_eq!(
            owner_command(argv.as_bytes()).unwrap(),
            (scope, pin.as_str())
        );
        for invalid in [
            argv.replace("run.py", "peer.py"),
            argv.replace(scope, "admission"),
            argv.replace("IBS", "S"),
            argv.replace(PYTHON, "/usr/bin/python3"),
            argv.replace(&pin, "123"),
            format!("{argv}extra\0"),
        ] {
            assert!(owner_command(invalid.as_bytes()).is_err());
        }
    }
}

#[test]
fn cold_measurement_must_match_every_independent_field() {
    let pin = "a".repeat(64);
    let measurement = Measurement {
        format: PROFILE,
        release_credit: false,
        suite: "endpoint",
        plan_sha256: &pin,
        sdk_lock_sha256: &pin,
        cli_sha256: "b".repeat(64),
        entries: 123,
        uid: 1001,
        gid: 1002,
        sdk_mount: SDK_ROW,
        sdk_device: 54,
        sdk_inode: 1,
        mount_namespace: "mnt:[500]".into(),
        pid_namespace: "pid:[600]".into(),
        network: "net:[700]".into(),
        user_namespace: "user:[800]".into(),
        observer_start: 15320,
        python_sha256: "c".repeat(64),
    };
    let bytes = encoded(&measurement).unwrap();
    assert_eq!(bytes.last(), Some(&b'\n'));
    let parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    for key in [
        "format",
        "releaseCredit",
        "suite",
        "planSha256",
        "sdkLockSha256",
        "cliSha256",
        "entries",
        "uid",
        "gid",
        "sdkMount",
        "sdkDevice",
        "sdkInode",
        "mountNamespace",
        "pidNamespace",
        "network",
        "userNamespace",
        "observerStart",
        "pythonSha256",
    ] {
        assert!(parsed.get(key).is_some());
        let mut changed = parsed.clone();
        changed[key] = serde_json::Value::Null;
        let mut raw = serde_json::to_vec(&changed).unwrap();
        raw.push(b'\n');
        assert_ne!(raw, bytes);
    }
}
