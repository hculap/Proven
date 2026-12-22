use super::*;
use std::os::unix::fs::symlink;

pub(super) struct Scratch(pub PathBuf);

impl Scratch {
    pub(super) fn new() -> Self {
        let path = std::env::temp_dir().join(unique().unwrap());
        fresh(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

// Run this test again in a child of the test binary. The child receives the
// signal, and its exit shows what a terminal would see.
#[test]
fn an_interrupted_command_stops_its_tools_and_ends_by_the_signal() {
    const MODE: &str = "PROVEN_UNIT_TEST_INTERRUPT_MODE";
    const THIS: &str =
        "host::watch::tests::an_interrupted_command_stops_its_tools_and_ends_by_the_signal";
    let Ok(mode) = std::env::var(MODE) else {
        for (mode, signal, says) in [
            ("tool", Some(SIGINT), "tool-stopped"),
            ("reading", Some(SIGINT), "reading"),
            ("undisturbed", None, "finished"),
            ("deaf", None, "finished"),
        ] {
            let begin = Instant::now();
            let deaf = if mode == "deaf" { "trap '' INT; " } else { "" };
            let result = std::process::Command::new("/bin/sh")
                .args(["-c", &format!("{deaf}exec \"$0\" \"$@\"")])
                .arg(std::env::current_exe().unwrap())
                .args(["--exact", THIS, "--nocapture"])
                .env_clear()
                .env(MODE, mode)
                .output()
                .unwrap();
            use std::os::unix::process::ExitStatusExt;
            assert_eq!(result.status.signal(), signal, "{mode} {result:?}");
            assert_eq!(result.status.success(), signal.is_none(), "{mode}");
            let output = String::from_utf8(result.stdout).unwrap();
            assert!(output.contains(says), "{mode} {output}");
            assert!(begin.elapsed() < Duration::from_secs(10), "{mode}");
        }
        return;
    };
    let control = Control::new(None);
    let value = interruptible(&control, || {
        if mode != "undisturbed" {
            signal_hook::low_level::raise(SIGINT).unwrap();
        }
        let begin = Instant::now();
        match &mode[..] {
            // Like a build. It polls while its tool runs, then cleans up
            // for longer than a command without a tool may take.
            "tool" => {
                while control.poll().is_ok() {
                    assert!(begin.elapsed() < Duration::from_secs(5));
                    thread::sleep(Duration::from_millis(5));
                }
                thread::sleep(NOTICE * 2);
                println!("tool-stopped");
            }
            // Like reading the SDK. Nothing polls for a long time.
            "reading" => {
                println!("reading");
                thread::sleep(Duration::from_secs(30));
            }
            _ => (),
        }
        7
    });
    assert_eq!(value.unwrap(), 7);
    // Only a caller that ignores the signal keeps the command alive.
    assert!(["undisturbed", "deaf"].contains(&&*mode), "{mode}");
    println!("finished");
}

#[test]
fn watch_the_source_map_including_same_size_edits_and_path_changes() {
    let app = Scratch::new();
    write(&app.0, "body", b"pass").unwrap();
    let before = sample(&app.0).unwrap();
    write(&app.0, "out/run/state.json", b"independent output").unwrap();
    write(&app.0, ".git/index", b"index").unwrap();
    assert_eq!(sample(&app.0).unwrap(), before);
    fs::write(app.0.join("body"), b"fail").unwrap();
    assert_ne!(sample(&app.0).unwrap(), before);
    fs::remove_file(app.0.join("body")).unwrap();
    assert_ne!(sample(&app.0).unwrap(), before);
    symlink("out/run/state.json", app.0.join("body")).unwrap();
    assert_eq!(sample(&app.0).unwrap_err()[0].code, "INDIRECT_INPUT");
    fs::remove_file(app.0.join("body")).unwrap();
    write(&app.0, "body", b"pass").unwrap();
    assert_eq!(sample(&app.0).unwrap(), before);
    write(&app.0, "new", b"unreviewed").unwrap();
    assert_ne!(sample(&app.0).unwrap(), before);
}

#[test]
fn a_stale_snapshot_is_never_passed_to_the_verifier() {
    let app = Scratch::new();
    let before = sample(&app.0);
    write(&app.0, "input", b"changed").unwrap();
    let result = supervised::<()>(
        &app.0,
        &before,
        &Control::new(None),
        &Shutdown::default(),
        |_| {
            panic!("superseded attempt entered the build");
        },
    );
    assert_eq!(result.unwrap(), None);
}

#[test]
fn no_mcp_or_unrelated_command_can_start_a_listener() {
    let app = Scratch::new();
    for (client, command) in [
        (
            interface::Client::Mcp {
                project_id: "demo".into(),
                snapshot: "a".repeat(64),
            },
            Command::Dev,
        ),
        (interface::Client::Cli, Command::Prove),
    ] {
        let request = Request {
            app: app.0.clone(),
            client,
            command,
        };
        let err = serve(&request, &Control::new(None), &mut |_| {
            panic!("unexpected event")
        })
        .unwrap_err();
        assert_eq!(err[0].code, "DEV_SCOPE");
        assert!(sample(&app.0).unwrap().is_empty());
    }
}

#[test]
fn an_edit_cancels_the_inflight_attempt_even_if_it_returns_a_late_success() {
    let app = Scratch::new();
    let body = app.0.join("body");
    fs::write(&body, b"old").unwrap();
    let original = sample(&app.0);
    let stop = Shutdown::default();
    let parent = Control::new(None);
    let result = supervised(&app.0, &original, &parent, &stop, |control| {
        fs::write(&body, b"changed").unwrap();
        let end = Instant::now() + Duration::from_secs(5);
        while control.poll().is_ok() {
            assert!(Instant::now() < end);
            thread::sleep(Duration::from_millis(10));
        }
        fs::write(&body, b"old").unwrap();
        Ok("late")
    });
    assert_eq!(result.unwrap(), None);
    parent.check().unwrap();
    assert_eq!(sample(&app.0), original);
    assert_eq!(
        supervised(&app.0, &original, &parent, &stop, |c| c.check()).unwrap(),
        Some(())
    );
}

#[test]
fn idle_scans_back_off_to_the_original_poll_interval() {
    for (scan, pause) in [(0, 25), (1, 25), (2, 40), (4, 80), (5, 100), (6, 100)] {
        assert_eq!(
            idle_pause(Duration::from_millis(scan)),
            Duration::from_millis(pause)
        );
    }
    assert_eq!(idle_pause(Duration::MAX), POLL);
}

#[test]
fn the_next_sample_never_needs_to_sleep_past_the_settle_deadline() {
    for (stable, pause) in [
        (0, 100),
        (100, 100),
        (200, 50),
        (249, 1),
        (250, 0),
        (999, 0),
    ] {
        assert_eq!(
            settle_pause(Duration::from_millis(stable)),
            Duration::from_millis(pause)
        );
    }
}

#[test]
fn invalid_paths_settle_without_enabling_the_old_service() {
    let app = Scratch::new();
    let stop = Shutdown::default();
    let control = Control::new(None);
    symlink("absent", app.0.join("input")).unwrap();
    let start = Instant::now();
    let reading = settle(&app.0, &control, &stop).unwrap();
    assert!(start.elapsed() >= SETTLE);
    assert_eq!(reading.unwrap_err()[0].code, "INDIRECT_INPUT");
    fs::remove_file(app.0.join("input")).unwrap();
    fs::write(app.0.join("input"), b"new").unwrap();
    assert_eq!(settle(&app.0, &control, &stop).unwrap(), sample(&app.0));
}

#[test]
fn stopping_a_build_does_not_make_a_late_result_usable() {
    let app = Scratch::new();
    let stop = Shutdown::default();
    let parent = Control::new(None);
    let result = supervised(&app.0, &sample(&app.0), &parent, &stop, |_| {
        parent.cancel();
        Ok(())
    });
    assert_eq!(result.unwrap_err()[0].code, "CANCELLED");
}

#[test]
fn a_supervisor_signal_cancels_the_inflight_toolchain_control() {
    let app = Scratch::new();
    let stop = Shutdown::default();
    let parent = Control::new(None);
    let result = supervised(&app.0, &sample(&app.0), &parent, &stop, |control| {
        stop.caught.store(SIGTERM as usize, Ordering::Release);
        let end = Instant::now() + Duration::from_secs(5);
        while control.poll().is_ok() {
            assert!(Instant::now() < end);
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(control.check().unwrap_err()[0].code, "CANCELLED");
        Ok(())
    });
    assert!(result.is_err());
    parent.check().unwrap();
}

#[test]
fn denial_retains_the_original_diagnostic_and_never_advertises_a_live_elf() {
    let mut reply = Reply::failure(vec![Diagnostic::error(
        4,
        "proof",
        "OPEN_GOAL",
        "missing proof",
        "repair the open goal",
    )]);
    reply.run_id = Some("failed-run".into());
    reply.sha256 = Some("a".repeat(64));
    reply.elf = Some("prior".into());
    reply.proof = Some("PROVED".into());
    reply.address = Some("127.0.0.1:8080".into());
    reply.port = Some(8080);
    reply.data.insert("servicePid".into(), json!(5));
    let mut reply = failed(reply);
    generation(&mut reply, 3);
    let doc = reply.document("dev", Duration::ZERO);
    assert_eq!(doc["runId"], "failed-run");
    assert_eq!(doc["diagnostics"][0]["code"], "OPEN_GOAL");
    assert_eq!(doc["exit"], 4);
    assert_eq!(doc["data"]["generation"], 3);
    assert!(doc["data"].get("servicePid").is_none());
    for name in ["sha256", "elf", "proof", "address", "port"] {
        assert!(doc[name].is_null());
    }
}

#[test]
fn blocked_event_reader_does_not_hold_a_stale_service() {
    let (closed, observed) = mpsc::channel();
    let result = deliver(
        Some(17),
        &Shutdown::default(),
        |_| Ok(false),
        move |service| closed.send(service).map_err(tool),
        || true,
        || {
            // The producer cannot return until the guard has actually
            // stopped the superseded service on the other thread.
            assert_eq!(observed.recv_timeout(Duration::from_secs(3)).unwrap(), 17);
            Ok(())
        },
    )
    .unwrap();
    assert!(result.is_none());
}
