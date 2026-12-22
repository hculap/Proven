use super::super::tests::Scratch;
use super::*;
use std::sync::atomic::AtomicBool;

// The project's only file names the outcome of every stage. No compiler,
// proof or server is involved, so these tests observe order and ownership,
// never a verdict.
const GOOD: &str = "good";
const BETTER: &str = "better";
const TYPE_ERROR: &str = "type error";
const OPEN_GOAL: &str = "open goal";
const ENDLESS: &str = "endless proof";
const ENDLESS_TOO: &str = "another endless proof";
const CRASH: &str = "crashing preview";
const COLD: &str = "preview after the service";
const POLICY: &str = "unsupported machine";
const OWN: &str = "no review";
const OWN_TOO: &str = "another without a review";
const OWN_ERROR: &str = "type error without a review";
const OWN_BROKEN: &str = "broken tools without a review";
const BROKEN: &str = "broken tools";
const LATE: &str = "broken tools, proof first";
const PANIC: &str = "worker panic";

#[derive(Default)]
struct Flags {
    port: AtomicBool,
    /// The source of the program that has the port or is about to take it.
    running: Mutex<&'static str>,
    lock: AtomicBool,
    /// The reader has seen an event about a preview.
    previewed: AtomicBool,
    /// The reader has seen that a proof failed.
    refused: AtomicBool,
    proved: AtomicBool,
    served: AtomicBool,
    crashed: AtomicBool,
    cancelled: AtomicUsize,
}

/// Owns a flag while it exists, as a process owns the port.
struct Hold<'a>(&'a AtomicBool);

impl<'a> Hold<'a> {
    fn take(flag: &'a AtomicBool) -> Option<Self> {
        (!flag.swap(true, Ordering::AcqRel)).then_some(Self(flag))
    }
}

impl Drop for Hold<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

struct Fake<'a>(&'a Flags);

struct Running<'a> {
    _port: Hold<'a>,
    crashed: Option<&'a AtomicBool>,
}

impl Program for Running<'_> {
    fn poll(&mut self) -> Checks<bool> {
        if let Some(crashed) = self.crashed {
            crashed.store(true, Ordering::Release);
            return Err(tool("stopped"));
        }
        Ok(true)
    }

    fn stop(self) -> Checks<()> {
        Ok(())
    }
}

fn source(inputs: &Map) -> &'static str {
    [
        GOOD,
        BETTER,
        TYPE_ERROR,
        OPEN_GOAL,
        ENDLESS,
        ENDLESS_TOO,
        CRASH,
        COLD,
        POLICY,
        OWN,
        OWN_TOO,
        OWN_ERROR,
        OWN_BROKEN,
        BROKEN,
        LATE,
        PANIC,
    ]
    .into_iter()
    .find(|text| digest(text.as_bytes()) == inputs["source"])
    .expect("only complete, settled sources reach a stage")
}

fn wait(flag: &AtomicBool, poll: impl Fn() -> io::Result<()>) -> Checks<()> {
    while !flag.load(Ordering::Acquire) {
        poll().map_err(tool)?;
        thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

fn error(exit: u8) -> Vec<Diagnostic> {
    vec![Diagnostic::error(exit, "stand-in", "STAND_IN", "x", "y")]
}

impl<'a> Work for Fake<'a> {
    type Builder = ();
    type Image = &'static str;
    type Preview = Running<'a>;
    type Checked = (&'static str, Hold<'a>);
    type Service = Running<'a>;

    fn build(
        &self,
        (): &mut (),
        inputs: &Map,
        poll: engine::Poll<'_>,
    ) -> (Reply, Option<&'static str>) {
        let source = source(inputs);
        let result = match source {
            TYPE_ERROR | OWN_ERROR => Err(error(2)),
            POLICY => Err(error(3)),
            BROKEN | OWN_BROKEN => Err(error(6)),
            LATE => wait(&self.0.refused, poll).and(Err(error(6))),
            COLD => wait(&self.0.served, poll),
            PANIC => panic!("stand-in"),
            _ => {
                // The first proof can win against a build that starts late.
                // Then the program at the port comes from the same source.
                assert!(
                    !self.0.port.load(Ordering::Acquire)
                        || *self.0.running.lock().unwrap() == source,
                    "a build began before the old program was gone"
                );
                Ok(())
            }
        };
        match result {
            Ok(()) => (Reply::new("PREVIEW_UNVERIFIED"), Some(source)),
            Err(errors) => (preview::failure(errors), None),
        }
    }

    fn show(&self, image: &'static str, _: &Control, reply: &mut Reply) -> Checks<Running<'a>> {
        reply
            .data
            .insert("preview".into(), json!({"verified": false, "of": image}));
        *self.0.running.lock().unwrap() = image;
        Ok(Running {
            _port: Hold::take(&self.0.port).expect("two programs at once"),
            crashed: (image == CRASH).then_some(&self.0.crashed),
        })
    }

    fn prove(&self, inputs: &Map, _: bool, control: &Control) -> Checks<Proof<Self::Checked>> {
        if [OWN, OWN_TOO, OWN_ERROR, OWN_BROKEN].contains(&source(inputs)) {
            return Ok(Proof::Unreviewed(Reply::new("UNREVIEWED")));
        }
        let lock = loop {
            if let Some(lock) = Hold::take(&self.0.lock) {
                break lock;
            }
            control.check()?;
            thread::sleep(Duration::from_millis(5));
        };
        let source = source(inputs);
        let (now, never) = (AtomicBool::new(true), AtomicBool::new(false));
        let (flag, exit) = match source {
            ENDLESS | ENDLESS_TOO => (&never, 0),
            CRASH => (&self.0.crashed, 0),
            OPEN_GOAL => (&self.0.previewed, 4),
            POLICY => (&self.0.previewed, 3),
            TYPE_ERROR | BROKEN => (&self.0.previewed, 6),
            LATE => (&now, 6),
            _ => (&now, 0),
        };
        if let Err(errors) = wait(flag, || control.poll()) {
            self.0.cancelled.fetch_add(1, Ordering::AcqRel);
            return Err(errors);
        }
        self.0.proved.store(true, Ordering::Release);
        let mut reply = Reply::new("PROVED");
        reply.run_id = Some(source.into());
        reply.proof = Some("PROVED".into());
        if exit == 0 {
            Ok(Proof::Checked(reply, (source, lock)))
        } else {
            reply.diagnostics = error(exit);
            Ok(Proof::Rejected(reply))
        }
    }

    fn serve(
        &self,
        (source, lock): Self::Checked,
        _: &Control,
        reply: &mut Reply,
    ) -> Checks<Running<'a>> {
        assert_eq!(reply.run_id.as_deref(), Some(source));
        *self.0.running.lock().unwrap() = source;
        let port = Hold::take(&self.0.port).expect("two programs at once");
        drop(lock);
        self.0.served.store(true, Ordering::Release);
        Ok(Running {
            _port: port,
            crashed: None,
        })
    }
}

/// What a test does after an event.
enum Then {
    Nothing,
    /// Save another source while the event is still being delivered.
    Save(&'static str),
    /// Save it from outside, once the loop is waiting again.
    Later(&'static str),
    End,
}

struct Outcome {
    events: Vec<Value>,
    result: Checks<Reply>,
    flags: Flags,
}

impl Outcome {
    fn names(&self) -> Vec<String> {
        self.events
            .iter()
            .map(|e| {
                format!(
                    "{} {}",
                    e["result"].as_str().unwrap(),
                    e["data"]["generation"]
                )
            })
            .collect()
    }

    /// The session ran until the test ended it.
    fn ended(self) -> Self {
        assert_eq!(self.result.as_ref().unwrap_err()[0].code, "CANCELLED");
        self
    }
}

fn play(first: &str, mut react: impl FnMut(&Value, &Flags) -> Then) -> Outcome {
    let root = Scratch::new();
    let app = root.0.join("app");
    fs::create_dir(&app).unwrap();
    let save = |text: &str| {
        let next = root.0.join("next");
        fs::write(&next, text).unwrap();
        fs::rename(next, app.join("source")).unwrap();
    };
    save(first);
    let flags = Flags::default();
    let outer = Control::new(Some(Duration::from_secs(20)));
    let mut events = Vec::new();
    let result = thread::scope(|scope| {
        run(
            &Fake(&flags),
            (),
            &app,
            sample(&app).unwrap(),
            (&outer, &Shutdown::default()),
            &mut |reply| {
                let doc = reply.document("dev", Duration::ZERO);
                let then = react(&doc, &flags);
                let seen = match doc["result"].as_str().unwrap() {
                    "PREVIEW_UNVERIFIED" | "PREVIEW_FAILED" => Some(&flags.previewed),
                    "RELOAD_FAILED" => Some(&flags.refused),
                    _ => None,
                };
                if let Some(flag) = seen {
                    flag.store(true, Ordering::Release);
                }
                events.push(doc);
                match then {
                    Then::Nothing => (),
                    Then::Save(text) => save(text),
                    Then::Later(text) => {
                        let save = &save;
                        scope.spawn(move || {
                            thread::sleep(Duration::from_millis(150));
                            save(text);
                        });
                    }
                    Then::End => outer.cancel(),
                }
                Ok(())
            },
        )
    });
    assert!(!flags.port.load(Ordering::Acquire), "a program was left");
    assert!(!flags.lock.load(Ordering::Acquire), "a lock was left");
    Outcome {
        events,
        result,
        flags,
    }
}

fn is(event: &Value, name: &str, generation: u64) -> bool {
    event["result"] == name && event["data"]["generation"] == generation
}

#[test]
fn a_preview_runs_until_the_proof_of_the_same_source_replaces_it() {
    // The first proof is as fast as its preview, so either can come first.
    for save in [Then::Save as fn(_) -> _, Then::Later] {
        let seen = play(GOOD, |event, _| {
            if is(event, "STARTING", 1) {
                save(BETTER)
            } else if is(event, "RELOADED", 2) {
                Then::End
            } else {
                Then::Nothing
            }
        })
        .ended();
        let mut names = seen.names();
        names.retain(|name| name != "PREVIEW_UNVERIFIED 1");
        assert_eq!(
            names,
            [
                "STARTING 1",
                "RELOADING 2",
                "PREVIEW_UNVERIFIED 2",
                "RELOADED 2"
            ]
        );
        let preview = &seen.events[seen.events.len() - 2];
        assert_eq!(preview["data"]["preview"]["of"], BETTER);
        let last = seen.events.last().unwrap();
        assert_eq!(last["runId"], BETTER);
        assert!(last["data"].get("preview").is_none());
    }
}

#[test]
fn an_edit_during_a_proof_cancels_it_and_previews_the_new_source() {
    for save in [Then::Save as fn(_) -> _, Then::Later] {
        let seen = play(ENDLESS, |event, flags| {
            if is(event, "PREVIEW_UNVERIFIED", 1) {
                wait(&flags.lock, || Ok(())).unwrap();
                save(ENDLESS_TOO)
            } else if is(event, "PREVIEW_UNVERIFIED", 2) {
                save(BETTER)
            } else if is(event, "RELOADED", 3) {
                Then::End
            } else {
                Then::Nothing
            }
        })
        .ended();
        assert_eq!(
            seen.names(),
            [
                "PREVIEW_UNVERIFIED 1",
                "SUPERSEDED 1",
                "RELOADING 2",
                "PREVIEW_UNVERIFIED 2",
                "SUPERSEDED 2",
                "RELOADING 3",
                "PREVIEW_UNVERIFIED 3",
                "RELOADED 3",
            ]
        );
        assert!(seen.flags.cancelled.load(Ordering::Acquire) >= 1);
        assert_eq!(seen.events[6]["data"]["preview"]["of"], BETTER);
    }
}

#[test]
fn a_failed_proof_keeps_the_labelled_preview() {
    let seen = play(OPEN_GOAL, |event, flags| {
        if is(event, "RELOAD_FAILED", 1) {
            assert!(
                flags.port.load(Ordering::Acquire),
                "the preview was stopped"
            );
            Then::Later(GOOD)
        } else if is(event, "RELOADED", 2) {
            Then::End
        } else {
            Then::Nothing
        }
    })
    .ended();
    assert_eq!(
        seen.names(),
        [
            "PREVIEW_UNVERIFIED 1",
            "RELOAD_FAILED 1",
            "RELOADING 2",
            "PREVIEW_UNVERIFIED 2",
            "RELOADED 2",
        ]
    );
    let refusal = &seen.events[1];
    assert_eq!(refusal["exit"], 4);
    assert!(refusal["proof"].is_null() && refusal["address"].is_null());
    assert_eq!(refusal["data"]["preview"]["verified"], false);
}

#[test]
fn a_source_that_does_not_compile_leaves_no_program_but_can_be_repaired() {
    // Also as the very first source, before anything could run.
    let seen = play(TYPE_ERROR, |event, flags| {
        if is(event, "RELOAD_FAILED", 1) || is(event, "RELOAD_FAILED", 3) {
            assert!(!flags.port.load(Ordering::Acquire));
            assert!(event["data"].get("preview").is_none());
            Then::Later(GOOD)
        } else if is(event, "RELOADED", 2) {
            Then::Later(TYPE_ERROR)
        } else if is(event, "RELOADED", 4) {
            Then::End
        } else {
            Then::Nothing
        }
    })
    .ended();
    assert_eq!(
        seen.names(),
        [
            "PREVIEW_FAILED 1",
            "RELOAD_FAILED 1",
            "RELOADING 2",
            "PREVIEW_UNVERIFIED 2",
            "RELOADED 2",
            "RELOADING 3",
            "PREVIEW_FAILED 3",
            "RELOAD_FAILED 3",
            "RELOADING 4",
            "PREVIEW_UNVERIFIED 4",
            "RELOADED 4",
        ]
    );
}

#[test]
fn a_preview_that_stops_is_reported_and_the_proof_goes_on() {
    let seen = play(CRASH, |event, _| {
        if is(event, "STARTING", 1) {
            Then::End
        } else {
            Then::Nothing
        }
    })
    .ended();
    assert_eq!(
        seen.names(),
        ["PREVIEW_UNVERIFIED 1", "PREVIEW_FAILED 1", "STARTING 1"]
    );
    assert_eq!(seen.events[1]["exit"], 6);
    assert!(seen.events[1]["data"].get("preview").is_none());
}

#[test]
fn a_late_preview_never_replaces_the_checked_program() {
    let seen = play(COLD, |event, _| {
        if is(event, "STARTING", 1) {
            Then::Later(GOOD)
        } else if is(event, "RELOADED", 2) {
            Then::End
        } else {
            Then::Nothing
        }
    })
    .ended();
    assert_eq!(
        seen.names(),
        [
            "STARTING 1",
            "RELOADING 2",
            "PREVIEW_UNVERIFIED 2",
            "RELOADED 2"
        ]
    );
}

#[test]
fn a_first_refusal_or_tool_failure_ends_the_command() {
    for (first, names, exit, result) in [
        (POLICY, ["PREVIEW_FAILED 1"], 3, "REJECTED"),
        (BROKEN, ["PREVIEW_FAILED 1"], 6, "REJECTED"),
        (LATE, ["RELOAD_FAILED 1"], 6, "PREVIEW_FAILED"),
    ] {
        let seen = play(first, |_, _| Then::Nothing);
        assert_eq!(seen.names(), names, "{first}");
        let reply = seen.result.unwrap();
        assert_eq!((reply.exit_code(), &*reply.result), (exit, result));
        assert!(reply.proof.is_none() && reply.address.is_none());
        assert!(!reply.data.contains_key("generation"));
    }
}

#[test]
fn a_source_without_a_review_is_shown_after_every_save_and_never_proved() {
    let seen = play(OWN, |event, flags| {
        let done = |n| is(event, "UNREVIEWED", n);
        if is(event, "PREVIEW_UNVERIFIED", 1) {
            Then::Later(OWN_TOO)
        } else if done(2) {
            assert!(flags.port.load(Ordering::Acquire), "no preview is running");
            assert_eq!(event["data"]["preview"]["of"], OWN_TOO);
            Then::Later(OWN_ERROR)
        } else if done(3) {
            assert!(!flags.port.load(Ordering::Acquire));
            assert!(event["data"].get("preview").is_none());
            Then::Later(GOOD)
        } else if is(event, "RELOADED", 4) {
            assert_eq!(event["proof"], "PROVED");
            Then::Later(OWN)
        } else if done(5) {
            Then::End
        } else {
            Then::Nothing
        }
    })
    .ended();
    // The first preview and the look at the reviews run side by side.
    let mut names = seen.names();
    names[..2].sort();
    assert_eq!(
        names,
        [
            "PREVIEW_UNVERIFIED 1",
            "UNREVIEWED 1",
            "RELOADING 2",
            "PREVIEW_UNVERIFIED 2",
            "UNREVIEWED 2",
            "RELOADING 3",
            "PREVIEW_FAILED 3",
            "UNREVIEWED 3",
            "RELOADING 4",
            "PREVIEW_UNVERIFIED 4",
            "RELOADED 4",
            "RELOADING 5",
            "PREVIEW_UNVERIFIED 5",
            "UNREVIEWED 5",
        ]
    );
    for event in seen.events.iter().filter(|e| e["result"] == "UNREVIEWED") {
        assert_eq!(event["exit"], 0);
        assert!(event["proof"].is_null() && event["address"].is_null());
    }
}

#[test]
fn a_first_error_without_a_review_waits_for_a_repair() {
    let seen = play(OWN_ERROR, |event, _| {
        if is(event, "PREVIEW_FAILED", 1) {
            Then::Later(OWN)
        } else if is(event, "UNREVIEWED", 2) {
            Then::End
        } else {
            Then::Nothing
        }
    })
    .ended();
    let mut names = seen.names();
    names[..2].sort();
    assert_eq!(names[..2], ["PREVIEW_FAILED 1", "UNREVIEWED 1"]);
    assert_eq!(names[3], "PREVIEW_UNVERIFIED 2");
    // Broken tools cannot be repaired by an edit, in either order.
    let seen = play(OWN_BROKEN, |_, _| Then::Nothing);
    let reply = seen.result.as_ref().unwrap();
    assert_eq!((reply.exit_code(), &*reply.result), (6, "PREVIEW_FAILED"));
    assert_eq!(seen.names().len(), 1);
}

#[test]
fn a_finished_proof_of_an_old_source_does_not_block_the_next_one() {
    // The reader is slow, so the first proof waits with its lock while the
    // source changes. The second proof needs that lock.
    let seen = play(GOOD, |event, flags| {
        if is(event, "PREVIEW_UNVERIFIED", 1) || is(event, "STARTING", 1) {
            wait(&flags.proved, || Ok(())).unwrap();
            thread::sleep(Duration::from_millis(150));
            Then::Save(BETTER)
        } else if is(event, "RELOADED", 2) {
            Then::End
        } else {
            Then::Nothing
        }
    })
    .ended();
    assert_eq!(seen.names().last().unwrap(), "RELOADED 2");
    assert_eq!(seen.events.last().unwrap()["runId"], BETTER);
}

#[test]
#[should_panic(expected = "a scoped thread panicked")]
fn a_lost_worker_ends_the_session() {
    play(PANIC, |_, _| Then::Nothing);
}

#[test]
fn a_signal_waits_for_workers_even_if_the_reader_is_blocked() {
    // finish() would end this whole test process with SIGTERM.
    let stop = Shutdown::default();
    stop.caught.store(SIGTERM as usize, Ordering::Release);
    let crew = Crew::default();
    let seat = crew.seat();
    let result = deliver(
        Some(1),
        &stop,
        |_| Ok(true),
        |_| Ok(()),
        || crew.idle(),
        || {
            thread::sleep(POLL * 3);
            Ok(())
        },
    );
    assert_eq!(result.unwrap(), None);
    drop(seat);
    assert!(crew.idle());
}
