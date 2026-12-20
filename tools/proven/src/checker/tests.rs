//! Synthetic identities for encoder and operator controls. Live controls
//! require the externally pinned, published checker and a private worker.
use super::*;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::Path;

fn name(s: &str) -> Label {
    Label::new(s).unwrap()
}

fn digest(s: &str) -> Digest {
    Digest::of(s.as_bytes())
}

fn subject(tag: &str, run: &str, bytes: &str) -> Bound {
    let payload = digest(bytes);
    Bound {
        scope: Scope {
            project: name("sample"),
            profile: name(if tag == "extension" {
                "expanded"
            } else {
                "base"
            }),
            inputs: digest(&format!("inputs-{tag}")),
            revision: name(&format!("revision-{tag}")),
            run: name(run),
        },
        seal: Seal {
            verdict: digest(&format!("verdict-{run}")),
            publication: digest(&format!("published-{run}")),
            verdict_bytes: payload.clone(),
            published_bytes: payload.clone(),
            elf: payload,
        },
    }
}

fn node(key: &str, role: Role) -> Node {
    Node {
        key: name(key),
        role,
        operation: name(&format!("operation-{key}")),
        formula: digest(&format!("formula-{key}")),
        target: name(&format!("target-{key}")),
        arguments: digest("direct"),
        edges: digest(&format!("edges-{key}")),
        source: digest(&format!("source-{key}")),
        effects: digest("stateless"),
    }
}

struct Sample {
    authority: Authority,
    proposal: Proposal,
    proof: ProofInputs,
    build: Build,
    links: Links,
    assessment: Assessment,
}

impl Sample {
    fn new(checker: &Digest, stage: Stage, standalone: bool, insert: bool) -> Self {
        let parent = subject("base", "run-1", "application");
        let probe = subject("instrumented", "run-2", "instrumented");
        let extension = subject("extension", "run-3", "extension");
        let reproduction = subject("base", "run-4", "second-build");
        let replay = subject("extension", "run-5", "replay");
        let grant = Trust {
            project: parent.scope.project.clone(),
            profile: parent.scope.profile.clone(),
            policy: digest("policy"),
            specification: digest("specification"),
            permissions: digest("permissions"),
            roots: digest("roots"),
            checker: checker.clone(),
            scheme: if standalone {
                Scheme::Standalone
            } else {
                Scheme::B15
            },
            transport: Transport::Native,
            overlay: if insert {
                Overlay::Approved
            } else {
                Overlay::Frozen
            },
        };
        let mut protected = vec![
            node("primary", Role::Proof),
            node("audit", Role::Structural),
            node("retained", Role::Insertion),
        ];
        let mut insertions = Vec::new();
        if insert {
            let fresh = node("new", Role::Insertion);
            insertions.push(Insertion {
                index: 3,
                key: fresh.key.clone(),
                operation: fresh.operation.clone(),
            });
            protected.push(fresh);
        }
        let classes = BTreeMap::from([
            (name("a-read"), Some(Access::Read)),
            (name("b-launch"), Some(Access::Execute)),
            (name("c-body"), Some(Access::Body)),
            (name("d-proof"), Some(Access::Proof)),
            (name("e-test"), Some(Access::Test)),
            (name("f-deny"), None),
            (name("g-declaration"), Some(Access::ApprovedDeclaration)),
        ]);
        let extra = vec![1001, 1005];
        let world = World {
            trust: grant.clone(),
            protected,
            classes,
            extra,
            insertions,
        };
        let mut rights = match stage {
            Stage::Display => vec![Effect {
                target: name("a-read"),
                access: Access::Read,
            }],
            _ => vec![Effect {
                target: name("b-launch"),
                access: Access::Execute,
            }],
        };
        if stage == Stage::Authorize && insert {
            for (target, access) in &world.classes {
                if let Some(access) = access
                    && *access != Access::Execute
                {
                    rights.push(Effect {
                        target: target.clone(),
                        access: *access,
                    });
                }
            }
        }
        let action = Action {
            caller: digest("controlled-actor"),
            command: digest(&format!("command-{stage:?}")),
            primary: rights[0].target.clone(),
        };
        let proposal = Proposal {
            stage,
            action: action.clone(),
            scope: parent.scope.clone(),
            effects: rights.clone(),
            measured: world.clone(),
        };
        let mut logs = BTreeMap::new();
        let obligations = world
            .protected
            .iter()
            .map(|n| {
                let log = digest(&format!("proof-{}", n.key.as_str()));
                logs.insert(n.key.clone(), log.clone());
                Evidence {
                    node: n.clone(),
                    bound: parent.clone(),
                    status: if n.role == Role::Structural {
                        Status::Structural
                    } else {
                        Status::Proved
                    },
                    full: true,
                    executed: true,
                    production: true,
                    log: Some(log),
                }
            })
            .collect();
        let proof = ProofInputs {
            seal: parent.seal.clone(),
            logs,
        };
        let build = Build {
            before: parent.scope.clone(),
            after: parent.scope.clone(),
            verdict: parent.clone(),
            published: parent.clone(),
            transport: Transport::Native,
            obligations,
        };

        // Spell out the profile independently of the encoder's array.
        let mut keys: Vec<u64> = if standalone {
            Vec::new()
        } else {
            (1..=12).collect()
        };
        let subjects = if matches!(stage, Stage::NativeRelease | Stage::PublicRelease) {
            keys.extend([13, 14, 114]);
            keys.extend(101..=106);
            if stage == Stage::PublicRelease {
                keys.extend(107..=109);
                keys.extend(201..=206);
                keys.extend(301..=306);
                keys.extend(401..=405);
            }
            Subjects::Release(Box::new(Trials {
                probe: probe.clone(),
                extension: extension.clone(),
                reproduction: reproduction.clone(),
                replay: replay.clone(),
            }))
        } else if standalone {
            Subjects::Standalone
        } else {
            Subjects::B15 {
                probe: Box::new(probe.clone()),
            }
        };
        keys.extend(&world.extra);
        let mut checks = Vec::new();
        let mut traces = Vec::new();
        for key in keys {
            let child = match key {
                8 => &probe,
                13 => &extension,
                14 => &reproduction,
                114 => &replay,
                _ => &parent,
            };
            let log = digest(&format!("trace-{key}"));
            traces.push(Trace {
                key,
                digest: log.clone(),
            });
            checks.push(Check {
                key,
                parent: parent.clone(),
                subject: child.clone(),
                payload: child.seal.elf.clone(),
                passed: true,
                full: true,
                executed: true,
                log: Some(log),
            });
        }
        let links = Links {
            subjects,
            transcript: digest("transcript"),
            traces,
        };
        let assessment = Assessment {
            live: parent.clone(),
            tested: parent.seal.elf.clone(),
            transcript: Some(links.transcript.clone()),
            final_scope: parent.scope.clone(),
            checks,
        };
        let authority = Authority {
            baseline: world,
            grant,
            stage,
            action,
            live: parent.scope.clone(),
            reviewed: (stage != Stage::Display).then_some(parent.scope),
            active: true,
            isolated: stage != Stage::Display,
            rights,
        };
        Self {
            authority,
            proposal,
            proof,
            build,
            links,
            assessment,
        }
    }

    fn view(&self) -> Invocation<'_> {
        let (trusted, observed) = match self.authority.stage {
            Stage::Authorize | Stage::Display => {
                (TrustedEvidence::Preflight, Observations::Preflight)
            }
            Stage::Prove => (
                TrustedEvidence::Artifact { proof: &self.proof },
                Observations::Artifact { build: &self.build },
            ),
            _ => (
                TrustedEvidence::Suite {
                    proof: &self.proof,
                    links: &self.links,
                },
                Observations::Suite {
                    build: &self.build,
                    report: &self.assessment,
                },
            ),
        };
        Invocation {
            authority: &self.authority,
            proposal: &self.proposal,
            trusted,
            observed,
        }
    }
}

const POSITIVE: &[(Stage, bool, bool)] = &[
    (Stage::Authorize, false, false),
    (Stage::Authorize, true, true),
    (Stage::Display, true, false),
    (Stage::Prove, false, false),
    (Stage::Strict, false, false),
    (Stage::Strict, true, true),
    (Stage::NativeRelease, false, false),
    (Stage::PublicRelease, false, false),
];

#[test]
#[ignore = "requires an independently authenticated x86-64-v3 checker build and operator-owned trace directory"]
fn verified_controller() {
    fn env(key: &str) -> String {
        std::env::var(key).unwrap_or_else(|_| panic!("missing {key}"))
    }
    let bytes =
        fs::read(env("PROVEN_CHECKER_BINDING")).expect("read authenticated checker receipt");
    let trusted = Digest::parse(env("PROVEN_CHECKER_BINDING_SHA256")).unwrap();
    let pin = CheckerPin::from_binding(env("PROVEN_CHECKER_ELF"), trusted.clone(), &bytes).unwrap();
    let root = PathBuf::from(env("PROVEN_CHECKER_TRACE"));
    let operator = Controller::open(pin, &root, Duration::from_secs(10)).unwrap();
    for &(stage, standalone, insert) in POSITIVE {
        let initial = Sample::new(&trusted, stage, standalone, insert);
        let pending = operator.check(&initial.view()).unwrap();
        let fresh = Sample::new(&trusted, stage, standalone, insert);
        let receipt = pending.consume(&fresh.view()).unwrap();
        assert_eq!(receipt.stage(), stage);
        assert_eq!(receipt.checker_identity(), &trusted);
        let record = root
            .join("requests")
            .join(receipt.request().to_string())
            .join("final.json");
        assert_eq!(
            &Digest::of(&fs::read(record).unwrap()),
            receipt.record_digest()
        );
        println!(
            "positive {stage:?} {}",
            serde_json::to_string(&receipt).unwrap()
        );
    }

    let denied = |case: &str, invocation: Invocation<'_>, expected| {
        let failure = operator
            .check(&invocation)
            .err()
            .expect("offered record must not pass");
        assert_eq!(failure.kind, expected, "{case}");
        assert!(failure.request.is_some());
        println!(
            "refusal {case} {}",
            serde_json::to_string(&failure).unwrap()
        );
    };
    let mut launch = Sample::new(&trusted, Stage::Authorize, false, false);
    launch.authority.active = false;
    denied("revoked", launch.view(), Kind::Refused(Reason::Authority));
    launch.authority.active = true;
    launch.proposal.measured.protected[0].formula = digest("weaker");
    denied("weakened", launch.view(), Kind::Refused(Reason::Authority));
    launch.proposal.measured.protected.remove(1);
    launch.proposal.measured.protected[0] = launch.authority.baseline.protected[0].clone();
    denied("deleted", launch.view(), Kind::Refused(Reason::Authority));
    let mut extension = Sample::new(&trusted, Stage::Authorize, true, true);
    extension.proposal.measured.insertions.clear();
    denied(
        "overlay",
        extension.view(),
        Kind::Refused(Reason::Authority),
    );

    let mut proof = Sample::new(&trusted, Stage::Prove, false, false);
    let absent = Invocation {
        trusted: TrustedEvidence::Preflight,
        observed: Observations::Preflight,
        ..proof.view()
    };
    denied("preflight", absent, Kind::Refused(Reason::Shape));
    proof.build.obligations[0].status = Status::Assumed;
    denied("assumed", proof.view(), Kind::Refused(Reason::Build));
    proof.build.obligations[0].status = Status::Proved;
    proof.build.obligations[0].node.target = name("redirected");
    denied("redirected", proof.view(), Kind::Refused(Reason::Build));
    proof.build.obligations[0].node = proof.authority.baseline.protected[0].clone();
    proof.build.published.seal.elf = digest("wrong-bytes");
    denied("replacement", proof.view(), Kind::Refused(Reason::Build));

    let mut release = Sample::new(&trusted, Stage::PublicRelease, false, false);
    release.assessment.checks[7].subject = release.assessment.live.clone();
    denied("instrumented", release.view(), Kind::Refused(Reason::Tests));
    let mut missing = Sample::new(&trusted, Stage::PublicRelease, false, false);
    missing.assessment.checks.retain(|row| row.key != 305);
    denied("missing-ag05", missing.view(), Kind::Refused(Reason::Tests));
    let mut mixed = Sample::new(&trusted, Stage::NativeRelease, false, false);
    mixed.assessment.checks[0].parent.scope.run = name("wrong-run");
    denied("mixed-run", mixed.view(), Kind::Refused(Reason::Tests));

    let mut changed = Sample::new(&trusted, Stage::Authorize, false, false);
    let pending = operator.check(&changed.view()).unwrap();
    changed.authority.active = false;
    let stale = pending.consume(&changed.view()).unwrap_err();
    assert_eq!(stale.kind, Kind::Stale);
    println!(
        "refusal remeasurement {}",
        serde_json::to_string(&stale).unwrap()
    );
}

fn ids() -> Challenge {
    Challenge {
        nonce: u64::MAX,
        request: 91,
    }
}

fn encode_words(frame: &encode::Frame<'_>) -> Vec<u64> {
    let raw = std::str::from_utf8(&frame.line).unwrap();
    let words = raw.strip_suffix('\n').unwrap();
    words
        .split(' ')
        .map(|word| {
            let n: u64 = word.parse().unwrap();
            assert_eq!(word, n.to_string());
            n
        })
        .collect()
}

#[test]
fn lengths_and_discriminants_match_all_stage_shapes() {
    let checker = digest("pin");
    for &(stage, standalone, insert) in POSITIVE {
        let case = Sample::new(&checker, stage, standalone, insert);
        let frame = encode::project(&case.view(), &checker, ids()).unwrap();
        let words = encode_words(&frame);
        assert_eq!(&words[..4], &[1, stage as u64, u64::MAX, 91]);
        let world = &case.authority.baseline;
        let width = world.protected.len() * 9
            + world.classes.len()
            + 1
            + world.extra.len()
            + 3 * world.insertions.len();
        let header =
            64 + 2 * width + 2 * (case.authority.rights.len() + case.proposal.effects.len());
        let build = 24 * case.build.obligations.len();
        let (tag, tail) = match stage {
            Stage::Authorize | Stage::Display => (0, 0),
            Stage::Prove => (1, 37 + build),
            _ => (
                2,
                97 + build + case.links.traces.len() + 26 * case.assessment.checks.len(),
            ),
        };
        assert_eq!(words[header - 1], tag);
        assert_eq!(words.len(), header + tail);
        let repeated = encode::project(&case.view(), &checker, ids()).unwrap();
        assert_eq!(repeated.line, frame.line);
        assert_eq!(
            archive::identity(&repeated.map).unwrap(),
            archive::identity(&frame.map).unwrap()
        );
    }
}

#[test]
fn typed_table_is_shared_injective_and_dense_in_the_object_prefix() {
    let checker = digest("checker");
    let mut case = Sample::new(&checker, Stage::Authorize, true, true);
    let common = case.authority.baseline.trust.policy.clone();
    case.authority.baseline.trust.permissions = common.clone();
    case.proposal.measured.trust.permissions = common;
    case.proposal.measured.protected[0].formula = digest("independent value");
    let frame = encode::project(&case.view(), &checker, ids()).unwrap();
    let words = encode_words(&frame);
    assert_ne!(words[6], words[8]);
    let map = serde_json::to_value(&frame.map).unwrap();
    let objects = &case.authority.baseline.classes;
    for (number, item) in objects.keys().enumerate() {
        assert_eq!(map[number]["kind"], "object");
        assert_eq!(map[number]["token"], number + 1);
        assert_eq!(map[number]["value"], item.as_str());
    }
    let entries = map.as_array().unwrap();
    let mut seen = std::collections::BTreeSet::new();
    for (idx, entry) in entries.iter().enumerate() {
        assert_eq!(entry["token"], idx + 1);
        assert!(seen.insert((entry["kind"].as_str(), entry["value"].as_str())));
    }
    let width = 14 + 9 * case.authority.baseline.protected.len() + objects.len() + 1 + 2 + 3;
    let measured =
        4 + width + 23 + case.authority.rights.len() * 2 + 8 + case.proposal.effects.len() * 2;
    let original = 4;
    assert_eq!(words[original], words[measured]);
    assert_eq!(words[original + 11], words[measured + 11]);
    assert_ne!(words[original + 14], words[measured + 14]);
    let classes = 4 + 11 + 9 * case.authority.baseline.protected.len();
    assert_eq!(words[classes], (objects.len() + 1) as u64);
    assert_eq!(&words[classes + 1..classes + 9], &[0, 1, 2, 3, 4, 5, 0, 6]);
}

#[test]
fn projection_denies_unbound_inputs_before_launch() {
    let checker = digest("pin");
    let make = || Sample::new(&checker, Stage::PublicRelease, false, false);
    let check = |case: &Sample, expected| {
        let failure = encode::project(&case.view(), &checker, ids())
            .err()
            .expect("expected projection failure");
        assert_eq!(failure.kind, expected);
    };
    let mut x = make();
    x.authority.grant.checker = digest("substituted");
    check(&x, Kind::Checker);
    let mut x = make();
    x.proposal.action.caller = digest("other operator");
    check(&x, Kind::Authority);
    let mut x = make();
    x.proposal.action.command = digest("other action");
    check(&x, Kind::Authority);
    let mut x = make();
    x.proposal.effects[0].target = name("other");
    check(&x, Kind::Authority);
    let mut x = make();
    x.proposal.measured.classes.remove(&name("a-read"));
    x.proposal
        .measured
        .classes
        .insert(name("alias"), Some(Access::Read));
    check(&x, Kind::Authority);
    let mut x = make();
    x.proof.logs.remove(&name("audit"));
    check(&x, Kind::Evidence);
    let mut x = make();
    x.build.obligations[0].log = Some(digest("different log"));
    check(&x, Kind::Evidence);
    let mut x = make();
    x.links.subjects = Subjects::Standalone;
    check(&x, Kind::Evidence);
    let mut x = make();
    x.links.traces.swap(0, 1);
    check(&x, Kind::Evidence);
    let mut x = make();
    x.links.traces[1].digest = x.links.traces[0].digest.clone();
    check(&x, Kind::Evidence);
    let mut x = make();
    let Subjects::Release(trials) = &mut x.links.subjects else {
        unreachable!()
    };
    trials.replay.scope.inputs = digest("different source");
    check(&x, Kind::Evidence);
    let x = make();
    let partial = Invocation {
        observed: Observations::Preflight,
        ..x.view()
    };
    assert!(encode::project(&partial, &checker, ids()).is_err());
    assert!(Label::new("/private/path").is_err());
    assert!(Label::new("line\nbreak").is_err());
    assert!(Digest::parse("a".repeat(63)).is_err());
    assert!(Digest::parse("A".repeat(64)).is_err());
}

#[test]
fn only_an_exact_response_can_establish_a_positive_stage() {
    let valid = b"1 5 18446744073709551615 91 0\n";
    let accept = |raw: &[u8], exit, err: &[u8], stage, challenge| {
        let capture = process::Capture {
            stdout: raw.to_vec(),
            stderr: err.to_vec(),
            exit,
            ..Default::default()
        };
        process::response(&capture, stage, challenge)
    };
    let stage = Stage::NativeRelease;
    accept(valid, Some(0), b"", stage, ids()).unwrap();
    for raw in [
        &b""[..],
        &valid[..valid.len() - 1],
        b"1 5 18446744073709551615 91 0\r\n",
        b"1 5 18446744073709551615 91 0\n\n",
        b"1 5 18446744073709551615 91 00\n",
        b"1 5 18446744073709551615 92 0\n",
        b"1 5 18446744073709551615 91 5\n",
        b"1 5 18446744073709551615 91 0\nother",
        b"1 5 18446744073709551615 91 \xff\n",
    ] {
        assert_eq!(
            accept(raw, Some(0), b"", stage, ids()).unwrap_err().kind,
            Kind::Protocol
        );
    }
    assert!(accept(valid, Some(0), b"", Stage::PublicRelease, ids()).is_err());
    assert!(accept(valid, Some(0), b"", stage, Challenge { nonce: 3, ..ids() }).is_err());
    assert!(accept(valid, None, b"", stage, ids()).is_err());
    assert!(accept(valid, Some(2), b"", stage, ids()).is_err());
    assert!(accept(valid, Some(0), b"error", stage, ids()).is_err());
    for (n, reason) in [
        (1, Reason::Authority),
        (2, Reason::Shape),
        (3, Reason::Build),
        (4, Reason::Tests),
    ] {
        let line = format!("1 5 18446744073709551615 91 {n}\n");
        assert_eq!(
            accept(line.as_bytes(), Some(0), b"", stage, ids())
                .unwrap_err()
                .kind,
            Kind::Refused(reason)
        );
    }
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("checker-{}-{n}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn session_dir(state: &Path, log: &Archive) -> PathBuf {
    state.join("requests").join(log.ids.request.to_string())
}

#[test]
fn persistent_ids_and_records_are_reserved_once_even_on_refusal() {
    let root = Scratch::new();
    archive::prepare(&root.0).unwrap();
    let mut first = Archive::begin(&root.0).unwrap();
    let second = Archive::begin(&root.0).unwrap();
    let ids = [
        first.ids.nonce,
        first.ids.request,
        second.ids.nonce,
        second.ids.request,
    ];
    assert_eq!(std::collections::BTreeSet::from(ids).len(), 4);
    for id in ids {
        assert_ne!(id, 0);
        assert!(root.0.join("ids").join(id.to_string()).is_file());
    }
    first.bytes("stdout", b"sample").unwrap();
    first.verify().unwrap();
    let failure = Failure::new(Kind::Protocol, "synthetic refusal");
    first.finalize(Some(&failure)).unwrap();
    assert!(first.finalize(None).is_err());
    assert!(first.bytes("stdout", b"substitution").is_err());
    fs::remove_file(session_dir(&root.0, &first).join("stdout")).unwrap();
    assert!(first.verify().is_err());
    fs::remove_file(root.0.join("ids").join(second.ids.request.to_string())).unwrap();
    assert!(second.verify().is_err());
    fs::rename(root.0.join("ids"), root.0.join("quarantined")).unwrap();
    assert!(archive::prepare(&root.0).is_err());
    assert!(Archive::begin(&root.0).is_err());
}

#[test]
fn insecure_directory_or_trace_alias_is_never_accepted() {
    let root = Scratch::new();
    fs::set_permissions(&root.0, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(archive::prepare(&root.0).is_err());
    fs::set_permissions(&root.0, fs::Permissions::from_mode(0o700)).unwrap();
    archive::prepare(&root.0).unwrap();
    let mut trace = Archive::begin(&root.0).unwrap();
    trace.record("data.json", &42u64).unwrap();
    fs::hard_link(
        session_dir(&root.0, &trace).join("data.json"),
        root.0.join("alias"),
    )
    .unwrap();
    assert!(trace.verify().is_err());
}
