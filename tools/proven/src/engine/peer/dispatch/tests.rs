use super::*;

const SESSION: &str = "01234567-89ab-4def-b012-3456789abcde";
const ACTION: &str = "78beae5a-1625-4bdd-915b-e3c117855a4a";
fn digest_of(n: &str) -> String {
    digest(n.as_bytes())
}
fn sample() -> (Request, Grant) {
    let compiler = digest_of("native");
    let argv: Vec<_> = [
        DRIVER,
        "theorem",
        "--crate-name",
        "admission",
        "--tests",
        "--output",
        "bazel-out/k8-fastbuild/bin/app/admission.tests.theorem",
        "--threads",
        "12",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let mut extended = vec![WORKER.to_owned(), "--proven-session-v2".to_owned()];
    extended.extend_from_slice(&argv[1..]);
    let offer = Offer {
        role: "admission.tests.theorem".to_string(),
        session: SESSION.into(),
        generation: 2,
        ticket: 3,
        driver_argv_sha256: hash(&argv).unwrap(),
        argv_sha256: hash(&extended).unwrap(),
    };
    let id = records::Identity {
        pid: 120,
        start: 380,
        thread: 121,
        session: SESSION.into(),
        pipes: [30, 31, 32],
        owner_fds: [21, 22, 23],
        owner_pid: 4,
        pid_fd: 14,
        proc_fd: 15,
        idle_fd: 16,
        device: 1,
        inode: 122,
        compiler_sha256: compiler.clone(),
        argv_sha256: offer.argv_sha256.clone(),
    };
    let req = Request {
        protocol: 1,
        nonce: digest_of("nonce"),
        pid: 154,
        start: 509,
        sandbox: 62,
        device: 3,
        inode: 32,
        executable: DRIVER.into(),
        driver_sha256: digest_of("driver"),
        peer_pid: 4,
        peer_start: 29,
        argv,
    };
    let entered = Entered {
        identity: id,
        answer: format!("50410203{}", req.nonce),
    };
    let grant = Grant {
        request_sha256: hash(&req).unwrap(),
        challenge: digest_of("challenge"),
        project: "admission".into(),
        plan_sha256: digest_of("plan"),
        graph_sha256: digest_of("graph"),
        command_sha256: digest_of("command"),
        action_sha256: digest_of("action"),
        inputs_sha256: digest_of("inputs"),
        invocation: ACTION.into(),
        compiler_sha256: compiler,
        generation: Some(offer),
        entered: Some(entered),
    };
    (req, grant)
}

#[test]
fn one_length_one_encoding_and_no_unrecognized_fields() {
    let request = sample().0;
    let buf = frame(&request).unwrap();
    assert_eq!(receive::<Request>(&mut buf.as_slice()).unwrap(), request);
    for last in [0, 2, 4, buf.len() - 1] {
        assert!(receive::<Request>(&mut &buf[..last]).is_err());
    }
    for mut bytes in [vec![0; 4], vec![255; 4]] {
        bytes.extend_from_slice(&buf);
        assert!(receive::<Request>(&mut bytes.as_slice()).is_err());
    }
    let raw = String::from_utf8(encode(&request).unwrap()).unwrap();
    for changed in [
        format!(" {raw}"),
        format!("{{\"nonce\":\"f\",{}", &raw[1..]),
        format!("{{\"extension\":false,{}", &raw[1..]),
        raw.replace("nonce", "n\\u006fnce"),
    ] {
        assert!(parse::<Request>(changed.as_bytes()).is_err());
    }
}

#[test]
fn roles_are_exact_and_path_scoped() {
    let (mut req, mut grant) = sample();
    assert_eq!(
        lane("admission", &req.argv).unwrap().as_deref(),
        Some("admission.tests.theorem")
    );
    assert_eq!(lane("another", &req.argv).unwrap(), None);
    assert!(lane("runtime", &req.argv).is_err());
    req.argv[6].push_str(".linked-theorem");
    assert_eq!(lane("admission", &req.argv).unwrap(), None);
    grant.request_sha256 = hash(&req).unwrap();
    assert!(grant.ready(&req).is_err());
    grant.entered = None;
    grant.generation = None;
    assert!(grant.ready(&req).is_ok());
    req.argv.push("--output".to_owned());
    assert!(lane("admission", &req.argv).is_err());
    for tail in ["0", "016", "-6", "6/..", "6/./", "6//"] {
        assert!(number(&PathBuf::from(format!("{SANDBOX}/{tail}/execroot/_main"))).is_err());
    }
    assert_eq!(number(&sandbox(61).unwrap()).unwrap(), 61);
}

#[test]
fn request_grant_and_claim_are_a_single_activation() {
    let (req, grant) = sample();
    assert!(grant.ready(&req).is_ok());
    for change in 0..13 {
        let mut a = req.clone();
        let mut b = grant.clone();
        let ticket = b.generation.as_mut().unwrap();
        let item = b.entered.as_mut().unwrap();
        match change {
            0 => a.argv[8] = "13".into(),
            1 => a.peer_pid += 1,
            2 => ticket.ticket = 8,
            3 => ticket.generation = 0,
            4 => item.answer = format!("50410202{}", req.nonce),
            5 => item.identity.owner_pid = req.pid,
            6 => item.identity.compiler_sha256 = digest_of("replacement"),
            7 => b.invocation = "ticket".into(),
            8 => b.challenge = req.nonce.clone(),
            9 => b.generation = None,
            10 => b.project = "admission2".into(),
            11 => a.sandbox += 1,
            12 => ticket.role = "admission.theorem".into(),
            _ => unreachable!(),
        }
        assert!(b.ready(&a).is_err(), "{change}");
    }
}

#[test]
fn refusal_is_not_an_infrastructure_error_or_a_second_success() {
    let (req, grant) = sample();
    let item = grant.entered.as_ref().unwrap();
    let process = Process {
        pid: item.identity.pid,
        start: item.identity.start,
        observed_image: true,
        start_ns: 10,
        stop_ns: 21,
        elapsed_ns: 11,
        compiler: WORKER.into(),
        compiler_sha256: grant.compiler_sha256.clone(),
    };
    let mut frame = ResultFrame {
        ready_sha256: hash(&grant.ready(&req).unwrap()).unwrap(),
        returned: Returned {
            process,
            answer: format!("50560203{}", req.nonce),
            exit: 0,
            stderr_hex: String::new(),
        },
    };
    assert!(frame.validate(&req, &grant).unwrap().is_empty());
    frame.returned.exit = 1;
    assert!(frame.validate(&req, &grant).is_err());
    frame.returned.answer = format!("50460203{}", req.nonce);
    frame.returned.stderr_hex = "616e74740a".into();
    assert_eq!(frame.validate(&req, &grant).unwrap(), b"antt\n");
    for change in 0..8 {
        let mut altered = frame.clone();
        let r = &mut altered.returned;
        match change {
            0 => r.exit = 125,
            1 => r.process.observed_image = false,
            2 => r.process.pid += 1,
            3 => r.answer.push('0'),
            4 => r.stderr_hex.push('0'),
            5 => r.stderr_hex = "aB".into(),
            6 => altered.ready_sha256 = digest_of("other"),
            7 => r.process.elapsed_ns = 0,
            _ => unreachable!(),
        }
        assert!(altered.validate(&req, &grant).is_err(), "{change}");
    }
}
