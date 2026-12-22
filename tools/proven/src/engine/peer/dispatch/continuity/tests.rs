use super::super::super::lanes::{Process, Returned};
use super::super::tests::sample;
use super::*;

fn when(n: u64) -> When {
    When {
        elapsed_ns: n,
        wall_ns: 1_000 + n,
    }
}
fn trace(generation: u64, ticket: u8, prior: Option<&Trace>, exit: u8, empty: bool) -> Trace {
    let (req, g) = sample();
    let mut offer = g.generation.unwrap();
    offer.generation = generation;
    offer.ticket = ticket;
    offer.session = format!("01234567-89ab-4def-b012-{generation:012x}");
    let mut entered = g.entered.unwrap();
    let id = &mut entered.identity;
    id.session = offer.session.clone();
    id.pid += 3 * generation as u32;
    id.thread = id.pid + 1;
    let born = 1000 * generation;
    let n = born + 100 * u64::from(ticket);
    let nonce = digest(&n.to_be_bytes());
    let released = when(n + 2);
    let returned_at = when(n + 5);
    let process = Process {
        pid: id.pid,
        start: id.start,
        observed_image: true,
        start_ns: released.wall_ns,
        stop_ns: returned_at.wall_ns,
        elapsed_ns: 3,
        compiler: WORKER.into(),
        compiler_sha256: g.compiler_sha256,
    };
    let status = if exit == 1 { "46" } else { "56" };
    let stopped = (ticket == 7 || empty || exit == 1).then(|| Stopped {
        identity: id.clone(),
        offer: offer.clone(),
        exit,
        requests: ticket,
        stderr_bytes: u64::from(exit),
        stderr_sha256: digest(if exit == 1 { b"x" } else { b"" }),
        stopped_at: when(n + if exit == 1 { 4 } else { 6 }),
    });
    let mut argv = vec![WORKER.into(), "--proven-session-v2".into()];
    argv.extend_from_slice(&req.argv[1..]);
    entered.answer = format!("504102{ticket:02x}{nonce}");
    Trace {
        offer,
        nonce: nonce.clone(),
        sandbox: req.sandbox,
        device: req.device,
        inode: req.inode,
        driver_argv: req.argv,
        argv,
        previous_sha256: prior.map(|p| hash(p).unwrap()),
        born: when(born),
        activated: when(n),
        entered_at: when(n + 1),
        released,
        returned_at,
        finished: when(n + 7),
        token: format!("{ticket:02x}{:08x}{nonce}", req.sandbox),
        entered,
        go: format!("504702{ticket:02x}{nonce}"),
        returned: Returned {
            process,
            answer: format!("50{status}02{ticket:02x}{nonce}"),
            exit,
            stderr_hex: if exit == 1 {
                "78".into()
            } else {
                String::new()
            },
        },
        stopped,
        empty_test: empty,
    }
}

fn replay(history: &mut Continuity, t: &Trace) -> io::Result<()> {
    history.observe(
        t,
        if t.returned.exit == 1 { b"x" } else { b"" },
        4,
        &digest(b"native"),
    )
}

#[test]
fn refusal_and_repair_share_lineage_but_require_a_new_process() -> io::Result<()> {
    let mut history = Continuity::default();
    let first = trace(1, 1, None, 0, false);
    replay(&mut history, &first)?;
    let bad = trace(1, 2, Some(&first), 1, false);
    replay(&mut history, &bad)?;
    history.roster(&BTreeMap::new())?;
    assert!(replay(&mut history.clone(), &trace(1, 3, Some(&bad), 0, false)).is_err());
    let repaired = trace(2, 1, Some(&bad), 0, false);
    replay(&mut history, &repaired)?;
    assert!(replay(&mut history.clone(), &repaired).is_err());
    let idle = history.workers[&first.offer.role].idle.clone();
    assert!(history.roster(&BTreeMap::new()).is_err());
    history.roster(&BTreeMap::from([(first.offer.role.clone(), idle.clone())]))?;
    assert!(history.retire(&[]).is_err());
    let close = Stopped {
        identity: idle.identity,
        offer: repaired.offer.clone(),
        exit: 0,
        requests: 1,
        stderr_bytes: 0,
        stderr_sha256: digest(&[]),
        stopped_at: when(2200),
    };
    history.retire(std::slice::from_ref(&close))?;
    assert!(history.retire(&[close]).is_err());
    history.roster(&BTreeMap::new())
}

#[test]
fn bounded_turns_and_early_empty_test_retirement() -> io::Result<()> {
    let mut history = Continuity::default();
    let mut previous = None;
    for ticket in 1..=7 {
        let view = trace(1, ticket, previous.as_ref(), 0, false);
        replay(&mut history, &view)?;
        previous = Some(view);
    }
    history.roster(&BTreeMap::new())?;
    let empty = trace(2, 1, previous.as_ref(), 0, true);
    replay(&mut history, &empty)?;
    history.roster(&BTreeMap::new())?;
    replay(&mut history, &trace(3, 1, Some(&empty), 0, false))
}

#[test]
fn independent_corruption_checks() -> io::Result<()> {
    let mut state = Continuity::default();
    let base = trace(1, 1, None, 0, false);
    replay(&mut state, &base)?;
    let next = trace(1, 2, Some(&base), 1, false);
    let mutations: &[fn(&mut Trace)] = &[
        |t| t.offer.generation += 1,
        |t| t.offer.ticket += 1,
        |t| t.entered.identity.thread += 3,
        |t| t.entered.identity.pipes.swap(0, 1),
        |t| t.stopped = None,
        |t| t.previous_sha256 = None,
        |t| t.token.push('0'),
        |t| t.nonce.clear(),
        |t| t.go.clear(),
        |t| t.returned.answer.clear(),
        |t| t.activated.elapsed_ns = 1,
        |t| t.returned.process.elapsed_ns += 1,
        |t| t.stopped.as_mut().unwrap().stderr_sha256 = digest(b"foreign"),
        |t| t.stopped.as_mut().unwrap().stopped_at = t.activated.clone(),
        |t| t.argv[0].push('x'),
        |t| t.empty_test = true,
        |t| {
            t.driver_argv.pop();
        },
    ];
    for mutate in mutations {
        let mut row = next.clone();
        mutate(&mut row);
        assert!(replay(&mut state.clone(), &row).is_err());
    }
    replay(&mut state, &next)
}
