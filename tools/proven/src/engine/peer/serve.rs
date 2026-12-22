use super::*;
use std::collections::BTreeSet;
use std::os::fd::{AsFd, AsRawFd};
use std::process::{Child, Command, Stdio};

#[derive(Default)]
pub(super) struct Schedule {
    seen: BTreeSet<String>,
    next: Option<Role>,
    warm: bool,
    last: Option<Role>,
}

impl Schedule {
    pub fn admit(&mut self, frame: &Frame) -> io::Result<()> {
        require(
            frame.role == self.next.unwrap_or(Role::Graph)
                && self.seen.insert(frame.invocation.clone()),
            "out-of-order request or reused UUID",
        )?;
        self.next = Some(match frame.role {
            Role::Graph if !self.warm => Role::Upstream,
            Role::Graph => Role::Program,
            Role::Upstream => Role::Program,
            Role::Program => {
                self.warm = true;
                Role::Graph
            }
        });
        self.last = Some(frame.role);
        Ok(())
    }

    pub fn done(&self) -> bool {
        self.last == Some(Role::Program)
    }
}

// Own the direct, unreaped child throughout. Aborting the session also
// fails the outer waiter, whose PID namespace teardown covers descendants.
// Never signal a PID reconstructed from a receipt or a server text file.
struct Running(Option<Child>);

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct Completed {
    memory: Option<Memory>,
    command: Identity,
    argv: Vec<String>,
    start_ns: u64,
    stop_ns: u64,
    elapsed_ns: u64,
    code: i32,
}

pub(super) fn server_group(pid: u32) -> io::Result<u32> {
    fs::read_to_string(format!("/proc/{pid}/stat"))?
        .rsplit_once(')')
        .and_then(|(_, row)| row.split_whitespace().nth(2))
        .and_then(|g| g.parse().ok())
        .filter(|&g| g > 0)
        .ok_or_else(|| bad("no server process group"))
}

fn execute(
    ctx: &Context,
    frame: Option<&Frame>,
    server: Option<u32>,
    mut service: Option<&mut dispatch::Service<'_>>,
    poll: Poll<'_>,
) -> io::Result<Completed> {
    let (dir, argv, timeout) = match frame {
        Some(f) => (f.directory(), f.argv(&ctx.name), MAXIMUM),
        None => (
            Path::new(ROOT).join("shutdown"),
            protocol::shutdown(),
            HANDSHAKE,
        ),
    };
    directory(&dir)?;
    ctx.private(&dir)?;
    let stdout = create(&dir.join("stdout"))?;
    let stderr = create(&dir.join("stderr"))?;
    let mut command = Command::new(BAZEL);
    command
        .args(&argv[1..])
        .current_dir(WORKSPACE)
        .env_clear()
        .envs(protocol::environment())
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(stderr);
    poll()?;
    let start_ns = protocol::now()?;
    let start = Instant::now();
    let mut running = Running(Some(command.spawn()?));
    let child = running
        .0
        .as_mut()
        .ok_or_else(|| bad("missing Bazel client"))?;
    let command = ctx.command(child.id())?;
    let mut memory = server
        .map(server_group)
        .transpose()?
        .map(|server_pgid| Memory {
            server_pgid,
            samples: 0,
            peak_kib: 0,
        });
    let mut next = Duration::ZERO;
    let exit = protocol::retry(timeout, poll, || {
        if let Some(active) = service.as_deref_mut() {
            // Only a pending Bazel client may return WouldBlock here.
            active
                .tick()
                .map_err(|e| bad(format!("compiler broker: {e}")))?;
        }
        if let Some(stats) = &mut memory
            && start.elapsed() >= next
        {
            let (rss, count) = invoke::sample(stats.server_pgid)?;
            require(count > 0 && rss > 0, "empty JVM process group")?;
            stats.samples += 1;
            stats.peak_kib = stats.peak_kib.max(rss);
            next = start.elapsed() + Duration::from_millis(100);
        }
        child
            .try_wait()?
            .ok_or_else(|| io::ErrorKind::WouldBlock.into())
    })?;
    running.0 = None;
    let elapsed_ns = protocol::nanos(start.elapsed())?;
    let stop_ns = protocol::now()?;
    let code = exit
        .code()
        .ok_or_else(|| bad("Bazel client terminated by signal"))?;
    require(
        stop_ns >= start_ns && elapsed_ns > 0,
        "invalid command interval",
    )?;
    Ok(Completed {
        memory,
        command,
        argv,
        start_ns,
        stop_ns,
        elapsed_ns,
        code,
    })
}

struct Peer {
    session: Session,
    ctx: Context,
    lifetime: UnixStream,
    listener: UnixListener,
    endpoint: (u64, u64),
    schedule: Schedule,
    last: Option<String>,
    live: Option<network::Live>,
    query: Option<Receipt>,
    active: Option<companion::Active>,
}

impl Peer {
    fn exclusive(&self) -> io::Result<()> {
        match self.listener.accept() {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
            Err(e) => Err(e),
            Ok(_) => Err(bad("overlapping peer requests")),
        }
    }

    fn keep(&self) -> io::Result<()> {
        protocol::quiet(&self.lifetime)?;
        self.exclusive()
    }

    fn stable(&self) -> io::Result<()> {
        self.ctx.check(&self.session)?;
        self.ctx.workspace(&self.session)?;
        require(
            self.ctx.socket()? == self.endpoint,
            "changed local endpoint",
        )?;
        network::control(&self.ctx.here)
    }

    fn idle(&mut self) -> io::Result<Roster> {
        self.active
            .as_mut()
            .map(|a| a.pool.idle())
            .transpose()
            .map(Option::unwrap_or_default)
    }

    fn observe(&mut self) -> io::Result<Option<network::Live>> {
        let idle = self.idle()?;
        let live = network::observe_idle(&self.ctx, &self.ctx.here, &idle)?;
        require(
            self.live
                .as_ref()
                .is_none_or(|old| Some(old) == live.as_ref()),
            "lost or replaced Bazel daemon",
        )?;
        Ok(live)
    }

    fn serve(&mut self, stream: UnixStream) -> io::Result<()> {
        let mut wire = Wire::open(stream)?;
        let caller = Guard::remote(&self.ctx, &wire.socket, false)?;
        let packet = wire.fixed::<37>(&|| self.keep()).map_err(|e| {
            bad(format!(
                "request frame after {} commands: {e}",
                self.schedule.seen.len()
            ))
        })?;
        if packet[0] == b'H' {
            return self.head(packet, wire, caller);
        }
        let frame = Frame::parse(&packet)?.select(self.ctx.warm_graph, self.schedule.warm);
        self.schedule.admit(&frame)?;
        self.stable()?;
        let inputs_sha256 = journal::inputs()?;
        require(
            self.observe()? == self.live,
            "wrong pre-command daemon state",
        )?;
        caller.check(&self.ctx, &wire.socket, false)?;
        let server = self.live.as_ref().map(|live| live.server.pid);
        let mut pool = None;
        let mut approval = None;
        if let Some(profile) = &self.ctx.commission {
            match frame.role {
                Role::Graph => {
                    require(self.query.is_none(), "repeated commissioning query")?;
                    profile.before()?;
                }
                Role::Upstream => {
                    let query = self.query.as_ref().ok_or_else(|| bad("no library query"))?;
                    require(
                        self.last == Some(query.stamp_hash()?)
                            && query.client == caller.identity
                            && query.inputs_sha256 == inputs_sha256,
                        "wrong library caller",
                    )?;
                    let scope = profile.authorize(query, &frame.invocation)?;
                    if profile.is_cold() {
                        approval = Some(scope);
                        pool = Some(profile.open(&self.ctx)?);
                    } else {
                        profile.before()?;
                    }
                }
                Role::Program => return Err(bad("application request during cache commissioning")),
            }
        }
        // Move the active fleet out for this one command. A failed
        // transaction drops its processes and terminates the whole peer.
        let mut active = self.active.take();
        let selected = if frame.role == Role::Program && self.ctx.program.is_some() {
            let query = self
                .query
                .as_ref()
                .ok_or_else(|| bad("no current program graph"))?;
            require(
                query.client == caller.identity && query.inputs_sha256 == inputs_sha256,
                "changed application before Program",
            )?;
            let a = active
                .as_mut()
                .ok_or_else(|| bad("missing restored compiler cohort"))?;
            approval = Some(
                a.authorize(
                    &self.ctx,
                    query,
                    &frame.invocation,
                    self.last
                        .as_deref()
                        .ok_or_else(|| bad("missing command origin"))?,
                )?,
            );
            Some(&mut a.pool)
        } else {
            pool.as_mut()
        };
        let mut service = match (selected, &approval, &self.live) {
            (Some(p), Some(query), Some(daemon)) => {
                Some(p.open(query, &daemon.server, &self.session)?)
            }
            (None, None, _) => None,
            _ => return Err(bad("missing compiler authority")),
        };
        let result = execute(&self.ctx, Some(&frame), server, service.as_mut(), &|| {
            self.keep()?;
            caller.alive()?;
            protocol::quiet(&wire.socket)
        })?;
        if let Some(service) = service.take() {
            let journal = service.finish(result.code)?;
            require(
                frame.role == Role::Program || journal.idle.is_empty(),
                "library build created persistent workers",
            )?;
            create(&frame.directory().join(commission::LOG))?
                .write_all(&serde_json::to_vec(&journal)?)?;
        }
        drop(service);
        self.active = active;
        if let Some(pool) = &mut pool {
            require(
                pool.retire(&self.session)?.is_empty(),
                "unretired commissioning workers",
            )?
        }
        let live = self.observe()?.ok_or_else(|| bad("missing daemon"))?;
        self.stable()?;
        caller.check(&self.ctx, &wire.socket, false)?;
        let directory = frame.directory();
        require(
            journal::inputs()? == inputs_sha256,
            "inputs changed inside the command",
        )?;
        let receipt = Receipt {
            memory: result.memory,
            sequence: self.schedule.seen.len() as u64,
            previous_sha256: self.last.clone(),
            files: journal::logs(&frame, &self.ctx)?,
            inputs_sha256,
            role: frame.role,
            invocation: frame.invocation.clone(),
            name: self.ctx.name.clone(),
            stdout: directory.join("stdout"),
            stderr: directory.join("stderr"),
            metadata: directory.join("command.json"),
            events: directory.join("events.jsonl"),
            output: frame.output(),
            directory,
            argv: result.argv,
            cwd: WORKSPACE.into(),
            environment: protocol::environment(),
            code: result.code,
            start: protocol::stamp(result.start_ns)?,
            end: protocol::stamp(result.stop_ns)?,
            start_ns: result.start_ns,
            stop_ns: result.stop_ns,
            elapsed_ns: result.elapsed_ns,
            plan_sha256: self.ctx.plan.clone(),
            observer: self.ctx.owner.clone(),
            peer: self.ctx.here.clone(),
            client: caller.identity.clone(),
            command: result.command,
            server: live.server.clone(),
            listener: live.listener.clone(),
        };
        if self.ctx.program.is_some() {
            match frame.role {
                Role::Graph => (),
                Role::Upstream => {
                    require(self.active.is_none(), "repeated worker enrollment")?;
                    let query = self
                        .query
                        .as_ref()
                        .ok_or_else(|| bad("missing first graph"))?;
                    self.active = Some(companion::Active::open(
                        &self.ctx,
                        &self.session,
                        query,
                        &receipt,
                    )?);
                }
                Role::Program => {
                    self.active
                        .as_ref()
                        .ok_or_else(|| bad("no compiler cohort"))?
                        .audit(
                            &self.ctx,
                            approval.as_ref().ok_or_else(|| bad("no Program scope"))?,
                            &receipt,
                        )?;
                }
            }
        }
        let raw = receipt.encode()?;
        create(&receipt.metadata)?.write_all(&raw)?;
        self.ctx.outputs(&receipt, &raw)?;
        protocol::quiet(&wire.socket)?;
        wire.send(&raw, &|| self.keep())?;
        require(
            wire.fixed::<1>(&|| self.keep())
                .map_err(|e| bad(format!("command acknowledgement: {e}")))?
                == *b"A",
            "client did not accept command",
        )?;
        caller.check(&self.ctx, &wire.socket, false)?;
        protocol::quiet(&wire.socket)?;
        require(
            self.observe()?.as_ref() == Some(&live),
            "daemon changed before commit",
        )?;
        self.live = Some(live);
        self.last = Some(digest(&raw));
        if (self.ctx.commission.is_some() || self.ctx.program.is_some())
            && frame.role == Role::Graph
        {
            self.query = Some(receipt.clone());
        }
        wire.send(b"K", &|| self.keep())?;
        require(
            receipt.code == 0 || (frame.role == Role::Program && receipt.code == 1),
            "unexpected command exit, refusing further requests",
        )
    }

    // This opcode can only read the committed tip. It never advances
    // the build schedule or starts a process, and echoes a fresh nonce.
    fn head(&mut self, mut packet: [u8; 37], mut wire: Wire, caller: Guard) -> io::Result<()> {
        packet[0] = b'G';
        let nonce = Frame::parse(&packet)?.invocation;
        self.ctx.check(&self.session)?;
        require(self.ctx.socket()? == self.endpoint, "lost peer endpoint")?;
        network::control(&self.ctx.here)?;
        caller.check(&self.ctx, &wire.socket, false)?;
        require(
            self.observe()? == self.live,
            "unexpected server at inspection",
        )?;
        protocol::quiet(&wire.socket)?;
        let idle = self.idle()?;
        let mut record = if self.ctx.program.is_some() {
            serde_json::to_vec(&(nonce, self.schedule.seen.len(), &self.last, &idle))?
        } else {
            serde_json::to_vec(&(nonce, self.schedule.seen.len(), &self.last))?
        };
        record.push(b'\n');
        wire.send(&record, &|| self.keep())?;
        require(
            wire.fixed::<1>(&|| self.keep())
                .map_err(|e| bad(format!("journal acknowledgement: {e}")))?
                == *b"A",
            "tip not acknowledged",
        )?;
        require(
            self.idle()? == idle,
            "changed compiler roster during inspection",
        )?;
        caller.check(&self.ctx, &wire.socket, false)?;
        protocol::quiet(&wire.socket)?;
        wire.send(b"K", &|| self.keep())
    }

    /// PID 1 uses the private lifetime socket to challenge the fleet.
    /// This read-only operation has no schedule transition and runs only
    /// at a quiescent application boundary.
    fn inspect(&mut self) -> io::Result<()> {
        require(
            self.ctx.program.is_some() && (self.schedule.seen.is_empty() || self.schedule.done()),
            "inspection outside a worker boundary",
        )?;
        let mut wire = Wire::open(self.lifetime.try_clone()?)?;
        let id = wire.fixed::<36>(&|| self.exclusive())?;
        let nonce = std::str::from_utf8(&id).map_err(|_| bad("invalid observer nonce"))?;
        Frame::new(Role::Graph, nonce)?;
        self.ctx.check(&self.session)?;
        self.keep()?;
        let idle = self.idle()?;
        require(self.observe()? == self.live, "uncommitted server")?;
        let mut raw = serde_json::to_vec(&(nonce, self.schedule.seen.len(), &self.last, &idle))?;
        raw.push(b'\n');
        require(raw.len() <= protocol::LIMIT, "oversize inspection")?;
        wire.send(&raw, &|| self.exclusive())?;
        require(
            wire.fixed::<1>(&|| self.exclusive())? == *b"A",
            "missing inspection acknowledgement",
        )?;
        self.keep()?;
        require(
            self.idle()? == idle && self.observe()? == self.live,
            "different worker boundary",
        )?;
        // PID 1 starts its descriptor census as soon as K is visible.
        // Release the temporary socket handle before signalling that point.
        drop(wire);
        let n = protocol::retry(HANDSHAKE, &|| self.exclusive(), || {
            (&self.lifetime).write(b"K")
        })?;
        require(n == 1, "short observer acknowledgement")
    }

    fn finish(&mut self) -> io::Result<()> {
        require(
            self.live.is_some()
                && if self.ctx.commission.is_some() {
                    self.schedule.last == Some(Role::Upstream) && self.schedule.seen.len() == 2
                } else {
                    self.schedule.done()
                },
            "incomplete request schedule",
        )?;
        self.stable()?;
        self.observe()?;
        let mut stopped = None;
        if self.ctx.program.is_some() {
            let mut active = self
                .active
                .take()
                .ok_or_else(|| bad("missing worker fleet at shutdown"))?;
            stopped = Some(active.pool.retire(&self.session)?);
        }
        let result = execute(&self.ctx, None, None, None, &|| self.keep())?;
        require(result.code == 0, "Bazel shutdown failed")?;
        if let Some(records) = stopped {
            let mut f = create(&Path::new(ROOT).join("shutdown/retire.json"))?;
            serde_json::to_writer(&mut f, &records)?;
            f.write_all(b"\n")?;
        }
        let raw = serde_json::json!({
            "argv":result.argv, "cwd":WORKSPACE, "environment":protocol::environment(),
            "command":result.command, "code":result.code, "startNs":result.start_ns,
            "stopNs":result.stop_ns,"elapsedNs":result.elapsed_ns,"server":self.live.as_ref().map(|live|&live.server)
        });
        writeln!(
            create(&Path::new(ROOT).join("shutdown/command.json"))?,
            "{raw}"
        )?;
        // PID 1 already holds a pidfd and owns the targeted waitpid.
        self.stable()?;
        network::empty(&self.ctx)?;
        self.keep()?;
        self.lifetime.write_all(b"D")?;
        let n = protocol::retry(HANDSHAKE, &|| self.exclusive(), || {
            (&self.lifetime).read(&mut [0; 1])
        })?;
        require(n == 0, "unexpected lifetime data after shutdown")?;
        self.stable()?;
        network::empty(&self.ctx)?;
        self.exclusive()?;
        fs::remove_file(CONTROL)
    }

    fn dispatch(&mut self) -> io::Result<()> {
        self.lifetime.write_all(b"R")?;
        loop {
            let mut byte = [0];
            match self.lifetime.read(&mut byte) {
                Ok(1) if byte == *b"I" => {
                    self.inspect()?;
                    continue;
                }
                Ok(1) if byte == *b"Q" => return self.finish(),
                Ok(_) => return Err(bad("lost or invalid observer channel")),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
            match self.listener.accept() {
                Ok((stream, _)) => self.serve(stream)?,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => std::thread::sleep(TICK),
                Err(e) => return Err(e),
            }
        }
    }
}

pub(super) fn run() -> io::Result<()> {
    require(
        cfg!(all(target_os = "linux", target_arch = "x86_64"))
            && std::env::args_os().eq([CLI, OPTION])
            && std::env::vars_os().eq([("PATH".into(), "/usr/bin:/usr/sbin:/bin:/sbin".into())]),
        "unexpected peer invocation",
    )?;
    // The operator authenticated PID 1 and this sibling over SO_PASSCRED
    // immediately before exec. The inherited socketpair is unnamed. Its
    // creator credentials are not the identities of the current endpoints.
    let lifetime = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    require(
        lifetime.as_raw_fd() == 3
            && lifetime.local_addr()?.is_unnamed()
            && lifetime.peer_addr()?.is_unnamed(),
        "unexpected inherited observer channel",
    )?;
    lifetime.set_nonblocking(true)?;
    protocol::quiet(&lifetime)?;
    let session =
        Session::acquire()?.ok_or_else(|| bad("full peer SDK verification unavailable"))?;
    let ctx = Context::open(&session, true)?;
    network::empty(&ctx)?;
    directory(Path::new(ROOT))?;
    directory(Path::new(REQUESTS))?;
    let listener = UnixListener::bind(CONTROL)?;
    fs::set_permissions(CONTROL, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    let endpoint = ctx.socket()?;
    network::control(&ctx.here)?;
    protocol::quiet(&lifetime)?;
    Peer {
        session,
        ctx,
        lifetime,
        listener,
        endpoint,
        schedule: Schedule::default(),
        last: None,
        live: None,
        query: None,
        active: None,
    }
    .dispatch()
}
