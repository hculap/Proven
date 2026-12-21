use super::*;

pub(super) const LIMIT: usize = 32768;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Frame {
    pub role: Role,
    pub invocation: String,
    // Selected independently on each endpoint. Never encoded on the wire.
    graph: GraphFormat,
}

impl Frame {
    pub fn new(role: Role, invocation: &str) -> io::Result<Self> {
        require(
            invocation.len() == 36
                && invocation.bytes().enumerate().all(|(i, b)| match i {
                    8 | 13 | 18 | 23 => b == b'-',
                    14 => b == b'4',
                    19 => matches!(b, b'8' | b'9' | b'a' | b'b'),
                    _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
                }),
            "noncanonical UUIDv4",
        )?;
        Ok(Self {
            role,
            invocation: invocation.into(),
            graph: GraphFormat::Json,
        })
    }

    pub fn encode(&self) -> [u8; 37] {
        let mut frame = [0; 37];
        frame[0] = match self.role {
            Role::Graph => b'G',
            Role::Upstream => b'U',
            Role::Program => b'P',
        };
        frame[1..].copy_from_slice(self.invocation.as_bytes());
        frame
    }

    pub fn parse(raw: &[u8]) -> io::Result<Self> {
        let role = match raw.first() {
            Some(b'G') => Role::Graph,
            Some(b'U') => Role::Upstream,
            Some(b'P') => Role::Program,
            _ => return Err(bad("unknown peer request")),
        };
        Self::new(
            role,
            std::str::from_utf8(&raw[1..]).map_err(|_| bad("invalid request"))?,
        )
    }

    pub fn directory(&self) -> PathBuf {
        Path::new(REQUESTS).join(&self.invocation)
    }

    pub(super) fn select(mut self, enrolled: GraphFormat, warm: bool) -> Self {
        self.graph = enrolled.for_warm(warm && self.role == Role::Graph);
        self
    }

    pub(super) fn filename(&self) -> &'static str {
        if self.role == Role::Graph {
            self.graph.file()
        } else {
            "spawns.json"
        }
    }

    pub fn output(&self) -> PathBuf {
        self.directory().join(self.filename())
    }

    pub fn argv(&self, name: &str) -> Vec<String> {
        let target = format!("//app:{name}");
        let mut argv = start(if self.role == Role::Graph {
            "aquery"
        } else {
            "build"
        });
        argv.extend([
            "--define".into(),
            "checked=off".into(),
            "--lockfile_mode=error".into(),
            "--jobs=4".into(),
            "--spawn_strategy=sandboxed".into(),
            format!("--invocation_id={}", self.invocation),
            format!(
                "--build_event_json_file={}/events.jsonl",
                self.directory().display()
            ),
            format!("--disk_cache={CACHE}"),
        ]);
        if self.role == Role::Graph {
            argv.extend([
                "--include_commandline".into(),
                "--include_param_files".into(),
                self.graph.option().into(),
                format!("--output_file={}", self.output().display()),
                format!("deps({target})"),
            ]);
        } else {
            argv.extend([
                format!("--execution_log_json_file={}", self.output().display()),
                "--noexecution_log_sort".into(),
            ]);
            if self.role == Role::Upstream {
                argv.extend(invoke::TARGETS.map(String::from));
            } else {
                argv.push(target);
            }
        }
        argv
    }
}

fn start(command: &str) -> Vec<String> {
    [BAZEL, "--nosystem_rc", "--nohome_rc", command]
        .map(String::from)
        .to_vec()
}

pub(super) fn shutdown() -> Vec<String> {
    start("shutdown")
}

pub(super) fn environment() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("HOME".into(), HOME.into()),
        ("PATH".into(), "/sdk/bin:/usr/bin:/bin".into()),
        ("LANG".into(), "C.UTF-8".into()),
        ("LC_ALL".into(), "C.UTF-8".into()),
        ("TZ".into(), "UTC".into()),
    ])
}

pub(super) fn nanos(elapsed: Duration) -> io::Result<u64> {
    u64::try_from(elapsed.as_nanos()).map_err(|_| bad("interval out of range"))
}

pub(super) fn now() -> io::Result<u64> {
    nanos(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| bad("system clock before epoch"))?,
    )
}

pub(super) fn stamp(ns: u64) -> io::Result<String> {
    invoke::timestamp(UNIX_EPOCH + Duration::from_nanos(ns))
}

impl Receipt {
    pub(super) fn encode(&self) -> io::Result<Vec<u8>> {
        let mut raw = serde_json::to_vec(self)?;
        raw.push(b'\n');
        require(raw.len() <= LIMIT, "oversize peer receipt")?;
        Ok(raw)
    }

    pub(super) fn check(
        &self,
        ctx: &Context,
        peer: &Identity,
        frame: &Frame,
        live: &network::Live,
        bazel_file: (u64, u64),
    ) -> io::Result<()> {
        let directory = frame.directory();
        self.schema(frame)?;
        require(
            frame.graph
                == ctx
                    .warm_graph
                    .for_warm(self.sequence > 1 && self.role == Role::Graph)
                && self.role == frame.role
                && self.invocation == frame.invocation
                && self.name == ctx.name
                && self.directory == directory
                && self.events == directory.join("events.jsonl")
                && self.stdout == directory.join("stdout")
                && self.stderr == directory.join("stderr")
                && self.output == frame.output()
                && self.metadata == directory.join("command.json")
                && self.argv == frame.argv(&ctx.name)
                && self.cwd == Path::new(WORKSPACE)
                && self.environment == environment()
                && (0..=255).contains(&self.code)
                && self.start_ns <= self.stop_ns
                && self.elapsed_ns > 0
                && self.start == stamp(self.start_ns)?
                && self.end == stamp(self.stop_ns)?
                && self.plan_sha256 == ctx.plan
                && self.observer == ctx.owner
                && self.client == ctx.here
                && self.peer == *peer
                && self.server == live.server
                && self.listener == live.listener,
            "receipt does not match enrolled request",
        )?;
        let command = &self.command;
        require(
            command.parent == peer.pid
                && command.start >= peer.start
                && command.pid > 1
                && ![self.client.pid, peer.pid, self.server.pid].contains(&command.pid)
                && command.network == peer.network
                && command.same_guest(peer)
                && command.exe == Path::new(BAZEL)
                && command.exe_sha256 == ctx.bazel
                && command.device == bazel_file.0
                && command.inode == bazel_file.1,
            "wrong Bazel client identity",
        )
    }
}

pub(super) struct Wire {
    pub socket: UnixStream,
}

pub(super) fn quiet(mut stream: &UnixStream) -> io::Result<()> {
    check_idle(stream.read(&mut [0; 1]))
}

pub(super) fn check_idle(result: io::Result<usize>) -> io::Result<()> {
    match result {
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
        Err(e) => Err(e),
        Ok(0) => Err(bad("channel closed before commit")),
        Ok(_) => Err(bad("unexpected trailing data")),
    }
}

pub(super) fn retry<T>(
    timeout: Duration,
    poll: Poll<'_>,
    mut operation: impl FnMut() -> io::Result<T>,
) -> io::Result<T> {
    let began = Instant::now();
    loop {
        poll()?;
        if began.elapsed() >= timeout {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "peer deadline exceeded",
            ));
        }
        match operation() {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => std::thread::sleep(TICK),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

impl Wire {
    pub fn open(socket: UnixStream) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        Ok(Self { socket })
    }

    pub fn send(&mut self, data: &[u8], poll: Poll<'_>) -> io::Result<()> {
        // A short write is a terminal framing failure.
        let n = retry(HANDSHAKE, poll, || self.socket.write(data))?;
        require(n == data.len(), "short peer write")
    }

    pub fn fixed<const N: usize>(&mut self, poll: Poll<'_>) -> io::Result<[u8; N]> {
        let mut buf = [0; N];
        let mut offset = 0;
        retry(HANDSHAKE, poll, || {
            let count = self.socket.read(&mut buf[offset..])?;
            require(count > 0, "unexpected peer EOF")?;
            offset += count;
            if offset == N {
                Ok(())
            } else {
                Err(io::ErrorKind::WouldBlock.into())
            }
        })?;
        Ok(buf)
    }

    pub fn receive(&mut self, poll: Poll<'_>) -> io::Result<Vec<u8>> {
        let mut raw = Vec::new();
        retry(MAXIMUM + HANDSHAKE, poll, || {
            let mut chunk = [0; 4096];
            let count = self.socket.read(&mut chunk)?;
            require(
                count > 0 && raw.len() + count <= LIMIT,
                "invalid receipt length",
            )?;
            raw.extend_from_slice(&chunk[..count]);
            if raw.contains(&b'\n') {
                Ok(())
            } else {
                Err(io::ErrorKind::WouldBlock.into())
            }
        })?;
        quiet(&self.socket)?;
        Ok(raw)
    }

    pub fn confirm(&mut self, poll: Poll<'_>) -> io::Result<()> {
        require(self.fixed::<1>(poll)? == *b"K", "peer did not commit")?;
        let n = retry(HANDSHAKE, poll, || self.socket.read(&mut [0; 1]))?;
        require(n == 0, "unexpected data after commit")
    }
}
