//! Authenticate the entire ordered command log using the last receipt
//! held in the live sibling. The caller never supplies a log location.
use super::super::{Digests, Inputs};
use super::*;
use crate::integrity::is_digest;
use std::collections::BTreeSet;

fn names(frame: &Frame) -> [&'static str; 4] {
    ["events.jsonl", "stdout", "stderr", frame.filename()]
}

fn expected(frame: &Frame, ctx: &Context) -> BTreeSet<&'static str> {
    let mut keys = BTreeSet::from(names(frame));
    if (ctx
        .commission
        .as_ref()
        .is_some_and(commission::Profile::is_cold)
        && frame.role == Role::Upstream)
        || (frame.role == Role::Program && ctx.program.is_some())
    {
        keys.insert(commission::LOG);
    }
    keys
}

pub(super) fn logs(frame: &Frame, ctx: &Context) -> io::Result<Digests> {
    let dir = frame.directory();
    expected(frame, ctx)
        .into_iter()
        .map(|name| {
            let p = dir.join(name);
            let m = p.symlink_metadata()?;
            require(
                m.is_file() && m.nlink() == 1 && p.canonicalize()? == p,
                "indirect peer record",
            )?;
            Ok((name.into(), file_digest(&p)?))
        })
        .collect()
}

pub(super) fn package(
    root: &Path,
    current: &Path,
    out: &mut Digests,
    depth: u32,
) -> io::Result<()> {
    require(
        depth < 40 && current.canonicalize()? == current && current.symlink_metadata()?.is_dir(),
        "indirect input package",
    )?;
    for entry in fs::read_dir(current)? {
        let p = entry?.path();
        let m = p.symlink_metadata()?;
        if m.is_dir() {
            package(root, &p, out, depth + 1)?;
        } else {
            let path = p
                .strip_prefix(root)
                .ok()
                .and_then(Path::to_str)
                .ok_or_else(|| bad("invalid source path"))?;
            require(
                m.is_file()
                    && m.nlink() == 1
                    && m.mode() & 0o7022 == 0
                    && out.insert(path.to_owned(), file_digest(&p)?).is_none(),
                "changed package file",
            )?;
        }
    }
    Ok(())
}

pub(super) fn packages() -> io::Result<Inputs> {
    let mut inputs = Inputs::new();
    for area in ["app", "runtime"] {
        let dir = Path::new(WORKSPACE).join(area);
        let mut files = Digests::new();
        package(&dir, &dir, &mut files, 0)?;
        require(
            files.contains_key("BUILD.bazel"),
            "missing package build definition",
        )?;
        inputs.insert(area.into(), files);
    }
    Ok(inputs)
}

pub(super) fn inputs() -> io::Result<String> {
    Ok(digest(&serde_json::to_vec(&packages()?)?))
}

impl Receipt {
    pub(super) fn dispatch(&self) -> io::Result<dispatch::Journal> {
        let expected = self
            .files
            .get(commission::LOG)
            .ok_or_else(|| bad("no authenticated action record"))?;
        let path = self.directory.join(commission::LOG);
        let meta = path.symlink_metadata()?;
        require(
            meta.is_file() && meta.nlink() == 1 && meta.len() <= 16 << 20,
            "invalid compiler journal",
        )?;
        let raw = fs::read(path)?;
        require(digest(&raw) == *expected, "changed compiler journal")?;
        let journal: dispatch::Journal = serde_json::from_slice(&raw)?;
        require(
            journal.invocation == self.invocation && serde_json::to_vec(&journal)? == raw,
            "different compiler journal encoding or action",
        )?;
        Ok(journal)
    }

    pub(super) fn schema(&self, frame: &Frame) -> io::Result<()> {
        require(
            match &self.memory {
                None => self.sequence == 1,
                Some(m) => {
                    self.sequence > 1 && m.server_pgid > 0 && m.samples > 0 && m.peak_kib > 0
                }
            },
            "missing JVM measurement",
        )?;
        require(
            self.sequence > 0
                && match &self.previous_sha256 {
                    None => self.sequence == 1 && frame.role == Role::Graph,
                    Some(h) => self.sequence > 1 && is_digest(h),
                }
                && is_digest(&self.inputs_sha256)
                && self.files.len()
                    == 4 + usize::from(
                        matches!(frame.role, Role::Upstream | Role::Program)
                            && self
                                .files
                                .get(commission::LOG)
                                .is_some_and(|s| is_digest(s)),
                    )
                && names(frame)
                    .iter()
                    .all(|k| self.files.get(*k).is_some_and(|v| is_digest(v)))
                && self.directory == frame.directory()
                && self.events == self.directory.join("events.jsonl")
                && self.output == frame.output()
                && self.stdout == self.directory.join("stdout")
                && self.stderr == self.directory.join("stderr")
                && self.metadata == self.directory.join("command.json")
                && self.argv == frame.argv(&self.name)
                && self.environment == protocol::environment()
                && self.cwd == Path::new(WORKSPACE)
                && (self.code == 0 || (frame.role == Role::Program && self.code == 1)),
            "invalid peer receipt fields",
        )
    }
    pub(in crate::engine) fn stamp_hash(&self) -> io::Result<String> {
        Ok(digest(&self.encode()?))
    }
    pub(crate) fn session(&self) -> io::Result<String> {
        Ok(digest(&serde_json::to_vec(&(
            &self.plan_sha256,
            &self.peer,
            &self.observer,
            &self.server,
            &self.listener,
            &self.cwd,
            &self.name,
            &self.environment,
            CACHE,
        ))?))
    }
}
/// Only a live, authenticated peer response can establish this prefix.
/// Re-read command files from the private guest after receiving its tip.
pub(in crate::engine) struct History {
    rows: Vec<Receipt>,
    pub(in crate::engine) warm_graph: GraphFormat,
}
impl History {
    pub(super) fn idle(&self, ctx: &Context) -> io::Result<Roster> {
        if ctx.program.is_some()
            && let Some(program) = self.rows.iter().rev().find(|r| r.role == Role::Program)
        {
            return Ok(program.dispatch()?.idle);
        }
        Ok(Roster::new())
    }

    pub(in crate::engine) fn rows(&self) -> &[Receipt] {
        &self.rows
    }
    pub(in crate::engine) fn extend(&mut self, receipt: Receipt) -> io::Result<()> {
        let n = self.rows.len();
        let frame = Frame::new(receipt.role, &receipt.invocation)?.select(self.warm_graph, n != 0);
        receipt.schema(&frame)?;
        let role = match n {
            0 => Role::Graph,
            1 => Role::Upstream,
            _ if n.is_multiple_of(2) => Role::Program,
            _ => Role::Graph,
        };
        require(
            receipt.sequence == n as u64 + 1
                && receipt.role == role
                && self.rows.iter().all(|x| {
                    x.invocation != receipt.invocation && x.directory != receipt.directory
                })
                && self.rows.last().map(Receipt::stamp_hash).transpose()?
                    == receipt.previous_sha256,
            "dropped, replayed or reordered command",
        )?;
        if let Some(last) = self.rows.last() {
            require(
                last.session()? == receipt.session()?
                    && last.stop_ns <= receipt.start_ns
                    && (role == Role::Graph
                        || (last.client == receipt.client
                            && last.inputs_sha256 == receipt.inputs_sha256)),
                "changed server, caller, invocation time or source within a build",
            )?;
        }
        self.rows.push(receipt);
        Ok(())
    }
    fn checked(ctx: &Context, count: usize, tip: Option<String>) -> io::Result<Self> {
        let mut order = BTreeMap::new();
        let requests = Path::new(REQUESTS);
        ctx.private(requests)?;
        for entry in fs::read_dir(requests)? {
            let path = entry?.path();
            ctx.private(&path)?;
            let meta = path.join("command.json");
            require(
                ctx.regular(&meta)?.len() <= protocol::LIMIT as u64,
                "oversized previous record",
            )?;
            let raw = fs::read(&meta)?;
            let r: Receipt = serde_json::from_slice(&raw)?;
            let frame = Frame::new(r.role, &r.invocation)?.select(ctx.warm_graph, r.sequence > 1);
            r.schema(&frame)?;
            require(
                path == r.directory
                    && r.encode()? == raw
                    && r.name == ctx.name
                    && r.plan_sha256 == ctx.plan
                    && r.observer == ctx.owner,
                "command outside enrollment",
            )?;
            ctx.outputs(&r, &raw)?;
            let mut keys: BTreeSet<_> = expected(&frame, ctx).into_iter().map(OsStr::new).collect();
            keys.insert(OsStr::new("command.json"));
            for f in fs::read_dir(&path)? {
                require(
                    keys.remove(f?.file_name().as_os_str()),
                    "extra file in committed request",
                )?;
            }
            require(
                keys.is_empty()
                    && logs(&frame, ctx)? == r.files
                    && order.insert(r.sequence, r).is_none(),
                "partial or changed request",
            )?;
        }
        let mut result = Self {
            rows: Vec::new(),
            warm_graph: ctx.warm_graph,
        };
        for r in order.into_values() {
            result.extend(r)?;
        }
        require(
            count == result.rows.len()
                && tip == result.rows.last().map(Receipt::stamp_hash).transpose()?,
            "journal differs from live peer",
        )?;
        Ok(result)
    }
    pub(in crate::engine) fn inspect(
        session: &Session,
        name: &str,
        poll: Poll<'_>,
    ) -> io::Result<Self> {
        poll()?;
        let ctx = Context::open(session, false)?;
        require(name == ctx.name, "project outside enrolled session")?;
        let control = ctx.socket()?;
        let mut wire = Wire::open(UnixStream::connect(CONTROL)?)?;
        let peer = Guard::remote(&ctx, &wire.socket, true)?;
        network::control(&peer.identity)?;
        let initial = if ctx.program.is_none() {
            network::observe(&ctx, &peer.identity)?
        } else {
            None
        };
        let nonce = invoke::uuid()?;
        let mut packet = Frame::new(Role::Graph, &nonce)?.encode();
        packet[0] = b'H';
        wire.send(&packet, poll)?;
        let raw = wire.receive(poll)?;
        let (answer, count, tip, idle): (String, usize, Option<String>, Roster) =
            if ctx.program.is_some() {
                serde_json::from_slice(&raw)?
            } else {
                let (n, c, t) = serde_json::from_slice(&raw)?;
                (n, c, t, Roster::new())
            };
        require(answer == nonce, "wrong peer acknowledgement")?;
        let before = if ctx.program.is_some() {
            network::observe_idle(&ctx, &peer.identity, &idle)?
        } else {
            initial
        };
        // Do not block the remote acknowledgement on local disk IO.
        peer.check(&ctx, &wire.socket, true)?;
        wire.send(b"A", poll)?;
        wire.confirm(poll)?;
        let history = Self::checked(&ctx, count, tip)?;
        require(
            history.idle(&ctx)? == idle,
            "different committed compiler roster",
        )?;
        match (&before, history.rows.last()) {
            (Some(live), Some(r)) => require(
                r.peer == peer.identity
                    && r.server == live.server
                    && r.listener == live.listener
                    && r.role == Role::Program,
                "inconsistent live journal",
            )?,
            (None, None) => (),
            _ => return Err(bad("inconsistent peer enrollment")),
        }
        ctx.check(session)?;
        peer.alive()?;
        network::control(&peer.identity)?;
        require(
            ctx.socket()? == control
                && network::observe_idle(&ctx, &peer.identity, &idle)? == before,
            "lost execution authority while reading history",
        )?;
        poll()?;
        Ok(history)
    }
}
