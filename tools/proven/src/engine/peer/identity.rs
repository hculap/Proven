use super::*;
use crate::integrity::{
    is_digest,
    resident::{peer_namespace, peer_status},
};
use std::fs::File;

const PYTHON: &str = "/operator/python/bin/python3.12";
const TOOLS: &str = "/operator/tools";
// From embedded_tools/jdk/bin/java in the Bazel distribution locked by
// toolchain/pins.env. The independent Python observer pins the same bytes.
pub(super) const JAVA: &str = "/work/guest/home/.cache/bazel/_bazel_tester/install/1fa1a41c88a552221379e9a42f282033/embedded_tools/jdk/bin/java";
const JAVA_PIN: &str = "89686531da3a4b84b66ced22d0642c930bc113a8ba70453bdffa452faa14eedf";

#[derive(PartialEq, Eq)]
pub(super) struct Context {
    pub commission: Option<commission::Profile>,
    pub program: Option<ProgramAuthority>,
    pub plan: String,
    pub warm_graph: GraphFormat,
    pub name: String,
    pub cli: String,
    pub bazel: String,
    pub owner: Identity,
    pub here: Identity,
    pub(super) sibling: bool,
}

pub(super) fn graph_format(data: &serde_json::Value) -> io::Result<GraphFormat> {
    let Some(setting) = data.get("warmGraphProto") else {
        return Ok(GraphFormat::Json);
    };
    require(
        setting
            == &serde_json::json!({"format":"proven.warm-graph-proto.v1","releaseCredit":false})
            && data["signed"] == false
            && data["releaseCredit"] == false
            && data["rustPeer"]["project"] == "hello"
            && data["sealedSdk"]
                == serde_json::json!({"format":"proven.sealed-sdk.v1","releaseCredit":false})
            && data["loopbackProbe"]["tools"]["graph_wire.py"]
                .as_str()
                .is_some_and(is_digest)
            && data.get("rattleTicket").is_none()
            && data.get("rattleAction").is_none(),
        "ineligible warm graph transport",
    )?;
    Ok(GraphFormat::Proto)
}

pub(super) fn project(data: &serde_json::Value) -> io::Result<&str> {
    let config = &data["rustPeer"];
    let name = config["project"]
        .as_str()
        .ok_or_else(|| bad("no enrolled project"))?;
    let roster = data["loopbackProbe"]["tools"]
        .as_object()
        .ok_or_else(|| bad("missing observer roster"))?;
    require(
        config
            == &serde_json::json!({"format":"proven.rust-peer.v1","releaseCredit":false,"project":name})
            && crate::manifest::identifier(name)
            && name != "runtime"
            && name.len() <= 255
            && !roster.contains_key("peer.py")
            && ["run.py", "handoff_observer.py"].iter().all(|k| {
                roster
                    .get(*k)
                    .and_then(|v| v.as_str())
                    .is_some_and(is_digest)
            }),
        "ineligible native peer profile",
    )?;
    graph_format(data)?;
    Ok(name)
}

pub(super) fn stat(raw: &str, pid: u32) -> io::Result<(u32, u32, u64)> {
    let (begin, rest) = raw.rsplit_once(") ").ok_or_else(|| bad("missing task"))?;
    let parts: Vec<_> = rest.split_ascii_whitespace().collect();
    require(
        begin.starts_with(&format!("{pid} ("))
            && parts.len() >= 20
            && matches!(parts[0], "R" | "S" | "D"),
        "task unavailable",
    )?;
    let parent = parts[1].parse().map_err(|_| bad("invalid parent"))?;
    let session = parts[3].parse().map_err(|_| bad("invalid session"))?;
    let start = parts[19].parse().map_err(|_| bad("invalid start"))?;
    require(start > 0, "invalid task start")?;
    Ok((parent, session, start))
}

fn proc(pid: u32) -> PathBuf {
    Path::new("/proc").join(pid.to_string())
}

fn file_id(meta: &fs::Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

pub(super) fn still(held: &File, path: &Path) -> io::Result<()> {
    require(
        file_id(&held.metadata()?) == file_id(&path.metadata()?),
        "process changed",
    )
}

impl Identity {
    pub(super) fn same_guest(&self, other: &Self) -> bool {
        self.uid == other.uid
            && self.gid == other.gid
            && self.mount == other.mount
            && self.pid_namespace == other.pid_namespace
            && self.user_namespace == other.user_namespace
    }

    pub(super) fn task(
        pid: u32,
        user: (u32, u32),
        exe: &str,
        pin: &str,
        sibling: bool,
    ) -> io::Result<Self> {
        let base = proc(pid);
        let held = File::open(&base)?;
        let sample = || stat(&fs::read_to_string(base.join("stat"))?, pid);
        let (parent, session, start) = sample()?;
        let status = fs::read_to_string(base.join("status"))?;
        let expected = Path::new(exe);
        let meta = expected.symlink_metadata()?;
        let image = base.join("exe");
        require(
            pid != 0
                && peer_status(&status, user, pid, parent)
                && (parent == 0) == (pid == 1 || sibling)
                && (!sibling
                    || (session == pid
                        && fs::read(base.join("cmdline"))?
                            == format!("{CLI}\0{OPTION}\0").as_bytes()))
                && expected.canonicalize()? == expected
                && meta.is_file()
                && meta.nlink() == 1
                && fs::read_link(&image)? == expected
                && file_id(&image.metadata()?) == file_id(&meta)
                && is_digest(pin),
            "unexpected task, ancestor or image",
        )?;
        let task = Self {
            pid,
            parent,
            start,
            uid: user.0,
            gid: user.1,
            exe: expected.into(),
            exe_sha256: pin.into(),
            device: meta.dev(),
            inode: meta.ino(),
            network: peer_namespace(pid, "net")?,
            mount: peer_namespace(pid, "mnt")?,
            pid_namespace: peer_namespace(pid, "pid")?,
            user_namespace: peer_namespace(pid, "user")?,
        };
        still(&held, &base)?;
        require(
            sample()? == (parent, session, start) && file_id(&image.metadata()?) == file_id(&meta),
            "task changed during observation",
        )?;
        Ok(task)
    }
}

impl Context {
    pub fn open(session: &Session, sibling: bool) -> io::Result<Self> {
        let measured = session.peer_plan(sibling)?;
        let data: serde_json::Value = serde_json::from_slice(&measured.raw)?;
        let name = project(&data)?.to_owned();
        let cli = data["cliSha256"]
            .as_str()
            .ok_or_else(|| bad("missing CLI pin"))?
            .to_owned();
        let pin = include_str!("../../../../../toolchain/pins.env")
            .lines()
            .find_map(|s| s.strip_prefix("BAZEL_SHA256="))
            .ok_or_else(|| bad("missing Bazel pin"))?;
        require(pin == measured.bazel, "different enrolled Bazel")?;
        let warm_graph = graph_format(&data)?;
        let extra = (warm_graph == GraphFormat::Proto).then_some("graph_wire.py");
        let worker = data.get("workerProgram").map(|_| "worker_observer.py");
        for entry in ["run.py", "handoff_observer.py"]
            .into_iter()
            .chain(extra)
            .chain(worker)
        {
            let path = Path::new(TOOLS).join(entry);
            let meta = path.symlink_metadata()?;
            require(
                meta.uid() == 0
                    && meta.nlink() == 1
                    && meta.mode() & 0o022 == 0
                    && path.canonicalize()? == path
                    && file_digest(&path)? == data["loopbackProbe"]["tools"][entry],
                "different observer module",
            )?;
        }
        let owner = Identity::task(1, measured.user, PYTHON, &measured.python, false)?;
        let here = Identity::task(std::process::id(), measured.user, CLI, &cli, sibling)?;
        require(
            here.same_guest(&owner) && here.pid > 1 && (here.network != owner.network) == sibling,
            "CLI outside enrolled namespaces",
        )?;
        Ok(Self {
            commission: commission::Profile::read(&data)?,
            program: ProgramAuthority::read(&data)?,
            plan: digest(&measured.raw),
            warm_graph,
            name,
            cli,
            bazel: measured.bazel,
            owner,
            here,
            sibling,
        })
    }

    pub fn check(&self, session: &Session) -> io::Result<()> {
        require(
            Self::open(session, self.sibling)? == *self,
            "operator identity, profile or session changed",
        )
    }

    pub fn workspace(&self, session: &Session) -> io::Result<()> {
        for dir in [HOME, CACHE, WORKSPACE] {
            tools::direct(Path::new(dir))?;
        }
        let sdk = super::super::Tools::Resident {
            sdk: Path::new(SDK),
            manifest_sha256: option_env!("PROVEN_SDK_DIGEST")
                .ok_or_else(|| bad("uninstalled CLI"))?,
            custody: session,
        };
        // Reuse the engine's exact rc, module override and lock checks.
        if self.commission.is_some() || self.program.is_some() {
            tools::verify_layout_for(
                Path::new(WORKSPACE),
                Path::new(HOME),
                sdk,
                Path::new(commission::MIRROR),
            )
        } else {
            tools::verify_layout(Path::new(WORKSPACE), Path::new(HOME), sdk)
        }
    }

    pub fn user(&self) -> (u32, u32) {
        (self.here.uid, self.here.gid)
    }

    pub fn command(&self, pid: u32) -> io::Result<Identity> {
        let task = Identity::task(pid, self.user(), BAZEL, &self.bazel, false)?;
        require(
            task.same_guest(&self.here)
                && task.network == self.here.network
                && task.parent == self.here.pid,
            "not a direct child in the build namespace",
        )?;
        Ok(task)
    }

    pub fn java(&self, peer: &Identity, pid: u32) -> io::Result<Identity> {
        let task = Identity::task(pid, self.user(), JAVA, JAVA_PIN, false)?;
        require(
            task.same_guest(peer)
                && task.network == peer.network
                && task.parent == 1
                && task.start >= peer.start
                && file_digest(Path::new(JAVA))? == JAVA_PIN,
            "unexpected Bazel JVM",
        )?;
        Ok(task)
    }

    pub fn private(&self, path: &Path) -> io::Result<()> {
        tools::direct(path)?;
        let meta = path.symlink_metadata()?;
        require(
            (meta.uid(), meta.gid()) == self.user() && meta.mode() & 0o7777 == 0o700,
            "unprotected broker directory",
        )
    }

    pub fn socket(&self) -> io::Result<(u64, u64)> {
        self.private(Path::new(ROOT))?;
        self.private(Path::new(REQUESTS))?;
        let path = Path::new(CONTROL);
        let meta = path.symlink_metadata()?;
        require(
            meta.file_type().is_socket()
                && meta.nlink() == 1
                && meta.mode() & 0o7777 == 0o600
                && (meta.uid(), meta.gid()) == self.user()
                && path.canonicalize()? == path,
            "wrong control endpoint",
        )?;
        Ok(file_id(&meta))
    }

    pub fn regular(&self, path: &Path) -> io::Result<fs::Metadata> {
        let meta = path.symlink_metadata()?;
        require(
            meta.is_file()
                && meta.nlink() == 1
                && (meta.uid(), meta.gid()) == self.user()
                && meta.mode() & 0o7022 == 0
                && path.canonicalize()? == path,
            "indirect or unprotected response file",
        )?;
        Ok(meta)
    }

    pub fn outputs(&self, receipt: &Receipt, raw: &[u8]) -> io::Result<()> {
        self.private(&receipt.directory)?;
        let meta = self.regular(&receipt.metadata)?;
        require(
            meta.mode() & 0o777 == 0o600
                && meta.len() == raw.len() as u64
                && fs::read(&receipt.metadata)? == raw,
            "changed command record",
        )?;
        for log in [&receipt.stdout, &receipt.stderr] {
            require(
                self.regular(log)?.mode() & 0o777 == 0o600,
                "changed log permissions",
            )?;
        }
        for output in [&receipt.events, &receipt.output] {
            self.regular(output)?;
        }
        Ok(())
    }
}

pub(super) struct Guard {
    pub identity: Identity,
    held: File,
}

impl Guard {
    pub fn remote(ctx: &Context, socket: &UnixStream, sibling: bool) -> io::Result<Self> {
        let cred = socket.peer_cred()?;
        let pid = cred
            .pid
            .and_then(|pid| u32::try_from(pid).ok())
            .ok_or_else(|| bad("missing local peer PID"))?;
        require(
            pid > 1
                && pid != ctx.here.pid
                && (cred.uid, cred.gid) == ctx.user()
                && sibling != ctx.sibling,
            "unexpected local credentials",
        )?;
        let held = File::open(proc(pid))?;
        let identity = Identity::task(pid, ctx.user(), CLI, &ctx.cli, sibling)?;
        require(
            identity.same_guest(&ctx.owner) && (identity.network != ctx.owner.network) == sibling,
            "unexpected caller namespaces",
        )?;
        still(&held, &proc(pid))?;
        Ok(Self { identity, held })
    }

    pub fn check(&self, ctx: &Context, socket: &UnixStream, sibling: bool) -> io::Result<()> {
        still(&self.held, &proc(self.identity.pid))?;
        require(
            Self::remote(ctx, socket, sibling)?.identity == self.identity,
            "caller identity changed",
        )
    }

    pub fn alive(&self) -> io::Result<()> {
        still(&self.held, &proc(self.identity.pid))
    }
}
