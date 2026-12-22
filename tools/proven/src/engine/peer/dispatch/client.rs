//! One dropped sandbox client. The peer owns the compiler sessions and the
//! independent graph audit consumes the final execution log after the build.
use super::super::{Identity, identity, protocol};
use super::*;
use crate::integrity::{file_digest, resident::peer_status};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::process::{self, Command, Stdio};
use std::time::{Duration, Instant};

fn proc(pid: u32) -> PathBuf {
    Path::new("/proc").join(pid.to_string())
}

fn key(file: &fs::Metadata) -> (u64, u64) {
    (file.dev(), file.ino())
}

fn task(pid: u32) -> io::Result<(u32, u32, u64)> {
    identity::stat(&fs::read_to_string(proc(pid).join("stat"))?, pid)
}

fn files(path: &Path) -> io::Result<BTreeSet<u32>> {
    fs::read_dir(path)?
        .map(|item| {
            item?
                .file_name()
                .to_str()
                .and_then(|name| name.parse().ok())
                .ok_or_else(|| bad("unexpected process entry"))
        })
        .collect()
}

fn pipe(root: &Path, fd: u32, inode: u64, owner: bool, write: bool) -> io::Result<()> {
    let path = root.join(format!("fd/{fd}"));
    let file = path.metadata()?;
    let status = fs::read_to_string(root.join(format!("fdinfo/{fd}")))?;
    let mut flags = status.lines().filter_map(|s| s.strip_prefix("flags:"));
    let mode = flags
        .next()
        .and_then(|s| u32::from_str_radix(s.trim(), 8).ok())
        .ok_or_else(|| bad("unknown pipe permission"))?;
    require(
        flags.next().is_none()
            && (mode & 3) == u32::from(write)
            && ((mode & 0o2000000) != 0) == owner
            && file.file_type().is_fifo()
            && file.ino() == inode
            && fs::read_link(path)? == Path::new(&format!("pipe:[{inode}]")),
        "foreign compiler pipe",
    )
}

struct Connection {
    owner: Identity,
    process: File,
    cwd: File,
    current: PathBuf,
    image: File,
    socket: File,
    client: Request,
}

impl Connection {
    fn open(link: &UnixStream) -> io::Result<Self> {
        let auth = link.peer_cred()?;
        let pid = auth
            .pid
            .and_then(|n| u32::try_from(n).ok())
            .filter(|n| *n > 1)
            .ok_or_else(|| bad("missing build peer"))?;
        let process = File::open(proc(pid))?;
        let user = (auth.uid, auth.gid);
        let owner = Identity::task(pid, user, CLI, &file_digest(Path::new(CLI))?, true)?;
        let current = std::env::current_dir()?;
        let cwd = File::open(&current)?;
        let (device, inode) = key(&cwd.metadata()?);
        let sandbox = number(&current)?;
        let mut argv: Vec<String> = std::env::args_os()
            .map(|s| s.into_string().map_err(|_| bad("non-UTF8 compiler word")))
            .collect::<io::Result<_>>()?;
        let first = argv
            .first_mut()
            .ok_or_else(|| bad("missing compiler path"))?;
        let executable = std::mem::replace(first, DRIVER.into());
        let this = process::id();
        let my_task = task(this)?;
        let mut random = [0u8; 32];
        File::open("/dev/urandom")?.read_exact(&mut random)?;
        let image = File::open(WORKER)?;
        let socket = File::open("/work/actions")?;
        let client = Request {
            protocol: 1,
            nonce: digest(&random),
            pid: this,
            start: my_task.2,
            sandbox,
            device,
            inode,
            executable,
            driver_sha256: file_digest(&fs::read_link("/proc/self/exe")?)?,
            peer_pid: pid,
            peer_start: owner.start,
            argv,
        };
        client.check()?;
        let result = Self {
            owner,
            process,
            cwd,
            current,
            image,
            socket,
            client,
        };
        result.still(link)?;
        Ok(result)
    }

    fn user(&self) -> (u32, u32) {
        (self.owner.uid, self.owner.gid)
    }

    fn still(&self, link: &UnixStream) -> io::Result<()> {
        let auth = link.peer_cred()?;
        let pid = self.owner.pid;
        let req = &self.client;
        let me = proc(req.pid);
        let (parent, _, start) = task(req.pid)?;
        identity::still(&self.process, &proc(pid))?;
        identity::still(&self.cwd, &self.current)?;
        identity::still(&self.image, Path::new(WORKER))?;
        identity::still(&self.socket, Path::new("/work/actions"))?;
        let worker = Path::new(WORKER);
        let installed = Path::new(ORIGINAL).symlink_metadata()?;
        let file = worker.symlink_metadata()?;
        let channel = Path::new(SOCKET).symlink_metadata()?;
        require(
            auth.pid == Some(pid as i32)
                && (auth.uid, auth.gid) == self.user()
                && Identity::task(pid, self.user(), CLI, &self.owner.exe_sha256, true)?
                    == self.owner
                && channel.file_type().is_socket()
                && channel.mode() & 0o7777 == 0o600
                && (channel.uid(), channel.gid()) == self.user()
                && file.is_file()
                && file.nlink() == 1
                && worker.canonicalize()? == worker
                && file.mode() & 0o7777 == 0o555
                && (file.uid(), file.gid()) == (installed.uid(), installed.gid())
                && key(&file) != key(&installed)
                && self.current.canonicalize()? == self.current
                && std::env::current_dir()? == self.current
                && start == req.start
                && parent > 1
                && key(&me.join("exe").metadata()?)
                    == key(&self.current.join(DRIVER).metadata()?)
                && peer_status(
                    &fs::read_to_string(me.join("status"))?,
                    self.user(),
                    req.pid,
                    parent,
                ),
            "dispatch custody changed",
        )?;
        for kind in ["net", "user", "mnt", "pid"] {
            let item = format!("ns/{kind}");
            require(
                fs::read_link(me.join(&item))? == fs::read_link(proc(pid).join(item))?,
                "unrelated dispatch namespace",
            )?;
        }
        Ok(())
    }

    fn session(&self, entry: &Entered, held: &File, dir: &File, expected: &Path) -> io::Result<()> {
        let id = &entry.identity;
        let root = proc(id.pid);
        identity::still(held, &root)?;
        let worker = Identity::task(id.pid, self.user(), WORKER, &id.compiler_sha256, false)?;
        let mut argv = vec![WORKER.to_owned(), "--proven-session-v2".to_owned()];
        argv.extend_from_slice(&self.client.argv[1..]);
        require(
            worker.same_guest(&self.owner)
                && worker.network == self.owner.network
                && worker.parent == self.owner.pid
                && worker.start == id.start
                && (worker.device, worker.inode) == (id.device, id.inode)
                && fs::read(root.join("cmdline"))? == format!("{}\0", argv.join("\0")).as_bytes()
                && fs::read(root.join("environ"))?
                    == format!("GLIBC_TUNABLES={TUNING}\0").as_bytes()
                && id.thread > 1
                && id.thread != id.pid
                && files(&root.join("task"))? == BTreeSet::from([id.pid, id.thread])
                && !id.pipes.contains(&0)
                && BTreeSet::from(id.pipes).len() == 3
                && id.owner_fds.iter().all(|n| *n > 2)
                && BTreeSet::from(id.owner_fds).len() == 3,
            "unexpected compiler session",
        )?;
        identity::still(dir, expected)?;
        for (i, &ino) in id.pipes.iter().enumerate() {
            pipe(&proc(self.owner.pid), id.owner_fds[i], ino, true, i == 0)?;
        }
        for thread in [id.pid, id.thread] {
            let row = root.join(format!("task/{thread}"));
            identity::still(dir, &row.join("cwd"))?;
            require(
                fs::read_link(row.join("cwd"))? == expected
                    && files(&row.join("fd"))? == BTreeSet::from([0, 1, 2]),
                "compiler boundary changed",
            )?;
            for (i, &ino) in id.pipes.iter().enumerate() {
                pipe(&row, i as u32, ino, false, i != 0)?;
            }
        }
        identity::still(held, &root)
    }
}

/// A short-lived compiler can already be a zombie by the time spawn returns.
/// Only our own still-unreaped Child is eligible for this observation.
fn batch_start(pid: u32, raw: &str) -> io::Result<(u64, bool)> {
    let (begin, rest) = raw
        .rsplit_once(") ")
        .ok_or_else(|| bad("missing child stat"))?;
    let fields: Vec<_> = rest.split_ascii_whitespace().collect();
    require(
        begin.starts_with(&format!("{pid} ("))
            && fields.len() >= 20
            && matches!(fields[0], "R" | "S" | "D" | "Z")
            && fields[1] == process::id().to_string(),
        "unexpected compiler child",
    )?;
    let start = fields[19]
        .parse()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| bad("unknown child start"))?;
    Ok((start, fields[0] == "Z"))
}

fn watch(pid: u32, image: &File) -> io::Result<(u64, bool)> {
    let base = proc(pid);
    let at = Instant::now();
    let sample = || batch_start(pid, &fs::read_to_string(base.join("stat"))?);
    let (start, _) = sample()?;
    let mut transition = false;
    loop {
        let (ticks, zombie) = sample()?;
        require(ticks == start, "replaced compiler child")?;
        let path = base.join("exe");
        match fs::read_link(&path) {
            Ok(exe) if exe == Path::new(WORKER) => match identity::still(image, &path) {
                Ok(()) => return Ok((start, true)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e),
            },
            Ok(exe) => {
                require(
                    exe == fs::read_link("/proc/self/exe")?,
                    "unexpected child executable",
                )?;
                transition = true;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound && zombie => {
                require(!transition, "unobserved compiler exec")?;
                return Ok((start, false));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
        require(
            at.elapsed() < Duration::from_secs(1),
            "compiler observation timeout",
        )?;
        std::thread::sleep(Duration::from_micros(100));
    }
}

fn quiet(socket: &mut UnixStream) -> io::Result<()> {
    socket.set_nonblocking(true)?;
    let result = socket.read(&mut [0]);
    socket.set_nonblocking(false)?;
    require(
        matches!(result,Err(e) if e.kind()==io::ErrorKind::WouldBlock),
        "unexpected peer frame or disconnect",
    )
}

fn batch(owner: &Connection, grant: &Grant, socket: &mut UnixStream) -> io::Result<(Process, u8)> {
    let before = Instant::now();
    let start_ns = protocol::now()?;
    let mut child = Command::new(WORKER)
        .args(&owner.client.argv[1..])
        .current_dir(&owner.current)
        .env_clear()
        .env("GLIBC_TUNABLES", TUNING)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()?;
    let result = (|| {
        let pid = child.id();
        let (start, observed_image) = watch(pid, &owner.image)?;
        loop {
            if let Some(status) = child.try_wait()? {
                let exit = match status.code() {
                    Some(code @ (0 | 1)) => code as u8,
                    _ => return Err(bad("compiler signal or invalid exit")),
                };
                return Ok((
                    Process {
                        pid,
                        start,
                        observed_image,
                        start_ns,
                        stop_ns: protocol::now()?,
                        elapsed_ns: before
                            .elapsed()
                            .as_nanos()
                            .try_into()
                            .map_err(|_| bad("time overflow"))?,
                        compiler: WORKER.to_owned(),
                        compiler_sha256: grant.compiler_sha256.clone(),
                    },
                    exit,
                ));
            }
            require(
                before.elapsed() < Duration::from_secs(5400),
                "compiler timed out",
            )?;
            quiet(socket)?;
            std::thread::sleep(Duration::from_millis(2));
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn idle(path: &Path, user: (u32, u32)) -> io::Result<()> {
    let dir = path.symlink_metadata()?;
    require(
        dir.is_dir()
            && dir.mode() & 0o7777 == 0o700
            && (dir.uid(), dir.gid()) == user
            && path.canonicalize()? == path
            && fs::read_dir(path)?.next().is_none(),
        "invalid compiler idle directory",
    )
}

pub fn invoke() -> io::Result<u8> {
    let mut socket = UnixStream::connect(SOCKET)?;
    socket.set_read_timeout(Some(Duration::from_secs(120)))?;
    socket.set_write_timeout(Some(Duration::from_secs(120)))?;
    let conn = Connection::open(&socket)?;
    let req = &conn.client;
    send(&mut socket, req)?;
    let grant: Grant = receive(&mut socket)?;
    let ready = grant.ready(req)?;
    require(
        grant.compiler_sha256 == file_digest(Path::new(WORKER))?,
        "wrong compiler",
    )?;
    conn.still(&socket)?;
    let (result_sha256, process, exit) =
        if let (Some(offer), Some(entry)) = (&grant.generation, &grant.entered) {
            let base = proc(entry.identity.pid);
            let held = File::open(&base)?;
            let home = Path::new("/work/actions/lanes").join(&offer.role);
            let dir = File::open(&home)?;
            idle(&home, conn.user())?;
            conn.session(entry, &held, &conn.cwd, &conn.current)?;
            quiet(&mut socket)?;
            send(&mut socket, &ready)?;
            let item: ResultFrame = receive(&mut socket)?;
            let diag = item.validate(req, &grant)?;
            let result = &item.returned;
            if result.exit == 0 {
                idle(&home, conn.user())?;
                conn.session(entry, &held, &dir, &home)?;
            } else {
                require(!base.try_exists()?, "refused worker still present")?;
            }
            io::stderr().lock().write_all(&diag)?;
            (Some(hash(&item)?), result.process.clone(), result.exit)
        } else {
            quiet(&mut socket)?;
            send(&mut socket, &ready)?;
            let (proc, status) = batch(&conn, &grant, &mut socket)?;
            (None, proc, status)
        };
    conn.still(&socket)?;
    let completion = Completion {
        grant_sha256: hash(&grant)?,
        ready_sha256: hash(&ready)?,
        result_sha256,
        process,
        exit,
    };
    quiet(&mut socket)?;
    send(&mut socket, &completion)?;
    socket.shutdown(std::net::Shutdown::Write)?;
    let ack: Acknowledged = receive(&mut socket)?;
    require(
        ack.nonce == req.nonce
            && ack.completion_sha256 == hash(&completion)?
            && socket.read(&mut [0])? == 0,
        "missing or surplus completion acknowledgment",
    )?;
    conn.still(&socket)?;
    Ok(exit)
}
