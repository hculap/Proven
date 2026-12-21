//! Only PID 1 holds the anonymous compiler pipes. Each driver confirms that
//! the enrolled worker entered its live, held sandbox before releasing a step.
use super::*;
use std::collections::BTreeSet;

const BASE: &str = "/work/guest/home/.cache/bazel/_bazel_tester/ec754d40a506e7809bd8b5ea8888a4f2/sandbox/processwrapper-sandbox";
const LIMIT: usize = 512 * 1024;
const SESSION: &str = "--proven-session-v2";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Identity {
    pid: u32,
    start: u64,
    thread: u32,
    session: String,
    pipes: [u64; 3],
    owner_fds: [u32; 3],
    device: u64,
    inode: u64,
    compiler_sha256: String,
    argv_sha256: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Entered {
    kind: String,
    request_sha256: String,
    identity: Identity,
    answer: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Process {
    pid: u32,
    start: u64,
    observed_image: bool,
    start_ns: u64,
    stop_ns: u64,
    elapsed_ns: u64,
    compiler: String,
    compiler_sha256: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Returned {
    kind: String,
    go_sha256: String,
    process: Process,
    answer: String,
    exit: u8,
    stderr_hex: String,
}

pub fn route(phase: &str, role: &str) -> Result<Option<(u8, u8)>> {
    if role.is_empty() {
        return Ok(None);
    }
    require(
        matches!(
            role,
            "hello.theorem" | "hello.tests.theorem" | "hello.verdict"
        ),
        "unregistered role",
    )?;
    match phase {
        "cold" => Ok(Some((1, 1))),
        "changed" => Ok(Some((1, 2))),
        "broken" if role != "hello.verdict" => Ok(Some((1, 3))),
        "repair" => Ok(Some((2, 1))),
        "control" => Ok(None),
        _ => Err(bad("unregistered worker turn")),
    }
}

fn sandbox_id(path: &Path) -> Result<u32> {
    let tail = path
        .strip_prefix(BASE)
        .map_err(|_| bad("foreign sandbox"))?;
    let fields: Vec<_> = files::text(tail)?.split('/').collect();
    if let [s, "execroot", "_main"] = fields[..]
        && let Ok(n) = s.parse::<u32>()
        && n > 0
        && s == n.to_string()
        && path.as_os_str()
            == Path::new(BASE)
                .join(format!("{n}/execroot/_main"))
                .as_os_str()
    {
        return Ok(n);
    }
    Err(bad("non-canonical sandbox number"))
}

fn names(root: &Path) -> Result<BTreeSet<u32>> {
    fs::read_dir(root)?
        .map(|e| {
            let item = e?.file_name();
            let name = item.to_str().ok_or_else(|| bad("invalid procfs name"))?;
            name.parse::<u32>()
                .map_err(|_| bad("invalid procfs member"))
        })
        .collect()
}

fn key(m: &fs::Metadata) -> (u64, u64) {
    (m.dev(), m.ino())
}

fn same(file: &File, path: &Path) -> Result<()> {
    require(
        key(&file.metadata()?) == key(&path.metadata()?),
        "identity changed",
    )
}

fn direction(value: &str, write: bool, owner: bool) -> Result<()> {
    let mut modes = value.lines().filter_map(|line| line.strip_prefix("flags:"));
    let flags = u32::from_str_radix(
        modes
            .next()
            .ok_or_else(|| bad("missing descriptor flags"))?
            .trim(),
        8,
    )
    .map_err(|_| bad("descriptor flags"))?;
    require(
        modes.next().is_none()
            && (flags & 3) == u32::from(write)
            && ((flags & 0o2000000) != 0) == owner,
        "pipe direction or inheritance",
    )
}

fn pipe(root: &Path, fd: u32, inode: u64, write: bool, owner: bool) -> Result<()> {
    let descriptor = root.join(format!("fd/{fd}"));
    let meta = descriptor.metadata()?;
    require(
        fs::read_link(&descriptor)? == Path::new(&format!("pipe:[{inode}]"))
            && meta.file_type().is_fifo()
            && meta.ino() == inode,
        "different worker pipe",
    )?;
    direction(
        &fs::read_to_string(root.join(format!("fdinfo/{fd}")))?,
        write,
        owner,
    )
}

fn worker(
    id: &Identity,
    words: &[String],
    user: (u32, u32),
    dir: &Path,
    cwd: &File,
    held: &File,
) -> Result<()> {
    let pid = id.pid;
    let proc = Path::new("/proc").join(pid.to_string());
    let exe = Path::new(COMPILER);
    let st = fs::metadata(exe)?;
    let mut argv = vec![COMPILER.to_string(), SESSION.to_string()];
    argv.extend_from_slice(&words[1..]);
    let sample = || -> Result<()> {
        same(held, &proc)?;
        let (parent, start, _) = guest::task(&fs::read_to_string(proc.join("stat"))?, pid, false)?;
        require(
            parent == 1 && start == id.start && guest::status(pid)? == (user, start),
            "foreign worker",
        )?;
        Ok(())
    };
    sample()?;
    require(
        pid > 1
            && pid != std::process::id()
            && id.thread > 1
            && id.thread != pid
            && uuid(&id.session)
            && id.compiler_sha256 == PIN
            && id.argv_sha256 == fingerprint(&argv)?
            && fs::read(proc.join("cmdline"))? == format!("{}\0", argv.join("\0")).as_bytes()
            && fs::read(proc.join("environ"))? == format!("GLIBC_TUNABLES={TUNING}\0").as_bytes()
            && fs::read_link(proc.join("exe"))? == exe
            && key(&fs::metadata(proc.join("exe"))?) == key(&st)
            && (id.device, id.inode) == key(&st),
        "worker executable or argument mismatch",
    )?;
    for kind in ["pid", "mnt", "net", "user"] {
        require(
            guest::ns(pid, kind)? == guest::ns(1, kind)?,
            "unrelated worker namespace",
        )?;
    }
    require(
        names(&proc.join("task"))? == BTreeSet::from([pid, id.thread])
            && id.pipes.iter().all(|n| *n > 0)
            && BTreeSet::from(id.pipes).len() == 3
            && id.owner_fds.iter().all(|fd| *fd > 2)
            && BTreeSet::from(id.owner_fds).len() == 3,
        "worker roster",
    )?;
    for (i, n) in id.pipes.iter().enumerate() {
        pipe(Path::new("/proc/1"), id.owner_fds[i], *n, i == 0, true)?;
    }
    same(cwd, dir)?;
    for thread in [pid, id.thread] {
        let task = proc.join(format!("task/{thread}"));
        let fd = task.join("fd");
        let target = task.join("cwd");
        require(
            names(&fd)? == BTreeSet::from([0, 1, 2]) && fs::read_link(&target)? == dir,
            "worker retained files or cwd",
        )?;
        same(cwd, &target)?;
        for (i, n) in id.pipes.iter().enumerate() {
            pipe(&task, i as u32, *n, i != 0, false)?;
        }
    }
    sample()
}

fn raw_stderr(text: &str) -> Result<Vec<u8>> {
    require(
        text.len() <= LIMIT * 2 && text.len().is_multiple_of(2) && hex(text, text.len()),
        "invalid worker diagnostic",
    )?;
    (0..text.len())
        .step_by(2)
        .map(|p| u8::from_str_radix(&text[p..p + 2], 16).map_err(|_| bad("bad hex")))
        .collect()
}

fn check_return(
    reply: &Returned,
    id: &Identity,
    go: &Value,
    ticket: u8,
    nonce: &str,
) -> Result<Vec<u8>> {
    let p = &reply.process;
    let prefix = match reply.exit {
        0 => "5056",
        1 => "5046",
        _ => return Err(bad("unknown worker status")),
    };
    require(
        reply.kind == "returned"
            && reply.answer == format!("{prefix}02{ticket:02x}{nonce}")
            && reply.go_sha256 == fingerprint(go)?
            && p.pid == id.pid
            && p.start == id.start
            && p.observed_image
            && p.compiler == COMPILER
            && p.compiler_sha256 == PIN
            && p.start_ns > 0
            && p.start_ns <= p.stop_ns
            && p.elapsed_ns > 0,
        "invalid worker receipt",
    )?;
    raw_stderr(&reply.stderr_hex)
}

pub fn execute(
    g: &guest::Guest,
    permit: &Permit,
    words: &[String],
    wire: &mut UnixStream,
    inputs: &Map<files::Stamp>,
) -> Result<(u8, Value, Value)> {
    let Some((generation, ticket)) = route(&permit.phase, &permit.scope.role)? else {
        let (exit, process) = child(words, &g.cwd, wire)?;
        return Ok((exit, process, Value::Null));
    };
    let nonce = permit.hello["nonce"]
        .as_str()
        .filter(|v| hex(v, 64))
        .ok_or_else(|| bad("missing challenge"))?;
    let scope = &permit.scope;
    let held = File::open(&g.cwd)?;
    let stamp = held.metadata()?;
    let home = Path::new(ROOT).join("lanes").join(&scope.role);
    cache::private(&home, g.user)?;
    require(
        fs::read_dir(&home)?.next().is_none(),
        "nonempty idle directory",
    )?;
    let idle = File::open(&home)?;
    let request = json!({"kind":"activate","permitSha256":fingerprint(permit)?,"nonce":nonce,
        "generation":generation,"ticket":ticket,"sandbox":sandbox_id(&g.cwd)?,
        "device":stamp.dev(),"inode":stamp.ino()});
    send(wire, &request)?;
    let entered: Entered = receive(wire)?;
    require(
        entered.kind == "entered"
            && entered.request_sha256 == fingerprint(&request)?
            && entered.answer == format!("504102{ticket:02x}{nonce}"),
        "invalid entry response",
    )?;
    let id = &entered.identity;
    let proc = Path::new("/proc").join(id.pid.to_string());
    let handle = File::open(&proc)?;
    worker(id, words, g.user, &g.cwd, &held, &handle)?;
    require(
        *inputs == files::snapshot(g, scope, false)?,
        "input mutation before activation",
    )?;
    files::activation(g, scope, permit.seed.as_ref())?;
    if let Some(seed) = &permit.seed {
        cache::transfer(g, scope, seed, false)?;
    }
    require(g == &guest::Guest::open()?, "operator no longer active")?;
    worker(id, words, g.user, &g.cwd, &held, &handle)?;
    let go = json!({"kind":"execute","enterSha256":fingerprint(&entered)?,"nonce":nonce});
    wire.set_read_timeout(Some(SECOND * 365))?;
    send(wire, &go)?;
    let reply: Returned = receive(wire)?;
    wire.set_read_timeout(Some(SECOND * 120))?;
    let errors = check_return(&reply, id, &go, ticket, nonce)?;
    io::stderr().lock().write_all(&errors)?;
    if reply.exit == 0 {
        worker(id, words, g.user, &home, &idle, &handle)?;
    } else {
        require(
            fs::symlink_metadata(&proc).is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
                && String::from_utf8_lossy(&errors).contains("app/proofs/Lib.antt:9:41")
                && String::from_utf8_lossy(&errors).contains("this hole needs "),
            "unterminated or unattributed refusal",
        )?;
    }
    same(&held, &g.cwd)?;
    same(&idle, &home)?;
    require(
        fs::read_dir(&home)?.next().is_none(),
        "worker retained outputs",
    )?;
    let trace = json!({"request":request,"entered":entered,"go":go,"result":reply});
    Ok((
        reply.exit,
        serde_json::to_value(&reply.process)?,
        Value::String(fingerprint(&trace)?),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn actual_private_pipe_pair() -> Result<()> {
        use std::os::fd::AsRawFd;
        let (reader, writer) = io::pipe()?;
        let root = Path::new("/proc/self");
        let nr = reader.as_raw_fd() as u32;
        let nw = writer.as_raw_fd() as u32;
        let inode = root.join(format!("fd/{nr}")).metadata()?.ino();
        pipe(root, nr, inode, false, true)?;
        pipe(root, nw, inode, true, true)?;
        assert!(pipe(root, nr, inode, true, true).is_err());
        assert!(pipe(root, nw, inode, false, true).is_err());
        assert!(pipe(root, nw, inode, true, false).is_err());
        assert!(pipe(root, nw, inode + 1, true, true).is_err());
        Ok(())
    }

    #[test]
    fn exact_pipe_directions() {
        assert!(direction("flags:\t02000001\n", true, true).is_ok());
        assert!(direction("flags:\t02004000\n", false, true).is_ok());
        assert!(direction("flags:\t00000001\n", true, false).is_ok());
        for v in [
            "flags:\t02000000",
            "flags:\t00000001",
            "flags:\t02000002",
            "flags: 02000001\nflags: 02000001",
            "",
        ] {
            assert!(direction(v, true, true).is_err());
        }
    }

    #[test]
    fn projections_are_exact() {
        for role in ["hello.theorem", "hello.tests.theorem", "hello.verdict"] {
            assert_eq!(route("cold", role).unwrap(), Some((1, 1)));
            assert_eq!(route("changed", role).unwrap(), Some((1, 2)));
            assert_eq!(route("repair", role).unwrap(), Some((2, 1)));
            assert!(route("control", role).unwrap().is_none());
        }
        assert!(route("broken", "hello.verdict").is_err());
        assert_eq!(route("broken", "hello.theorem").unwrap(), Some((1, 3)));
        assert!(route("changed", "other.theorem").is_err());
        assert!(route("changed", "").unwrap().is_none());
        let d = Path::new(BASE);
        assert_eq!(sandbox_id(&d.join("7/execroot/_main")).unwrap(), 7);
        for s in ["0", "07", "../1", "7/.", "7/../7", "4294967296", "7\0"] {
            assert!(sandbox_id(&d.join(format!("{s}/execroot/_main"))).is_err());
        }
    }
    #[test]
    fn refusal_is_no_acknowledgment() {
        let id = Identity {
            pid: 8,
            start: 7,
            thread: 9,
            session: "dummy".into(),
            pipes: [1, 2, 3],
            owner_fds: [4, 5, 6],
            device: 4,
            inode: 5,
            compiler_sha256: PIN.into(),
            argv_sha256: "unused".into(),
        };
        let nonce = digest(b"request");
        let go = json!({"kind":"execute","nonce":nonce,"enterSha256":digest(b"source")});
        let mut reply = Returned {
            kind: "returned".into(),
            go_sha256: fingerprint(&go).unwrap(),
            process: Process {
                pid: 8,
                start: 7,
                observed_image: true,
                start_ns: 2,
                stop_ns: 3,
                elapsed_ns: 1,
                compiler: COMPILER.into(),
                compiler_sha256: PIN.into(),
            },
            answer: format!("50560201{nonce}"),
            exit: 0,
            stderr_hex: "61ff".into(),
        };
        assert_eq!(check_return(&reply, &id, &go, 1, &nonce).unwrap(), b"a\xff");
        reply.exit = 1;
        assert!(check_return(&reply, &id, &go, 1, &nonce).is_err());
        reply.answer = format!("50460201{nonce}");
        assert!(check_return(&reply, &id, &go, 1, &nonce).is_ok());
        assert!(check_return(&reply, &id, &go, 2, &nonce).is_err());
        assert!(check_return(&reply, &id, &go, 1, &digest(b"stale")).is_err());
        reply.process.start += 1;
        assert!(check_return(&reply, &id, &go, 1, &nonce).is_err());
        assert!(raw_stderr("zz").is_err());
        assert!(raw_stderr("a").is_err());
    }
}
