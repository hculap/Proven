//! Held directories, exact guest membership and quiescent process census.
use super::*;

pub(super) fn pair(m: &fs::Metadata) -> (u64, u64) {
    (m.dev(), m.ino())
}
fn owner(m: &fs::Metadata) -> (u32, u32) {
    (m.uid(), m.gid())
}
fn direct(path: &Path) -> io::Result<fs::Metadata> {
    let m = fs::symlink_metadata(path)?;
    require(
        !m.is_symlink() && path.canonicalize()?.as_os_str() == path.as_os_str(),
        "indirect lane path",
    )?;
    Ok(m)
}
pub(super) fn same(handle: &File, path: &Path) -> io::Result<()> {
    require(
        pair(&handle.metadata()?) == pair(&fs::metadata(path)?),
        "changed held worker identity",
    )
}
pub(super) fn active(dir: &File, number: u32, user: (u32, u32)) -> io::Result<PathBuf> {
    require(number > 0, "invalid active sandbox")?;
    let path = Path::new(BASE).join(format!("{number}/execroot/_main"));
    let m = direct(&path)?;
    require(
        m.is_dir() && owner(&m) == user && pair(&dir.metadata()?) == pair(&m),
        "foreign active sandbox",
    )?;
    Ok(path)
}
fn private(path: &Path, user: (u32, u32)) -> io::Result<(u64, u64)> {
    let m = direct(path)?;
    require(
        m.mode() == 0o40700 && owner(&m) == user,
        "non-private worker directory",
    )?;
    Ok(pair(&m))
}
pub(super) fn empty(dir: &File, path: &Path, user: (u32, u32)) -> io::Result<()> {
    let id = private(path, user)?;
    require(
        pair(&dir.metadata()?) == id
            && fs::read_dir(path)?.next().is_none()
            && private(path, user)? == id,
        "worker retained idle files or directory changed",
    )
}

#[derive(Eq, PartialEq, Debug)]
struct Image {
    key: (u64, u64),
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
    user: (u32, u32),
    mode: u32,
    links: u64,
}
impl Image {
    fn stamp(m: &fs::Metadata) -> Self {
        Self {
            key: pair(m),
            size: m.len(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
            user: owner(m),
            mode: m.mode(),
            links: m.nlink(),
        }
    }
    fn capture() -> io::Result<Self> {
        let pristine = direct(Path::new(PRISTINE))?;
        let root = Path::new("/sdk/lib/worker");
        let parent = direct(root)?;
        let image = Self::stamp(&direct(Path::new(ENGINE))?);
        require(
            pristine.is_file()
                && pristine.nlink() == 1
                && image.key != pair(&pristine)
                && parent.mode() == 0o40755
                && owner(&parent) == owner(&pristine)
                && image.user == owner(&pristine)
                && image.mode == 0o100555
                && image.links == 1
                && (1..=IMAGE_LIMIT).contains(&image.size),
            "wrong worker executable, owner or mode",
        )?;
        let entries = fs::read_dir(root)?
            .map(|e| Ok(e?.file_name()))
            .collect::<io::Result<BTreeSet<_>>>()?;
        require(
            entries == BTreeSet::from(["engine".into(), "upstream".into()])
                && direct(&root.join("upstream"))?.is_dir(),
            "different worker installation",
        )?;
        Ok(image)
    }
    fn measured(pin: &str) -> io::Result<Self> {
        decode(pin)?;
        let expected = Self::capture()?;
        let mut file = File::open(ENGINE)?;
        require(
            Self::stamp(&file.metadata()?) == expected,
            "changed worker executable",
        )?;
        let mut hash = Sha256::new();
        let n = io::copy(
            &mut std::io::Read::by_ref(&mut file).take(expected.size + 1),
            &mut hash,
        )?;
        require(
            n == expected.size
                && format!("{:x}", hash.finalize()) == pin
                && Self::stamp(&file.metadata()?) == expected
                && Self::capture()? == expected,
            "worker digest or stamp changed",
        )?;
        Ok(expected)
    }
}

pub(super) fn file_text(path: &Path) -> io::Result<String> {
    let mut raw = String::new();
    File::open(path)?.take(65537).read_to_string(&mut raw)?;
    require(raw.len() <= 65536, "large proc record")?;
    Ok(raw)
}
pub(super) fn field<'a>(raw: &'a str, name: &str) -> io::Result<&'a str> {
    let mut values = raw
        .lines()
        .filter_map(|line| line.split_once(':'))
        .filter(|(k, _)| *k == name);
    let value = values
        .next()
        .ok_or_else(|| bad("missing proc field"))?
        .1
        .trim();
    require(values.next().is_none(), "repeated proc field")?;
    Ok(value)
}
fn positive(s: &str) -> io::Result<u64> {
    s.parse::<u64>()
        .ok()
        .filter(|n| *n > 0 && n.to_string() == s)
        .ok_or_else(|| bad("invalid proc identifier"))
}
pub(super) fn names(path: &Path) -> io::Result<BTreeSet<u32>> {
    let mut ids = BTreeSet::new();
    for file in fs::read_dir(path)? {
        let leaf = file?.file_name();
        let name = leaf.to_str().ok_or_else(|| bad("invalid proc name"))?;
        let id = name
            .parse::<u32>()
            .map_err(|_| bad("invalid proc number"))?;
        require(
            id.to_string() == name && ids.len() < 4096 && ids.insert(id),
            "noncanonical proc list",
        )?;
    }
    Ok(ids)
}
fn stat(raw: &str, id: u32, parent: u32, leader: u32) -> io::Result<u64> {
    let (begin, end) = raw
        .rsplit_once(") ")
        .ok_or_else(|| bad("malformed task stat"))?;
    let fields = end.split_ascii_whitespace().collect::<Vec<_>>();
    require(
        begin.starts_with(&format!("{id} ("))
            && fields.len() >= 20
            && matches!(fields[0], "R" | "S" | "D")
            && fields[1] == parent.to_string()
            && fields[2] == leader.to_string()
            && fields[3] == leader.to_string(),
        "changed task, session, group or parent",
    )?;
    positive(fields[19])
}
fn status(
    raw: &str,
    id: u32,
    leader: u32,
    parent: u32,
    user: (u32, u32),
    groups: &str,
) -> io::Result<()> {
    for (name, want) in [
        ("Pid", id),
        ("NSpid", id),
        ("Tgid", leader),
        ("NStgid", leader),
        ("NSpgid", leader),
        ("NSsid", leader),
        ("PPid", parent),
    ] {
        require(
            field(raw, name)? == want.to_string(),
            "foreign task identity",
        )?;
    }
    for (name, want) in [("Uid", user.0), ("Gid", user.1)] {
        let text = want.to_string();
        require(
            want > 0
                && field(raw, name)?
                    .split_ascii_whitespace()
                    .eq([text.as_str(); 4]),
            "mixed worker credentials",
        )?;
    }
    require(
        field(raw, "Groups")? == groups
            && field(raw, "TracerPid")? == "0"
            && field(raw, "NoNewPrivs")? == "1",
        "unsafe task authority",
    )?;
    for name in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
        require(
            field(raw, name)? == "0000000000000000",
            "retained worker capability",
        )?;
    }
    Ok(())
}
fn namespaces(path: &Path) -> io::Result<[(u64, u64); 4]> {
    let mut result = [(0, 0); 4];
    for (i, key) in ["pid", "mnt", "net", "user"].into_iter().enumerate() {
        let ns = path.join("ns").join(key);
        let m = ns.metadata()?;
        require(
            m.is_file()
                && m.dev() != fs::metadata("/proc")?.dev()
                && ns.is_symlink()
                && fs::read_link(&ns)? == Path::new(&format!("{key}:[{}]", m.ino())),
            "invalid worker namespace",
        )?;
        result[i] = pair(&m);
    }
    Ok(result)
}
fn exact_bytes(path: &Path, expected: &[u8]) -> io::Result<()> {
    let mut got = Vec::new();
    File::open(path)?
        .take(expected.len() as u64 + 1)
        .read_to_end(&mut got)?;
    require(got == expected, "wrong worker command or environment")
}

pub(super) struct Guard {
    pub epoch: Instant,
    pub user: (u32, u32),
    pub pin: String,
    pub peer: u32,
    groups: String,
    peer_start: u64,
    peer_parent: u32,
    image: Image,
    roots: [(u64, u64); 2],
    ns: [(u64, u64); 4],
}
impl Guard {
    pub fn new(pin: &str, user: (u32, u32)) -> io::Result<Self> {
        let id = std::process::id();
        let peer = Path::new("/proc/self");
        let groups = user.1.to_string();
        status(&file_text(&peer.join("status"))?, id, id, 0, user, &groups)?;
        let peer_start = stat(&file_text(&peer.join("stat"))?, id, 0, id)?;
        let ns = namespaces(peer)?;
        let operator = namespaces(Path::new("/proc/1"))?;
        require(
            id > 1
                && ns[0] == operator[0]
                && ns[1] == operator[1]
                && ns[2] != operator[2]
                && ns[3] == operator[3],
            "worker owner is not the build peer",
        )?;
        Self::open(pin, user, groups, peer_start, ns, 0)
    }
    fn open(
        pin: &str,
        user: (u32, u32),
        groups: String,
        peer_start: u64,
        ns: [(u64, u64); 4],
        peer_parent: u32,
    ) -> io::Result<Self> {
        let epoch = Instant::now();
        let roots = [
            private(Path::new("/work/actions"), user)?,
            private(Path::new(ROOT), user)?,
        ];
        let image = Image::measured(pin)?;
        Ok(Self {
            epoch,
            user,
            pin: pin.to_owned(),
            peer: std::process::id(),
            groups,
            peer_start,
            image,
            roots,
            ns,
            peer_parent,
        })
    }
    pub fn check(&self) -> io::Result<()> {
        let here = Path::new("/proc/self");
        require(
            self.peer == std::process::id()
                && namespaces(here)? == self.ns
                && private(Path::new("/work/actions"), self.user)? == self.roots[0]
                && private(Path::new(ROOT), self.user)? == self.roots[1]
                && Image::capture()? == self.image,
            "worker custody changed",
        )?;
        self.owner()
    }
    fn owner(&self) -> io::Result<()> {
        let here = Path::new("/proc/self");
        require(
            stat(
                &file_text(&here.join("stat"))?,
                self.peer,
                self.peer_parent,
                self.peer,
            )? == self.peer_start
                && names(&here.join("task"))? == BTreeSet::from([self.peer]),
            "worker owner changed",
        )?;
        status(
            &file_text(&here.join("status"))?,
            self.peer,
            self.peer,
            self.peer_parent,
            self.user,
            &self.groups,
        )
    }
    pub fn idle_dir(&self, role: &str) -> io::Result<File> {
        use std::os::unix::fs::DirBuilderExt;
        self.check()?;
        let path = Path::new(ROOT).join(role);
        if let Err(e) = fs::DirBuilder::new().mode(0o700).create(&path)
            && e.kind() != io::ErrorKind::AlreadyExists
        {
            return Err(e);
        }
        private(&path, self.user)?;
        let handle = File::open(&path)?;
        empty(&handle, &path, self.user)?;
        self.check()?;
        Ok(handle)
    }
    fn process(&self, w: &Lane, path: &Path) -> io::Result<u64> {
        let pid = w.pid();
        same(&w.proc, path)?;
        let start = stat(&file_text(&path.join("stat"))?, pid, self.peer, pid)?;
        status(
            &file_text(&path.join("status"))?,
            pid,
            pid,
            self.peer,
            self.user,
            &self.groups,
        )?;
        let exe = path.join("exe");
        require(
            namespaces(path)? == self.ns
                && fs::read_link(&exe)? == Path::new(ENGINE)
                && Image::stamp(&exe.metadata()?) == self.image,
            "worker image or namespace changed",
        )?;
        exact_bytes(
            &path.join("cmdline"),
            format!("{}\0", w.argv.join("\0")).as_bytes(),
        )?;
        exact_bytes(
            &path.join("environ"),
            format!("GLIBC_TUNABLES={TUNING}\0").as_bytes(),
        )?;
        Ok(start)
    }
    pub fn boundary(&self, w: &Lane, dir: &Path, cwd: &File) -> io::Result<Identity> {
        self.check()?;
        let pid = w.pid();
        let path = Path::new("/proc").join(pid.to_string());
        let start = self.process(w, &path)?;
        let ids = names(&path.join("task"))?;
        require(
            ids.len() == 2 && ids.contains(&pid),
            "wrong worker thread count",
        )?;
        let thread = ids
            .iter()
            .copied()
            .find(|t| *t != pid && *t > 1)
            .ok_or_else(|| bad("invalid worker thread"))?;
        let (pipes, owner_fds) = w.pipes.verify()?;
        let pid_fd = w.pid_fd()?;
        let proc_fd = w.proc.as_raw_fd() as u32;
        let idle_fd = w.idle.as_raw_fd() as u32;
        let all = [
            pid_fd,
            proc_fd,
            idle_fd,
            owner_fds[0],
            owner_fds[1],
            owner_fds[2],
        ];
        require(
            all.iter().all(|n| *n > 2) && BTreeSet::from(all).len() == all.len(),
            "duplicate worker descriptors",
        )?;
        for fd in [pid_fd, proc_fd, idle_fd] {
            pipes::held(fd)?;
        }
        let info = file_text(&Path::new("/proc/self/fdinfo").join(pid_fd.to_string()))?;
        require(
            field(&info, "Pid")? == pid.to_string()
                && field(&info, "NSpid")? == pid.to_string()
                && fs::read_link(Path::new("/proc/self/fd").join(pid_fd.to_string()))?
                    == Path::new("anon_inode:[pidfd]"),
            "incorrect worker pidfd",
        )?;
        same(cwd, dir)?;
        for tid in [pid, thread] {
            let task = path.join(format!("task/{tid}"));
            status(
                &file_text(&task.join("status"))?,
                tid,
                pid,
                self.peer,
                self.user,
                &self.groups,
            )?;
            let _ = stat(&file_text(&task.join("stat"))?, tid, self.peer, pid)?;
            let current = task.join("cwd");
            require(
                namespaces(&task)? == self.ns
                    && file_text(&task.join("children"))?.trim().is_empty()
                    && fs::read_link(&current)? == dir
                    && names(&task.join("fd"))? == BTreeSet::from([0, 1, 2]),
                "worker retained children, files or cwd",
            )?;
            same(cwd, &current)?;
            for (fd, ino) in pipes.into_iter().enumerate() {
                pipes::direction(&task, fd as u32, ino, fd != 0, false)?;
            }
        }
        empty(&w.idle, &w.home, self.user)?;
        same(cwd, dir)?;
        require(
            start == self.process(w, &path)? && names(&path.join("task"))? == ids,
            "changed worker at boundary",
        )?;
        Ok(Identity {
            pid,
            start,
            thread,
            session: w.offer.session.clone(),
            pipes,
            owner_fds,
            owner_pid: self.peer,
            pid_fd,
            proc_fd,
            idle_fd,
            device: self.image.key.0,
            inode: self.image.key.1,
            compiler_sha256: self.pin.clone(),
            argv_sha256: w.offer.argv_sha256.clone(),
        })
    }
}

/// A caller has no local Lane handles. Cross-check the live process and its
/// links to the authenticated peer, including the peer's held descriptors.
/// The peer independently checks its private pidfd, process, pipes and cwd.
pub(in crate::engine::peer) fn witness(
    peer: u32,
    user: (u32, u32),
    project: &str,
    role: &str,
    state: &Idle,
    engine: &str,
) -> io::Result<()> {
    let identity = &state.identity;
    let (pid, thread) = (identity.pid, identity.thread);
    require(
        pid > 1
            && thread > 1
            && pid != thread
            && identity.owner_pid == peer
            && pid != peer
            && thread != peer
            && state.generation != 0
            && (1..=7).contains(&state.number)
            && identity.compiler_sha256 == engine,
        "wrong worker principal",
    )?;
    let parent = Path::new("/proc").join(peer.to_string());
    let path = Path::new("/proc").join(pid.to_string());
    let exe = path.join("exe");
    let sdk = fs::metadata(ENGINE)?;
    let ns = namespaces(&parent)?;
    let ids = BTreeSet::from([pid, thread]);
    let owner = |fd: u32| parent.join(format!("fd/{fd}"));
    let live = || -> io::Result<()> {
        let start = stat(&file_text(&path.join("stat"))?, pid, peer, pid)?;
        let info = file_text(&parent.join(format!("fdinfo/{}", identity.pid_fd)))?;
        require(
            start == identity.start
                && names(&path.join("task"))? == ids
                && fs::read_link(&exe)? == Path::new(ENGINE)
                && pair(&exe.metadata()?) == pair(&sdk)
                && pair(&sdk) == (identity.device, identity.inode)
                && namespaces(&path)? == ns
                && fs::read_link(owner(identity.pid_fd))? == Path::new("anon_inode:[pidfd]")
                && field(&info, "Pid")? == pid.to_string()
                && field(&info, "NSpid")? == pid.to_string()
                && fs::read_link(owner(identity.proc_fd))? == path
                && pair(&owner(identity.proc_fd).metadata()?) == pair(&path.metadata()?),
            "different resident worker at boundary",
        )
    };
    live()?;
    let command_line = fs::read(path.join("cmdline"))?;
    let words = std::str::from_utf8(&command_line)
        .map_err(|_| bad("command encoding"))?
        .strip_suffix('\0')
        .ok_or_else(|| bad("unterminated worker argv"))?
        .split('\0')
        .map(String::from)
        .collect::<Vec<_>>();
    require(
        words.len() >= 3
            && words[0] == ENGINE
            && words[1] == SESSION
            && fingerprint(&words)? == identity.argv_sha256,
        "unbound worker argv",
    )?;
    let original = std::iter::once(DRIVER.to_owned())
        .chain(words[2..].iter().cloned())
        .collect::<Vec<_>>();
    require(
        command(project, role, &original)? == words,
        "different worker role",
    )?;
    let home = Path::new(ROOT).join(role);
    let home_file = File::open(&home)?;
    empty(&home_file, &home, user)?;
    same(&home_file, &owner(identity.idle_fd))?;
    exact_bytes(
        &path.join("environ"),
        format!("GLIBC_TUNABLES={TUNING}\0").as_bytes(),
    )?;
    for (i, fd) in identity.owner_fds.into_iter().enumerate() {
        pipes::direction(&parent, fd, identity.pipes[i], i == 0, true)?;
    }
    for tid in ids.iter().copied() {
        let task = path.join(format!("task/{tid}"));
        status(
            &file_text(&task.join("status"))?,
            tid,
            pid,
            peer,
            user,
            &user.1.to_string(),
        )?;
        let _ = stat(&file_text(&task.join("stat"))?, tid, peer, pid)?;
        require(
            namespaces(&task)? == ns
                && file_text(&task.join("children"))?.trim().is_empty()
                && fs::read_link(task.join("cwd"))? == home
                && names(&task.join("fd"))? == BTreeSet::from([0, 1, 2]),
            "unaccounted worker activity",
        )?;
        same(&home_file, &task.join("cwd"))?;
        for (i, ino) in identity.pipes.into_iter().enumerate() {
            pipes::direction(&task, i as u32, ino, i != 0, false)?;
        }
    }
    live()
}
