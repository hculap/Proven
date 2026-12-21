use super::*;
use files::{direct, measured, text};

const PYTHON: &str = "/operator/python/bin/python3.12";
const PLAN: &str = "/operator/controls/plan.json";
const LEASE: &str = "/operator/lease/measurement.json";
const SEALED: &str = "proven.sealed-sdk.v1";
const BAZEL: &str = "/work/guest/home/.cache/bazel/_bazel_tester";

#[derive(Debug, Eq, PartialEq)]
pub struct Guest {
    pub user: (u32, u32),
    pub start: u64,
    pub cwd: PathBuf,
    pub base: PathBuf,
    pub exec: PathBuf,
    pub plan: String,
    pub driver: String,
    pub size: u64,
    image: files::Stamp,
    controller: files::Stamp,
    lease: files::Stamp,
    work: files::Stamp,
    net: String,
    here: files::Stamp,
}

pub fn task(raw: &str, pid: u32, zombie: bool) -> Result<(u32, u64, &str)> {
    let (begin, rest) = raw.rsplit_once(") ").ok_or_else(|| bad("invalid stat"))?;
    let fields: Vec<_> = rest.split_ascii_whitespace().collect();
    require(
        fields.len() >= 20
            && begin.starts_with(&format!("{pid} ("))
            && (matches!(fields[0], "R" | "S" | "D") || (zombie && fields[0] == "Z")),
        "inactive task",
    )?;
    let parent = fields[1].parse().map_err(|_| bad("invalid parent"))?;
    let start = fields[19].parse().map_err(|_| bad("invalid start"))?;
    require(start > 0, "invalid start")?;
    Ok((parent, start, fields[0]))
}

pub(super) fn status(pid: u32) -> Result<((u32, u32), u64)> {
    let root = Path::new("/proc").join(pid.to_string());
    let (parent, start, _) = task(&fs::read_to_string(root.join("stat"))?, pid, false)?;
    let raw = fs::read_to_string(root.join("status"))?;
    let get = |key: &str| -> Result<&str> {
        let mut it = raw
            .lines()
            .filter_map(|line| line.split_once(':'))
            .filter(|(k, _)| *k == key);
        let value = it.next().ok_or_else(|| bad("missing status"))?.1.trim();
        require(it.next().is_none(), "ambiguous status")?;
        Ok(value)
    };
    let id = |name: &str| -> Result<u32> {
        let words: Vec<_> = get(name)?.split_ascii_whitespace().collect();
        require(
            words.len() == 4 && words.iter().all(|w| w == &words[0]),
            "mixed credentials",
        )?;
        words[0]
            .parse()
            .ok()
            .filter(|v| *v > 0)
            .ok_or_else(|| bad("privileged process"))
    };
    let user = (id("Uid")?, id("Gid")?);
    require(
        get("Groups")? == user.1.to_string()
            && get("TracerPid")? == "0"
            && get("NoNewPrivs")? == "1"
            && get("PPid")? == parent.to_string()
            && (pid == 1) == (parent == 0),
        "unexpected task",
    )?;
    for key in ["Tgid", "Pid", "NStgid", "NSpid"] {
        require(get(key)? == pid.to_string(), "nested pid")?;
    }
    for key in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
        require(get(key)? == "0000000000000000", "retained capability")?;
    }
    Ok((user, start))
}

pub(super) fn ns(pid: u32, kind: &str) -> Result<String> {
    let path = Path::new("/proc")
        .join(pid.to_string())
        .join("ns")
        .join(kind);
    let meta = path.metadata()?;
    let value = format!("{kind}:[{}]", meta.ino());
    require(
        meta.is_file()
            && meta.dev() != fs::metadata("/proc")?.dev()
            && path.is_symlink()
            && fs::read_link(path)? == Path::new(&value),
        "invalid namespace",
    )?;
    Ok(value)
}

fn readonly(flags: &str) -> bool {
    flags.split(',').next() == Some("ro") && !flags.split(',').any(|v| v == "rw")
}

pub fn mount<'a>(table: &'a str, name: &str) -> Result<&'a str> {
    let mut row = None;
    let mut devices = Vec::new();
    for line in table.lines() {
        let (left, right) = line.split_once(" - ").ok_or_else(|| bad("invalid mount"))?;
        let fields: Vec<_> = left.split(' ').collect();
        require(fields.len() >= 6, "bad mount fields")?;
        devices.push(fields[2]);
        if fields[4] != name {
            require(
                !Path::new(fields[4]).starts_with(name),
                "overlaid protected mount",
            )?;
            continue;
        }
        let procfs = name == "/proc";
        let kind = if procfs { "proc" } else { "tmpfs" };
        let flags: Vec<_> = fields[5].split(',').collect();
        let data: Vec<_> = right.split(' ').collect();
        require(
            row.is_none()
                && fields[3] == "/"
                && readonly(fields[5])
                && flags.contains(&"nodev")
                && flags.contains(&"nosuid")
                && flags.contains(&"noexec") == (name != "/sdk")
                && (if procfs {
                    fields.len() == 6
                } else {
                    fields[6..] == ["unbindable"]
                })
                && matches!(data.as_slice(),[a,b,c] if *a==kind&&*b==kind&&readonly(c)),
            "unsealed mount",
        )?;
        row = Some((line, fields[2]));
    }
    let (value, device) = row.ok_or_else(|| bad("missing mount"))?;
    require(
        devices.into_iter().filter(|d| *d == device).count() == 1,
        "mount alias",
    )?;
    Ok(value)
}

pub fn sandbox(cwd: &Path) -> Result<PathBuf> {
    let suffix = cwd
        .strip_prefix(BAZEL)
        .map_err(|_| bad("not a Bazel sandbox"))?;
    let fields: Vec<_> = text(suffix)?.split('/').collect();
    require(
        matches!(fields.as_slice(),[base,"sandbox","processwrapper-sandbox",id,"execroot","_main"]
        if hex(base,32)&&id.parse::<u64>().is_ok_and(|n|n>0&&n.to_string()==*id)),
        "wrong sandbox layout",
    )?;
    Ok(Path::new(BAZEL).join(fields[0]))
}

pub fn words(cwd: &Path) -> Result<Vec<String>> {
    let mut words = std::env::args_os()
        .map(|w| w.into_string().map_err(|_| bad("argv encoding")))
        .collect::<Result<Vec<_>>>()?;
    let image = words.first_mut().ok_or_else(|| bad("missing executable"))?;
    require(
        image == DRIVER || Path::new(image) == cwd.join(DRIVER),
        "wrong launch path",
    )?;
    *image = DRIVER.into();
    require(
        words.len() <= 8192
            && words.len() > 2
            && words.iter().map(|w| w.len()).sum::<usize>() <= 256 * 1024,
        "oversized command",
    )?;
    Ok(words)
}

pub fn profile(plan: &Value, driver: &str) -> bool {
    valid(plan, driver, PIN, ROSTER)
}

pub(super) fn valid(plan: &Value, driver: &str, worker: &str, roster: &str) -> bool {
    hex(worker, 64)
        && hex(roster, 64)
        && worker != PRISTINE
        && roster != ORIGINAL_ROSTER
        && worker != driver
        && worker != "0".repeat(64)
        && roster != "0".repeat(64)
        && plan.get("rattleAction").is_none()
        && plan["inputs"]["worker"] == worker
        && plan["format"] == "proven.iteration.v1"
        && plan["signed"] == false
        && plan["releaseCredit"] == false
        && plan["loopbackProbe"]["format"] == "proven.loopback-probe.v1"
        && plan["loopbackProbe"]["releaseCredit"] == false
        && plan["sealedSdk"] == json!({"format":SEALED,"releaseCredit":false})
        && plan.get("rustPeer").is_none()
        && plan["rattleTicket"]
            == json!({"format":PROFILE,"project":"hello","releaseCredit":false,
          "driverSha256":driver,"rosterSha256":roster,"compilerSha256":worker,"graphSha256":GRAPH,"projectionSha256":PROJECTION,"pristineSha256":PRISTINE})
        && plan["inputs"]["experiment.txt"] == digest(b"ticket-02\n")
        && plan["inputs"]["pilot.json"] == roster
        && plan["inputs"]["observed"] == driver
        && plan["loopbackProbe"]["tools"]["peer.py"]
            .as_str()
            .is_some_and(|p| hex(p, 64))
}

fn authority(
    user: (u32, u32),
    owner: u64,
    plan: &str,
    driver: &str,
    pid: u32,
    table: &str,
) -> Result<files::Stamp> {
    let lease = measured(Path::new(LEASE), 4096, true)?;
    let dir = direct(Path::new("/operator/lease"))?;
    require(
        lease.mode == 0o100444
            && lease.owner((0, 0))
            && dir.mode() == 0o40555
            && dir.uid() == 0
            && dir.gid() == 0
            && fs::read_dir("/operator/lease")?.count() == 1,
        "unprotected lease",
    )?;
    let raw = fs::read(PLAN)?;
    require(
        raw.len() <= 64 * 1024 * 1024 && digest(&raw) == plan,
        "unreviewed plan",
    )?;
    let p: Value = serde_json::from_slice(&raw)?;
    require(profile(&p, driver), "wrong engineering profile")?;
    for name in [
        "run.py",
        "handoff_observer.py",
        "roster.py",
        "actions.py",
        "tickets.py",
        "peer.py",
    ] {
        let file = measured(&Path::new("/operator/tools").join(name), 1024 * 1024, true)?;
        require(
            file.owner((0, 0))
                && file.mode == 0o100444
                && p["loopbackProbe"]["tools"][name] == file.sha256,
            "unapproved observer module",
        )?;
    }
    let python = measured(Path::new(PYTHON), 64 * 1024 * 1024, true)?;
    require(
        python.owner((0, 0))
            && python.mode == 0o100755
            && fs::read_link("/proc/1/exe")? == Path::new(PYTHON)
            && files::Stamp::from(&fs::metadata("/proc/1/exe")?).inode == python.inode,
        "wrong observer image",
    )?;
    let sdk = direct(Path::new("/sdk"))?;
    let record: Value = serde_json::from_slice(&fs::read(LEASE)?)?;
    for kind in ["mnt", "pid", "user"] {
        require(ns(pid, kind)? == ns(1, kind)?, "different guest")?;
    }
    require(
        ns(pid, "net")? != ns(1, "net")? && record["entries"].as_u64().is_some_and(|n| n > 0),
        "wrong network",
    )?;
    let sdk_pin = measured(Path::new("/sdk/sdk.lock.json"), 64 * 1024 * 1024, true)?.sha256;
    let cli = measured(Path::new("/sdk/bin/proven"), 128 * 1024 * 1024, true)?.sha256;
    let expected = json!({"format":SEALED,"releaseCredit":false,"suite":"endpoint","planSha256":plan,
        "sdkLockSha256":sdk_pin,"cliSha256":cli,"entries":record["entries"],"uid":user.0,"gid":user.1,
        "sdkMount":mount(table,"/sdk")?,"sdkDevice":sdk.dev(),"sdkInode":sdk.ino(),
        "mountNamespace":ns(1,"mnt")?,"pidNamespace":ns(1,"pid")?,"network":ns(1,"net")?,
        "userNamespace":ns(1,"user")?,"observerStart":owner,"pythonSha256":python.sha256});
    let mut bytes = serde_json::to_vec(&expected)?;
    bytes.push(b'\n');
    require(
        record == expected
            && lease.sha256 == digest(bytes)
            && p["sdkLockSha256"] == sdk_pin
            && p["cliSha256"] == cli,
        "foreign or stale seal",
    )?;
    Ok(lease)
}

impl Guest {
    pub fn open() -> Result<Self> {
        require(
            cfg!(all(target_os = "linux", target_arch = "x86_64")),
            "hosted x86-64 guest required",
        )?;
        require(
            !std::env::vars_os().any(|(name, _)| name.as_encoded_bytes().starts_with(b"PROVEN_")),
            "unexpected external authority or worker environment",
        )?;
        let id = std::process::id();
        let table = fs::read_to_string("/proc/thread-self/mountinfo")?;
        for name in ["/proc", "/operator/lease", "/sdk"] {
            mount(&table, name)?;
        }
        for name in ["uid_map", "gid_map"] {
            require(
                fs::read_to_string(Path::new("/proc/thread-self").join(name))?
                    .split_ascii_whitespace()
                    .eq(["0", "0", "4294967295"]),
                "remapped credentials",
            )?;
        }
        let (user, start) = status(id)?;
        let (other, owner) = status(1)?;
        require(
            id > 1 && user == other && fs::read_link("/proc/self")? == Path::new(&id.to_string()),
            "not a guest driver",
        )?;
        let argv = fs::read_to_string("/proc/1/cmdline")?;
        let params: Vec<_> = argv.split('\0').collect();
        require(
            matches!(params.as_slice(),[PYTHON,"-IBS","/operator/tools/run.py","endpoint",pin,""] if hex(pin,64)),
            "wrong observer launch",
        )?;
        let plan = params[4].to_string();
        let cwd = std::env::current_dir()?;
        let base = sandbox(&cwd)?;
        let exec = base.join("execroot/_main");
        let binary = exec.join(DRIVER);
        let here = files::Stamp::from(&direct(&cwd)?);
        let image = measured(&binary, 32 * 1024 * 1024, true)?;
        require(
            image.owner(user)
                && here.owner(user)
                && image.mode & 0o111 != 0
                && image.mode & 0o022 == 0
                && cwd.join(DRIVER).canonicalize()? == binary
                && fs::read_link("/proc/self/exe")? == binary
                && fs::metadata("/proc/self/exe")?.ino() == image.inode,
            "unexpected driver or owner",
        )?;
        let driver = image.sha256.clone();
        let lease = authority(user, owner, &plan, &driver, id, &table)?;
        let worker = measured(Path::new(COMPILER), 512 * 1024 * 1024, true)?;
        let folder = direct(Path::new("/operator/worker"))?;
        require(
            worker.sha256 == PIN
                && worker.mode == 0o100555
                && worker.owner((0, 0))
                && folder.mode() == 0o40755
                && folder.uid() == 0
                && folder.gid() == 0
                && fs::read_dir("/operator/worker")?.count() == 1
                && measured(Path::new(ORIGINAL), 512 * 1024 * 1024, true)?.sha256 == PRISTINE,
            "unapproved projected or pristine compiler",
        )?;
        let work = cache::private(Path::new(ROOT), user)?;
        let m = fs::symlink_metadata(SOCKET)?;
        require(
            m.file_type().is_socket()
                && m.nlink() == 1
                && (m.uid(), m.gid()) == user
                && m.mode() & 0o7777 == 0o600,
            "foreign control socket",
        )?;
        let controller = files::Stamp::from(&m);
        let mut here = here;
        // Compiler writes change directory metadata. Bind its filesystem identity.
        here.mtime_ns = 0;
        here.ctime_ns = 0;
        here.size = 0;
        Ok(Self {
            user,
            start,
            cwd,
            base,
            exec,
            plan,
            driver,
            size: image.size,
            image,
            controller,
            lease,
            work,
            net: ns(id, "net")?,
            here,
        })
    }
    pub fn link(&self) -> Result<UnixStream> {
        let stream = UnixStream::connect(SOCKET)?;
        let peer = stream.peer_cred()?;
        require(
            peer.pid == Some(1) && (peer.uid, peer.gid) == self.user,
            "operator is not PID 1",
        )?;
        stream.set_read_timeout(Some(SECOND * 120))?;
        stream.set_write_timeout(Some(SECOND * 120))?;
        Ok(stream)
    }
}
