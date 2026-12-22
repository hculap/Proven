//! A restored library can supply exactly the same bytes from the sealed
//! installation. Only this call's private processwrapper symlinks change.
//! The caller owns live driver custody, exclusive use of each sandbox and
//! the independent graph, restore and spawn audits. Any error poisons the
//! service. Never retry a partially prepared sandbox or grant it to a client.
use super::super::{Receipt, commission};
use super::{scope::Rule, *};
use crate::action::Digests;
use crate::integrity::{file_digest, resident::Session};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Metadata};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, symlink};
use std::sync::Arc;

const SDK: &str = "/sdk";
const WORK: &str = "/work";
const CACHE: &str = "/sdk/lib/worker-cache";
const LIBRARY: &str = "bazel-out/k8-fastbuild/bin/external/rattle+/library";
const NAMES: [&str; 7] = ["access", "alloc", "core", "global", "heap", "os", "std"];

fn names() -> impl Iterator<Item = String> {
    NAMES.into_iter().flat_map(|name| {
        ["contracts", "theorem"].map(|kind| format!("{LIBRARY}/{name}/{name}.{kind}"))
    })
}

fn cas_key(pin: &str) -> io::Result<String> {
    require(is_digest(pin), "invalid immutable input digest")?;
    Ok(format!("cas/{}/{pin}", &pin[..2]))
}

record!(Node {
    device: u64,
    inode: u64,
    uid: u32,
    gid: u32,
    mode: u32,
    links: u64,
    bytes: u64,
    modified: (i64, i64),
    changed: (i64, i64),
});

impl From<&Metadata> for Node {
    fn from(m: &Metadata) -> Self {
        Self {
            device: m.dev(),
            inode: m.ino(),
            uid: m.uid(),
            gid: m.gid(),
            mode: m.mode(),
            links: m.nlink(),
            bytes: m.len(),
            modified: (m.mtime(), m.mtime_nsec()),
            changed: (m.ctime(), m.ctime_nsec()),
        }
    }
}

impl Node {
    fn key(&self) -> (u64, u64) {
        (self.device, self.inode)
    }

    fn owned(&self, user: (u32, u32), device: u64) -> bool {
        (self.uid, self.gid) == user
            && self.device == device
            && self.inode != 0
            && self.links > 0
            && [self.modified, self.changed]
                .iter()
                .all(|&(s, n)| s > 0 && (0..1_000_000_000).contains(&n))
    }

    fn directory(&self, user: (u32, u32), device: u64) -> bool {
        self.owned(user, device) && self.mode & !0o055 == 0o040700
    }

    // Intentional symlink switches change directory timestamps. They
    // never change its identity, link count, ownership or access mode.
    fn same_directory(&self, prior: &Self) -> bool {
        self.key() == prior.key()
            && self.mode == prior.mode
            && self.links == prior.links
            && self.directory((prior.uid, prior.gid), prior.device)
    }

    fn regular(&self, user: (u32, u32), device: u64) -> bool {
        self.owned(user, device)
            && self.mode & !0o355 == 0o100400
            && self.links == 1
            && (1..=1 << 30).contains(&self.bytes)
    }

    fn link(&self, user: (u32, u32), device: u64, to: &Path) -> bool {
        self.owned(user, device)
            && self.mode == 0o120777
            && self.links == 1
            && self.bytes == to.as_os_str().len() as u64
    }
}

record!(Member {
    sha256: String,
    producer: Node,
    installed: Node,
});

record!(Enrollment {
    plan_sha256: String,
    upstream_sha256: String,
    engine_sha256: String,
    cas_sha256: String,
    products_sha256: String,
    project: String,
    peer_pid: u32,
    peer_start: u64,
    uid: u32,
    gid: u32,
    sdk_device: u64,
    sdk_mount: u64,
    work_device: u64,
    work_mount: u64,
    members: BTreeMap<String,Member>,
});

record!(View {
    parent: Node,
    link: Node,
    file: Node,
});

record!(Binding {
    epoch_sha256: String,
    request_sha256: String,
    action_sha256: String,
    member: String,
    sha256: String,
    original: PathBuf,
    target: PathBuf,
    before: View,
    active: View,
    after: View,
});

fn commitment(files: &Digests) -> io::Result<String> {
    require((14..=65536).contains(&files.len()), "unbounded library map")?;
    Ok(digest(&serde_json::to_vec(files)?))
}

impl Enrollment {
    fn user(&self) -> (u32, u32) {
        (self.uid, self.gid)
    }

    // Always check against the independently reconstructed run and maps.
    // Serialized observations do not confer permission to create an Epoch.
    pub(in crate::engine) fn check(
        &self,
        plan: &str,
        upstream: &Receipt,
        engine: &str,
        cas: &Digests,
        products: &Digests,
    ) -> io::Result<()> {
        let peer = &upstream.peer;
        require(
            upstream.role == Role::Upstream
                && upstream.code == 0
                && upstream.sequence == 2
                && upstream.previous_sha256.as_deref().is_some_and(is_digest)
                && upstream
                    .files
                    .get("spawns.json")
                    .is_some_and(|s| is_digest(s))
                && upstream.plan_sha256 == plan
                && is_digest(plan)
                && self.plan_sha256 == plan
                && self.upstream_sha256 == upstream.stamp_hash()?
                && self.engine_sha256 == engine
                && engine == commission::ENGINE
                && self.products_sha256 == commitment(products)?
                && self.cas_sha256 == commitment(cas)?
                && self.project == upstream.name
                && crate::manifest::identifier(&self.project)
                && self.project != "runtime"
                && self.peer_pid == peer.pid
                && peer.pid > 1
                && self.peer_start == peer.start
                && peer.start > 0
                && self.user() == (peer.uid, peer.gid)
                && self.uid > 0
                && self.gid > 0
                && peer.exe == Path::new(CLI)
                && peer.device == self.sdk_device
                && self.sdk_mount != self.work_mount
                && self.sdk_device != self.work_device
                && [
                    self.sdk_device,
                    self.work_device,
                    self.sdk_mount,
                    self.work_mount,
                ]
                .iter()
                .all(|k| *k != 0)
                && self.members.keys().cloned().eq(names()),
            "unexpected immutable library epoch",
        )?;
        let mut sources = BTreeSet::new();
        let mut targets = BTreeSet::new();
        for (path, item) in &self.members {
            require(
                products.get(path) == Some(&item.sha256)
                    && cas.get(&cas_key(&item.sha256)?) == Some(&item.sha256)
                    && item.producer.regular(self.user(), self.work_device)
                    && item.installed.regular(self.user(), self.sdk_device)
                    && item.installed.mode == 0o100444
                    && item.producer.bytes == item.installed.bytes
                    && sources.insert(item.producer.key())
                    && targets.insert(item.installed.key()),
                format!("unbound restored member {path}"),
            )?;
        }
        Ok(())
    }

    fn selected(&self, rule: &Rule, req: &Request) -> io::Result<Vec<String>> {
        req.check()?;
        let runtime = rule.primary.starts_with(scope::RUNTIME);
        let (owner, root) = if runtime {
            ("//runtime:runtime".to_owned(), scope::RUNTIME.to_owned())
        } else {
            (
                format!("//app:{}", self.project),
                format!("{}{}", scope::OUT, self.project),
            )
        };
        let suffix = rule
            .primary
            .strip_prefix(&root)
            .ok_or_else(|| bad("unexpected program output"))?;
        let (command, kind) = match (runtime, suffix, rule.mnemonic.as_str()) {
            (true, ".rti", "RattleInterface") => ("interface", None),
            (_, ".rtb", "RattleBodies") => ("bodies", None),
            (true, ".contracts", "RattleContracts") => ("contracts", Some(".contracts")),
            (true, ".typing", "RattleTyping") => ("typing", Some(".contracts")),
            (_, ".theorem" | ".tests.theorem", "RattleTheorem") => ("theorem", Some(".contracts")),
            (false, ".verdict", "RattleVerdict") => ("verdict", Some(".theorem")),
            _ => return Err(bad("unsupported immutable library action")),
        };
        let tests = suffix == ".tests.theorem";
        require(
            req.peer_pid == self.peer_pid
                && req.peer_start == self.peer_start
                && req.device == self.work_device
                && req.driver_sha256 == commission::DRIVER
                && req.argv == rule.argv
                && req.argv.get(1).is_some_and(|s| s == command)
                && req.argv.iter().filter(|s| *s == "--tests").count() == usize::from(tests)
                && value(&req.argv, "--output")? == rule.primary
                && rule.owner
                    == if tests {
                        format!("{owner}.tests")
                    } else {
                        owner
                    }
                && rule.inputs.get(DRIVER) == Some(&false)
                && rule.outputs.get(&rule.primary) == Some(&false)
                && rule.spawn_sha256 == hash(&req.argv)?
                && is_digest(&rule.action_sha256),
            "different program request for immutable library",
        )?;
        let mut selected = Vec::new();
        for path in names() {
            let needed = kind.is_some_and(|s| path.ends_with(s));
            require(
                rule.inputs.get(&path) == needed.then_some(&false)
                    && !rule.outputs.contains_key(&path),
                format!("unexpected immutable library dependency {path}"),
            )?;
            if needed {
                selected.push(path);
            }
        }
        Ok(selected)
    }
}

// Recheck the linkage specific to this optimization. Full lock, graph,
// cache history and all actual disk hits are prerequisites of enrollment.
fn profile(data: &serde_json::Value, engine: &str, name: &str) -> io::Result<()> {
    let v = &data["workerProgram"];
    require(
        data["signed"] == false
            && data["releaseCredit"] == false
            && data["sealedSdk"]
                == serde_json::json!({"format":"proven.sealed-sdk.v1","releaseCredit":false})
            && data["rustPeer"]
                == serde_json::json!({"format":"proven.rust-peer.v1","releaseCredit":false,"project":name})
            && [
                "workerCommission",
                "workerRestoration",
                "rattleAction",
                "rattleTicket",
            ]
            .iter()
            .all(|k| data.get(*k).is_none())
            && v["format"] == "proven.worker-program.v1"
            && v["signed"] == false
            && v["releaseCredit"] == false
            && v["immutableLibrary"] == true
            && v["clientSha256"] == commission::DRIVER
            && v["engineSha256"] == engine
            && engine == commission::ENGINE
            && v["coldReceiptSha256"] != v["restoreReceiptSha256"]
            && [
                "componentsSha256",
                "cacheManifestSha256",
                "libraryLockSha256",
                "coldReceiptSha256",
                "restoreReceiptSha256",
                "upstreamProjectionSha256",
            ]
            .iter()
            .all(|k| v[*k].as_str().is_some_and(is_digest)),
        "unapproved immutable library profile",
    )
}

fn lock(name: &str, pin: &serde_json::Value) -> io::Result<serde_json::Value> {
    let path = Path::new("/sdk/share/locks").join(name);
    let meta = path.symlink_metadata()?;
    require(
        meta.is_file()
            && meta.nlink() == 1
            && meta.mode() == 0o100444
            && meta.len() <= 32 << 20
            && path.canonicalize()? == path,
        "indirect library lock",
    )?;
    let data = fs::read(path)?;
    require(digest(&data) == *pin, "wrong measured library lock")?;
    Ok(serde_json::from_slice(&data)?)
}

fn authorized(
    plan: &serde_json::Value,
    cache: &serde_json::Value,
    library: &serde_json::Value,
    cas: &Digests,
    products: &Digests,
) -> io::Result<()> {
    require(
        library["format"] == "proven.worker-library.v1"
            && library["releaseCredit"] == false
            && library["workerSha256"] == plan["componentsSha256"]
            && library["compilerSha256"] == plan["clientSha256"]
            && library["cacheSha256"].as_str().is_some_and(is_digest)
            && library["cacheSha256"] == cache["archiveSha256"]
            && [
                "engineSha256",
                "cacheManifestSha256",
                "upstreamProjectionSha256",
                "coldReceiptSha256",
                "restoreReceiptSha256",
            ]
            .iter()
            .all(|k| library[*k] == plan[*k])
            && cache["files"] == serde_json::to_value(cas)?,
        "different cold or restore lineage",
    )?;
    for path in names() {
        let pin = products
            .get(&path)
            .ok_or_else(|| bad("missing restored product"))?;
        require(
            library["library"]["proof-products.json"][&path] == *pin
                && cas.get(&cas_key(pin)?) == Some(pin),
            format!("unapproved library product {path}"),
        )?;
    }
    Ok(())
}

fn mount(fd: &File) -> io::Result<u64> {
    let info = fs::read_to_string(format!("/proc/thread-self/fdinfo/{}", fd.as_raw_fd()))?;
    let mut ids = info.lines().filter_map(|s| s.strip_prefix("mnt_id:"));
    let id = ids.next().and_then(|s| s.trim().parse::<u64>().ok());
    id.filter(|n| *n != 0 && ids.next().is_none())
        .ok_or_else(|| bad("ambiguous mount ID"))
}

fn fd_path(fd: &File) -> PathBuf {
    PathBuf::from(format!("/proc/thread-self/fd/{}", fd.as_raw_fd()))
}

fn current(path: &Path, file: &File) -> io::Result<Node> {
    let seen = Node::from(&path.symlink_metadata()?);
    require(
        path.canonicalize()? == path
            && fs::read_link(fd_path(file))?.as_os_str() == path.as_os_str()
            && Node::from(&file.metadata()?) == seen,
        format!("changed library path {}", path.display()),
    )?;
    Ok(seen)
}

// The compiler consumes the installed object. The original producer is
// writable by its owner, so even unchanged ctime and inode do not establish
// equality. Compare the held files in full without changing either offset.
fn identical(producer: &File, installed: &File, length: u64) -> io::Result<()> {
    require(
        (1..=1 << 30).contains(&length),
        "wrong restored member size",
    )?;
    let mut left = [0; 32768];
    let mut right = [0; 32768];
    let mut at = 0;
    while at < length {
        let n = (length - at).min(left.len() as u64) as usize;
        producer.read_exact_at(&mut left[..n], at)?;
        installed.read_exact_at(&mut right[..n], at)?;
        require(left[..n] == right[..n], "different restored producer bytes")?;
        at += n as u64;
    }
    for file in [producer, installed] {
        loop {
            match file.read_at(&mut [0], length) {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                result => {
                    require(result? == 0, "extended restored member")?;
                    break;
                }
            }
        }
    }
    Ok(())
}

struct Source {
    original: PathBuf,
    target: PathBuf,
    producer: File,
    installed: File,
    member: Member,
}

impl Source {
    fn open(original: PathBuf, target: PathBuf, pin: &str, e: &Enrollment) -> io::Result<Self> {
        let producer = original.symlink_metadata()?;
        let installed = target.symlink_metadata()?;
        let member = Member {
            sha256: pin.to_owned(),
            producer: Node::from(&producer),
            installed: Node::from(&installed),
        };
        require(
            member.producer.regular(e.user(), e.work_device)
                && member.installed.regular(e.user(), e.sdk_device)
                && member.installed.mode == 0o100444
                && member.producer.bytes == member.installed.bytes
                && original.canonicalize()? == original
                && target.canonicalize()? == target,
            format!("ineligible restored file {}", original.display()),
        )?;
        let row = Self {
            producer: File::open(&original)?,
            installed: File::open(&target)?,
            original,
            target,
            member,
        };
        require(
            mount(&row.producer)? == e.work_mount && mount(&row.installed)? == e.sdk_mount,
            "different library mount",
        )?;
        row.check()?;
        require(
            file_digest(&row.original)? == pin && file_digest(&row.target)? == pin,
            format!("wrong restored content {}", row.original.display()),
        )?;
        row.check()?;
        Ok(row)
    }

    fn verify(&self) -> io::Result<()> {
        self.check()?;
        identical(&self.producer, &self.installed, self.member.producer.bytes)?;
        self.check()
    }

    fn check(&self) -> io::Result<()> {
        require(
            current(&self.original, &self.producer)? == self.member.producer
                && current(&self.target, &self.installed)? == self.member.installed,
            format!("changed library source {}", self.original.display()),
        )
    }
}

pub(in crate::engine::peer) struct Epoch {
    enrollment: Enrollment,
    pin: String,
    files: BTreeMap<String, Arc<Source>>,
}

impl Epoch {
    pub(in crate::engine::peer) fn enroll(
        session: &Session,
        plan: &str,
        upstream: &Receipt,
        engine: &str,
        cas: &Digests,
        products: &Digests,
    ) -> io::Result<Self> {
        let live = session.peer_plan(true)?;
        let peer = &upstream.peer;
        require(
            live.user == (peer.uid, peer.gid)
                && peer.pid == std::process::id()
                && digest(&live.raw) == plan
                && upstream.plan_sha256 == plan
                && upstream.role == Role::Upstream
                && upstream.code == 0
                && upstream.sequence == 2,
            "different library peer",
        )?;
        let data: serde_json::Value = serde_json::from_slice(&live.raw)?;
        profile(&data, engine, &upstream.name)?;
        let pins = &data["workerProgram"];
        let cache = lock("worker-cache.json", &pins["cacheManifestSha256"])?;
        let library = lock("worker-library.json", &pins["libraryLockSha256"])?;
        authorized(pins, &cache, &library, cas, products)?;
        let sdk = File::open(SDK)?;
        let work = File::open(WORK)?;
        let mut enrollment = Enrollment {
            plan_sha256: plan.to_owned(),
            upstream_sha256: upstream.stamp_hash()?,
            engine_sha256: engine.to_owned(),
            products_sha256: commitment(products)?,
            cas_sha256: commitment(cas)?,
            project: upstream.name.clone(),
            peer_pid: peer.pid,
            peer_start: peer.start,
            uid: peer.uid,
            gid: peer.gid,
            sdk_device: sdk.metadata()?.dev(),
            sdk_mount: mount(&sdk)?,
            work_device: work.metadata()?.dev(),
            work_mount: mount(&work)?,
            members: BTreeMap::new(),
        };
        let mut files = BTreeMap::new();
        for path in names() {
            let pin = products
                .get(&path)
                .ok_or_else(|| bad("missing library product"))?;
            let row = Source::open(
                custody::exec()?.join(&path),
                Path::new(CACHE).join(cas_key(pin)?),
                pin,
                &enrollment,
            )?;
            enrollment.members.insert(path.clone(), row.member.clone());
            files.insert(path, Arc::new(row));
        }
        enrollment.check(plan, upstream, engine, cas, products)?;
        let epoch = Self {
            pin: hash(&enrollment)?,
            enrollment,
            files,
        };
        epoch.verify(session)?;
        Ok(epoch)
    }

    pub(in crate::engine::peer) fn enrollment(&self) -> &Enrollment {
        &self.enrollment
    }

    fn live(&self, session: &Session) -> io::Result<()> {
        let plan = session.peer_plan(true)?;
        let e = &self.enrollment;
        require(
            std::process::id() == e.peer_pid
                && e.user() == plan.user
                && digest(&plan.raw) == e.plan_sha256,
            "retired immutable library seal",
        )
    }

    pub(in crate::engine::peer) fn verify(&self, session: &Session) -> io::Result<()> {
        self.live(session)?;
        for source in self.files.values() {
            source.verify()?;
        }
        Ok(())
    }

    pub(super) fn begin(
        &self,
        session: &Session,
        req: &Request,
        rule: &Rule,
        held_cwd: &File,
    ) -> io::Result<Call> {
        self.live(session)?;
        let approved = self.enrollment.selected(rule, req)?;
        let root = sandbox(req.sandbox)?;
        self.prepare(req, rule, held_cwd, root, &approved)
    }
}

// No ancestor below the authenticated sandbox may itself be a Bazel
// symlink. Resolve each parent under a held descriptor on the work mount.
// Only this private directory descriptor is subsequently used for writes.
fn private_parent(
    root: &Path,
    cwd: &File,
    relative: &Path,
    e: &Enrollment,
) -> io::Result<(File, Vec<Node>)> {
    let mut lineage = Vec::new();
    let mut path = root.to_path_buf();
    let mut parent = cwd.try_clone()?;
    for part in relative.components() {
        let std::path::Component::Normal(word) = part else {
            return Err(bad("foreign input parent"));
        };
        path.push(word);
        require(
            path.symlink_metadata()?.is_dir(),
            format!("indirect input parent {}", path.display()),
        )?;
        parent = File::open(fd_path(&parent).join(word))?;
        let dir = current(&path, &parent)?;
        require(
            dir.directory(e.user(), e.work_device) && mount(&parent)? == e.work_mount,
            format!("non-private input parent {}", path.display()),
        )?;
        lineage.push(dir);
    }
    Ok((parent, lineage))
}

// Hold the symlink inode itself through completion, including after the
// old name is retired. Linux O_PATH | O_NOFOLLOW from the target UAPI.
// The ARM value is for isolated filesystem tests on the development host.
fn hold_link(path: &Path, expected: &Node) -> io::Result<File> {
    let nofollow = if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        0o400000
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        0o100000
    } else {
        return Err(bad("unsupported sandbox platform"));
    };
    let file = File::options()
        .read(true)
        .custom_flags(0o10000000 | nofollow)
        .open(path)?;
    require(
        Node::from(&file.metadata()?) == *expected,
        "lost private library link",
    )?;
    Ok(file)
}

struct Slot {
    path: PathBuf,
    parent: File,
    lineage: Vec<Node>,
    source: Arc<Source>,
}

impl Slot {
    fn anchored(&self) -> io::Result<PathBuf> {
        let leaf = self
            .path
            .file_name()
            .ok_or_else(|| bad("no library basename"))?;
        Ok(fd_path(&self.parent).join(leaf))
    }

    fn observe(&self, active: bool) -> io::Result<View> {
        self.source.check()?;
        let (target, file) = if active {
            (&self.source.target, &self.source.member.installed)
        } else {
            (&self.source.original, &self.source.member.producer)
        };
        let dir = self
            .path
            .parent()
            .ok_or_else(|| bad("no library directory"))?;
        let parent = current(dir, &self.parent)?;
        let anchored = self.anchored()?;
        let link = Node::from(&anchored.symlink_metadata()?);
        let user = (parent.uid, parent.gid);
        require(
            link.link(user, parent.device, target)
                && fs::read_link(&anchored)?.as_os_str() == target.as_os_str()
                && self.path.canonicalize()? == target.as_path()
                && Node::from(&self.path.metadata()?) == *file
                && Node::from(&self.path.symlink_metadata()?) == link
                && current(dir, &self.parent)? == parent,
            format!("different private library symlink {}", self.path.display()),
        )?;
        Ok(View {
            parent,
            link,
            file: file.clone(),
        })
    }

    // Rewalk the direct parent chain from this call's held root. A
    // different owner, POSIX ACL write mask, mode or ancestry is fatal.
    fn recheck(&self, root: &Path, cwd: &File, epoch: &Enrollment) -> io::Result<()> {
        let path = self
            .path
            .parent()
            .and_then(|d| d.strip_prefix(root).ok())
            .ok_or_else(|| bad("foreign library directory"))?;
        let (parent, lineage) = private_parent(root, cwd, path, epoch)?;
        let (now, above) = lineage
            .split_last()
            .ok_or_else(|| bad("missing input parent"))?;
        let (was, prior) = self
            .lineage
            .split_last()
            .ok_or_else(|| bad("empty input lineage"))?;
        require(
            above == prior
                && now.same_directory(was)
                && Node::from(&parent.metadata()?) == *now
                && Node::from(&self.parent.metadata()?) == *now,
            "changed private input directory",
        )
    }

    // Only the two exact destinations are possible. Hold the new link from
    // staging through its final check, including across the atomic rename.
    fn switch(&self, before: &View, install: bool) -> io::Result<(View, File)> {
        let (from, to) = if install {
            (&self.source.original, &self.source.target)
        } else {
            (&self.source.target, &self.source.original)
        };
        require(
            &self.observe(!install)? == before,
            "changed current library link",
        )?;
        let temp = fd_path(&self.parent).join(format!(".proven-{}", broker::nonce()?));
        let leaf = self.anchored()?;
        symlink(to, &temp)?;
        let staged = Node::from(&temp.symlink_metadata()?);
        let held = hold_link(&temp, &staged)?;
        let dir = self.path.parent().ok_or_else(|| bad("no private parent"))?;
        require(
            staged.link(
                (before.parent.uid, before.parent.gid),
                before.parent.device,
                to,
            ) && fs::read_link(&temp)?.as_os_str() == to.as_os_str()
                && Node::from(&leaf.symlink_metadata()?) == before.link
                && fs::read_link(&leaf)?.as_os_str() == from.as_os_str()
                && current(dir, &self.parent)?.same_directory(&before.parent)
                && Node::from(&temp.symlink_metadata()?) == staged,
            "library transition changed",
        )?;
        fs::rename(&temp, &leaf)?;
        let next = self.observe(install)?;
        require(
            next.link.key() == staged.key()
                && next.link.key() != before.link.key()
                && Node::from(&held.metadata()?) == next.link
                && next.parent.same_directory(&before.parent),
            "non-atomic library replacement",
        )?;
        Ok((next, held))
    }
}

struct Held {
    slot: Slot,
    retired: File,
    live: File,
    before: View,
    active: View,
}

impl Held {
    fn restored(&self, view: &View, link: &File) -> io::Result<()> {
        let first = self.retired.metadata()?;
        let second = self.live.metadata()?;
        require(
            first.nlink() == 0
                && (first.dev(), first.ino()) == self.before.link.key()
                && second.nlink() == 0
                && (second.dev(), second.ino()) == self.active.link.key()
                && view.link.key() != self.before.link.key()
                && view.link.key() != self.active.link.key()
                && Node::from(&link.metadata()?) == view.link
                && view.parent.same_directory(&self.before.parent)
                && view.file == self.before.file
                && self.slot.observe(false)? == *view,
            "changed restored library view",
        )
    }

    fn verify(&self) -> io::Result<View> {
        let old = self.retired.metadata()?;
        let view = self.slot.observe(true)?;
        require(
            old.nlink() == 0
                && (old.dev(), old.ino()) == self.before.link.key()
                && Node::from(&self.live.metadata()?) == view.link
                && view == self.active,
            "changed replacement link",
        )?;
        Ok(view)
    }
}

pub(super) struct Call {
    root: PathBuf,
    cwd: File,
    directory: Node,
    epoch: String,
    request: String,
    action: String,
    roster: String,
    rows: BTreeMap<String, Held>,
    walks: Cell<u8>,
}

impl Epoch {
    fn prepare(
        &self,
        req: &Request,
        rule: &Rule,
        cwd: &File,
        root: PathBuf,
        names: &[String],
    ) -> io::Result<Call> {
        let e = &self.enrollment;
        let key = (req.device, req.inode);
        let dir = current(&root, cwd)?;
        require(
            dir.key() == key
                && dir.directory(e.user(), e.work_device)
                && mount(cwd)? == e.work_mount,
            "different private sandbox",
        )?;
        let mut pending = Vec::new();
        for name in names {
            let source = self
                .files
                .get(name)
                .ok_or_else(|| bad("not an enrolled library input"))?;
            let relative = Path::new(name)
                .parent()
                .ok_or_else(|| bad("no library parent"))?;
            let (parent, lineage) = private_parent(&root, cwd, relative, e)?;
            let slot = Slot {
                path: root.join(name),
                parent,
                lineage,
                source: Arc::clone(source),
            };
            // Check every original before switching any private leaf.
            slot.source.verify()?;
            let before = slot.observe(false)?;
            let retired = hold_link(&slot.anchored()?, &before.link)?;
            pending.push((name, slot, before, retired));
        }
        let mut rows = BTreeMap::new();
        for (name, slot, before, retired) in pending {
            slot.recheck(&root, cwd, e)?;
            let (active, live) = slot.switch(&before, true)?;
            let held = Held {
                slot,
                before,
                active,
                live,
                retired,
            };
            held.verify()?;
            rows.insert(name.clone(), held);
        }
        Ok(Call {
            root,
            cwd: cwd.try_clone()?,
            directory: dir,
            rows,
            epoch: self.pin.clone(),
            request: hash(req)?,
            action: rule.action_sha256.clone(),
            roster: hash(rule)?,
            walks: Cell::new(0),
        })
    }
}

impl Call {
    pub(super) fn check(&self, root: &Path, rule: &Rule, driver: &str) -> io::Result<()> {
        require(
            root.as_os_str() == self.root.as_os_str()
                && current(root, &self.cwd)?.same_directory(&self.directory)
                && hash(rule)? == self.roster
                && driver == commission::DRIVER
                && self.walks.get() < 2,
            "mismatched immutable library walk",
        )
    }

    // Only the installed object is read through the activated link. The
    // mutable original is never used as a substitute for reading new bytes.
    pub(super) fn input(&self, key: &str) -> io::Result<Option<(&str, Metadata)>> {
        let Some(row) = self.rows.get(key) else {
            return Ok(None);
        };
        let meta = row.slot.source.installed.metadata()?;
        require(
            Node::from(&meta) == row.active.file && row.verify()? == row.active,
            format!("changed active library input {key}"),
        )?;
        Ok(Some((&row.slot.source.member.sha256, meta)))
    }

    pub(super) fn walked(&self) {
        self.walks.set(self.walks.get() + 1);
    }

    pub(super) fn finish(self, epoch: &Epoch, session: &Session) -> io::Result<Vec<Binding>> {
        epoch.live(session)?;
        let bindings = self.complete(epoch)?;
        epoch.live(session)?;
        Ok(bindings)
    }

    fn root(&self, epoch: &Enrollment) -> io::Result<()> {
        require(
            current(&self.root, &self.cwd)?.same_directory(&self.directory)
                && mount(&self.cwd)? == epoch.work_mount,
            "changed sandbox at library retirement",
        )
    }

    // Preserve the active post-observation in the binding. Bazel may reuse
    // this directory by renaming it after the driver receives its ACK. Put
    // all original targets back first, without accepting a preexisting CAS
    // link on the next call or trying to recover from a partial transition.
    fn restore(&self, epoch: &Enrollment) -> io::Result<()> {
        self.root(epoch)?;
        for row in self.rows.values() {
            row.slot.recheck(&self.root, &self.cwd, epoch)?;
            row.verify()?;
        }
        let mut restored = Vec::new();
        for row in self.rows.values() {
            self.root(epoch)?;
            row.slot.recheck(&self.root, &self.cwd, epoch)?;
            let (view, link) = row.slot.switch(&row.active, false)?;
            row.restored(&view, &link)?;
            restored.push((row, view, link));
        }
        for (row, view, link) in &restored {
            row.slot.recheck(&self.root, &self.cwd, epoch)?;
            row.restored(view, link)?;
        }
        self.root(epoch)
    }

    fn complete(self, epoch: &Epoch) -> io::Result<Vec<Binding>> {
        require(
            self.walks.get() == 2
                && self.epoch == epoch.pin
                && current(&self.root, &self.cwd)?.same_directory(&self.directory),
            "incomplete immutable library observations",
        )?;
        let mut result = Vec::new();
        for (member, row) in &self.rows {
            let source = &row.slot.source;
            // Revalidate the mutable producer after the second input walk
            // and before disclosing a completed binding to the broker.
            source.verify()?;
            let after = row.verify()?;
            require(
                after == row.active
                    && epoch
                        .files
                        .get(member)
                        .is_some_and(|s| Arc::ptr_eq(s, source)),
                "changed immutable library view",
            )?;
            result.push(Binding {
                epoch_sha256: self.epoch.clone(),
                request_sha256: self.request.clone(),
                action_sha256: self.action.clone(),
                member: member.clone(),
                sha256: source.member.sha256.clone(),
                original: source.original.clone(),
                target: source.target.clone(),
                before: row.before.clone(),
                active: row.active.clone(),
                after,
            });
        }
        self.restore(&epoch.enrollment)?;
        Ok(result)
    }
}

/// The caller checks the enrollment against independent authority once
/// and passes the complete per-spawn map from audit::files, not a journal
/// assertion. The regular whole-action input commitment remains mandatory.
pub(in crate::engine) fn audit_bindings(
    enrollment: Option<&Enrollment>,
    rule: &Rule,
    req: &Request,
    inputs: &Digests,
    bindings: &[Binding],
) -> io::Result<()> {
    let Some(e) = enrollment else {
        return require(bindings.is_empty(), "library binding without enrollment");
    };
    let expected = e.selected(rule, req)?;
    require(
        expected.len() == bindings.len()
            && inputs
                .get(DRIVER)
                .is_some_and(|pin| pin == commission::DRIVER)
            && names().all(|n| inputs.contains_key(&n) == rule.inputs.contains_key(&n)),
        "different immutable input roster",
    )?;
    let epoch = hash(e)?;
    let request = hash(req)?;
    let mut seen = BTreeSet::new();
    for (name, row) in expected.iter().zip(bindings) {
        let product = e
            .members
            .get(name)
            .ok_or_else(|| bad("missing library authority"))?;
        let before = &row.before;
        let active = &row.active;
        let original = custody::exec()?.join(name);
        let target = Path::new(CACHE).join(cas_key(&product.sha256)?);
        require(
            row.member == *name
                && row.sha256 == product.sha256
                && row.epoch_sha256 == epoch
                && row.request_sha256 == request
                && row.action_sha256 == rule.action_sha256
                && inputs.get(name) == Some(&row.sha256)
                && row.original.as_os_str() == original.as_os_str()
                && row.target.as_os_str() == target.as_os_str()
                && before.parent.directory(e.user(), req.device)
                && active.parent.directory(e.user(), req.device)
                && before.parent.key() == active.parent.key()
                && before.parent.mode == active.parent.mode
                && before.parent.links == active.parent.links
                && seen.insert(before.parent.key())
                && before.parent.inode != req.inode
                && before.link.link(e.user(), req.device, &original)
                && active.link.link(e.user(), req.device, &target)
                && seen.insert(before.link.key())
                && seen.insert(active.link.key())
                && before.file == product.producer
                && active.file == product.installed
                && active == &row.after,
            format!("different immutable library binding {name}"),
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
