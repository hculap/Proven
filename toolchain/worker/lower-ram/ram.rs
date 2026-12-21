// Disposable observer for FileBelow::Checked in the one independently
// measured --checked-logic tree. Archives and local caches never opt in.
pub mod lower_ram {
    use super::{FileBelow, ReadFrom};
    use crate::artifact::{HeadAlone, Header, LowerTemplate, Shown, TakenApart};
    use antt_text::hash::Sha256;
    use std::collections::BTreeMap;
    use std::fs::{self, File, Metadata};
    use std::io;
    use std::os::unix::fs::{FileExt, MetadataExt};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
    use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock};
    use std::time::Instant;

    // Immutable bytes are charged separately from the table count.
    // The operator also enforces a finite process/cgroup lifetime.
    const MAX_FILES: usize = 1800;
    const MAX_BYTES: usize = 192 << 20;
    const MAX_FILE: usize = 24 << 20;
    const ROOT: &str = "bazel-out/k8-fastbuild/bin/external/rattle+/bazel/";
    struct Library {
        root: PathBuf,
        items: BTreeMap<String, Arc<Slot>>,
        size: usize,
    }
    struct Slot {
        whole: Box<[u8]>,
        head: OnceLock<(usize, HeadAlone)>,
        full: OnceLock<Header>,
        apart: OnceLock<LowerTemplate>,
    }
    impl Slot {
        fn for_bytes(whole: Box<[u8]>) -> Self {
            Self {
                whole,
                head: OnceLock::new(),
                full: OnceLock::new(),
                apart: OnceLock::new(),
            }
        }
    }
    #[derive(Default)]
    struct Profile {
        seen: AtomicU64,
        bytes: AtomicU64,
        hits: AtomicU64,
        parse_ns: AtomicU64,
        copy_ns: AtomicU64,
        full_ns: AtomicU64,
    }
    impl Profile {
        fn start(&self, n: usize) -> Instant {
            self.seen.fetch_add(1, Relaxed);
            self.bytes.fetch_add(n as u64, Relaxed);
            Instant::now()
        }
        fn timed<T>(timer: &AtomicU64, work: impl FnOnce() -> T) -> T {
            let at = Instant::now();
            let result = work();
            timer.fetch_add(at.elapsed().as_nanos() as u64, Relaxed);
            result
        }
        fn done(&self, at: Instant) {
            self.full_ns
                .fetch_add(at.elapsed().as_nanos() as u64, Relaxed);
        }
        fn report(&self, name: &str) -> String {
            format!(
                "{name}_calls={} {name}_bytes={} {name}_hits={} {name}_parse_ns={} {name}_copy_ns={} {name}_total_ns={}",
                self.seen.load(Relaxed),
                self.bytes.load(Relaxed),
                self.hits.load(Relaxed),
                self.parse_ns.load(Relaxed),
                self.copy_ns.load(Relaxed),
                self.full_ns.load(Relaxed)
            )
        }
    }
    fn require(ok: bool) -> io::Result<()> {
        ok.then_some(()).ok_or(io::ErrorKind::InvalidData.into())
    }
    fn digest(text: &str) -> bool {
        text.len() == 64
            && text
                .bytes()
                .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
    }
    fn pieces<const N: usize>(text: Option<&str>) -> io::Result<[&str; N]> {
        text.ok_or(io::ErrorKind::InvalidData)?
            .split(' ')
            .collect::<Vec<_>>()
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidData.into())
    }
    fn stamp(meta: &Metadata) -> String {
        let nanos = |s: i64, ns: i64| i128::from(s) * 1_000_000_000 + i128::from(ns);
        format!(
            "{}:{}:{}:{}:{}:{}",
            meta.dev(),
            meta.ino(),
            meta.size(),
            meta.mode(),
            nanos(meta.mtime(), meta.mtime_nsec()),
            nanos(meta.ctime(), meta.ctime_nsec())
        )
    }
    fn check_bytes(file: &File, sha: &str) -> io::Result<()> {
        let mut hash = Sha256::new();
        let size = file.metadata()?.len();
        require((64..=(1 << 31)).contains(&size))?;
        let mut buf = vec![0; 1 << 20];
        let mut at = 0;
        while at < size {
            let count = (size - at).min(buf.len() as u64) as usize;
            file.read_exact_at(&mut buf[..count], at)?;
            hash.update(&buf[..count]);
            at += count as u64;
        }
        require(hash.finish().to_hex() == sha)
    }
    impl Library {
        fn bind(root: &Path, count: &str, digest: &str) -> io::Result<Self> {
            // The caller independently derives these rows from authentic spawn
            // input transcripts and the exact installed dependency bytes.
            require(fs::canonicalize(root)? == std::env::current_dir()?.join(root))?;
            let mut rows = BTreeMap::new();
            for entry in fs::read_dir(root)? {
                let entry = entry?;
                let name = entry
                    .file_name()
                    .into_string()
                    .map_err(|_| io::ErrorKind::InvalidData)?;
                if !name.ends_with(".oantt") {
                    continue;
                }
                require(
                    rows.len() < MAX_FILES
                        && entry.file_type()?.is_file()
                        && name.len() <= 160
                        && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'.'),
                )?;
                require(rows.insert(name, entry.path()).is_none())?;
            }
            require(!rows.is_empty() && count == rows.len().to_string())?;
            let mut size = 0;
            let mut hash = Sha256::new();
            let mut items = BTreeMap::new();
            for (name, path) in rows {
                let before = fs::symlink_metadata(&path)?;
                let n = before.len() as usize;
                require(before.is_file() && (1..=MAX_FILE).contains(&n) && size + n <= MAX_BYTES)?;
                let mut input = vec![0u8; n].into_boxed_slice();
                let file = File::open(&path)?;
                file.read_exact_at(&mut input, 0)?;
                require(
                    stamp(&file.metadata()?) == stamp(&before)
                        && stamp(&fs::symlink_metadata(&path)?) == stamp(&before),
                )?;
                let sha = Sha256::digest(&input).to_hex();
                hash.update(format!("{sha} {n} {name}\n").as_bytes());
                size += n;
                items.insert(name, Arc::new(Slot::for_bytes(input)));
            }
            require(hash.finish().to_hex() == digest)?;
            Ok(Self {
                root: root.to_path_buf(),
                items,
                size,
            })
        }
    }

    struct Round {
        library: Arc<Library>,
        seed: bool,
        use_prior: bool,
        live: RwLock<bool>,
        invalid: AtomicBool,
        head: Profile,
        full: Profile,
        apart: Profile,
    }

    impl Round {
        fn new(library: Arc<Library>, save: bool, turn: u8) -> Self {
            Self {
                library,
                seed: save && turn == 1,
                use_prior: save && turn > 1,
                live: RwLock::new(true),
                invalid: AtomicBool::new(false),
                head: Profile::default(),
                full: Profile::default(),
                apart: Profile::default(),
            }
        }

        fn retained(&self) -> [usize; 3] {
            let mut totals = [0; 3];
            for v in self.library.items.values() {
                totals[0] += v.head.get().is_some() as usize;
                totals[1] += v.full.get().is_some() as usize;
                totals[2] += v.apart.get().is_some() as usize;
            }
            totals
        }
    }
    static ACTIVE: Mutex<Option<Arc<Round>>> = Mutex::new(None);
    enum Life {
        Empty,
        Over,
        Ready(String, u8, Arc<Library>),
    }
    static SESSION: Mutex<Life> = Mutex::new(Life::Empty);
    pub struct Probe {
        lifetime: MutexGuard<'static, Life>,
        pin: String,
        role: String,
        turn: u8,
        unit: Arc<Round>,
    }
    impl Probe {
        pub fn begin(caches: &[PathBuf]) -> io::Result<Option<Self>> {
            let (plan, pin) = match (
                std::env::var_os("PROVEN_RAM"),
                std::env::var_os("PROVEN_RAM_SHA256"),
            ) {
                (None, None) => return Ok(None),
                (Some(a), Some(b)) => (a, b),
                _ => return Err(io::ErrorKind::InvalidData.into()),
            };
            let started = Instant::now();
            let text = plan.to_str().ok_or(io::ErrorKind::InvalidData)?;
            let pin = pin.to_str().ok_or(io::ErrorKind::InvalidData)?;
            require(
                text.is_ascii()
                    && text.len() <= 1024
                    && Sha256::digest(text.as_bytes()).to_hex() == pin,
            )?;
            let mut lifetime = SESSION.try_lock().map_err(|_| io::ErrorKind::InvalidData)?;
            let (turn, source) = match std::mem::replace(&mut *lifetime, Life::Over) {
                Life::Empty => (1, None),
                Life::Ready(prev, n, prior) if n < 8 && prev == pin => (n + 1, Some(prior)),
                _ => return Err(io::ErrorKind::InvalidData.into()),
            };
            let [
                version,
                role,
                mode,
                driver,
                image,
                context,
                command,
                root,
                count,
                rows,
            ] = pieces(Some(text))?;
            let exe = File::open("/proc/self/exe")?;
            require(
                version == "ram-v1"
                    && matches!(mode, "count" | "use")
                    && [driver, context, command, rows].into_iter().all(digest)
                    && stamp(&exe.metadata()?) == image,
            )?;
            let cmd = fs::read("/proc/self/cmdline")?;
            require(Sha256::digest(&cmd).to_hex() == command)?;
            let args = cmd.split(|c| *c == 0).collect::<Vec<_>>();
            require(args.get(1).copied() == Some(b"--proven-session-v1".as_slice()))?;
            let tests = args.iter().filter(|v| **v == b"--tests").count();
            let selected = match (role, args.get(2).copied(), tests) {
                ("theorem", Some(b"theorem"), 0) | ("tests", Some(b"theorem"), 1) => {
                    "checked_logic"
                }
                ("verdict", Some(b"verdict"), 0) => "checked_linux_logic",
                _ => return Err(io::ErrorKind::InvalidData.into()),
            };
            let mut folders = args.windows(2).filter(|v| v[0] == b"--checked-logic");
            require(
                folders.next().is_some_and(|v| v[1] == root.as_bytes())
                    && folders.next().is_none()
                    && root == format!("{ROOT}{selected}")
                    && caches.len() == 1
                    && caches[0] == Path::new(root),
            )?;
            let library = if let Some(source) = source {
                source
            } else {
                check_bytes(&exe, driver)?;
                Arc::new(Library::bind(Path::new(root), count, rows)?)
            };
            let unit = Arc::new(Round::new(library, mode == "use", turn));
            let mut current = ACTIVE.lock().map_err(|_| io::ErrorKind::InvalidData)?;
            require(current.is_none())?;
            *current = Some(unit.clone());
            eprintln!(
                "ram-v1 start {pin} {role} {turn} {mode} bind_ns={}",
                started.elapsed().as_nanos()
            );
            Ok(Some(Self {
                lifetime,
                pin: pin.to_owned(),
                role: role.to_owned(),
                turn,
                unit,
            }))
        }
        pub fn finish(mut self, ok: bool) -> io::Result<()> {
            let active = ACTIVE
                .lock()
                .map_err(|_| io::ErrorKind::InvalidData)?
                .take()
                .ok_or(io::ErrorKind::InvalidData)?;
            require(Arc::ptr_eq(&active, &self.unit))?;
            let mut live = active
                .live
                .write()
                .map_err(|_| io::ErrorKind::InvalidData)?;
            require(*live && !active.invalid.load(Relaxed))?;
            *live = false;
            let preserve = ok && self.turn < 8;
            let [heads, fulls, bodies] = if preserve { active.retained() } else { [0; 3] };
            eprintln!(
                "ram-v1 end {} {} {} accepted={} retained_heads={heads} retained_fulls={fulls} retained_bodies={bodies} raw_files={} raw_bytes={} {} {} {}",
                self.pin,
                self.role,
                self.turn,
                ok,
                active.library.items.len(),
                active.library.size,
                active.head.report("head"),
                active.full.report("full"),
                active.apart.report("apart")
            );
            if preserve {
                *self.lifetime = Life::Ready(self.pin, self.turn, active.library.clone());
            }
            Ok(())
        }
    }

    // Captured per read handle. Jobs never consult another request's tables.
    #[derive(Clone)]
    pub(super) struct Place {
        active: Arc<Round>,
        slot: Arc<Slot>,
    }
    impl std::fmt::Debug for Place {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("lower")
        }
    }
    pub(super) fn place(dir: &Path, name: &str) -> Option<Place> {
        let active = ACTIVE.lock().expect("active role").clone()?;
        if active.library.root != dir {
            return None;
        }
        let path = FileBelow::Checked(name).place_in(dir);
        if path.parent() != Some(dir) {
            return None;
        }
        let slot = active
            .library
            .items
            .get(path.file_name()?.to_str()?)?
            .clone();
        Some(Place { active, slot })
    }

    impl Place {
        // Always compare the native reader's current input, including a
        // head's length on every hit. Mismatch poisons the entire request,
        // even if the native scheduler were to recover from a damaged cache.
        fn measured<T>(
            &self,
            profile: &Profile,
            bytes: &[u8],
            prefix: bool,
            work: impl FnOnce(bool, bool) -> T,
        ) -> T {
            let at = profile.start(bytes.len());
            let live = self.active.live.read().expect("live request");
            let exact = if prefix {
                self.slot.whole.starts_with(bytes)
            } else {
                self.slot.whole.as_ref() == bytes
            };
            if !*live || !exact {
                self.active.invalid.store(true, Relaxed);
            }
            let valid = *live && exact;
            let result = work(valid && self.active.use_prior, valid && self.active.seed);
            profile.done(at);
            result
        }
    }
    impl ReadFrom {
        pub(crate) fn lower_head(&self, bytes: &[u8]) -> Result<HeadAlone, String> {
            let Some(p) = &self.ram else {
                return HeadAlone::parse(bytes);
            };
            let clock = &p.active.head;
            p.measured(clock, bytes, true, |use_prior, seed| {
                if use_prior
                    && let Some((n, h)) = p.slot.head.get()
                    && *n == bytes.len()
                {
                    clock.hits.fetch_add(1, Relaxed);
                    return Ok(Profile::timed(&clock.copy_ns, || h.clone()));
                }
                let h = Profile::timed(&clock.parse_ns, || HeadAlone::parse(bytes))?;
                if seed {
                    Profile::timed(&clock.copy_ns, || {
                        p.slot.head.get_or_init(|| (bytes.len(), h.clone()))
                    });
                }
                Ok(h)
            })
        }
        pub(crate) fn lower_full(&self, bytes: &[u8]) -> Result<Header, String> {
            let Some(p) = &self.ram else {
                return Header::parse(bytes);
            };
            let clock = &p.active.full;
            p.measured(clock, bytes, false, |use_prior, seed| {
                if use_prior && let Some(h) = p.slot.full.get() {
                    clock.hits.fetch_add(1, Relaxed);
                    return Ok(Profile::timed(&clock.copy_ns, || h.clone()));
                }
                let h = Profile::timed(&clock.parse_ns, || Header::parse(bytes))?;
                if seed {
                    Profile::timed(&clock.copy_ns, || p.slot.full.get_or_init(|| h.clone()));
                }
                Ok(h)
            })
        }
        pub(crate) fn lower_apart(
            &self,
            bytes: &[u8],
            header: &Header,
            shows: Option<Arc<Shown>>,
        ) -> TakenApart {
            let Some(p) = &self.ram else {
                return TakenApart::of(bytes, header, shows);
            };
            let clock = &p.active.apart;
            p.measured(clock, bytes, false, |use_prior, seed| {
                if use_prior
                    && let Some(t) = p.slot.apart.get()
                    && let Some(fresh) =
                        Profile::timed(&clock.copy_ns, || t.fresh(bytes, header, shows.clone()))
                {
                    clock.hits.fetch_add(1, Relaxed);
                    return fresh;
                }
                let parsed =
                    Profile::timed(&clock.parse_ns, || TakenApart::of(bytes, header, shows));
                if seed && p.slot.apart.get().is_none() {
                    Profile::timed(&clock.copy_ns, || {
                        if let Some(t) = LowerTemplate::capture(&parsed, header) {
                            let _ = p.slot.apart.set(t);
                        }
                    });
                }
                parsed
            })
        }
    }
}
