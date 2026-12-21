// Only the isolated, identified process can opt into this experiment.
// Its operator independently checks all digests at issuance and receipt.
pub(crate) mod provenance {
    use super::{Arc, Body, File, FileExt, HASH_LENGTH, Interface, Sha256, Stored, io};
    use antt_elab::session::measured_parts::{Frozen, Round};
    use std::fs::{self, Metadata};
    use std::os::unix::fs::MetadataExt;
    use std::sync::{Mutex, MutexGuard};
    use std::time::Instant;

    const ROOT: &str = "bazel-out/k8-fastbuild/bin/external/rattle+/library/";
    const CRATES: [&str; 7] = ["core", "os", "access", "global", "alloc", "heap", "std"];

    enum Life {
        Empty,
        Over,
        Ready(String, u8, Option<Arc<Frozen>>),
    }
    static SESSION: Mutex<Life> = Mutex::new(Life::Empty);
    pub(crate) struct Probe {
        lifetime: MutexGuard<'static, Life>,
        pin: String,
        role: String,
        turn: u8,
        unit: Arc<Round>,
        files: Vec<(Arc<Interface>, String)>,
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
    fn same_file(stored: &Stored, stamp_wanted: &str) -> io::Result<()> {
        let name = fs::symlink_metadata(&stored.path)?;
        require(
            name.is_file()
                && stamp(&name) == stamp_wanted
                && stamp(&stored.file.metadata()?) == stamp_wanted,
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

    impl Probe {
        pub(crate) fn begin(interfaces: &[(Arc<Interface>, bool)]) -> io::Result<Option<Self>> {
            let (plan, pin) = match (
                std::env::var_os("PROVEN_PRELUDE"),
                std::env::var_os("PROVEN_PRELUDE_SHA256"),
            ) {
                (None, None) => {
                    // A plain independent action has no opt-in. A persistent
                    // worker may never degrade silently into an unobserved one.
                    require(
                        std::env::args_os()
                            .nth(1)
                            .is_none_or(|a| a != "--proven-session-v1"),
                    )?;
                    return Ok(None);
                }
                (Some(a), Some(b)) => (a, b),
                _ => return Err(io::ErrorKind::InvalidData.into()),
            };
            let started = Instant::now();
            let text = plan.to_str().ok_or(io::ErrorKind::InvalidData)?;
            let pin = pin.to_str().ok_or(io::ErrorKind::InvalidData)?;
            require(
                text.is_ascii()
                    && text.len() <= 8192
                    && Sha256::digest(text.as_bytes()).to_hex() == pin,
            )?;
            // No concurrent facade invocations in this process. No state can
            // escape an early return, failed operation, panic or expired life.
            let mut lifetime = SESSION.try_lock().map_err(|_| io::ErrorKind::InvalidData)?;
            let (turn, source) = match std::mem::replace(&mut *lifetime, Life::Over) {
                Life::Empty => (1, None),
                Life::Ready(prev, n, prior) if n < 8 && prev == pin => (n + 1, prior),
                _ => return Err(io::ErrorKind::InvalidData.into()),
            };

            let mut lines = text.split('\n');
            let [version, role, mode, driver, image, context, invocation] = pieces(lines.next())?;
            let exe = File::open("/proc/self/exe")?;
            require(
                version == "sdk-tables-v1"
                    && matches!(mode, "count" | "use")
                    && digest(driver)
                    && digest(context)
                    && stamp(&exe.metadata()?) == image,
            )?;
            if turn == 1 {
                check_bytes(&exe, driver)?;
            }
            let cmd = fs::read("/proc/self/cmdline")?;
            require(Sha256::digest(&cmd).to_hex() == invocation)?;
            let args: Vec<_> = cmd.split(|c| *c == 0).collect();
            require(args.get(1).copied() == Some(b"--proven-session-v1".as_slice()))?;
            let tests = args.iter().filter(|v| **v == b"--tests").count();
            let suffix = match (role, args.get(2).copied(), tests) {
                ("theorem", Some(b"theorem"), 0) | ("tests", Some(b"theorem"), 1) => "contracts",
                ("verdict", Some(b"verdict"), 0) => "theorem",
                _ => return Err(io::ErrorKind::InvalidData.into()),
            };

            let mut paths = args.iter().filter(|v| {
                v.starts_with(ROOT.as_bytes())
                    && (v.ends_with(b".contracts") || v.ends_with(b".theorem"))
            });
            let library = |(item, _): &&(Arc<Interface>, bool)| matches!(&item.body,Body::ByNeed(f,_) if f.path.starts_with(ROOT));
            require(interfaces.iter().filter(library).count() == CRATES.len())?;
            let unit = Round::begin(source, mode == "use");
            let mut files = Vec::new();
            for (slot, name) in CRATES.iter().enumerate() {
                let [path, sha, identity, at, tail, first, end] = pieces(lines.next())?;
                require(
                    path == format!("{ROOT}{name}/{name}.{suffix}")
                        && paths.next().copied() == Some(path.as_bytes())
                        && digest(sha),
                )?;
                let item = interfaces
                    .iter()
                    .find(|(i, _)| matches!(&i.body,Body::ByNeed(f,_) if f.path==path))
                    .ok_or(io::ErrorKind::InvalidData)?
                    .0
                    .clone();
                let Body::ByNeed(stored, _) = &item.body else {
                    return Err(io::ErrorKind::InvalidData.into());
                };
                same_file(stored, identity)?;
                let len = stored.file.metadata()?.len();
                require(
                    at == stored.start.to_string()
                        && tail == stored.length.to_string()
                        && stored
                            .start
                            .checked_add(stored.length as u64)
                            .and_then(|n| n.checked_add(8))
                            == Some(len)
                        && first == item.head.body.start.to_string()
                        && end == item.head.body.end.to_string()
                        && item.head.body.end.checked_add(HASH_LENGTH) == Some(stored.length),
                )?;
                if turn == 1 {
                    check_bytes(&stored.file, sha)?;
                    same_file(stored, identity)?;
                }
                require(stored.measured.set((Arc::clone(&unit), slot as u8)).is_ok())?;
                files.push((item, identity.to_owned()));
            }
            require(lines.next().is_none() && paths.next().is_none())?;
            eprintln!(
                "sdk-tables-v1 start {pin} {role} {turn} {mode} bind_ns={}",
                started.elapsed().as_nanos()
            );
            Ok(Some(Self {
                lifetime,
                pin: pin.to_owned(),
                role: role.to_owned(),
                turn,
                unit,
                files,
            }))
        }

        pub(crate) fn finish(mut self, ok: bool) -> io::Result<()> {
            for (item, identity) in &self.files {
                let Body::ByNeed(f, _) = &item.body else {
                    return Err(io::ErrorKind::InvalidData.into());
                };
                same_file(f, identity)?;
            }
            let (held, valid, stats) = self.unit.finish(ok);
            eprintln!(
                "sdk-tables-v1 end {} {} {} accepted={} {}",
                self.pin,
                self.role,
                self.turn,
                ok && valid,
                stats
            );
            require(!ok || valid)?;
            if ok && self.turn < 8 {
                *self.lifetime = Life::Ready(self.pin, self.turn, held);
            }
            Ok(())
        }
    }
}
