// Engineering-only overlay in antt-facade/interface.rs. Each instance lives
// inside one Stored. No proof results, parser state, file replacement or
// alternative success paths. The original Head still checks every block.
mod proven_hot {
    use super::{BLOCK, Bytes, File, HASH_LENGTH, Head, NUMBER_LENGTH, SHARE, Sha256, Stored, io};
    use std::fs::{self, Metadata};
    use std::io::{BufWriter, Write};
    use std::ops::Range;
    use std::os::unix::fs::MetadataExt;
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};

    const ROOT: &str = "bazel-out/k8-fastbuild/bin/external/rattle+/library/";
    const CRATES: [&str; 7] = ["core", "os", "access", "global", "alloc", "heap", "std"];
    const WINDOW: usize = 8; // Only small body reads may populate the cache.
    const CAP: usize = 32768; // At most 128 MiB of payload per opened file.
    static NEXT: AtomicUsize = AtomicUsize::new(0);

    fn valid(condition: bool) -> io::Result<()> {
        if condition {
            Ok(())
        } else {
            Err(io::ErrorKind::InvalidData.into())
        }
    }

    fn digest(text: &str) -> bool {
        text.len() == 64
            && text
                .bytes()
                .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
    }

    fn fields<const N: usize>(text: &str) -> io::Result<[&str; N]> {
        text.split(' ')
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

    fn same_file(file: &File, path: &str, identity: &str) -> io::Result<()> {
        let named = fs::symlink_metadata(path)?;
        valid(named.is_file() && stamp(&named) == identity && stamp(&file.metadata()?) == identity)
    }

    /// The issuer independently hashes the complete files before and after the
    /// series and compares them with the original fresh Bazel actions. In this
    /// private guest the only writer during an action is the identified driver.
    /// This extra descriptor/path check is not a digest or a public trust root.
    pub(super) fn open(
        file: &File,
        path: &str,
        start: u64,
        length: usize,
    ) -> io::Result<Option<Reader>> {
        let (plan, pin) = match (
            std::env::var_os("PROVEN_HOT"),
            std::env::var_os("PROVEN_HOT_SHA256"),
        ) {
            (None, None) => return Ok(None),
            (Some(plan), Some(pin)) => (plan, pin),
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        if !path.starts_with(ROOT) {
            return Ok(None);
        }
        let plan = plan.to_str().ok_or(io::ErrorKind::InvalidData)?;
        let pin = pin.to_str().ok_or(io::ErrorKind::InvalidData)?;
        valid(plan.len() <= 8192 && Sha256::digest(plan.as_bytes()).to_hex() == pin)?;
        let mut lines = plan.split('\n');
        let [version, label, role, mode, argv, driver, image, context] =
            fields(lines.next().ok_or(io::ErrorKind::InvalidData)?)?;
        valid(
            version == "hot-v1"
                && !label.is_empty()
                && label.len() <= 48
                && label
                    .bytes()
                    .all(|v| v.is_ascii_lowercase() || v.is_ascii_digit() || v == b'-')
                && matches!(mode, "cache" | "count")
                && digest(driver)
                && digest(context)
                && stamp(&fs::metadata("/proc/self/exe")?) == image,
        )?;
        let cmd = fs::read("/proc/self/cmdline")?;
        valid(Sha256::digest(&cmd).to_hex() == argv)?;
        let args: Vec<_> = cmd.split(|c| *c == 0).collect();
        let tests = args.iter().filter(|v| **v == b"--tests").count();
        let suffix = match (role, args.get(1).copied(), tests) {
            ("theorem", Some(b"theorem"), 0) | ("tests", Some(b"theorem"), 1) => "contracts",
            ("verdict", Some(b"verdict"), 0) => "theorem",
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        let mut selected = None;
        let mut paths = args.iter().filter(|v| {
            v.starts_with(ROOT.as_bytes())
                && (v.ends_with(b".contracts") || v.ends_with(b".theorem"))
        });
        for (index, name) in CRATES.iter().enumerate() {
            let [logical, sha, identity, offset, tail, first, end] =
                fields(lines.next().ok_or(io::ErrorKind::InvalidData)?)?;
            valid(
                logical == format!("{ROOT}{name}/{name}.{suffix}")
                    && paths.next().copied() == Some(logical.as_bytes())
                    && digest(sha),
            )?;
            if path == logical {
                same_file(file, path, identity)?;
                let begin: usize = first.parse().map_err(|_| io::ErrorKind::InvalidData)?;
                let last = length
                    .checked_sub(HASH_LENGTH)
                    .ok_or(io::ErrorKind::InvalidData)?;
                valid(
                    length <= 1 << 31
                        && offset == start.to_string()
                        && tail == length.to_string()
                        && start
                            .checked_add(length as u64)
                            .and_then(|v| v.checked_add(8))
                            == Some(file.metadata()?.len())
                        && begin >= 2 * NUMBER_LENGTH
                        && begin <= last
                        && end == last.to_string(),
                )?;
                selected = Some((index, sha, identity, begin..last));
            }
        }
        valid(lines.next().is_none() && paths.next().is_none())?;
        let (index, sha, identity, body) = selected.ok_or(io::ErrorKind::InvalidData)?;
        let serial = NEXT.fetch_add(1, Relaxed);
        Ok(Some(Reader {
            path: path.into(),
            identity: identity.into(),
            prefix: format!("/result/{label}-{role}/hot-{serial}"),
            header: format!("hot-v1 {pin} {sha} {index} {serial}"),
            pages: (0..body.len().div_ceil(BLOCK))
                .map(|_| Page::default())
                .collect(),
            body,
            enabled: mode == "cache",
            counts: Counts::default(),
        }))
    }

    #[derive(Default)]
    struct Page {
        reads: AtomicU64,
        hits: AtomicU64,
        bytes: OnceLock<Box<[u8]>>,
    }

    #[derive(Default)]
    struct Counts {
        checks: AtomicUsize,
        allocated: AtomicUsize,
        scans: AtomicU64,
        scanned: AtomicU64,
        calls: AtomicU64,
        requested: AtomicU64,
        hits: AtomicU64,
        reused: AtomicU64,
    }

    pub(super) struct Reader {
        path: String,
        identity: String,
        prefix: String,
        header: String,
        pages: Vec<Page>,
        body: Range<usize>,
        enabled: bool,
        counts: Counts,
    }

    pub(super) struct View<'a>(pub(super) &'a Stored, pub(super) bool);

    impl Bytes for View<'_> {
        fn length(&self) -> usize {
            self.0.length()
        }

        fn read(&self, to: &mut [u8], at: usize) -> io::Result<()> {
            let Some(r) = &self.0.hot else {
                return self.0.read(to, at);
            };
            if to.is_empty() {
                return self.0.read(to, at);
            }
            let start = at
                .checked_sub(r.body.start)
                .ok_or(io::ErrorKind::InvalidData)?;
            let end = start
                .checked_add(to.len())
                .ok_or(io::ErrorKind::InvalidData)?;
            valid(
                start.is_multiple_of(BLOCK)
                    && end <= r.body.len()
                    && (end.is_multiple_of(BLOCK) || end == r.body.len()),
            )?;
            let c = &r.counts;
            let size = to.len() as u64;
            if self.1 {
                // All scan reads still reach the original file, in order.
                self.0.read(to, at)?;
                valid(c.scanned.fetch_add(size, Relaxed) == start as u64)?;
                c.scans.fetch_add(1, Relaxed);
                return Ok(());
            }
            let pages = &r.pages[start / BLOCK..end.div_ceil(BLOCK)];
            let eligible = r.enabled && pages.len() <= WINDOW;
            if eligible && pages.iter().all(|p| p.bytes.get().is_some()) {
                for (page, chunk) in pages.iter().zip(to.chunks_mut(BLOCK)) {
                    let bytes = page.bytes.get().ok_or(io::ErrorKind::InvalidData)?;
                    valid(bytes.len() == chunk.len())?;
                    chunk.copy_from_slice(bytes);
                    page.hits.fetch_add(1, Relaxed);
                }
                c.hits.fetch_add(1, Relaxed);
                c.reused.fetch_add(size, Relaxed);
            } else {
                // One original read even on a partial hit. A page is local to
                // this descriptor and is never replaced, promoted or evicted.
                self.0.read(to, at)?;
                if eligible {
                    for (page, chunk) in pages.iter().zip(to.chunks(BLOCK)) {
                        if let Some(prior) = page.bytes.get() {
                            valid(prior.as_ref() == chunk)?;
                        } else if c
                            .allocated
                            .try_update(Relaxed, Relaxed, |n| (n < CAP).then_some(n + 1))
                            .is_ok()
                            && page.bytes.set(chunk.into()).is_err()
                        {
                            c.allocated.fetch_sub(1, Relaxed);
                            valid(page.bytes.get().map(AsRef::as_ref) == Some(chunk))?;
                        }
                    }
                }
            }
            c.calls.fetch_add(1, Relaxed);
            c.requested.fetch_add(size, Relaxed);
            for page in pages {
                page.reads.fetch_add(1, Relaxed);
            }
            Ok(())
        }
    }

    impl Reader {
        pub(super) fn intact(&self, stored: &Stored, head: &Head) -> bool {
            self.observe(stored, head).is_ok()
        }

        fn observe(&self, stored: &Stored, head: &Head) -> io::Result<()> {
            same_file(&stored.file, &self.path, &self.identity)?;
            let c = &self.counts;
            valid(
                self.body == head.body
                    && c.scanned.load(Relaxed) == self.body.len() as u64
                    && c.scans.load(Relaxed) == self.body.len().div_ceil(SHARE) as u64,
            )?;
            // Emit cumulative snapshots at the original integrity checkpoints.
            // Rust may free checked artifacts asynchronously after the check.
            let check = c.checks.fetch_add(1, Relaxed);
            let mut out = BufWriter::new(File::create_new(format!("{}-{check}.txt", self.prefix))?);
            writeln!(
                out,
                "{} {} {} {} {} {} {} {} {}",
                self.header,
                check,
                c.scans.load(Relaxed),
                c.scanned.load(Relaxed),
                c.calls.load(Relaxed),
                c.requested.load(Relaxed),
                c.hits.load(Relaxed),
                c.reused.load(Relaxed),
                c.allocated.load(Relaxed)
            )?;
            let counts = |p: &Page| (p.reads.load(Relaxed), p.hits.load(Relaxed));
            let mut pos = 0;
            while pos < self.pages.len() {
                let first = pos;
                let pair = counts(&self.pages[first]);
                pos += 1;
                while pos < self.pages.len() && counts(&self.pages[pos]) == pair {
                    pos += 1;
                }
                if pair != (0, 0) {
                    writeln!(out, "{} {} {} {}", first, pos - first, pair.0, pair.1)?;
                }
            }
            out.flush()
        }
    }
}
