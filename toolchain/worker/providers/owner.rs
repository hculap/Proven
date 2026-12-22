// Private worker projection only. These are measurements of actual inputs.
// No deserialised owner, query, external cache or host-supplied result.
pub(crate) mod provenance {
    use super::{Arc, Body, File, FileExt, Interface, Stored, io};
    use crate::project::Project;
    use antt_text::hash::Sha256;
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs::{self, Metadata};
    use std::os::unix::fs::MetadataExt;
    const ROOT: &str = "bazel-out/k8-fastbuild/bin/external/rattle+/library/";

    fn require(ok: bool) -> io::Result<()> {
        ok.then_some(()).ok_or(io::ErrorKind::InvalidData.into())
    }

    #[derive(Hash, Clone, PartialEq, Eq)]
    pub(crate) struct Stamp {
        pub(crate) path: String,
        meta: [u64; 8],
        pub(crate) bytes: u64,
        pub(crate) sha: String,
    }
    fn identity(m: &Metadata) -> [u64; 8] {
        [
            m.dev(),
            m.ino(),
            m.size(),
            m.mode() as u64,
            m.ctime() as u64,
            m.ctime_nsec() as u64,
            m.mtime() as u64,
            m.mtime_nsec() as u64,
        ]
    }
    impl Stamp {
        pub(crate) fn same(&self) -> io::Result<()> {
            let now = fs::symlink_metadata(&self.path)?;
            require(now.is_file() && identity(&now) == self.meta)
        }
        fn of(file: &File, path: &str, limit: u64) -> io::Result<Self> {
            let before = file.metadata()?;
            let bytes = before.len();
            require(before.is_file() && bytes <= limit)?;
            let mut hash = Sha256::new();
            let mut buf = vec![0; bytes.min(1 << 20) as usize];
            let mut at = 0;
            while at < bytes {
                let count = (bytes - at).min(buf.len() as u64) as usize;
                file.read_exact_at(&mut buf[..count], at)?;
                hash.update(&buf[..count]);
                at += count as u64;
            }
            let stamp = Self {
                path: path.to_owned(),
                meta: identity(&before),
                bytes,
                sha: hash.finish().to_hex(),
            };
            require(identity(&file.metadata()?) == stamp.meta)?;
            stamp.same()?;
            Ok(stamp)
        }
        fn measure(path: &str, limit: u64) -> io::Result<Self> {
            Self::of(&File::open(path)?, path, limit)
        }
    }

    #[derive(Hash)]
    pub(crate) struct Packet {
        pub(crate) theorem: Stamp,
        pub(crate) body: Stamp,
        pub(crate) start: u64,
        pub(crate) length: u64,
        records: Arc<[u8]>,
        checksum: [u8; 16],
        hash: [u8; 32],
        pub(crate) labels: BTreeSet<String>,
    }

    impl Stored {
        pub(crate) fn sent_by_sdk(
            &mut self,
            records: &[u8],
            checksum: &[u8],
            shared: bool,
            passed_on: bool,
        ) {
            // Restrict even these short-lived input records to the active
            // verdict role. Counterfactuals have no session command.
            if self.path.starts_with(ROOT)
                && self.path.ends_with(".theorem")
                && shared
                && !passed_on
                && (1..=32 << 20).contains(&records.len())
                && let Ok(sum) = checksum.try_into()
                && fs::read("/proc/self/cmdline").is_ok_and(|s| {
                    s.split(|b| *b == 0)
                        .skip(1)
                        .take(2)
                        .eq([b"--proven-session-v1".as_slice(), b"verdict"])
                })
            {
                self.sdk_record = Some((Arc::from(records), sum));
            }
        }
    }

    impl Interface {
        fn exported_names(&self) -> BTreeSet<String> {
            self.head
                .libraries()
                .into_iter()
                .map(ToOwned::to_owned)
                .collect()
        }
    }

    fn provider(file: &Interface, name: &str) -> io::Result<Packet> {
        let Body::ByNeed(f, _) = &file.body else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        let (records, checksum) = f.sdk_record.as_ref().ok_or(io::ErrorKind::InvalidData)?;
        require(f.path == format!("{ROOT}{name}/{name}.theorem"))?;
        let theorem = Stamp::of(&f.file, &f.path, 1 << 30)?;
        let body = Stamp::measure(&format!("{ROOT}{name}/{name}.rtb"), 16 << 20)?;
        require(theorem.bytes > 0 && body.bytes > 0)?;
        Ok(Packet {
            theorem,
            body,
            start: f.start,
            length: f.length as u64,
            records: records.clone(),
            checksum: *checksum,
            hash: file.head.hash,
            labels: file.exported_names(),
        })
    }

    pub(crate) fn certificate(project: &Project, names: &[&str; 7]) -> io::Result<Vec<Packet>> {
        require(project.interfaces.len() > names.len())?;
        let providers = std::thread::scope(|s| -> io::Result<Vec<Packet>> {
            let tasks: Vec<_> = names
                .iter()
                .zip(&project.interfaces)
                .map(|(&name, (file, passed))| {
                    s.spawn(move || {
                        require(!passed)?;
                        provider(file, name)
                    })
                })
                .collect();
            tasks
                .into_iter()
                .map(|t| t.join().map_err(|_| io::ErrorKind::Other)?)
                .collect()
        })?;
        let mut labels = BTreeSet::new();
        for p in &providers {
            require(
                !p.labels.is_empty()
                    && p.labels.is_subset(&project.shared)
                    && p.labels
                        .iter()
                        .all(|n| n != "Program" && !n.starts_with("Quoted-")),
            )?;
            labels.extend(p.labels.iter().cloned());
        }
        for (other, _) in project.interfaces.iter().skip(providers.len()) {
            require(labels.is_disjoint(&other.exported_names()))?;
        }
        Ok(providers)
    }

    impl Packet {
        pub(crate) fn append_to(&self, lower: &mut Project) -> io::Result<()> {
            let count = lower.interfaces.len();
            // Always start an isolated provider check with native validation
            // of each input and all ordinary damage and link checks.
            lower.add_stored_interface(
                &self.records,
                &self.theorem.path,
                self.start,
                self.length,
                &self.checksum,
                true,
                false,
            );
            require(lower.problems.is_empty() && lower.interfaces.len() == count + 1)?;
            let (file, passed) = &lower.interfaces[count];
            let Body::ByNeed(f, _) = &file.body else {
                return Err(io::ErrorKind::InvalidData.into());
            };
            self.theorem.same()?;
            require(
                !passed
                    && identity(&f.file.metadata()?) == self.theorem.meta
                    && file.head.hash == self.hash
                    && file.exported_names() == self.labels
                    && f.start == self.start
                    && f.length as u64 == self.length,
            )
        }
    }

    // Read the *actual* originals each time, including opaque checked-logic
    // artifacts. Reject aliases, file races, or an unexpected tree shape.
    pub(crate) fn inventory(path: &str) -> io::Result<BTreeMap<String, Stamp>> {
        fn walk(
            path: &str,
            depth: usize,
            seen: &mut BTreeMap<String, Stamp>,
            left: &mut u64,
        ) -> io::Result<()> {
            require(depth <= 8 && fs::symlink_metadata(path)?.is_dir())?;
            for entry in fs::read_dir(path)? {
                let entry = entry?;
                let ty = entry.file_type()?;
                let key = entry
                    .path()
                    .into_os_string()
                    .into_string()
                    .map_err(|_| io::ErrorKind::InvalidData)?;
                require(key.is_ascii() && key.len() <= 1024)?;
                if ty.is_dir() {
                    walk(&key, depth + 1, seen, left)?;
                } else {
                    require(ty.is_file() && seen.len() < 4096)?;
                    let stamp = Stamp::measure(&key, (*left).min(1 << 26))?;
                    *left -= stamp.bytes;
                    require(seen.insert(key, stamp).is_none())?;
                }
            }
            Ok(())
        }
        let mut seen = BTreeMap::new();
        walk(path, 0, &mut seen, &mut (256 << 20))?;
        let source =
            String::from("bazel-out/k8-fastbuild/bin/external/rattle+/bazel/linux_logic.hashes");
        let hashes = Stamp::measure(&source, 1 << 20)?;
        require(hashes.sha == "7687711a4d6877d1e9086934145c6e92cda9b10fcd5c7fcdbdb13c5b9ca1f985")?;
        seen.insert(source, hashes);
        Ok(seen)
    }
}
