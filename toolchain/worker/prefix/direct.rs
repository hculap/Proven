// Additional opt-in boundary for direct .oantt files only. The operator has
// already authenticated the exact checked tree from the real producer. Bind
// those identities again inside the fixed, single-role worker. Every use is
// through the caller's freshly observed ReadFrom, never a path alias or app.
mod direct {
    use super::{FileBelow, ReadFrom};
    use antt_text::binary::prefix::{Run, Ticket};
    use antt_text::hash::Sha256;
    use std::collections::BTreeMap;
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::{fs, io};

    struct Body {
        ordinal: u32,
        bytes: Box<[u8]>,
    }
    pub(super) struct Catalog {
        root: PathBuf,
        items: BTreeMap<PathBuf, Arc<Body>>,
    }
    fn check(condition: bool) -> io::Result<()> {
        condition
            .then_some(())
            .ok_or(io::ErrorKind::InvalidData.into())
    }
    fn identity(m: &fs::Metadata) -> (u64, u64, u64, u32, i64, i64, i64, i64) {
        (
            m.dev(),
            m.ino(),
            m.len(),
            m.mode(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        )
    }
    impl Catalog {
        pub(super) fn bind(root: &str, count: &str, digest: &str) -> io::Result<Arc<Self>> {
            let root = Path::new(root);
            check(fs::canonicalize(root)? == std::env::current_dir()?.join(root))?;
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
                check(
                    rows.len() < 1800
                        && entry.file_type()?.is_file()
                        && name.len() <= 160
                        && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'.'),
                )?;
                check(rows.insert(name, entry.path()).is_none())?;
            }
            check(!rows.is_empty() && count == rows.len().to_string())?;
            let mut size = 0;
            let mut hash = Sha256::new();
            let mut items = BTreeMap::new();
            for (ordinal, (name, path)) in rows.into_iter().enumerate() {
                use std::os::unix::fs::FileExt;
                let before = fs::symlink_metadata(&path)?;
                let n = before.len() as usize;
                check(before.is_file() && (1..=24 << 20).contains(&n) && size + n <= 192 << 20)?;
                let file = fs::File::open(&path)?;
                check(identity(&file.metadata()?) == identity(&before))?;
                let mut bytes = vec![0u8; n].into_boxed_slice();
                file.read_exact_at(&mut bytes, 0)?;
                check(
                    identity(&file.metadata()?) == identity(&before)
                        && identity(&fs::symlink_metadata(&path)?) == identity(&before),
                )?;
                let sha = Sha256::digest(&bytes).to_hex();
                hash.update(format!("{sha} {n} {name}\n").as_bytes());
                size += n;
                items.insert(
                    path,
                    Arc::new(Body {
                        ordinal: ordinal as u32,
                        bytes,
                    }),
                );
            }
            check(hash.finish().to_hex() == digest)?;
            Ok(Arc::new(Self {
                root: root.into(),
                items,
            }))
        }
    }

    struct Binding {
        catalog: Arc<Catalog>,
        run: Arc<Run>,
    }
    static ACTIVE: Mutex<Option<Binding>> = Mutex::new(None);
    pub(super) fn activate(catalog: &Arc<Catalog>, run: &Arc<Run>) {
        let now = Binding {
            catalog: catalog.clone(),
            run: run.clone(),
        };
        assert!(ACTIVE.lock().unwrap().replace(now).is_none());
    }
    pub(super) fn retire(run: &Arc<Run>) {
        let previous = ACTIVE
            .lock()
            .unwrap()
            .take()
            .expect("direct files were not bound");
        assert!(Arc::ptr_eq(&previous.run, run));
    }

    // Captured at ReadFrom construction so a delayed task cannot accidentally
    // use a subsequent request's newly armed lease.
    #[derive(Clone)]
    pub(super) struct Mark {
        run: Arc<Run>,
        body: Arc<Body>,
        path: PathBuf,
    }
    impl std::fmt::Debug for Mark {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("sdk")
        }
    }
    pub(super) fn find(dir: &Path, name: &str) -> Option<Mark> {
        let active = ACTIVE.lock().unwrap();
        let binding = active.as_ref()?;
        if binding.catalog.root != dir {
            return None;
        }
        let path = FileBelow::Checked(name).place_in(dir);
        let body = binding.catalog.items.get(&path)?.clone();
        Some(Mark {
            run: binding.run.clone(),
            body,
            path,
        })
    }
    impl ReadFrom {
        pub(crate) fn prefix_ticket(&self, bytes: &[u8]) -> Option<Ticket> {
            let mark = self.prefix.as_ref()?;
            if !self.below
                || self.second
                || self.archived.is_some()
                || self.path != mark.path
                || bytes != mark.body.bytes.as_ref()
            {
                mark.run.poison();
                return None;
            }
            Some(Ticket::file(&mark.run, mark.body.ordinal))
        }
    }
}
