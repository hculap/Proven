//! Operator-only, persistent allocation and append-only per-action traces.
use super::{Challenge, Digest, Failure, Kind};
use crate::integrity;
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

fn storage(message: &'static str) -> Failure {
    Failure::new(Kind::Storage, message)
}

fn private(path: &Path) -> bool {
    let owner = fs::metadata("/proc/self").map(|m| m.uid()).ok();
    path.is_absolute()
        && path.canonicalize().is_ok_and(|p| p == path)
        && path.symlink_metadata().is_ok_and(|meta| {
            meta.is_dir() && meta.mode() & 0o7777 == 0o700 && owner == Some(meta.uid())
        })
}

fn sync_directory(path: &Path) -> Result<(), Failure> {
    File::open(path)
        .and_then(|f| f.sync_all())
        .map_err(|_| storage("cannot persist private checker directory"))
}

fn make(path: &Path) -> Result<(), Failure> {
    DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|_| storage("cannot allocate private checker directory"))?;
    if !private(path) {
        return Err(storage(
            "checker storage must be a private operator-owned directory",
        ));
    }
    Ok(())
}

const FORMAT: &str = "proven.checker.v1";

fn verify_root(root: &Path) -> Result<(), Failure> {
    if !private(root)
        || !private(&root.join("ids"))
        || !private(&root.join("requests"))
        || file_id(&root.join("format.json"))? != identity(FORMAT)?
    {
        return Err(storage("invalid or incomplete checker state"));
    }
    Ok(())
}

pub(super) fn prepare(root: &Path) -> Result<(), Failure> {
    if !private(root) {
        return Err(storage(
            "provide an absolute operator-owned mode 0700 storage root",
        ));
    }
    // Initialize only a genuinely empty, operator-provisioned directory.
    // A missing reservation store must never silently become a new one.
    if fs::read_dir(root)
        .map_err(|_| storage("cannot read checker state"))?
        .next()
        .is_none()
    {
        make(&root.join("ids"))?;
        make(&root.join("requests"))?;
        let file = create(&root.join("format.json"))
            .map_err(|_| storage("cannot initialize private checker state"))?;
        persist(file, FORMAT)?;
        sync_directory(root)?;
    }
    verify_root(root)
}

fn create(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o400)
        .open(path)
}

fn json<T: Serialize + ?Sized>(writer: &mut impl Write, value: &T) -> Result<(), Failure> {
    serde_json::to_writer(&mut *writer, value)
        .map_err(|_| storage("cannot serialize operator record"))?;
    writer
        .write_all(b"\n")
        .map_err(|_| storage("cannot finish operator record"))
}

pub(super) fn identity<T: Serialize + ?Sized>(value: &T) -> Result<Digest, Failure> {
    let mut hash = Sha256::new();
    json(&mut hash, value)?;
    Digest::parse(format!("{:x}", hash.finalize()))
}

fn persist<T: Serialize + ?Sized>(file: File, value: &T) -> Result<(), Failure> {
    let mut writer = BufWriter::new(file);
    json(&mut writer, value)?;
    writer
        .flush()
        .and_then(|()| writer.get_ref().sync_all())
        .map_err(|_| storage("cannot persist operator record"))
}

fn file_id(path: &Path) -> Result<Digest, Failure> {
    let meta = path
        .symlink_metadata()
        .map_err(|_| storage("missing checker trace file"))?;
    if !meta.is_file() || meta.nlink() != 1 || meta.mode() & 0o7777 != 0o400 {
        return Err(storage(
            "unexpected file type, alias or permission in checker trace",
        ));
    }
    Digest::parse(
        integrity::file_digest(path).map_err(|_| storage("cannot measure checker trace file"))?,
    )
}

fn random_id(source: &mut File) -> Result<u64, Failure> {
    let mut buf = [0; 8];
    source
        .read_exact(&mut buf)
        .map_err(|_| storage("cannot read operator entropy"))?;
    Ok(u64::from_le_bytes(buf))
}

// Both IDs share one persistent namespace. Even an interrupted or rejected
// request consumes its reservations. Never overwrite or delete a reservation.
fn reserve(dir: &Path, id: u64, ids: Challenge) -> Result<bool, Failure> {
    match create(&dir.join(id.to_string())) {
        Ok(file) => {
            persist(file, &ids)?;
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(_) => Err(storage("cannot reserve checker identity")),
    }
}

fn allocate(dir: &Path) -> Result<Challenge, Failure> {
    let mut entropy =
        File::open("/dev/urandom").map_err(|_| storage("missing operator entropy"))?;
    for _ in 0..16 {
        let ids = Challenge {
            nonce: random_id(&mut entropy)?,
            request: random_id(&mut entropy)?,
        };
        if ids.nonce != 0
            && ids.request != 0
            && ids.nonce != ids.request
            && reserve(dir, ids.nonce, ids)?
            && reserve(dir, ids.request, ids)?
        {
            sync_directory(dir)?;
            return Ok(ids);
        }
    }
    Err(storage("checker identity reservation exhausted"))
}

pub(super) struct Trace {
    ids_dir: PathBuf,
    folder: PathBuf,
    pub ids: Challenge,
    pub files: BTreeMap<String, Digest>,
}

impl Trace {
    pub fn begin(root: &Path) -> Result<Self, Failure> {
        verify_root(root)?;
        let ids_dir = root.join("ids");
        let ids = allocate(&ids_dir)?;
        let requests = root.join("requests");
        let folder = requests.join(ids.request.to_string());
        make(&folder)?;
        make(&folder.join("work"))?;
        sync_directory(&requests)?;
        Ok(Self {
            ids_dir,
            folder,
            ids,
            files: BTreeMap::new(),
        })
    }

    pub fn work(&self) -> PathBuf {
        self.folder.join("work")
    }

    pub fn record<T: Serialize + ?Sized>(
        &mut self,
        name: &str,
        value: &T,
    ) -> Result<Digest, Failure> {
        let path = self.folder.join(name);
        let expected = identity(value)?;
        persist(
            create(&path).map_err(|_| storage("cannot create checker trace"))?,
            value,
        )?;
        self.retain(name, &path, expected)
    }

    pub fn bytes(&mut self, name: &str, bytes: &[u8]) -> Result<Digest, Failure> {
        let path = self.folder.join(name);
        let mut file = create(&path).map_err(|_| storage("cannot create checker capture"))?;
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|_| storage("cannot persist checker capture"))?;
        self.retain(name, &path, Digest::of(bytes))
    }

    fn retain(&mut self, name: &str, path: &Path, expected: Digest) -> Result<Digest, Failure> {
        if expected != file_id(path)? {
            return Err(storage("checker trace changed while recording"));
        }
        self.files.insert(name.into(), expected.clone());
        Ok(expected)
    }

    pub fn verify(&self) -> Result<(), Failure> {
        if !private(&self.ids_dir) || !private(&self.folder) || !private(&self.work()) {
            return Err(storage("checker trace directory changed"));
        }
        let expected = identity(&self.ids)?;
        for id in [self.ids.nonce, self.ids.request] {
            if file_id(&self.ids_dir.join(id.to_string()))? != expected {
                return Err(storage("checker identity reservation changed"));
            }
        }
        for (name, expected) in &self.files {
            if &file_id(&self.folder.join(name))? != expected {
                return Err(storage("checker evidence changed before use"));
            }
        }
        sync_directory(&self.folder)
    }

    pub fn finalize(&mut self, failure: Option<&Failure>) -> Result<Digest, Failure> {
        #[derive(Serialize)]
        struct Decision<'a> {
            status: &'static str,
            challenge: Challenge,
            failure: Option<&'a Failure>,
            files: BTreeMap<String, Digest>,
        }
        let decision = Decision {
            status: if failure.is_some() {
                "refused"
            } else {
                "consumed"
            },
            challenge: self.ids,
            failure,
            files: self.files.clone(),
        };
        let digest = self.record("final.json", &decision)?;
        sync_directory(&self.folder)?;
        Ok(digest)
    }
}
