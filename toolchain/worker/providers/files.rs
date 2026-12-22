// Each request gets an exclusive, private, empty directory. Only an
// independently checked SDK subproject may populate a retained image.
use super::policy::{self, Hash};
use antt_text::hash::Sha256;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn need(ok: bool, message: &str) -> io::Result<()> {
    ok.then_some(())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, message.to_owned()))
}
pub(super) fn empty(path: &Path) -> io::Result<()> {
    need(
        path.canonicalize()? == path
            && fs::symlink_metadata(path)?.is_dir()
            && fs::read_dir(path)?.next().is_none(),
        "nonempty or aliased output",
    )
}
pub(super) fn fresh(path: &Path) -> io::Result<()> {
    fs::DirBuilder::new().mode(0o700).create(path)?;
    empty(path)
}
pub(super) fn write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut f = File::create_new(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

pub(super) struct Snapshot {
    pub(super) seals: BTreeMap<String, Hash>,
    pub(super) bytes: BTreeMap<String, Arc<[u8]>>,
}

fn single(path: &Path) -> io::Result<Vec<u8>> {
    let a = fs::symlink_metadata(path)?;
    need(
        a.is_file() && a.nlink() == 1 && (1..=policy::MAX_FILE as u64).contains(&a.len()),
        "invalid cache member",
    )?;
    let bytes = fs::read(path)?;
    let b = fs::symlink_metadata(path)?;
    let id = |m: &fs::Metadata| {
        (
            m.dev(),
            m.ino(),
            m.mode(),
            m.nlink(),
            m.len(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        )
    };
    need(
        id(&a) == id(&b) && bytes.len() as u64 == b.len(),
        "cache member raced",
    )?;
    Ok(bytes)
}
fn names_in(dir: &Path) -> io::Result<BTreeSet<String>> {
    need(
        dir.canonicalize()? == dir && fs::symlink_metadata(dir)?.is_dir(),
        "cache path",
    )?;
    let mut names = BTreeSet::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| io::ErrorKind::InvalidData)?;
        let name = name
            .strip_suffix(".oantt")
            .ok_or(io::ErrorKind::InvalidData)?;
        need(
            names.len() < 256 && names.insert(name.to_string()) && entry.file_type()?.is_file(),
            "unexpected cache member",
        )?;
    }
    Ok(names)
}
fn at(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}.oantt"))
}

impl Snapshot {
    // Capture only from the isolated successful current provider proof.
    // No bytes from any application cache can enter this function.
    pub(super) fn read(dir: &Path, log: &mut String) -> io::Result<Self> {
        let mut bytes = BTreeMap::new();
        let mut seals = BTreeMap::new();
        let mut total = 0;
        let mut expected = policy::modules();
        for name in names_in(dir)? {
            let provider = expected.remove(&name);
            need(
                provider || policy::auxiliary(&name),
                "unapproved isolated output",
            )?;
            let payload = single(&at(dir, &name))?;
            total += payload.len();
            need(total <= policy::MAX_BYTES, "image limit")?;
            let sha = Sha256::digest(&payload);
            if provider {
                seals.insert(name.clone(), sha.0);
                bytes.insert(name, Arc::from(payload));
            } else {
                log.push_str(&format!(
                    "discard {name}.oantt {} {}\n",
                    payload.len(),
                    sha.to_hex()
                ));
            }
        }
        if !expected.is_empty() {
            eprintln!("sdk-provider-v1 missing {expected:?}");
        }
        need(expected.is_empty(), "incomplete isolated SDK")?;
        Ok(Self { bytes, seals })
    }
    pub(super) fn project(&self, dir: &Path) -> io::Result<()> {
        empty(dir)?;
        need(
            self.bytes.keys().eq(policy::modules().iter()),
            "wrong provider file set",
        )?;
        for (name, data) in &self.bytes {
            let file = at(dir, name);
            write(&file, data)?;
            fs::set_permissions(&file, fs::Permissions::from_mode(0o400))?;
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o500))?;
        self.exact(dir, true)
    }
    // A provider with an invalid body, imported part or linking scope
    // must not be silently replaced or tolerated.
    pub(super) fn exact(&self, dir: &Path, isolated: bool) -> io::Result<()> {
        let actual = names_in(dir)?;
        let wanted = policy::modules();
        need(
            self.bytes.keys().eq(wanted.iter())
                && self.seals.keys().eq(wanted.iter())
                && wanted.is_subset(&actual)
                && (!isolated || actual == wanted),
            "missing or duplicate providers",
        )?;
        for (name, data) in &self.bytes {
            let bytes = single(&at(dir, name))?;
            if self.seals[name] != Sha256::digest(&bytes).0 || bytes.as_slice() != data.as_ref() {
                eprintln!("sdk-provider-v1 different {name}");
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "different SDK module",
                ));
            }
        }
        Ok(())
    }
    pub(super) fn distinct(&self, upper: &Path) -> io::Result<()> {
        let names = names_in(upper)?;
        need(
            names.contains("Program") && names.is_disjoint(&policy::modules()),
            "missing fresh Program or SDK rechecked instead of loaded",
        )
    }
    pub(super) fn describe(&self, log: &mut String) {
        for (name, payload) in &self.bytes {
            let sha = antt_text::hash::Digest(self.seals[name]).to_hex();
            log.push_str(&format!("provider {name}.oantt {} {sha}\n", payload.len()));
        }
    }
}
