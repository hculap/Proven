//! The observer executable lives outside the sealed SDK. Never infer its
//! contents from a stamp. Read the entire running image at every observation
//! and compare it byte for byte with the first independent digest input.
//! The caller still reconstructs and checks the protected record each time.
use super::{bad, file_digest, mount_id, same_file, sealed::PYTHON};
use crate::integrity::digest;
use std::fs::{File, Metadata};
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::OnceLock;

// A larger interpreter stays on the original streaming SHA-256 path.
const LIMIT: u64 = 16 * 1024 * 1024;
const BLOCK: usize = 32768;

#[derive(Default)]
pub(super) struct Interpreter(OnceLock<Reference>);

struct Reference {
    stamp: Metadata,
    mount: u64,
    image: Vec<u8>,
    hash: String,
}

fn unchanged(left: &Metadata, right: &Metadata) -> bool {
    left.is_file()
        && left.nlink() == 1
        && left.dev() == right.dev()
        && left.ino() == right.ino()
        && left.mode() == right.mode()
        && left.uid() == right.uid()
        && left.gid() == right.gid()
        && left.nlink() == right.nlink()
        && left.len() == right.len()
        && left.mtime() == right.mtime()
        && left.mtime_nsec() == right.mtime_nsec()
        && left.ctime() == right.ctime()
        && left.ctime_nsec() == right.ctime_nsec()
}

fn require(condition: bool) -> io::Result<()> {
    condition
        .then_some(())
        .ok_or_else(|| bad("observer interpreter changed"))
}

// Both exact-length reading and a separate EOF probe are intentional. The
// bytes must match even if metadata and the live executable appear unchanged.
fn compare(reader: &mut impl Read, expected: &[u8]) -> io::Result<()> {
    let mut buffer = [0; BLOCK];
    for chunk in expected.chunks(BLOCK) {
        let block = &mut buffer[..chunk.len()];
        reader.read_exact(block)?;
        require(block == chunk)?;
    }
    eof(reader)
}

fn eof(reader: &mut impl Read) -> io::Result<()> {
    loop {
        match reader.read(&mut [0]) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => return require(result? == 0),
        }
    }
}

impl Interpreter {
    pub(super) fn digest(&self) -> io::Result<String> {
        self.observe(Path::new(PYTHON), Path::new("/proc/1/exe"))
    }

    fn observe(&self, path: &Path, live: &Path) -> io::Result<String> {
        let stamp = path.symlink_metadata()?;
        let initial = self.0.get();
        if initial.is_none() && stamp.len() > LIMIT {
            return file_digest(path);
        }
        require(
            stamp.is_file()
                && stamp.len() > 0
                && stamp.nlink() == 1
                && path.canonicalize()?.as_os_str() == path.as_os_str(),
        )?;
        let mut input = File::open(path)?;
        let mount = mount_id(&input)?;
        require(unchanged(&stamp, &input.metadata()?) && same_file(&input, &File::open(live)?)?)?;
        let mut image = Vec::new();
        if let Some(reference) = initial {
            require(mount == reference.mount && unchanged(&stamp, &reference.stamp))?;
            compare(&mut input, &reference.image)?;
        } else {
            image.resize(stamp.len() as usize, 0);
            input.read_exact(&mut image)?;
            eof(&mut input)?;
        }
        require(
            unchanged(&stamp, &input.metadata()?)
                && unchanged(&stamp, &path.symlink_metadata()?)
                && mount_id(&File::open(path)?)? == mount
                && same_file(&input, &File::open(live)?)?,
        )?;
        if let Some(reference) = initial {
            return Ok(reference.hash.clone());
        }
        let hash = digest(&image);
        self.0
            .set(Reference {
                stamp,
                mount,
                image,
                hash: hash.clone(),
            })
            .map_err(|_| bad("overlapping observer measurements"))?;
        Ok(hash)
    }
}

#[cfg(test)]
mod tests;
