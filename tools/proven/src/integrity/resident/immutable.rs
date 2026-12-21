//! Retain only the fixed SDK bytes already authenticated on this process's
//! immutable mount. These observations have no authority without the live
//! custody and launcher witness. Never apply them to an arbitrary input,
//! action output, plan, interpreter, JVM or observer script.

mod notices;

use super::{Custody, Mount, Session, bad, file_digest, mount_id};
use crate::integrity::{BAZEL, CLI, MANIFEST, Origin, RATTLE, is_digest};
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Source {
    Manifest,
    Cli,
    Bazel,
    Compiler,
}

impl Source {
    fn path(self) -> &'static str {
        match self {
            Self::Manifest => MANIFEST,
            Self::Cli => CLI,
            Self::Bazel => BAZEL,
            Self::Compiler => RATTLE,
        }
    }

    fn program(root: &Path, path: &Path) -> io::Result<Self> {
        [Self::Bazel, Self::Compiler]
            .into_iter()
            .find(|key| root.join(key.path()).as_os_str() == path.as_os_str())
            .ok_or_else(|| bad("unexpected resident SDK tool"))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Filesystem {
    mount: u64,
    device: u64,
}

impl Filesystem {
    fn held(mount: &Mount) -> io::Result<Self> {
        let id = mount_id(&mount.root)?;
        if id != mount.id {
            return Err(bad("different resident mount descriptor"));
        }
        Ok(Self {
            mount: id,
            device: mount.root.metadata()?.dev(),
        })
    }
}

// Access time can legitimately change after a read. No other change to the
// measured identity is permitted, including ownership or hard-link changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stamp {
    inode: u64,
    length: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    changed: (i64, i64),
    modified: (i64, i64),
}

impl Stamp {
    fn from(meta: &fs::Metadata, device: u64) -> io::Result<Self> {
        if !meta.is_file()
            || meta.dev() != device
            || meta.ino() == 0
            || meta.nlink() != 1
            || meta.mode() & 0o6000 != 0
        {
            return Err(bad("unexpected immutable SDK file"));
        }
        Ok(Self {
            inode: meta.ino(),
            length: meta.len(),
            mode: meta.mode(),
            uid: meta.uid(),
            gid: meta.gid(),
            changed: (meta.ctime(), meta.ctime_nsec()),
            modified: (meta.mtime(), meta.mtime_nsec()),
        })
    }

    fn read(path: &Path, expected: Filesystem) -> io::Result<Self> {
        let before = Self::from(&path.symlink_metadata()?, expected.device)?;
        if path.canonicalize()?.as_os_str() != path.as_os_str() {
            return Err(bad("indirect immutable SDK file"));
        }
        let held = File::open(path)?;
        if mount_id(&held)? != expected.mount
            || Self::from(&held.metadata()?, expected.device)? != before
            || Self::from(&path.symlink_metadata()?, expected.device)? != before
        {
            return Err(bad("changed immutable SDK file"));
        }
        Ok(before)
    }
}

struct Binding {
    source: Source,
    stamp: Stamp,
    pin: String,
}

pub(super) struct Images {
    filesystem: Filesystem,
    files: [Binding; 4],
    notices: notices::Notices,
}

impl Images {
    fn capture(
        root: &Path,
        filesystem: Filesystem,
        pin: &str,
        cli: &str,
        origin: &Origin,
    ) -> io::Result<Self> {
        let bind = |source: Source, expected: &str| {
            if !is_digest(expected) {
                return Err(bad("missing authenticated SDK file identity"));
            }
            Ok(Binding {
                source,
                stamp: Stamp::read(&root.join(source.path()), filesystem)?,
                pin: expected.to_owned(),
            })
        };
        Ok(Self {
            filesystem,
            notices: notices::Notices::default(),
            files: [
                bind(Source::Manifest, pin)?,
                bind(Source::Cli, cli)?,
                bind(Source::Bazel, &origin.bazel_sha256)?,
                bind(Source::Compiler, &origin.compiler_sha256)?,
            ],
        })
    }

    fn check(&self, root: &Path, current: Filesystem) -> io::Result<()> {
        if self.filesystem != current {
            return Err(bad("different immutable SDK filesystem"));
        }
        for (binding, expected) in self.files.iter().zip([
            Source::Manifest,
            Source::Cli,
            Source::Bazel,
            Source::Compiler,
        ]) {
            if binding.source != expected
                || Stamp::read(&root.join(expected.path()), current)? != binding.stamp
            {
                return Err(bad("immutable SDK image changed"));
            }
        }
        Ok(())
    }

    fn digest(&self, source: Source) -> &str {
        match source {
            Source::Manifest => &self.files[0].pin,
            Source::Cli => &self.files[1].pin,
            Source::Bazel => &self.files[2].pin,
            Source::Compiler => &self.files[3].pin,
        }
    }
}

impl Custody {
    // Called only after independently validating the live protected
    // measurement. The original acquisition and measurement do full reads.
    pub(super) fn enroll(
        &mut self,
        root: &Path,
        pin: &str,
        witness: &super::sealed::Witness,
        origin: &Origin,
    ) -> io::Result<()> {
        if self.images.is_some() || root.as_os_str() != "/sdk" {
            return Err(bad("invalid SDK image enrollment"));
        }
        self.check(root)?;
        self.images = Some(Images::capture(
            root,
            Filesystem::held(&self.mount)?,
            pin,
            witness.cli(),
            origin,
        )?);
        self.check(root)
    }

    pub(super) fn check_images(&self, root: &Path) -> io::Result<()> {
        if let Some(images) = &self.images {
            images.check(root, Filesystem::held(&self.mount)?)?;
        }
        Ok(())
    }

    pub(super) fn digest(&self, root: &Path, source: Source) -> io::Result<String> {
        if let Some(images) = &self.images {
            // No caller may obtain a saved digest from a metadata match alone.
            self.check(root)?;
            return Ok(images.digest(source).to_owned());
        }
        file_digest(&root.join(source.path()))
    }
}

impl Session {
    /// Validate the operator and the current process again before using the
    /// CLI measurement. This cannot name another SDK file or another root.
    pub fn measured_cli(&self, exe: &Path) -> io::Result<String> {
        let mut sdk = self.0.lock().map_err(|_| bad("SDK supervisor failed"))?;
        let mut verify = || {
            if !self.is_sealed()
                || sdk.witness.is_none()
                || sdk.root.join(CLI).as_os_str() != exe.as_os_str()
            {
                return Err(bad("CLI outside sealed installation"));
            }
            sdk.manifest()?;
            let custody = sdk.custody.as_ref().ok_or_else(|| bad("lost SDK"))?;
            custody.digest(&sdk.root, Source::Cli)
        };
        let result = verify();
        if result.is_err() {
            sdk.custody = None;
        }
        result
    }

    /// Scope the optimization to the two exact tool paths, session root and
    /// embedded pin. A foreign or lost identity permanently spends custody.
    pub(crate) fn check_tool(
        &self,
        root: &Path,
        pin: &str,
        path: &Path,
        wanted: &str,
    ) -> io::Result<()> {
        let mut sdk = self.0.lock().map_err(|_| bad("SDK supervisor failed"))?;
        let verify = || {
            if sdk.root().as_os_str() != root.as_os_str() || sdk.pin != pin {
                return Err(bad("resident SDK identity mismatch"));
            }
            let custody = sdk
                .custody
                .as_ref()
                .ok_or_else(|| bad("resident SDK custody lost"))?;
            let source = Source::program(root, path)?;
            custody.check(root)?;
            if custody.digest(root, source)? != wanted {
                return Err(bad(format!("untrusted tool {}", path.display())));
            }
            custody.check(root)
        };
        let result = verify();
        if result.is_err() {
            sdk.custody = None;
        }
        result
    }
}

#[cfg(test)]
mod tests;
