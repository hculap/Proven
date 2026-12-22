//! Resolve individual logic inputs through the same kernel path the
//! compiler sees. Parent enumeration, producer selection and every file
//! digest remain part of both complete input walks.
use super::{LINUX, LOGIC, Stamp, fs, io, require};
use crate::integrity::digest_open_file;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub(super) fn eligible(name: &str) -> bool {
    name.starts_with("external/")
        || [LOGIC, LINUX].iter().any(|root| {
            name.strip_prefix(root)
                .is_some_and(|tail| tail.starts_with('/'))
        })
}

fn proc(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

// Linux x86-64-v3 in the guest and aarch64 for local filesystem tests.
// O_PATH resolves a name without opening a device, pipe or other data
// stream. The file is read only after establishing its type and owner.
fn resolve(name: &Path) -> io::Result<File> {
    require(
        cfg!(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )),
        "unsupported compiler input host",
    )?;
    File::options()
        .read(true)
        .custom_flags(0o10000000)
        .open(name)
}

fn check(file: &File, path: &Path, stamp: &Stamp) -> io::Result<()> {
    let m = file.metadata()?;
    require(
        m.is_file()
            && m.nlink() == 1
            && Stamp::from(&m) == *stamp
            && fs::read_link(proc(file))?.as_os_str() == path.as_os_str(),
        "different named compiler input",
    )
}

struct Bound<'a> {
    path: &'a Path,
    visible: &'a Path,
    producer: File,
    sandbox: File,
    before: fs::Metadata,
    stamp: Stamp,
}

impl<'a> Bound<'a> {
    fn open(path: &'a Path, visible: &'a Path) -> io::Result<Self> {
        let before = path.symlink_metadata()?;
        require(
            path.is_absolute()
                && visible.is_absolute()
                && before.is_file()
                && before.nlink() == 1
                && before.len() <= 1 << 30,
            "invalid compiler input leaf",
        )?;
        let stamp = Stamp::from(&before);
        // Keep both dentries until the end of the read. An alias to an
        // equal-content file cannot meet these physical-name checks.
        let producer = resolve(path)?;
        let sandbox = resolve(visible)?;
        check(&producer, path, &stamp)?;
        check(&sandbox, path, &stamp)?;
        Ok(Self {
            path,
            visible,
            producer,
            sandbox,
            before,
            stamp,
        })
    }

    fn digest(self) -> io::Result<(Stamp, String)> {
        let mut reader = File::open(proc(&self.sandbox))?;
        check(&reader, self.path, &self.stamp)?;
        let pin = digest_open_file(self.path, &self.before, &mut reader)?;
        check(&reader, self.path, &self.stamp)?;
        check(&self.producer, self.path, &self.stamp)?;
        check(&self.sandbox, self.path, &self.stamp)?;
        // Re-open both names. A moved sandbox or producer must not inherit
        // approval by keeping an old descriptor alive.
        check(&resolve(self.visible)?, self.path, &self.stamp)?;
        check(&resolve(self.path)?, self.path, &self.stamp)?;
        let after = self.path.symlink_metadata()?;
        require(
            after.is_file() && after.nlink() == 1 && Stamp::from(&after) == self.stamp,
            "changed producer after input digest",
        )?;
        Ok((self.stamp, pin))
    }
}

pub(super) fn measure(path: &Path, visible: &Path) -> io::Result<(Stamp, String)> {
    Bound::open(path, visible)?.digest()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::integrity::{digest, file_digest};
    use std::os::unix::fs::symlink;

    struct Temporary(PathBuf);

    impl Drop for Temporary {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn home() -> io::Result<Temporary> {
        let path = std::env::temp_dir().join(super::super::super::broker::nonce()?);
        fs::create_dir(&path)?;
        Ok(Temporary(path.canonicalize()?))
    }

    #[test]
    fn only_logic_trees_and_external_inputs() {
        for root in [LOGIC, LINUX] {
            assert!(eligible(&format!("{root}/a/leaf")));
            assert!(!eligible(root));
            assert!(!eligible(&format!("{root}x/leaf")));
        }
        assert!(eligible("external/rattle+/proof.antt"));
        assert!(!eligible("app/src/main.rt"));
        assert!(!eligible("external_forged/src/main.rt"));
    }

    #[test]
    fn hash_matches_direct_input_on_each_read() -> io::Result<()> {
        let root = home()?;
        let source = root.0.join("logic");
        let alias = root.0.join("visible");
        symlink(&source, &alias)?;
        for len in [0, 7, 32767, 32768, 32769, 131072, 7] {
            let data = vec![len as u8; len];
            fs::write(&source, &data)?;
            let (stamp, pin) = measure(&source, &alias)?;
            assert_eq!(pin, file_digest(&source)?);
            assert_eq!(pin, digest(&data));
            assert_eq!(stamp, Stamp::from(&source.symlink_metadata()?));
            assert_eq!(measure(&source, &source)?, (stamp, pin));
        }
        Ok(())
    }

    #[test]
    fn deny_wrong_name_type_parent_or_link_count() -> io::Result<()> {
        let root = home()?;
        let bare = root.0.join("real");
        fs::create_dir(&bare)?;
        let target = bare.join("logic");
        let copy = bare.join("copy");
        let alias = root.0.join("linked");
        let parent = root.0.join("indirect");
        fs::write(&target, b"authorized")?;
        fs::copy(&target, &copy)?;
        symlink(&target, &alias)?;
        symlink(&bare, &parent)?;
        assert!(measure(&target, &copy).is_err());
        assert!(measure(&copy, &alias).is_err());
        assert!(measure(&alias, &alias).is_err());
        assert!(measure(&parent.join("logic"), &alias).is_err());
        assert!(measure(&bare, &bare).is_err());
        assert!(measure(&target, &bare).is_err());
        assert!(measure(&target, &bare.join("unknown")).is_err());
        fs::hard_link(&target, bare.join("second"))?;
        assert!(measure(&target, &alias).is_err());
        Ok(())
    }

    #[test]
    fn deny_rebound_visible_path_or_moved_producer() -> io::Result<()> {
        let root = home()?;
        let target = root.0.join("logic");
        let other = root.0.join("other");
        let view = root.0.join("view");
        fs::write(&target, b"first")?;
        fs::copy(&target, &other)?;
        symlink(&target, &view)?;
        let open = Bound::open(&target, &view)?;
        fs::remove_file(&view)?;
        symlink(&other, &view)?;
        assert!(open.digest().is_err());
        fs::remove_file(&view)?;
        symlink(&target, &view)?;
        let open = Bound::open(&target, &view)?;
        fs::rename(&target, root.0.join("prior"))?;
        fs::rename(&other, &target)?;
        assert!(open.digest().is_err());
        Ok(())
    }
}
