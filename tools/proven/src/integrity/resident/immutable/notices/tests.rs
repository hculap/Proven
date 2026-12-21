//! Inert files on the local test filesystem. No live seal is issued here.
use super::*;
use crate::integrity::{digest, resident::mount_id};
use std::fs::File;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

struct Fixture {
    root: PathBuf,
    fs: Filesystem,
    names: Inventory,
    file: PathBuf,
    key: String,
    other: PathBuf,
    notices: Notices,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn entry(sha256: String) -> Entry {
    Entry::File {
        sha256,
        executable: false,
    }
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "sdk-notices-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let held = File::open(&root).unwrap();
        let fs = Filesystem {
            mount: mount_id(&held).unwrap(),
            device: held.metadata().unwrap().dev(),
        };
        let key = format!("{PREFIX}{}", digest(b"notice"));
        let file = root.join(&key);
        let other = root.join("share/projects.json");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, b"notice").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&other, b"active").unwrap();
        Self {
            root,
            fs,
            names: Inventory::from([
                (key.clone(), entry(digest(b"notice"))),
                ("share/projects.json".into(), entry(digest(b"active"))),
            ]),
            file,
            key,
            other,
            notices: Notices::default(),
        }
    }

    fn observe(&self, check: impl FnOnce(&Measure<'_>) -> io::Result<()>) -> io::Result<()> {
        self.notices
            .observe(&self.root, self.fs, &self.names, check)?
    }

    fn verify(&self) -> io::Result<()> {
        self.observe(|measure| {
            for path in [&self.file, &self.other] {
                let name = path.strip_prefix(&self.root).unwrap().to_str().unwrap();
                let hash = measure(
                    path,
                    name.strip_prefix("share/").unwrap(),
                    &path.symlink_metadata()?,
                )?;
                if self.names[name] != entry(hash) {
                    return Err(bad("inventory mismatch"));
                }
            }
            Ok(())
        })
    }
}

#[test]
fn only_an_exact_nonexecutable_content_addressed_notice_is_eligible() {
    let sha = digest(b"notice");
    let file = entry(sha.clone());
    let path = format!("{PREFIX}{sha}");
    assert_eq!(notice(&path, &file), Some(sha.as_str()));
    for wrong in [
        format!("share/{sha}"),
        format!("{PREFIX}nested/{sha}"),
        format!("{path}.txt"),
        format!("{PREFIX}{}", sha.to_uppercase()),
        "share/notices/ASSUMPTIONS.md".into(),
    ] {
        assert!(notice(&wrong, &file).is_none());
    }
    for wrong in [
        Entry::Directory,
        Entry::Link {
            target: sha.clone(),
        },
        entry(digest(b"other")),
        Entry::File {
            sha256: sha.clone(),
            executable: true,
        },
    ] {
        assert!(notice(&path, &wrong).is_none());
    }
}

#[test]
fn first_hash_and_current_bytes_of_every_other_file_are_required() {
    let f = Fixture::new();
    fs::write(&f.file, b"change").unwrap();
    assert!(f.verify().is_err());
    assert!(f.notices.0.get().is_none());
    let f = Fixture::new();
    f.verify().unwrap();
    let original = f.notices.0.get().unwrap().clone();
    assert_eq!(original.len(), 1);
    fs::write(&f.other, b"edited").unwrap();
    assert!(f.verify().is_err());
    assert_eq!(original, *f.notices.0.get().unwrap());
    f.observe(|measure| {
        assert_eq!(
            measure(&f.other, "projects.json", &f.other.metadata()?)?,
            digest(b"edited")
        );
        Ok(())
    })
    .unwrap();
}

#[test]
fn a_new_inventory_cannot_replace_the_original_stamps() {
    for case in [
        "bytes", "length", "mode", "inode", "indirect", "link", "remove", "roster", "stamp",
    ] {
        let mut f = Fixture::new();
        let held = File::open(&f.file).unwrap();
        // This fixture is writable. Force a distinct modification time for
        // an equal-length edit even inside one filesystem clock tick. Only
        // the sealed read-only mount can exclude edits with identical stamps.
        if case == "bytes" {
            held.set_modified(std::time::UNIX_EPOCH).unwrap();
        }
        f.verify().unwrap();
        let original = f.notices.0.get().unwrap().clone();
        match case {
            "bytes" => {
                fs::write(&f.file, b"change").unwrap();
                assert_ne!(
                    held.metadata().unwrap().modified().unwrap(),
                    std::time::UNIX_EPOCH
                );
                assert_eq!(held.metadata().unwrap().len(), b"notice".len() as u64);
            }
            "length" => fs::write(&f.file, b"longer notice").unwrap(),
            "mode" => fs::set_permissions(&f.file, fs::Permissions::from_mode(0o640)).unwrap(),
            "inode" => {
                let replacement = f.root.join("new");
                fs::write(&replacement, b"notice").unwrap();
                fs::set_permissions(&replacement, fs::Permissions::from_mode(0o600)).unwrap();
                fs::rename(replacement, &f.file).unwrap();
                assert_ne!(
                    held.metadata().unwrap().ino(),
                    f.file.metadata().unwrap().ino()
                );
            }
            "indirect" => {
                fs::remove_file(&f.file).unwrap();
                symlink(&f.other, &f.file).unwrap();
            }
            "link" => fs::hard_link(&f.file, f.root.join("alias")).unwrap(),
            "remove" => fs::remove_file(&f.file).unwrap(),
            "roster" => {
                f.names.remove(&f.key);
            }
            "stamp" => held.set_modified(std::time::UNIX_EPOCH).unwrap(),
            _ => unreachable!(),
        }
        for _ in 0..2 {
            assert!(f.verify().is_err(), "{case}");
            assert_eq!(original, *f.notices.0.get().unwrap());
        }
    }
}

#[test]
fn verify_observed_metadata_and_check_again_after_the_walk() {
    let f = Fixture::new();
    f.verify().unwrap();
    let name = f.key.strip_prefix("share/").unwrap();
    f.observe(|measure| {
        assert!(measure(&f.file, name, &f.other.metadata()?).is_err());
        assert!(measure(&f.other, name, &f.file.metadata()?).is_err());
        Ok(())
    })
    .unwrap();
    assert!(
        f.observe(|measure| {
            assert_eq!(
                measure(&f.file, name, &f.file.metadata()?)?,
                digest(b"notice")
            );
            fs::write(&f.file, b"changed during walk")?;
            Ok(())
        })
        .is_err()
    );
    assert!(f.verify().is_err());
}

#[test]
fn a_different_mount_or_device_is_never_an_inventory_hit() {
    for key in ["mount", "device"] {
        let mut f = Fixture::new();
        f.verify().unwrap();
        if key == "mount" {
            f.fs.mount += 1;
        } else {
            f.fs.device += 1;
        }
        assert!(f.verify().is_err());
    }
}
