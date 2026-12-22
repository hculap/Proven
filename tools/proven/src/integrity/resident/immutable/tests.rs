//! Local inert files and procfs reads for our own open descriptors. These
//! tests never mount anything, launch a program or issue an SDK witness.
use super::*;
use crate::integrity::{Manifest, digest};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

struct Fixture {
    root: PathBuf,
    fs: Filesystem,
    origin: Origin,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "sdk-stamps-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let root = root.canonicalize().unwrap();
        for path in [MANIFEST, CLI, BAZEL, RATTLE] {
            let item = root.join(path);
            fs::create_dir_all(item.parent().unwrap()).unwrap();
            fs::write(&item, path).unwrap();
            fs::set_permissions(item, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let held = File::open(&root).unwrap();
        let fs = Filesystem {
            mount: mount_id(&held).unwrap(),
            device: held.metadata().unwrap().dev(),
        };
        let origin = Origin {
            version: env!("CARGO_PKG_VERSION").into(),
            source_revision: "a".repeat(40),
            rattle_revision: "b".repeat(40),
            bootstrap_run: 1,
            bootstrap_lock_sha256: "c".repeat(64),
            compiler_sha256: digest(RATTLE.as_bytes()),
            bazel_sha256: digest(BAZEL.as_bytes()),
            cargo_lock_sha256: "d".repeat(64),
        };
        Self { root, fs, origin }
    }

    fn images(&self) -> Images {
        Images::capture(
            &self.root,
            self.fs,
            &digest(MANIFEST.as_bytes()),
            &digest(CLI.as_bytes()),
            &self.origin,
        )
        .unwrap()
    }

    fn custody(&self) -> Custody {
        Custody {
            process: std::process::id(),
            user: (1, 1),
            executable: File::open(self.root.join(CLI)).unwrap(),
            mount: Mount {
                root: File::open(&self.root).unwrap(),
                namespace: File::open(&self.root).unwrap(),
                id: self.fs.mount,
                record: String::new(),
            },
            images: None,
            observer: Default::default(),
        }
    }
}

#[test]
fn same_name_and_bytes_with_different_inode_are_rejected() {
    for name in [MANIFEST, CLI, BAZEL, RATTLE] {
        let f = Fixture::new();
        let images = f.images();
        images.check(&f.root, f.fs).unwrap();
        let path = f.root.join(name);
        let old = f.root.join("retired");
        fs::rename(&path, &old).unwrap();
        fs::copy(&old, &path).unwrap();
        assert_eq!(file_digest(&path).unwrap(), file_digest(&old).unwrap());
        assert_ne!(
            path.metadata().unwrap().ino(),
            old.metadata().unwrap().ino()
        );
        assert!(images.check(&f.root, f.fs).is_err());
    }
}

#[test]
fn filesystem_and_mount_must_both_match_the_held_descriptor() {
    let f = Fixture::new();
    let images = f.images();
    let mut held = f.custody().mount;
    assert_eq!(Filesystem::held(&held).unwrap(), f.fs);
    held.id ^= 1;
    assert!(Filesystem::held(&held).is_err());
    for wrong in [
        Filesystem {
            mount: f.fs.mount ^ 1,
            ..f.fs
        },
        Filesystem {
            device: f.fs.device ^ 1,
            ..f.fs
        },
    ] {
        assert!(images.check(&f.root, wrong).is_err());
        assert!(Stamp::read(&f.root.join(MANIFEST), wrong).is_err());
    }
}

#[test]
fn no_indirection_or_metadata_drift() {
    for kind in ["rename", "hardlink", "symlink", "write", "chmod"] {
        let f = Fixture::new();
        let images = f.images();
        let path = f.root.join(BAZEL);
        let other = f.root.join("other");
        match kind {
            "rename" => fs::rename(&path, &other).unwrap(),
            "hardlink" => fs::hard_link(&path, &other).unwrap(),
            "symlink" => {
                fs::rename(&path, &other).unwrap();
                symlink(&other, &path).unwrap();
            }
            "write" => fs::write(&path, b"wrong bytes").unwrap(),
            _ => fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap(),
        }
        assert!(images.check(&f.root, f.fs).is_err(), "{kind}");
    }
}

#[test]
fn fixed_roster_and_digest_mapping_only() {
    let f = Fixture::new();
    let mut images = f.images();
    for (role, path) in [
        (Source::Manifest, MANIFEST),
        (Source::Cli, CLI),
        (Source::Bazel, BAZEL),
        (Source::Compiler, RATTLE),
    ] {
        assert_eq!(
            images.digest(role),
            file_digest(&f.root.join(path)).unwrap()
        );
        assert_eq!(
            Source::program(&f.root, &f.root.join(path)).is_ok(),
            matches!(role, Source::Bazel | Source::Compiler),
        );
    }
    for wrong in [
        "bin//bazel",
        "bin/../bin/bazel",
        "bin/proven",
        "bin/java",
        "/work/guest/hello",
        "/operator/python/bin/python3.12",
    ] {
        assert!(
            Source::program(&f.root, &f.root.join(wrong)).is_err(),
            "{wrong}"
        );
    }
    images.files.swap(2, 3);
    assert!(images.check(&f.root, f.fs).is_err());
    images.files.swap(2, 3);
    images.files[1].source = Source::Bazel;
    assert!(images.check(&f.root, f.fs).is_err());
    assert!(Images::capture(&f.root, f.fs, "", &digest(b"cli"), &f.origin).is_err());
}

#[test]
fn unregistered_paths_are_rehashed_and_mismatch_spends_session() {
    let f = Fixture::new();
    let custody = f.custody();
    assert_eq!(
        custody.digest(&f.root, Source::Manifest).unwrap(),
        digest(MANIFEST.as_bytes())
    );
    fs::write(f.root.join(MANIFEST), b"changed").unwrap();
    assert_eq!(
        custody.digest(&f.root, Source::Manifest).unwrap(),
        digest(b"changed")
    );
    let session = Session(
        Mutex::new(super::super::VerifiedSdk {
            root: f.root.clone(),
            pin: "test",
            verified: Manifest {
                format: 1,
                target: crate::integrity::TARGET.to_owned(),
                origin: f.origin.clone(),
                entries: Default::default(),
            },
            custody: Some(custody),
            witness: None,
        }),
        false,
    );
    assert!(
        session
            .check_tool(
                &f.root,
                "other",
                &f.root.join(BAZEL),
                &f.origin.bazel_sha256
            )
            .is_err()
    );
    assert!(session.0.lock().unwrap().custody.is_none());
    assert!(session.verify(&f.root, "test").is_err());
}

#[test]
fn cli_measurement_requires_live_independent_enrollment() {
    let f = Fixture::new();
    for (flag, name) in [(true, CLI), (false, CLI), (true, BAZEL)] {
        let mut custody = f.custody();
        custody.images = Some(f.images());
        custody.check_images(&f.root).unwrap();
        let session = Session(
            Mutex::new(super::super::VerifiedSdk {
                root: f.root.clone(),
                pin: "test",
                verified: Manifest {
                    format: 1,
                    target: crate::integrity::TARGET.to_owned(),
                    origin: f.origin.clone(),
                    entries: Default::default(),
                },
                custody: Some(custody),
                witness: None,
            }),
            flag,
        );
        assert!(session.measured_cli(&f.root.join(name)).is_err());
        assert!(session.0.lock().unwrap().custody.is_none());
        assert!(session.measured_cli(&f.root.join(CLI)).is_err());
    }
}

#[test]
fn matching_inert_stamps_do_not_establish_live_custody() {
    let f = Fixture::new();
    let mut custody = f.custody();
    custody.images = Some(f.images());
    custody.check_images(&f.root).unwrap();
    // The test fixture has neither an authenticated read-only SDK mount
    // nor the enrolled process. Even a matching stamp cannot return a pin.
    for source in [
        Source::Manifest,
        Source::Cli,
        Source::Bazel,
        Source::Compiler,
    ] {
        assert!(custody.digest(&f.root, source).is_err());
    }
}

#[test]
fn every_recorded_metadata_field_is_compared() {
    let f = Fixture::new();
    let mut images = f.images();
    let original = images.files[1].stamp;
    for changed in [
        Stamp {
            inode: original.inode ^ 1,
            ..original
        },
        Stamp {
            length: original.length ^ 1,
            ..original
        },
        Stamp {
            mode: original.mode ^ 1,
            ..original
        },
        Stamp {
            uid: original.uid ^ 1,
            ..original
        },
        Stamp {
            gid: original.gid ^ 1,
            ..original
        },
        Stamp {
            changed: (original.changed.0, original.changed.1 ^ 1),
            ..original
        },
        Stamp {
            modified: (original.modified.0, original.modified.1 ^ 1),
            ..original
        },
    ] {
        images.files[1].stamp = changed;
        assert!(images.check(&f.root, f.fs).is_err());
    }
}

#[test]
fn matched_images_without_a_live_witness_cannot_skip_a_bundle_read() {
    let f = Fixture::new();
    let mut custody = f.custody();
    custody.images = Some(f.images());
    let session = Session(
        Mutex::new(super::super::VerifiedSdk {
            root: f.root.clone(),
            pin: "test",
            verified: Manifest {
                format: 1,
                target: crate::integrity::TARGET.to_owned(),
                origin: f.origin.clone(),
                entries: Default::default(),
            },
            custody: Some(custody),
            witness: None,
        }),
        true,
    );
    for _ in 0..2 {
        assert!(
            session
                .check_bundle::<()>(&f.root, "test", &f.root.join("share"), |_| {
                    panic!("inventory opened without verified custody")
                })
                .is_err()
        );
        assert!(session.0.lock().unwrap().custody.is_none());
    }
}
