//! Inert files only. No test creates a witness or launches an SDK tool.
use super::*;
use crate::integrity::resident::{Custody, Mount, VerifiedSdk, mount_id};
use crate::integrity::{BAZEL, CLI, MANIFEST, Origin, digest, file_digest};
use std::fs::{self, File};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::Mutex;

const CHECKER: &str = "share/checker/program";
const TOOL: &str = "bin/other";

struct Fixture {
    root: PathBuf,
    manifest: Manifest,
    pin: String,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "sdk-diagnostic-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let mut header = [0; 20];
        header[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        header[16..].copy_from_slice(&[2, 0, 62, 0]);
        for relative in [
            CLI,
            BAZEL,
            RATTLE,
            TOOL,
            CHECKER,
            "share/locks/Cargo.lock",
            "share/locks/compiler.lock.json",
        ] {
            let path = root.join(relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, header).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let origin = Origin {
            version: env!("CARGO_PKG_VERSION").into(),
            source_revision: "a".repeat(40),
            rattle_revision: "b".repeat(40),
            bootstrap_run: 1,
            bootstrap_lock_sha256: digest(&header),
            compiler_sha256: digest(&header),
            bazel_sha256: digest(&header),
            cargo_lock_sha256: digest(&header),
        };
        let manifest = Manifest::from_staging(&root, origin).unwrap();
        let bytes = manifest.bytes().unwrap();
        let pin = digest(&bytes);
        fs::write(root.join(MANIFEST), bytes).unwrap();
        Self {
            root,
            manifest,
            pin,
        }
    }

    fn compare(&self, compiler_digest: &str) -> io::Result<()> {
        let mut observed = scan_bin(&self.root, || file_digest(&self.root.join(BAZEL)))?;
        observed.extend(Manifest::development_area(&self.root, "share")?);
        self.manifest
            .check_development(&self.root.join(RATTLE), &observed, compiler_digest)
    }

    fn unwitnessed(&self, sealed: bool) -> Session {
        let root = File::open(&self.root).unwrap();
        let mount = Mount {
            id: mount_id(&root).unwrap(),
            root,
            namespace: File::open(&self.root).unwrap(),
            record: String::new(),
        };
        Session(
            Mutex::new(VerifiedSdk {
                root: self.root.clone(),
                pin: "test",
                verified: self.manifest.clone(),
                custody: Some(Custody {
                    process: std::process::id(),
                    user: (1, 1),
                    executable: File::open(self.root.join(CLI)).unwrap(),
                    mount,
                    images: None,
                    observer: Default::default(),
                }),
                witness: None,
            }),
            sealed,
        )
    }
}

#[test]
fn no_diagnostic_reuse_from_flags_or_a_stale_request() {
    let f = Fixture::new();
    for (sealed, path, pin) in [
        (false, f.root.clone(), "test"),
        (true, f.root.clone(), "test"),
        (true, f.root.join("other"), "test"),
        (true, f.root.clone(), "other"),
    ] {
        let session = f.unwitnessed(sealed);
        assert!(session.verify_development(&path, pin).is_err());
        assert!(session.0.lock().unwrap().custody.is_none());
        assert!(session.verify_development(&f.root, "test").is_err());
        assert!(session.verify(&f.root, "test").is_err());
    }
}

#[test]
fn every_diagnostic_rechecks_non_image_inputs_and_inventory() {
    let f = Fixture::new();
    let compiler = &f.manifest.origin.compiler_sha256;
    f.compare(compiler).unwrap();
    Manifest::verify_development(&f.root, &f.pin).unwrap();
    for relative in [TOOL, CHECKER, BAZEL, "share/locks/Cargo.lock"] {
        let path = f.root.join(relative);
        let before = fs::read(&path).unwrap();
        let mut changed = before.clone();
        changed[9] ^= 1;
        fs::write(&path, changed).unwrap();
        assert!(f.compare(compiler).is_err(), "{relative}");
        assert!(Manifest::verify_development(&f.root, &f.pin).is_err());
        fs::write(&path, before).unwrap();
        f.compare(compiler).unwrap();
    }
    let extra = f.root.join("share/unexpected");
    fs::write(&extra, "extra").unwrap();
    assert!(f.compare(compiler).is_err());
    fs::remove_file(extra).unwrap();
    fs::remove_file(f.root.join(TOOL)).unwrap();
    assert!(f.compare(compiler).is_err());
    symlink("../share/checker/program", f.root.join(TOOL)).unwrap();
    assert!(f.compare(compiler).is_err());
}

#[test]
fn current_compiler_requires_its_digest_path_and_permissions() {
    let f = Fixture::new();
    let file = f.root.join(RATTLE);
    let compiler = file_digest(&file).unwrap();
    assert!(f.compare(&digest(b"wrong image")).is_err());
    for mode in [0o600, 0o4700, 0o2700] {
        fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
        assert!(f.compare(&compiler).is_err());
    }
    fs::set_permissions(&file, fs::Permissions::from_mode(0o700)).unwrap();
    f.compare(&compiler).unwrap();
    let moved = file.with_extension("other");
    fs::rename(&file, &moved).unwrap();
    symlink(moved, file).unwrap();
    assert!(f.compare(&compiler).is_err());
    assert!(Manifest::verify_development(&f.root, &f.pin).is_err());
}

#[test]
fn only_the_exact_verified_bazel_image_can_use_the_sealed_measurement() {
    let f = Fixture::new();
    let compiler = &f.manifest.origin.compiler_sha256;
    let mut wrong = scan_bin(&f.root, || Ok(digest(b"wrong bazel"))).unwrap();
    wrong.extend(Manifest::development_area(&f.root, "share").unwrap());
    assert!(
        f.manifest
            .check_development(&f.root.join(RATTLE), &wrong, compiler)
            .is_err()
    );
    let like_bazel = f.root.join("bin/tools/bazel");
    fs::create_dir_all(like_bazel.parent().unwrap()).unwrap();
    fs::write(&like_bazel, b"nested").unwrap();
    fs::write(f.root.join("bin/bazel.orig"), b"sibling").unwrap();
    let counts = std::cell::Cell::new(0);
    let sealed = scan_bin(&f.root, || {
        counts.set(counts.get() + 1);
        Ok(f.manifest.origin.bazel_sha256.clone())
    })
    .unwrap();
    assert_eq!(counts.get(), 1);
    assert_eq!(sealed, Manifest::development_area(&f.root, "bin").unwrap());
    assert!(scan_bin(&f.root, || Err(bad("custody lost"))).is_err());
    fs::set_permissions(f.root.join(BAZEL), fs::Permissions::from_mode(0o4700)).unwrap();
    assert!(scan_bin(&f.root, || panic!("privileged image")).is_err());
}
