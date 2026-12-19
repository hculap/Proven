//! Test fixtures for inventory checks only. These headers are never executable
//! application, compiler, verifier or SDK acceptance evidence.
use proven::integrity::{BAZEL, MANIFEST, Manifest, Origin, RATTLE, digest, file_digest, measure};
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

static NEXT: AtomicU32 = AtomicU32::new(0);

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("proven-{}-{id}", std::process::id()));
        fs::create_dir(&root).unwrap();
        for path in [RATTLE, BAZEL] {
            let file = root.join(path);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            let mut elf = [0; 20];
            elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
            elf[16..20].copy_from_slice(&[2, 0, 62, 0]);
            fs::write(&file, elf).unwrap();
            fs::set_permissions(&file, fs::Permissions::from_mode(0o555)).unwrap();
        }
        fs::create_dir_all(root.join("share/locks")).unwrap();
        for filename in ["compiler.lock.json", "Cargo.lock"] {
            fs::write(root.join("share/locks").join(filename), filename).unwrap();
        }
        symlink("bazel", root.join("bin/link")).unwrap();
        Self(root)
    }
    fn origin(&self) -> Origin {
        Origin {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            source_revision: "a".repeat(40),
            rattle_revision: "1".repeat(40),
            bootstrap_run: 1,
            bootstrap_lock_sha256: digest(b"compiler.lock.json"),
            cargo_lock_sha256: digest(b"Cargo.lock"),
            compiler_sha256: file_digest(&self.0.join(RATTLE)).unwrap(),
            bazel_sha256: file_digest(&self.0.join(BAZEL)).unwrap(),
        }
    }
    fn seal(&self) -> String {
        let data = Manifest::from_staging(&self.0, self.origin())
            .unwrap()
            .bytes()
            .unwrap();
        fs::write(self.0.join(MANIFEST), &data).unwrap();
        digest(&data)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
#[test]
fn standard_hash() {
    assert_eq!(
        digest(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}
#[test]
fn relocation_is_stable() {
    let a = Fixture::new();
    let b = Fixture::new();
    let hash = a.seal();
    assert_eq!(hash, b.seal());
    assert_eq!(
        Manifest::verify(&a.0, &hash).unwrap(),
        Manifest::verify(&b.0, &hash).unwrap()
    );
}
#[test]
fn reject_changed_compiler_even_if_it_keeps_its_elf_header() {
    let f = Fixture::new();
    let hash = f.seal();
    let path = f.0.join(RATTLE);
    let mut bytes = fs::read(&path).unwrap();
    bytes.push(1);
    fs::remove_file(&path).unwrap();
    fs::write(&path, bytes).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o555)).unwrap();
    assert!(
        Manifest::verify(&f.0, &hash)
            .unwrap_err()
            .to_string()
            .contains(RATTLE)
    );
    // Updating the inventory alongside the substituted tool must not suffice.
    assert_ne!(hash, f.seal());
    assert!(Manifest::verify(&f.0, &hash).is_err());
}
#[test]
fn reject_invalid_origin() {
    let f = Fixture::new();
    let mut o = f.origin();
    o.compiler_sha256 = digest(b"foreign");
    assert!(Manifest::from_staging(&f.0, o).is_err());
    let mut o = f.origin();
    o.version.push_str("-other");
    assert!(Manifest::from_staging(&f.0, o).is_err());
    let mut o = f.origin();
    o.bootstrap_lock_sha256 = digest(b"unrelated");
    assert!(Manifest::from_staging(&f.0, o).is_err());
}
#[test]
fn detect_inserted_override_and_removed_lock() {
    let f = Fixture::new();
    let hash = f.seal();
    let rc = f.0.join("lib/upstream/rattle/user.bazelrc");
    fs::write(&rc, b"build --define checked=take").unwrap();
    assert!(Manifest::verify(&f.0, &hash).is_err());
    fs::remove_file(rc).unwrap();
    Manifest::verify(&f.0, &hash).unwrap();
    fs::remove_file(f.0.join("share/locks/Cargo.lock")).unwrap();
    assert!(Manifest::verify(&f.0, &hash).is_err());
}
#[test]
fn reject_links_outside_or_substituted_for_regular_files() {
    let f = Fixture::new();
    let hash = f.seal();
    symlink("../..", f.0.join("bin/escape")).unwrap();
    assert!(measure(&f.0).is_err());
    fs::remove_file(f.0.join("bin/escape")).unwrap();
    let path = f.0.join(BAZEL);
    fs::remove_file(&path).unwrap();
    symlink("../lib/upstream/rattle/build/rattle", &path).unwrap();
    assert!(Manifest::verify(&f.0, &hash).is_err());
    assert!(file_digest(&path).is_err());
}
#[test]
fn reject_retargeted_links_and_permissions() {
    let f = Fixture::new();
    let hash = f.seal();
    let path = f.0.join("bin/link");
    fs::remove_file(&path).unwrap();
    symlink("../lib/upstream/rattle/build/rattle", &path).unwrap();
    assert!(Manifest::verify(&f.0, &hash).is_err());
    let hash = f.seal();
    fs::set_permissions(f.0.join(RATTLE), fs::Permissions::from_mode(0o444)).unwrap();
    assert!(Manifest::verify(&f.0, &hash).is_err());
}
