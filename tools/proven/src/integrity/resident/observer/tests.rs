use super::*;
use std::fs;
use std::io::Cursor;
use std::os::unix::fs::{FileExt, PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "observer-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        Self(root.canonicalize().unwrap())
    }

    fn image(&self) -> PathBuf {
        let path = self.0.join("python");
        fs::write(&path, vec![17; BLOCK * 2 + 1]).unwrap();
        path
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn exact_bytes_even_when_metadata_is_identical() {
    let bytes = vec![37; 2 * BLOCK + 1];
    compare(&mut bytes.as_slice(), &bytes).unwrap();
    for at in [0, BLOCK - 1, BLOCK, BLOCK + 1, bytes.len() - 1] {
        let mut changed = bytes.clone();
        changed[at] ^= 1;
        assert!(compare(&mut changed.as_slice(), &bytes).is_err());
    }
    let mut extra = bytes.clone();
    extra.push(0);
    assert!(compare(&mut extra.as_slice(), &bytes).is_err());
    for end in [0, BLOCK, bytes.len() - 1] {
        assert!(compare(&mut &bytes[..end], &bytes).is_err());
    }
    let mut exact = Cursor::new(&bytes);
    compare(&mut exact, &bytes).unwrap();
    assert_eq!(exact.position(), bytes.len() as u64);
}

#[test]
fn reads_each_live_byte_and_refuses_a_wrong_image_without_enrollment() {
    let root = Temp::new();
    let path = root.image();
    let other = root.0.join("another");
    fs::copy(&path, &other).unwrap();
    let mut state = Interpreter::default();
    assert!(state.observe(&path, &other).is_err());
    assert!(state.0.get().is_none());
    let hash = file_digest(&path).unwrap();
    for _ in 0..2 {
        assert_eq!(state.observe(&path, &path).unwrap(), hash);
    }
    assert!(state.observe(&path, &other).is_err());
    // Directly corrupt the reference bytes, leaving all file metadata and
    // the expected SHA unchanged. A stamp-only hit must never succeed.
    state.0.get_mut().unwrap().image[BLOCK] ^= 1;
    assert!(state.observe(&path, &path).is_err());
    state.0.get_mut().unwrap().image[BLOCK] ^= 1;
    state.0.get_mut().unwrap().mount ^= 1;
    assert!(state.observe(&path, &path).is_err());
}

#[test]
fn different_inode_hard_link_symlink_mode_or_rewrite_rejected() {
    for case in 0..7 {
        let temp = Temp::new();
        let path = temp.image();
        let other = temp.0.join("other");
        let state = Interpreter::default();
        let expected = state.observe(&path, &path).unwrap();
        match case {
            0 => {
                fs::rename(&path, &other).unwrap();
                fs::copy(&other, &path).unwrap();
                assert_eq!(file_digest(&path).unwrap(), expected);
            }
            1 => fs::hard_link(&path, &other).unwrap(),
            2 => {
                fs::rename(&path, &other).unwrap();
                symlink(&other, &path).unwrap();
            }
            3 => fs::set_permissions(&path, fs::Permissions::from_mode(0o500)).unwrap(),
            4 => File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .write_all_at(&[18], BLOCK as u64)
                .unwrap(),
            5 => File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_len(0)
                .unwrap(),
            6 => File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_len(LIMIT + 1)
                .unwrap(),
            _ => unreachable!(),
        }
        assert!(state.observe(&path, &path).is_err(), "case {case}");
        assert_eq!(state.0.get().unwrap().hash, expected);
    }
}

#[test]
fn no_reference_for_oversized_input() {
    let temp = Temp::new();
    let path = temp.image();
    let state = Interpreter::default();
    File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(LIMIT + 1)
        .unwrap();
    assert_eq!(
        state.observe(&path, &path).unwrap(),
        file_digest(&path).unwrap()
    );
    assert!(state.0.get().is_none());
}
