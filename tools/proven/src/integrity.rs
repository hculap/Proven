//! Evidence shared by the SDK packager and the installed host code.
//!
//! The externally authenticated executable pins the manifest's digest. A new
//! digest supplied by the file being checked is never a trust anchor. Installed
//! SDK inputs are immutable for the duration of a run.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, OnceLock};

pub mod resident;

pub const TARGET: &str = "x86_64-linux-v3";
pub const RATTLE: &str = "lib/upstream/rattle/build/rattle";
pub const BAZEL: &str = "bin/bazel";
pub const MANIFEST: &str = "sdk.lock.json";
pub const CLI: &str = "bin/proven";

fn bad(reason: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason.into())
}

pub fn digest(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

pub fn is_digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// Hash only a direct regular file. Source roots and parents are separately
/// inspected during traversal and are private immutable snapshots.
pub fn file_digest(path: &Path) -> io::Result<String> {
    let before = path.symlink_metadata()?;
    if !before.is_file() {
        return Err(bad(format!(
            "expected a regular file at {}",
            path.display()
        )));
    }
    let mut f = File::open(path)?;
    digest_open_file(path, &before, &mut f)
}

/// Read a newly opened handle at offset zero. The caller must establish
/// the direct name and retain its metadata through the complete read.
pub(crate) fn digest_open_file(
    path: &Path,
    before: &fs::Metadata,
    f: &mut File,
) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = [0; 32768];
    let mut size = 0;
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                size += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let after = f.metadata()?;
    if !after.is_file()
        || before.len() != size
        || after.len() != size
        || before.modified()? != after.modified()?
    {
        return Err(bad(format!(
            "input changed while reading {}",
            path.display()
        )));
    }
    Ok(format!("{:x}", hasher.finalize()))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum Entry {
    File { sha256: String, executable: bool },
    Directory,
    Link { target: String },
}

pub type Inventory = BTreeMap<String, Entry>;

fn text(path: &Path) -> io::Result<&str> {
    path.to_str()
        .filter(|s| !s.chars().any(|c| c.is_control()))
        .ok_or_else(|| bad(format!("non-portable path {}", path.display())))
}

fn walk(
    root: &Path,
    current: &Path,
    inventory: &mut Inventory,
    measure: &impl Fn(&Path) -> io::Result<String>,
) -> io::Result<()> {
    for entry in fs::read_dir(current)? {
        let path = entry?.path();
        let name = text(
            path.strip_prefix(root)
                .map_err(|_| bad("unexpected SDK entry"))?,
        )?;
        let meta = path.symlink_metadata()?;
        if matches!(name, MANIFEST | CLI) {
            if !meta.is_file() {
                return Err(bad(format!("{name} must be a regular file")));
            }
            // The executable pins the manifest, and an external release
            // digest authenticates the executable, avoiding a hash cycle.
            continue;
        }
        let row = if meta.is_symlink() {
            let link = fs::read_link(&path)?;
            if link.is_absolute() || !path.canonicalize()?.starts_with(root) {
                return Err(bad(format!("link escapes the installed SDK at {name}")));
            }
            Entry::Link {
                target: text(&link)?.to_owned(),
            }
        } else if meta.is_dir() {
            walk(root, &path, inventory, measure)?;
            Entry::Directory
        } else if meta.is_file() {
            let mode = meta.permissions().mode();
            if mode & 0o6000 != 0 {
                return Err(bad(format!("privileged file in SDK at {name}")));
            }
            Entry::File {
                sha256: measure(&path)?,
                executable: mode & 0o111 != 0,
            }
        } else {
            return Err(bad(format!("unexpected file type at {name}")));
        };
        if inventory.insert(name.to_owned(), row).is_some() {
            return Err(bad(format!("duplicate SDK entry at {name}")));
        }
    }
    Ok(())
}

pub fn measure(root: &Path) -> io::Result<Inventory> {
    measure_with(root, &file_digest)
}

fn measure_with(
    root: &Path,
    measure: &impl Fn(&Path) -> io::Result<String>,
) -> io::Result<Inventory> {
    if !root.symlink_metadata()?.is_dir() {
        return Err(bad("expected a direct SDK root directory"));
    }
    let root = root.canonicalize()?;
    let mut inventory = Inventory::new();
    walk(&root, &root, &mut inventory, measure)?;
    Ok(inventory)
}

/// The compiler lock comes from the successful, independently audited source
/// bootstrap. Only the small public identity fields are repeated here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Origin {
    pub version: String,
    pub source_revision: String,
    pub rattle_revision: String,
    pub bootstrap_run: u64,
    pub bootstrap_lock_sha256: String,
    pub compiler_sha256: String,
    pub bazel_sha256: String,
    pub cargo_lock_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Manifest {
    pub format: u8,
    pub target: String,
    pub origin: Origin,
    pub entries: Inventory,
}

pub fn check_elf(path: &Path) -> io::Result<()> {
    let meta = path.symlink_metadata()?;
    if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        return Err(bad(format!("executable missing at {}", path.display())));
    }
    check_elf_header(path)
}

/// Validate staged bytes before their owner grants execute permission.
pub fn check_elf_header(path: &Path) -> io::Result<()> {
    if !path.symlink_metadata()?.is_file() {
        return Err(bad(format!("not a regular file at {}", path.display())));
    }
    let mut head = [0; 20];
    File::open(path)?.read_exact(&mut head)?;
    if !head.starts_with(b"\x7fELF\x02\x01\x01") || !matches!(head[16..20], [2 | 3, 0, 62, 0]) {
        return Err(bad(format!("not an x86-64 ELF at {}", path.display())));
    }
    Ok(())
}

impl Manifest {
    fn check(&self, root: &Path) -> io::Result<()> {
        let o = &self.origin;
        let revision = |v: &str| {
            v.len() == 40
                && v.bytes()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        };
        if self.format != 1
            || self.target != TARGET
            || o.version != env!("CARGO_PKG_VERSION")
            || !revision(&o.source_revision)
            || !revision(&o.rattle_revision)
            || o.bootstrap_run == 0
            || ![
                &o.compiler_sha256,
                &o.bazel_sha256,
                &o.cargo_lock_sha256,
                &o.bootstrap_lock_sha256,
            ]
            .iter()
            .all(|d| is_digest(d))
        {
            return Err(bad("incompatible SDK or invalid bootstrap identity"));
        }
        for (name, expected) in [(RATTLE, &o.compiler_sha256), (BAZEL, &o.bazel_sha256)] {
            match self.entries.get(name) {
                Some(Entry::File {
                    sha256,
                    executable: true,
                }) if sha256 == expected => check_elf(&root.join(name))?,
                _ => return Err(bad(format!("untrusted tool {name}"))),
            }
        }
        for (name, expected) in [
            ("share/locks/compiler.lock.json", &o.bootstrap_lock_sha256),
            ("share/locks/Cargo.lock", &o.cargo_lock_sha256),
        ] {
            if !matches!(self.entries.get(name),Some(Entry::File{sha256,..}) if sha256==expected) {
                return Err(bad(format!("untrusted dependency lock {name}")));
            }
        }
        Ok(())
    }

    pub fn from_staging(root: &Path, origin: Origin) -> io::Result<Self> {
        let result = Manifest {
            format: 1,
            target: TARGET.to_owned(),
            origin,
            entries: measure(root)?,
        };
        result.check(root)?;
        Ok(result)
    }

    pub fn bytes(&self) -> io::Result<Vec<u8>> {
        let mut bytes = serde_json::to_vec(self)?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    fn authenticated(root: &Path, trusted_sha256: &str) -> io::Result<Self> {
        let path = root.join(MANIFEST);
        if !path.symlink_metadata()?.is_file() || !is_digest(trusted_sha256) {
            return Err(bad("untrusted SDK manifest"));
        }
        let bytes = fs::read(&path)?;
        if digest(&bytes) != trusted_sha256 {
            return Err(bad("SDK manifest differs from the trusted release"));
        }
        let result: Self = serde_json::from_slice(&bytes)?;
        result.check(root)?;
        Ok(result)
    }

    // Keep at most one parsed manifest for this process. Even a cache hit
    // reads and authenticates the installed file anew, then checks the
    // current tool headers. This stores no approval or measured file result.
    fn development_manifest(root: &Path, trusted_sha256: &str) -> io::Result<Arc<Self>> {
        static PARSED: OnceLock<(String, Arc<Manifest>)> = OnceLock::new();
        if let Some((pin, parsed)) = PARSED.get()
            && pin == trusted_sha256
        {
            if file_digest(&root.join(MANIFEST))? != *pin {
                return Err(bad("SDK manifest differs from the trusted release"));
            }
            parsed.check(root)?;
            return Ok(Arc::clone(parsed));
        }
        let parsed = Arc::new(Self::authenticated(root, trusted_sha256)?);
        let _ = PARSED.set((trusted_sha256.to_owned(), Arc::clone(&parsed)));
        Ok(parsed)
    }

    fn development_area(root: &Path, area: &str) -> io::Result<Inventory> {
        Self::development_entries(root, area, &file_digest)
    }

    fn development_entries(
        root: &Path,
        area: &str,
        measure: &impl Fn(&Path) -> io::Result<String>,
    ) -> io::Result<Inventory> {
        let mut observed = Inventory::new();
        let path = root.join(area);
        if !path.symlink_metadata()?.is_dir() {
            return Err(bad(format!("indirect SDK directory {area}")));
        }
        walk(root, &path, &mut observed, measure)?;
        Ok(observed)
    }

    /// Resolve MCP access and the exact installed inputs of a development
    /// trial. The trial runs from a private measured copy of the runfiles.
    /// A miss requires full verification before reading any build inputs.
    /// This capability deliberately cannot return a verified SDK Manifest.
    pub fn verify_development(root: &Path, trusted_sha256: &str) -> io::Result<()> {
        let compiler = root.join(RATTLE);
        if compiler.canonicalize()? != compiler {
            return Err(bad("indirect development compiler"));
        }
        let (signed, observed, executable) = std::thread::scope(|s| -> io::Result<_> {
            let exe = std::thread::Builder::new().spawn_scoped(s, || file_digest(&compiler))?;
            let bin = std::thread::Builder::new()
                .spawn_scoped(s, || Self::development_area(root, "bin"))?;
            let share = std::thread::Builder::new()
                .spawn_scoped(s, || Self::development_area(root, "share"))?;
            let signed = Self::development_manifest(root, trusted_sha256)?;
            let mut observed = bin.join().map_err(|_| bad("SDK bin worker stopped"))??;
            observed.extend(
                share
                    .join()
                    .map_err(|_| bad("SDK share worker stopped"))??,
            );
            Ok((
                signed,
                observed,
                exe.join()
                    .map_err(|_| bad("SDK compiler worker stopped"))??,
            ))
        })?;
        signed.check_development(&compiler, &observed, &executable)
    }

    fn check_development(
        &self,
        compiler: &Path,
        observed: &Inventory,
        executable: &str,
    ) -> io::Result<()> {
        let mut expected = Inventory::new();
        for prefix in ["share/", "bin/"] {
            for (name, entry) in self
                .entries
                .range(prefix.to_owned()..)
                .take_while(|(name, _)| name.starts_with(prefix))
            {
                expected.insert(name.clone(), entry.clone());
            }
        }
        verify_entries(&expected, observed)?;
        if compiler.canonicalize()? != compiler
            || executable != self.origin.compiler_sha256
            || compiler.metadata()?.permissions().mode() & 0o111 == 0
            || compiler.metadata()?.permissions().mode() & 0o6000 != 0
        {
            return Err(bad(
                "development SDK inputs differ from the trusted release",
            ));
        }
        Ok(())
    }

    pub fn verify(root: &Path, trusted_sha256: &str) -> io::Result<Self> {
        Self::verify_controlled(root, trusted_sha256, &|| Ok(()))
    }

    /// As [Self::verify]. Reading a whole installation takes many seconds, so
    /// the callback runs before every file. Its error ends the verification.
    pub fn verify_controlled(
        root: &Path,
        trusted_sha256: &str,
        poll: &dyn Fn() -> io::Result<()>,
    ) -> io::Result<Self> {
        let result = Self::authenticated(root, trusted_sha256)?;
        if digest(&result.bytes()?) != trusted_sha256 {
            return Err(bad("noncanonical SDK manifest"));
        }
        let actual = measure_with(root, &|path| {
            poll()?;
            file_digest(path)
        })?;
        verify_entries(&result.entries, &actual)?;
        Ok(result)
    }
}

fn verify_entries(signed: &Inventory, actual: &Inventory) -> io::Result<()> {
    if signed != actual {
        let mismatch = signed
            .keys()
            .chain(actual.keys())
            .find(|k| signed.get(*k) != actual.get(*k))
            .ok_or_else(|| bad("inconsistent SDK inventory"))?;
        return Err(bad(format!("SDK input changed at {mismatch}")));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Write a synthetic installation of five files. Return its manifest pin.
    pub(crate) fn installation(root: &Path) -> String {
        fs::create_dir(root).unwrap();
        let mut header = [0; 20];
        header[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        header[16..].copy_from_slice(&[2, 0, 62, 0]);
        for path in [RATTLE, BAZEL, LOCKFILE, BOOTSTRAP, CHECKER] {
            let file = root.join(path);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(&file, header).unwrap();
            fs::set_permissions(&file, fs::Permissions::from_mode(0o700)).unwrap();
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
        let raw = Manifest::from_staging(root, origin)
            .unwrap()
            .bytes()
            .unwrap();
        fs::write(root.join(MANIFEST), &raw).unwrap();
        digest(&raw)
    }

    const LOCKFILE: &str = "share/locks/Cargo.lock";
    const BOOTSTRAP: &str = "share/locks/compiler.lock.json";
    const CHECKER: &str = "share/checker/program";

    #[test]
    fn parsed_diagnostic_lock_never_authorizes_a_changed_installation() {
        let root = std::env::temp_dir().join(format!(
            "proven-lock-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let pin = installation(&root);
        Manifest::verify(&root, &pin).unwrap();
        // An interrupted read ends before the next file and verifies nothing.
        for allowed in 0..5 {
            let asked = std::cell::Cell::new(0);
            let result = Manifest::verify_controlled(&root, &pin, &|| {
                asked.set(asked.get() + 1);
                if asked.get() > allowed {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                Ok(())
            });
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
            assert_eq!(asked.get(), allowed + 1);
        }
        for path in [RATTLE, BAZEL, CHECKER, LOCKFILE, BOOTSTRAP, MANIFEST] {
            Manifest::verify_development(&root, &pin).unwrap();
            let input = root.join(path);
            let mut changed = fs::read(&input).unwrap();
            let prior = changed.clone();
            changed.push(b' ');
            fs::write(&input, &changed).unwrap();
            assert!(Manifest::verify_development(&root, &pin).is_err(), "{path}");
            assert!(Manifest::verify(&root, &pin).is_err(), "{path}");
            fs::write(&input, prior).unwrap();
        }
        fs::write(root.join("share/unexpected"), b"extra").unwrap();
        assert!(Manifest::verify_development(&root, &pin).is_err());
        fs::remove_file(root.join("share/unexpected")).unwrap();
        fs::write(root.join("lib/unrelated"), b"outside diagnostic inputs").unwrap();
        Manifest::verify_development(&root, &pin).unwrap();
        assert!(Manifest::verify(&root, &pin).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn diagnostic_and_complete_inventory_report_the_same_checker_path() {
        let checker = "share/checker/program";
        let entries = |data: &[u8]| {
            Inventory::from([(
                checker.to_owned(),
                Entry::File {
                    sha256: digest(data),
                    executable: true,
                },
            )])
        };
        let signed = entries(b"expected");
        verify_entries(&signed, &signed).unwrap();
        for other in [Inventory::new(), entries(b"substituted")] {
            assert_eq!(
                verify_entries(&signed, &other).unwrap_err().to_string(),
                "SDK input changed at share/checker/program"
            );
        }
    }
}
