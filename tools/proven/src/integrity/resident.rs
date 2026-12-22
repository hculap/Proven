//! Optional in-process custody for a resident, independently authenticated SDK CLI.
//!
//! The trusted operator must provide the real procfs, an isolated guest and a
//! private mount namespace. Stage the signed installation on a fresh dedicated
//! tmpfs, close all writers and writable mappings, and remount the filesystem
//! read-only before starting the unprivileged CLI. Keep the namespace, SDK,
//! ancestors and process protected from outside writers, tracing and privileged
//! remounts for its whole lifetime. No aliases may survive in other namespaces.
//!
//! Linux mountinfo reports current visible mounts. It cannot certify external
//! custody or rule out a privileged remount followed by restoration between
//! observations. Only the trusted coordinator in this operator profile may
//! opt in. Ordinary installations and read-only binds of writable storage keep
//! the original full verification path. No approval crosses process boundaries.

mod development;
mod immutable;
mod observer;
mod sealed;
pub use sealed::measurement_request;
pub(crate) use sealed::{peer_namespace, peer_status};

use super::{CLI, Entry, Manifest, bad, check_elf, file_digest};
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

const TASK: &str = "/proc/thread-self";

fn field<'a>(record: &'a str, key: &str) -> Option<&'a str> {
    let mut values = record.lines().filter_map(|line| {
        let (name, value) = line.split_once(':')?;
        (name == key).then(|| value.trim())
    });
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

fn unprivileged(status: &str) -> Option<(u32, u32)> {
    let id = |key| {
        let mut ids = field(status, key)?.split_ascii_whitespace();
        let first = ids.next()?.parse::<u32>().ok()?;
        (first > 0
            && (0..3).all(|_| ids.next().and_then(|v| v.parse().ok()) == Some(first))
            && ids.next().is_none())
        .then_some(first)
    };
    if field(status, "NoNewPrivs") != Some("1")
        || field(status, "TracerPid") != Some("0")
        || ["CapInh", "CapPrm", "CapEff", "CapAmb"]
            .iter()
            .any(|key| field(status, key) != Some("0000000000000000"))
    {
        return None;
    }
    Some((id("Uid")?, id("Gid")?))
}

fn mount_id(file: &File) -> io::Result<u64> {
    let info = fs::read_to_string(format!("{TASK}/fdinfo/{}", file.as_raw_fd()))?;
    field(&info, "mnt_id")
        .and_then(|v| v.parse().ok())
        .filter(|id| *id != 0)
        .ok_or_else(|| bad("missing SDK mount identity"))
}

fn readonly(flags: &str) -> bool {
    flags.split(',').next() == Some("ro") && !flags.split(',').any(|word| word == "rw")
}

/// Check the mount reached through the held descriptor. Require the whole
/// filesystem and reject even read-only aliases, stacked mounts and submounts.
/// Restrict our path spelling so no procfs escape can hide a matching prefix.
fn mount_record<'a>(table: &'a str, root: &Path, id: u64) -> Option<&'a str> {
    let name = root.to_str()?;
    if !root.is_absolute() || name == "/" || name.contains([' ', '\t', '\n', '\\']) {
        return None;
    }
    let mut found = None;
    let mut devices = Vec::new();
    for line in table.lines() {
        let (left, right) = line.split_once(" - ")?;
        let mut columns = left.split(' ');
        let current: u64 = columns.next()?.parse().ok()?;
        columns.next()?.parse::<u64>().ok()?;
        let device = columns.next()?;
        let subtree = columns.next()?;
        let location = columns.next()?;
        let flags = columns.next()?;
        devices.push(device);
        if current == id {
            let mut fs = right.split(' ');
            if found.is_some()
                || location != name
                || subtree != "/"
                || !readonly(flags)
                || !["nosuid", "nodev"]
                    .iter()
                    .all(|v| flags.split(',').any(|f| f == *v))
                || flags.split(',').any(|v| v == "noexec")
                || !columns.all(|field| field == "unbindable")
                || fs.next()? != "tmpfs"
                || fs.next()?.is_empty()
                || !readonly(fs.next()?)
                || fs.next().is_some()
            {
                return None;
            }
            found = Some((line, device));
        } else if Path::new(location).starts_with(root) {
            return None;
        }
    }
    let (line, device) = found?;
    (devices.into_iter().filter(|d| *d == device).count() == 1).then_some(line)
}

/// The inventory walk checks where a link ends. A resident must also exclude
/// traversal outside the immutable filesystem on the way to that destination.
fn confined(entries: &super::Inventory) -> bool {
    entries.iter().all(|(name, entry)| {
        let Entry::Link { target } = entry else {
            return true;
        };
        let Some(parent) = Path::new(name).parent() else {
            return false;
        };
        let mut base = parent.to_path_buf();
        let mut parts = Path::new(target).components().peekable();
        while let Some(part) = parts.next() {
            match part {
                Component::CurDir => {}
                Component::ParentDir if base.pop() => {}
                Component::Normal(word) => {
                    base.push(word);
                    // A final link has its own check. An intermediate link
                    // could change the meaning of the next parent component.
                    if parts.peek().is_some()
                        && !matches!(
                            base.to_str().and_then(|p| entries.get(p)),
                            Some(Entry::Directory)
                        )
                    {
                        return false;
                    }
                }
                _ => return false,
            }
        }
        true
    })
}

fn same_file(held: &File, current: &File) -> io::Result<bool> {
    let a = held.metadata()?;
    let b = current.metadata()?;
    Ok(a.dev() == b.dev() && a.ino() == b.ino())
}

struct Mount {
    root: File,
    namespace: File,
    id: u64,
    record: String,
}

impl Mount {
    fn open(path: &Path) -> io::Result<Self> {
        let namespace = File::open(format!("{TASK}/ns/mnt"))?;
        let root = File::open(path)?;
        let id = mount_id(&root)?;
        let table = fs::read_to_string(format!("{TASK}/mountinfo"))?;
        let record = mount_record(&table, path, id)
            .ok_or_else(|| bad("SDK needs a dedicated read-only tmpfs"))?;
        Ok(Self {
            root,
            namespace,
            id,
            record: record.to_owned(),
        })
    }

    fn check(&self, path: &Path) -> io::Result<()> {
        let root = File::open(path)?;
        if !root.metadata()?.is_dir()
            || !same_file(&self.namespace, &File::open(format!("{TASK}/ns/mnt"))?)?
            || !same_file(&self.root, &root)?
            || mount_id(&root)? != self.id
            || mount_record(
                &fs::read_to_string(format!("{TASK}/mountinfo"))?,
                path,
                self.id,
            ) != Some(self.record.as_str())
        {
            return Err(bad("resident SDK mount changed"));
        }
        Ok(())
    }
}

struct Custody {
    process: u32,
    user: (u32, u32),
    executable: File,
    mount: Mount,
    images: Option<immutable::Images>,
    observer: observer::Interpreter,
}

impl Custody {
    fn open() -> io::Result<(PathBuf, Self)> {
        let user = unprivileged(&fs::read_to_string(format!("{TASK}/status"))?)
            .ok_or_else(|| bad("ineligible resident process"))?;
        let exe = fs::read_link(format!("{TASK}/exe"))?;
        let root = exe
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| bad("missing installed SDK root"))?;
        if !root.is_absolute() || root.join(CLI) != exe || exe.canonicalize()? != exe {
            return Err(bad("resident outside the installed CLI"));
        }
        let custody = Self {
            process: std::process::id(),
            user,
            executable: File::open(format!("{TASK}/exe"))?,
            mount: Mount::open(root)?,
            images: None,
            observer: Default::default(),
        };
        custody.check(root)?;
        Ok((root.to_owned(), custody))
    }

    fn check(&self, root: &Path) -> io::Result<()> {
        self.mount.check(root)?;
        let exe = root.join(CLI);
        let installed = File::open(&exe)?;
        let meta = installed.metadata()?;
        if self.process != std::process::id()
            || unprivileged(&fs::read_to_string(format!("{TASK}/status"))?) != Some(self.user)
            || fs::read_link(format!("{TASK}/exe"))? != exe
            || exe.canonicalize()? != exe
            || mount_id(&installed)? != self.mount.id
            || mount_id(&self.executable)? != self.mount.id
            || !same_file(&self.executable, &installed)?
            || meta.nlink() != 1
            || meta.mode() & 0o6000 != 0
        {
            return Err(bad("resident SDK process or executable changed"));
        }
        check_elf(&exe)?;
        self.check_images(root)
    }
}

/// One resident process, one independently verified SDK. Keep this value in
/// the coordinator. Never deserialize, persist, export or share it over IPC.
pub struct VerifiedSdk {
    root: PathBuf,
    pin: &'static str,
    verified: Manifest,
    custody: Option<Custody>,
    witness: Option<sealed::Witness>,
}

impl VerifiedSdk {
    /// None means the caller must use the existing complete verification
    /// path. Failure of an eligible installation's cold check is a hard error.
    pub fn acquire() -> io::Result<Option<Self>> {
        let Some(pin) = option_env!("PROVEN_SDK_DIGEST") else {
            return Ok(None);
        };
        let Ok((root, custody)) = Custody::open() else {
            return Ok(None);
        };
        let verified = Manifest::verify(&root, pin)?;
        custody.check(&root)?;
        if !confined(&verified.entries) {
            return Ok(None);
        }
        Ok(Some(Self {
            root,
            pin,
            verified,
            custody: Some(custody),
            witness: None,
        }))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Check immediately before use and again before committing its result.
    /// Drop any pending result on failure. A failed guard is permanently spent.
    pub fn manifest(&mut self) -> io::Result<&Manifest> {
        let custody = self
            .custody
            .take()
            .ok_or_else(|| bad("resident SDK custody lost"))?;
        let check = || -> io::Result<()> {
            custody.check(&self.root)?;
            if let Some(witness) = &self.witness {
                witness.check(&custody, self.pin, self.verified.entries.len())?;
            }
            Ok(())
        };
        check()?;
        if custody.digest(&self.root, immutable::Source::Manifest)? != self.pin {
            return Err(bad("resident SDK manifest changed"));
        }
        self.verified.check(&self.root)?;
        check()?;
        self.custody = Some(custody);
        Ok(&self.verified)
    }
}

/// The handle stays in the supervisor, including while its build runs in a
/// scoped thread. Only the authenticated origin leaves the lock. A mismatched
/// request is fatal even if a later request presents the original path.
pub struct Session(std::sync::Mutex<VerifiedSdk>, bool);

impl std::fmt::Debug for Session {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("Session")
    }
}

impl Session {
    pub fn acquire() -> io::Result<Option<Self>> {
        Ok(VerifiedSdk::acquire()?.map(|sdk| Self(std::sync::Mutex::new(sdk), false)))
    }

    pub fn verify(&self, root: &Path, pin: &str) -> io::Result<super::Origin> {
        let mut sdk = self.0.lock().map_err(|_| bad("SDK supervisor failed"))?;
        if sdk.root() != root || sdk.pin != pin {
            sdk.custody = None;
            return Err(bad("resident SDK identity mismatch"));
        }
        Ok(sdk.manifest()?.origin.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROW: &str = "52 21 0:80 / /sdk ro,nosuid,nodev,relatime - tmpfs tmpfs ro,size=1g";
    const STATUS: &str = "Uid:\t1000 1000 1000 1000\nGid:\t1001 1001 1001 1001\n\
        NoNewPrivs:\t1\nTracerPid:\t0\nCapInh:\t0000000000000000\n\
        CapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapAmb:\t0000000000000000\n";

    fn eligible(table: &str) -> bool {
        mount_record(table, Path::new("/sdk"), 52).is_some()
    }

    #[test]
    fn only_dedicated_private_readonly_filesystems() {
        assert!(eligible(ROW));
        assert!(eligible(&ROW.replace(" - ", " unbindable - ")));
        assert!(mount_record(ROW, Path::new("/sdk"), 51).is_none());
        for (old, new) in [
            ("tmpfs ro,", "tmpfs rw,"),
            ("/sdk ro,", "/sdk rw,"),
            (" / /sdk ", " /subtree /sdk "),
            ("nodev", "noexec"),
            ("nosuid", "exec"),
            ("relatime", "noexec"),
            ("ro,size", "ro,rw,size"),
            ("- tmpfs", "- overlay"),
            ("- tmpfs", "- squashfs"),
            ("- tmpfs", "shared:2 - tmpfs"),
            ("- tmpfs", "master:2 - tmpfs"),
        ] {
            assert!(!eligible(&ROW.replace(old, new)), "{new}");
        }
        let other = "61 21 0:81 / /sdk-old rw - tmpfs tmpfs rw";
        assert!(eligible(&format!("{other}\n{ROW}\n")));
        for conflict in [
            other.replace("0:81", "0:80"),
            other.replace("/sdk-old", "/sdk"),
            other.replace("/sdk-old", "/sdk/lib/subdir"),
            other.replace("/sdk-old", "/sdk/bin/proven"),
            ROW.to_owned(),
            "malformed".to_owned(),
        ] {
            assert!(!eligible(&format!("{conflict}\n{ROW}")));
            assert!(!eligible(&format!("{ROW}\n{conflict}")));
        }
    }

    #[test]
    fn only_unprivileged_untraced_processes() {
        assert_eq!(unprivileged(STATUS), Some((1000, 1001)));
        for (old, new) in [
            ("1000", "0"),
            ("1001", "0"),
            ("1000 1000", "1000 1002"),
            ("1001 1001", "1001"),
            ("NoNewPrivs:\t1", "NoNewPrivs:\t0"),
            ("TracerPid:\t0", "TracerPid:\t4"),
            ("CapEff", "CapPrm"),
            ("CapInh", "Other"),
            ("0000000000000000", "0000000000200000"),
        ] {
            assert!(unprivileged(&STATUS.replace(old, new)).is_none(), "{new}");
        }
        assert!(field("mnt_id:\t52\nmnt_id:\t52", "mnt_id").is_none());
    }

    #[test]
    fn paths_cannot_leave_the_mount_and_return() {
        let link = |s: &str| Entry::Link { target: s.into() };
        let mut entries = super::super::Inventory::from([
            ("bin".into(), Entry::Directory),
            ("lib".into(), Entry::Directory),
            (
                "lib/tool".into(),
                Entry::File {
                    sha256: "a".repeat(64),
                    executable: true,
                },
            ),
            ("bin/tool".into(), link("../lib/tool")),
            ("bin/alias".into(), link("tool")),
        ]);
        assert!(confined(&entries));
        for path in ["../../sdk/lib/tool", "/sdk/lib/tool", "tool/../tool"] {
            entries.insert("bin/alias".into(), link(path));
            assert!(!confined(&entries), "{path}");
        }
    }

    #[test]
    fn no_implicit_reuse_outside_the_installed_coordinator() {
        assert!(VerifiedSdk::acquire().unwrap().is_none());
    }
}
