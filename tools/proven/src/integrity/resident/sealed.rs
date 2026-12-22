//! Additional, explicit engineering profile. Only the trusted outer launcher
//! can install the root-owned measurement after its dropped, pinned CLI
//! returns successfully. Both mounts, the real procfs and the observer live
//! solely for this guest. No CLI command creates or repairs the seal.
//!
//! Preconditions include an authenticated launcher, the initial Linux user
//! namespace, and exclusive custody of the private mount namespace. Kernel
//! records cannot rule out root intervention between checks.

use super::{
    Custody, Session, TASK, VerifiedSdk, bad, confined, field, mount_id, readonly, same_file,
    unprivileged,
};
use crate::integrity::{CLI, MANIFEST, Manifest, file_digest, is_digest};
use serde::Serialize;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Mutex;

const SDK: &str = "/sdk";
const PROGRAM: &str = "/sdk/bin/proven";
const REQUEST: &str = "--operator-measure-sealed-sdk";
const OPT_IN: &str = "PROVEN_SEALED_SDK";
const RECORD: &str = "/operator/lease/measurement.json";
const DIRECTORY: &str = "/operator/lease";
pub(super) const PYTHON: &str = "/operator/python/bin/python3.12";
const PLAN: &str = "/operator/controls/plan.json";
const PROFILE: &str = "proven.sealed-sdk.v1";
const ZERO: &str = "0000000000000000";

fn require(ok: bool) -> io::Result<()> {
    ok.then_some(())
        .ok_or_else(|| bad("sealed SDK custody unavailable or changed"))
}

fn independent() -> bool {
    [
        "PROVEN_AUTHORITY",
        "PROVEN_AUTHORITY_SHA256",
        "PROVEN_RESIDENT_SDK",
    ]
    .iter()
    .all(|name| std::env::var_os(name).is_none())
}

fn selected(value: Option<&OsStr>, allowed: bool, installed: bool) -> io::Result<bool> {
    let Some(value) = value else {
        return Ok(false);
    };
    require(value == "1" && allowed && installed)?;
    Ok(true)
}

fn full_map(contents: &str) -> bool {
    contents.lines().count() == 1
        && contents
            .split_ascii_whitespace()
            .eq(["0", "0", "4294967295"])
}

fn status_ok(status: &str, user: (u32, u32), pid: u32, parent: Option<u32>) -> bool {
    let equal = |key, id: u32| field(status, key).is_some_and(|text| text == id.to_string());
    unprivileged(status) == Some(user)
        && equal("Groups", user.1)
        && field(status, "CapBnd") == Some(ZERO)
        && equal("Tgid", pid)
        && equal("NStgid", pid)
        && match parent {
            Some(value) => equal("PPid", value),
            None => field(status, "PPid")
                .and_then(|v| v.parse::<u32>().ok())
                .is_some_and(|n| n > 0),
        }
}

fn owner_start(stat: &str) -> io::Result<u64> {
    let (name, rest) = stat
        .rsplit_once(") ")
        .ok_or_else(|| bad("missing observer process"))?;
    let mut fields = rest.split_ascii_whitespace();
    require(
        name.starts_with("1 (")
            && matches!(fields.next(), Some("S" | "R" | "D"))
            && fields.next() == Some("0"),
    )?;
    fields
        .nth(17)
        .and_then(|v| v.parse().ok())
        .filter(|v| *v > 0)
        .ok_or_else(|| bad("invalid observer start"))
}

fn owner_command(argv: &[u8]) -> io::Result<(&str, &str)> {
    let text = std::str::from_utf8(argv).map_err(|_| bad("unexpected observer command"))?;
    let words: Vec<_> = text.split('\0').collect();
    let [
        PYTHON,
        "-IBS",
        "/operator/tools/run.py",
        name @ ("endpoint" | "domain"),
        pin,
        "",
    ] = words[..]
    else {
        return Err(bad("wrong sealed SDK observer"));
    };
    require(is_digest(pin))?;
    Ok((name, pin))
}

/// Require exactly the expected mount, with no child, stack, bind alias or
/// shared propagation. Both mount and superblock must report read-only.
fn row<'a>(table: &'a str, path: &str, id: u64) -> io::Result<&'a str> {
    let mut chosen = None;
    let mut devices = Vec::new();
    for line in table.lines() {
        let (left, right) = line
            .split_once(" - ")
            .ok_or_else(|| bad("invalid mount row"))?;
        let parts: Vec<_> = left.split(' ').collect();
        require(
            parts.len() >= 6
                && parts[0].parse::<u64>().is_ok_and(|v| v > 0)
                && parts[1].parse::<u64>().is_ok(),
        )?;
        devices.push(parts[2]);
        if parts[0] != id.to_string() {
            require(!Path::new(parts[4]).starts_with(path))?;
            continue;
        }
        let procfs = path == "/proc";
        let flags: Vec<_> = parts[5].split(',').collect();
        let kind = if procfs { "proc" } else { "tmpfs" };
        let fs: Vec<_> = right.split(' ').collect();
        require(
            id > 0
                && chosen.is_none()
                && parts[3] == "/"
                && parts[4] == path
                && readonly(parts[5])
                && flags.contains(&"nodev")
                && flags.contains(&"nosuid")
                && flags.contains(&"noexec") == (path != SDK)
                && if procfs {
                    parts.len() == 6
                } else {
                    parts[6..] == ["unbindable"]
                },
        )?;
        require(matches!(fs.as_slice(),[a,b,opts] if *a==kind && *b==kind && readonly(opts)))?;
        chosen = Some((line, parts[2]));
    }
    let (line, dev) = chosen.ok_or_else(|| bad("missing sealed mount"))?;
    require(devices.into_iter().filter(|v| *v == dev).count() == 1)?;
    Ok(line)
}

fn protected(meta: &fs::Metadata, mode: u32) -> bool {
    meta.uid() == 0 && meta.gid() == 0 && meta.mode() & 0o7777 == mode
}

fn directory(path: &str, mode: u32) -> io::Result<File> {
    let name = Path::new(path);
    let meta = name.symlink_metadata()?;
    require(meta.is_dir() && protected(&meta, mode) && name.canonicalize()? == name)?;
    File::open(path)
}

fn protected_record(dir: &File, expected: &[u8]) -> io::Result<File> {
    let meta = fs::symlink_metadata(RECORD)?;
    require(
        meta.is_file()
            && protected(&meta, 0o444)
            && meta.nlink() == 1
            && meta.len() == expected.len() as u64
            && meta.len() <= 4096
            && fs::read_dir(DIRECTORY)?.count() == 1,
    )?;
    let file = File::open(RECORD)?;
    require(mount_id(&file)? == mount_id(dir)? && fs::read(RECORD)? == expected)?;
    Ok(file)
}

fn namespace(base: &str, kind: &str, device: u64) -> io::Result<String> {
    // A real namespace magic link resolves to a kernel inode, although the
    // displayed relative spelling does not name a file in the proc directory.
    let path = Path::new(base).join("ns").join(kind);
    let link = path.symlink_metadata()?;
    let id = fs::read_link(&path)?;
    let meta = fs::metadata(&path)?;
    let expected = format!("{kind}:[{}]", meta.ino());
    require(
        link.is_symlink()
            && link.dev() == device
            && meta.dev() != device
            && meta.is_file()
            && id == Path::new(&expected)
            && !path.with_file_name(&expected).try_exists()?,
    )?;
    Ok(expected)
}

fn proc_file(path: &str, procfs: &File) -> io::Result<String> {
    let file = File::open(path)?;
    require(
        fs::symlink_metadata(path)?.is_file()
            && file.metadata()?.dev() == procfs.metadata()?.dev()
            && mount_id(&file)? == mount_id(procfs)?,
    )?;
    io::read_to_string(file)
}

fn profile(data: &serde_json::Value, pin: &str, cli: &str) -> bool {
    data["format"] == "proven.iteration.v1"
        && data["signed"] == false
        && data["releaseCredit"] == false
        && data["sdkLockSha256"] == pin
        && data["cliSha256"] == cli
        && data["loopbackProbe"]["format"] == "proven.loopback-probe.v1"
        && data["loopbackProbe"]["releaseCredit"] == false
        && data["sealedSdk"] == serde_json::json!({"format":PROFILE,"releaseCredit":false})
}

// The only accepted bytes are regenerated from this process and the live
// observer. No identity in this structure is read from the stored record.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Measurement<'a> {
    format: &'static str,
    release_credit: bool,
    suite: &'a str,
    plan_sha256: &'a str,
    sdk_lock_sha256: &'a str,
    cli_sha256: String,
    entries: usize,
    uid: u32,
    gid: u32,
    sdk_mount: &'a str,
    sdk_device: u64,
    sdk_inode: u64,
    mount_namespace: String,
    pid_namespace: String,
    network: String,
    user_namespace: String,
    observer_start: u64,
    python_sha256: String,
}

// Only broker revalidation may opt into the additional contexts. The
// standalone seal cannot be obtained in either of those contexts.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Context {
    Measure,
    Sealed,
    Watcher,
    Sibling,
}

impl Context {
    fn allowed(self) -> bool {
        if self == Self::Watcher {
            std::env::var_os("PROVEN_AUTHORITY").is_none()
                && std::env::var_os("PROVEN_AUTHORITY_SHA256").is_none()
                && std::env::var_os(OPT_IN).is_none()
                && std::env::var_os("PROVEN_RESIDENT_SDK").as_deref() == Some(OsStr::new("1"))
        } else {
            independent()
        }
    }

    fn parent(self) -> Option<u32> {
        matches!(self, Self::Measure | Self::Sibling).then_some(0)
    }
}

pub(crate) fn peer_status(status: &str, user: (u32, u32), pid: u32, parent: u32) -> bool {
    status_ok(status, user, pid, Some(parent))
        && field(status, "Pid") == Some(pid.to_string().as_str())
        && field(status, "NSpid") == field(status, "Pid")
}

pub(crate) fn peer_namespace(pid: u32, kind: &str) -> io::Result<String> {
    namespace(&format!("/proc/{pid}"), kind, fs::metadata("/proc")?.dev())
}

// These fields come from live observations, never from decoding a
// purported seal. The wire bytes are still compared in full every time.
#[derive(PartialEq, Eq)]
struct Observed {
    bytes: Vec<u8>,
    plan: String,
    cli: String,
    python: String,
}

fn inspect(custody: &Custody, pin: &str, entries: usize, context: Context) -> io::Result<Observed> {
    require(
        cfg!(all(target_os = "linux", target_arch = "x86_64"))
            && custody.process > 1
            && context.allowed()
            && entries > 0
            && is_digest(pin),
    )?;
    let procfs = File::open("/proc")?;
    let device = procfs.metadata()?.dev();
    let info = proc_file("/proc/thread-self/mountinfo", &procfs)?;
    row(&info, "/proc", mount_id(&procfs)?)?;
    require(row(&info, SDK, custody.mount.id)? == custody.mount.record)?;
    require(
        full_map(&proc_file("/proc/thread-self/uid_map", &procfs)?)
            && full_map(&proc_file("/proc/thread-self/gid_map", &procfs)?),
    )?;
    let status = proc_file("/proc/thread-self/status", &procfs)?;
    require(
        status_ok(&status, custody.user, custody.process, context.parent())
            && status_ok(
                &proc_file("/proc/1/status", &procfs)?,
                custody.user,
                1,
                Some(0),
            ),
    )?;
    let tid = field(&status, "Pid")
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|n| *n > 0)
        .ok_or_else(|| bad("invalid thread id"))?;
    require(
        field(&status, "NSpid") == field(&status, "Pid")
            && fs::read_link(TASK)? == Path::new(&format!("{}/task/{tid}", custody.process)),
    )?;
    let pair = |kind| -> io::Result<String> {
        let name = namespace(TASK, kind, device)?;
        require(name == namespace("/proc/1", kind, device)?)?;
        Ok(name)
    };
    let owner = proc_file("/proc/1/cmdline", &procfs)?;
    let (suite, plan_sha256) = owner_command(owner.as_bytes())?;
    let observer_start = owner_start(&proc_file("/proc/1/stat", &procfs)?)?;
    require(
        fs::read_link("/proc/1/exe")? == Path::new(PYTHON)
            && same_file(&File::open("/proc/1/exe")?, &File::open(PYTHON)?)?
            && fs::read_link("/proc/self")? == Path::new(&custody.process.to_string()),
    )?;
    let cli = custody.digest(Path::new(SDK), super::immutable::Source::Cli)?;
    let raw = fs::read(PLAN)?;
    require(
        raw.len() <= 64 * 1024 * 1024
            && crate::integrity::digest(&raw) == plan_sha256
            && profile(&serde_json::from_slice(&raw)?, pin, &cli),
    )?;
    let sdk = custody.mount.root.metadata()?;
    let record = Measurement {
        format: PROFILE,
        release_credit: false,
        suite,
        plan_sha256,
        sdk_lock_sha256: pin,
        cli_sha256: cli,
        entries,
        uid: custody.user.0,
        gid: custody.user.1,
        sdk_mount: &custody.mount.record,
        sdk_device: sdk.dev(),
        sdk_inode: sdk.ino(),
        mount_namespace: pair("mnt")?,
        pid_namespace: pair("pid")?,
        network: if context == Context::Sibling {
            let outer = namespace("/proc/1", "net", device)?;
            require(namespace(TASK, "net", device)? != outer)?;
            outer
        } else {
            pair("net")?
        },
        user_namespace: pair("user")?,
        observer_start,
        // Only a sealed command or a sealed development session retains
        // this process-local reference. The cold measurement, the peer and
        // ordinary full-inventory watchers still hash the file directly.
        python_sha256: if context == Context::Sealed {
            custody.observer.digest()?
        } else {
            file_digest(Path::new(PYTHON))?
        },
    };
    Ok(Observed {
        bytes: encoded(&record)?,
        plan: plan_sha256.to_owned(),
        cli: record.cli_sha256,
        python: record.python_sha256,
    })
}

fn encoded(record: &Measurement<'_>) -> io::Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(&serde_json::to_value(record)?)?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub(super) struct Witness {
    owner: File,
    root: File,
    dir: File,
    file: File,
    procfs: File,
    row: String,
    record: Observed,
}

impl Witness {
    pub(super) fn cli(&self) -> &str {
        &self.record.cli
    }

    fn open(custody: &Custody, pin: &str, entries: usize) -> io::Result<Self> {
        Self::open_as(custody, pin, entries, Context::Sealed)
    }

    fn open_as(custody: &Custody, pin: &str, entries: usize, context: Context) -> io::Result<Self> {
        let root = directory("/", 0o755)?;
        directory("/operator", 0o755)?;
        let dir = directory(DIRECTORY, 0o555)?;
        let table = fs::read_to_string("/proc/thread-self/mountinfo")?;
        let row = row(&table, DIRECTORY, mount_id(&dir)?)?.to_owned();
        let record = inspect(custody, pin, entries, context)?;
        let file = protected_record(&dir, &record.bytes)?;
        Ok(Self {
            owner: File::open("/proc/1")?,
            root,
            dir,
            file,
            procfs: File::open("/proc")?,
            row,
            record,
        })
    }

    pub(super) fn check(&self, custody: &Custody, pin: &str, entries: usize) -> io::Result<()> {
        let now = Self::open(custody, pin, entries)?;
        require(
            self.record == now.record
                && self.row == now.row
                && same_file(&self.owner, &now.owner)?
                && same_file(&self.root, &now.root)?
                && same_file(&self.dir, &now.dir)?
                && same_file(&self.file, &now.file)?
                && same_file(&self.procfs, &now.procfs)?
                && mount_id(&self.dir)? == mount_id(&now.dir)?
                && mount_id(&self.procfs)? == mount_id(&now.procfs)?,
        )
    }
}

fn exclusive() -> io::Result<()> {
    let mut tasks = Vec::new();
    for item in fs::read_dir("/proc")? {
        if let Ok(pid) = item?.file_name().to_string_lossy().parse::<u32>() {
            tasks.push(pid);
        }
    }
    tasks.sort_unstable();
    require(
        tasks == [1, std::process::id()]
            && matches!(fs::symlink_metadata(DIRECTORY),Err(e) if e.kind()==io::ErrorKind::NotFound),
    )
}

fn measure() -> io::Result<()> {
    require(
        std::env::args_os().eq([PROGRAM, REQUEST])
            && independent()
            && std::env::var_os(OPT_IN).is_none(),
    )?;
    let pin = option_env!("PROVEN_SDK_DIGEST").ok_or_else(|| bad("uninstalled CLI"))?;
    let (root, custody) = Custody::open()?;
    require(root == Path::new(SDK))?;
    exclusive()?;
    let verified = Manifest::verify(&root, pin)?;
    require(confined(&verified.entries))?;
    let measured = inspect(&custody, pin, verified.entries.len(), Context::Measure)?;
    custody.check(&root)?;
    exclusive()?;
    io::stdout().lock().write_all(&measured.bytes)
}

/// Internal probe, invoked only under the verified, dropped operator launch.
/// A successful measurement alone is evidence, never authority.
pub fn measurement_request() -> Option<u8> {
    if std::env::args_os().nth(1).as_deref() != Some(OsStr::new(REQUEST)) {
        return None;
    }
    Some(match measure() {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("sealed SDK measurement failed: {e}");
            3
        }
    })
}

pub(crate) struct PeerPlan {
    pub raw: Vec<u8>,
    pub user: (u32, u32),
    pub bazel: String,
    pub python: String,
}

impl Session {
    /// An explicit request either acquires a live, process-bound seal or fails.
    pub fn sealed() -> io::Result<Option<Self>> {
        let pin = option_env!("PROVEN_SDK_DIGEST");
        if !selected(
            std::env::var_os(OPT_IN).as_deref(),
            independent(),
            pin.is_some(),
        )? {
            return Ok(None);
        }
        let pin = pin.ok_or_else(|| bad("uninstalled CLI"))?;
        let (root, mut custody) = Custody::open()?;
        require(root == Path::new(SDK) && root.join(CLI) == Path::new(PROGRAM))?;
        let verified = Manifest::authenticated(&root, pin)?;
        require(
            crate::integrity::digest(&verified.bytes()?) == pin
                && confined(&verified.entries)
                && file_digest(&root.join(MANIFEST))? == pin,
        )?;
        let witness = Witness::open(&custody, pin, verified.entries.len())?;
        custody.enroll(&root, pin, &witness, &verified.origin)?;
        let sdk = VerifiedSdk {
            root,
            pin,
            verified,
            custody: Some(custody),
            witness: Some(witness),
        };
        Ok(Some(Self(Mutex::new(sdk), true)))
    }

    /// Revalidate an existing, process-bound session against the live
    /// launcher measurement. Never creates a session or lends out its guard.
    pub(crate) fn peer_plan(&self, sibling: bool) -> io::Result<PeerPlan> {
        let pin = option_env!("PROVEN_SDK_DIGEST").ok_or_else(|| bad("uninstalled CLI"))?;
        let mut sdk = self.0.lock().map_err(|_| bad("SDK supervisor failed"))?;
        let mut validate = || {
            require(sdk.root() == Path::new(SDK) && sdk.pin == pin)?;
            let entries = sdk.manifest()?.entries.len();
            let VerifiedSdk {
                root,
                verified,
                custody,
                witness,
                ..
            } = &mut *sdk;
            let custody = custody.as_mut().ok_or_else(|| bad("lost SDK"))?;
            let context = match (self.is_sealed(), sibling) {
                (true, false) => {
                    require(std::env::var_os(OPT_IN).as_deref() == Some(OsStr::new("1")))?;
                    Context::Sealed
                }
                (false, true) => {
                    require(std::env::var_os(OPT_IN).is_none())?;
                    Context::Sibling
                }
                (false, false) => Context::Watcher,
                (true, true) => return Err(bad("sibling needs independent full verification")),
            };
            // manifest() has just revalidated the held witness on both
            // sides of the lock and header checks. Full-inventory sessions
            // have no such witness and must inspect the operator seal now.
            let fresh;
            let witness = match (witness.as_ref(), context) {
                (Some(held), Context::Sealed) => held,
                (None, Context::Sibling | Context::Watcher) => {
                    fresh = Witness::open_as(custody, pin, entries, context)?;
                    if custody.images.is_none() {
                        custody.enroll(root, pin, &fresh, &verified.origin)?;
                    }
                    &fresh
                }
                _ => return Err(bad("inconsistent sealed SDK context")),
            };
            let raw = fs::read(PLAN)?;
            require(crate::integrity::digest(&raw) == witness.record.plan)?;
            custody.check(Path::new(SDK))?;
            Ok(PeerPlan {
                raw,
                user: custody.user,
                bazel: verified.origin.bazel_sha256.clone(),
                python: witness.record.python.clone(),
            })
        };
        let result = validate();
        if result.is_err() {
            sdk.custody = None;
        }
        result
    }

    pub fn is_sealed(&self) -> bool {
        self.1
    }
}

#[cfg(test)]
mod tests;
