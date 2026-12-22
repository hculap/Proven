//! Peer-owned ticket workers. Authorization, graph verification, action
//! files and final publication remain the responsibility of the caller.
//! All methods run in the broker's existing single-threaded event loop.
mod boundary;
mod lane;
mod pipes;
mod records;
#[cfg(test)]
mod tests;

use boundary::Guard;
pub(super) use boundary::witness;
use lane::Lane;
pub use records::*;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const ENGINE: &str = "/sdk/lib/worker/engine";
const PRISTINE: &str = "/sdk/lib/upstream/rattle/build/rattle";
const DRIVER: &str = "bazel-out/k8-fastbuild/bin/external/rattle+/rattle";
const SESSION: &str = "--proven-session-v2";
const TUNING: &str =
    "glibc.malloc.top_pad=67108864:glibc.malloc.hugetlb=1:glibc.malloc.tcache_count=1000";
const ROOT: &str = "/work/actions/lanes";
const BASE: &str = "/work/guest/home/.cache/bazel/_bazel_tester/ec754d40a506e7809bd8b5ea8888a4f2/sandbox/processwrapper-sandbox";
const DEADLINE: Duration = Duration::from_secs(340);
const TERMINAL: Duration = Duration::from_secs(10);
const SETTLE: Duration = Duration::from_secs(3);
const IMAGE_LIMIT: u64 = 512 << 20;
const DIAGNOSTIC_LIMIT: usize = 512 << 10;
const ARGV_LIMIT: usize = 256 << 10;

fn bad(message: &'static str) -> io::Error {
    io::Error::other(message)
}
fn require(ok: bool, message: &'static str) -> io::Result<()> {
    if ok { Ok(()) } else { Err(bad(message)) }
}
fn digest(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}
fn fingerprint<T: serde::Serialize + ?Sized>(v: &T) -> io::Result<String> {
    Ok(digest(&serde_json::to_vec(v)?))
}
fn encode(data: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for &byte in data {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 15) as usize] as char);
    }
    out
}
fn decode(hex: &str) -> io::Result<[u8; 32]> {
    require(
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')),
        "invalid lane nonce or digest",
    )?;
    let mut bytes = [0u8; 32];
    for (i, slot) in bytes.iter_mut().enumerate() {
        *slot =
            u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|_| bad("invalid lane hex"))?;
    }
    Ok(bytes)
}
fn uuid() -> io::Result<String> {
    let mut raw = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut raw)?;
    raw[6] = (raw[6] & 15) | 64;
    raw[8] = (raw[8] & 63) | 128;
    let s = encode(&raw);
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &s[..8],
        &s[8..12],
        &s[12..16],
        &s[16..20],
        &s[20..]
    ))
}
fn clock(epoch: Instant) -> io::Result<When> {
    let ns = |v: Duration| u64::try_from(v.as_nanos()).map_err(|_| bad("lane clock overflow"));
    Ok(When {
        wall_ns: ns(SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| bad("lane wall clock"))?)?,
        elapsed_ns: ns(epoch.elapsed())?,
    })
}
fn ordered(before: &When, after: &When) -> io::Result<()> {
    require(
        before.wall_ns <= after.wall_ns && before.elapsed_ns < after.elapsed_ns,
        "non-monotone lane event",
    )
}
fn project_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic())
        && name.len() <= 255
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !matches!(name, "core" | "std" | "runtime")
}
// The caller has already checked the complete grammar, source closure,
// policy, reserved names, configuration, target and role. Re-bind the
// exact vector here and reject inconsistent identity selectors locally.
fn command(name: &str, role: &str, words: &[String]) -> io::Result<Vec<String>> {
    let (step, tests) = match role.strip_prefix(name) {
        Some(".theorem") => ("theorem", false),
        Some(".tests.theorem") => ("theorem", true),
        Some(".verdict") => ("verdict", false),
        _ => return Err(bad("unrecognized worker role")),
    };
    let length = words
        .iter()
        .try_fold(0usize, |n, w| n.checked_add(w.len())?.checked_add(1));
    let count = |flag: &str| words.iter().filter(|w| w.as_str() == flag).count();
    let value = |flag: &str, expected: &str| {
        count(flag) == 1 && words.windows(2).any(|p| p[0] == flag && p[1] == expected)
    };
    require(
        project_name(name)
            && length.is_some_and(|n| n <= ARGV_LIMIT)
            && words.iter().all(|w| !w.as_bytes().contains(&0))
            && words.first().is_some_and(|s| s == DRIVER)
            && words.get(1).is_some_and(|s| s == step)
            && value("--crate-name", name)
            && value(
                "--output",
                &format!("bazel-out/k8-fastbuild/bin/app/{role}"),
            )
            && count("--tests") == usize::from(tests)
            && count("--unproved") == 0
            && count(SESSION) == 0,
        "worker command disagrees with role",
    )?;
    Ok([ENGINE.into(), SESSION.into()]
        .into_iter()
        .chain(words[1..].iter().cloned())
        .collect())
}

pub struct Fleet {
    guard: Guard,
    project: String,
    workers: BTreeMap<String, Lane>,
    generations: BTreeMap<String, u64>,
    previous: BTreeMap<String, String>,
    nonces: BTreeSet<[u8; 32]>,
    poisoned: bool,
}

impl Fleet {
    pub fn new(project: &str, worker_sha256: &str, user: (u32, u32)) -> io::Result<Self> {
        require(project_name(project), "invalid worker project")?;
        Self::open(project, Guard::new(worker_sha256, user)?)
    }
    fn open(project: &str, guard: Guard) -> io::Result<Self> {
        let fleet = Self {
            guard,
            project: project.into(),
            workers: BTreeMap::new(),
            generations: BTreeMap::new(),
            previous: BTreeMap::new(),
            nonces: BTreeSet::new(),
            poisoned: false,
        };
        fleet.roots()?;
        Ok(fleet)
    }
    fn roots(&self) -> io::Result<()> {
        self.guard.check()?;
        let root = Path::new(ROOT);
        let allowed =
            ["theorem", "tests.theorem", "verdict"].map(|s| format!("{}.{s}", self.project));
        for file in fs::read_dir(root)? {
            let entry = file?;
            let role = entry
                .file_name()
                .into_string()
                .map_err(|_| bad("foreign worker directory"))?;
            require(
                allowed.contains(&role) && entry.file_type()?.is_dir(),
                "unrecognized worker directory",
            )?;
            let held = File::open(entry.path())?;
            boundary::empty(&held, &entry.path(), self.guard.user)?;
        }
        Ok(())
    }
    fn checked<T>(&mut self, f: impl FnOnce(&mut Self) -> io::Result<T>) -> io::Result<T> {
        require(!self.poisoned, "retired worker authority")?;
        let result = f(self);
        if result.is_err() {
            self.abort()
        }
        result
    }
    fn with<T>(
        &mut self,
        offer: &Offer,
        f: impl FnOnce(&mut Lane, &Guard) -> io::Result<T>,
    ) -> io::Result<T> {
        self.checked(|s| {
            let lane = s
                .workers
                .get_mut(&offer.role)
                .filter(|lane| lane.offer == *offer)
                .ok_or_else(|| bad("stale or foreign worker offer"))?;
            f(lane, &s.guard)
        })
    }
    pub fn ensure(&mut self, role: &str, driver_argv: &[String]) -> io::Result<Offer> {
        self.checked(|s| {
            let argv = command(&s.project, role, driver_argv)?;
            if let Some(worker) = s.workers.get_mut(role) {
                return worker.reserve(&s.guard, driver_argv, &argv);
            }
            s.roots()?;
            let generation = s
                .generations
                .get(role)
                .copied()
                .unwrap_or_default()
                .checked_add(1)
                .ok_or_else(|| bad("worker generation overflow"))?;
            let lane = Lane::spawn(&s.guard, role, driver_argv, argv, generation)?;
            let offer = lane.offer.clone();
            s.generations.insert(role.into(), generation);
            s.workers.insert(role.into(), lane);
            Ok(offer)
        })
    }
    pub fn enter(
        &mut self,
        offer: &Offer,
        sandbox: u32,
        held: &File,
        nonce: &str,
    ) -> io::Result<()> {
        self.checked(|s| {
            let nonce = decode(nonce)?;
            require(s.nonces.insert(nonce), "replayed worker challenge")?;
            let key = boundary::pair(&held.metadata()?);
            for lane in s.workers.values() {
                lane.separate(sandbox, key)?;
            }
            s.with(offer, |lane, guard| lane.enter(guard, sandbox, held, nonce))
        })
    }
    pub fn poll_entered(&mut self, offer: &Offer) -> io::Result<Option<Entered>> {
        self.with(offer, Lane::poll_entered)
    }
    pub fn release(&mut self, offer: &Offer) -> io::Result<()> {
        self.with(offer, Lane::release)
    }
    pub fn poll_returned(&mut self, offer: &Offer) -> io::Result<Option<Returned>> {
        self.with(offer, Lane::poll_returned)
    }
    pub fn finish(&mut self, offer: &Offer, empty_test: bool) -> io::Result<Trace> {
        self.checked(|s| {
            let previous = s.previous.get(&offer.role).cloned();
            let trace = s.with(offer, |lane, guard| {
                lane.finish(guard, empty_test, previous)
            })?;
            if trace.stopped.is_some() {
                s.workers.remove(&offer.role);
            }
            s.previous.insert(offer.role.clone(), fingerprint(&trace)?);
            Ok(trace)
        })
    }
    /// Live child accounting only. Never use as an admission decision.
    pub fn pids(&self) -> BTreeSet<u32> {
        self.workers
            .values()
            .filter(|w| !w.reaped())
            .map(Lane::pid)
            .collect()
    }
    pub fn idle(&mut self) -> io::Result<BTreeMap<String, Idle>> {
        self.checked(|s| {
            s.roots()?;
            let mut observed = BTreeMap::new();
            for (role, lane) in &mut s.workers {
                let identity = lane.idle(&s.guard)?;
                let last = s
                    .previous
                    .get(role)
                    .ok_or_else(|| bad("missing worker trace"))?;
                observed.insert(
                    role.clone(),
                    Idle {
                        identity,
                        generation: lane.offer.generation,
                        number: lane.offer.ticket,
                        last_sha256: last.clone(),
                    },
                );
            }
            Ok(observed)
        })
    }
    pub fn retire(&mut self) -> io::Result<Vec<Stopped>> {
        self.checked(|s| {
            s.idle()?;
            let mut stopped = Vec::new();
            for (_, mut worker) in std::mem::take(&mut s.workers) {
                stopped.push(worker.retire(&s.guard)?);
            }
            s.roots()?;
            Ok(stopped)
        })
    }
    pub fn abort(&mut self) {
        self.poisoned = true;
        self.workers.clear();
    }
}
