//! Pin a previously authenticated full-program build of the checker.
//! The operator verifies the build archive and external trust chain before
//! supplying the binding digest. This layer checks its own role and payload.
use super::{Digest, Failure, Kind};
use crate::integrity;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, Metadata};
use std::io::{Read, Seek};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const TARGET: &str = "//acceptance:acceptance";
const SOURCES: &[&str] = &[
    "acceptance/proofs/Invariants.antt",
    "acceptance/proofs/Lib.antt",
    "acceptance/specs/Binding.antt",
    "acceptance/specs/Decision.antt",
    "acceptance/specs/Generality.antt",
    "acceptance/specs/Lib.antt",
    "acceptance/src/main.rt",
    "acceptance/src/protocol.rt",
];

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckerPin {
    #[serde(skip)]
    path: PathBuf,
    binding: Digest,
    compiler: Digest,
    verdict_action: Digest,
    publish_action: Digest,
    elf: Digest,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Binding {
    target: String,
    status: String,
    archived_sha256: String,
    published_sha256: String,
    verdict_sha256: String,
    compiler_sha256: String,
    sources: BTreeMap<String, String>,
    axioms: Vec<serde_json::Value>,
    exclusions: BTreeMap<String, Vec<String>>,
    executed: Vec<Executed>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Executed {
    target: String,
    mnemonic: String,
    action_key: String,
    cache_hit: bool,
    exit_code: i32,
    sha256: String,
}

fn error(message: &'static str) -> Failure {
    Failure::new(Kind::Checker, message)
}

impl CheckerPin {
    /// The digest must come from the trusted SDK or release controller.
    /// Never calculate it from untrusted bytes at this call site.
    pub fn from_binding(
        executable: impl Into<PathBuf>,
        authenticated: Digest,
        bytes: &[u8],
    ) -> Result<Self, Failure> {
        if Digest::of(bytes) != authenticated {
            return Err(error(
                "checker binding digest does not match the operator pin",
            ));
        }
        let binding: Binding =
            serde_json::from_slice(bytes).map_err(|_| error("invalid checker build binding"))?;
        if binding.target != TARGET
            || binding.status != "SUCCESS"
            || binding.verdict_sha256 != binding.published_sha256
            || binding.published_sha256 != binding.archived_sha256
            || !binding.axioms.is_empty()
            || binding
                .exclusions
                .keys()
                .any(|k| !matches!(k.as_str(), "core" | "alloc" | "std"))
            || !binding
                .sources
                .keys()
                .map(String::as_str)
                .eq(SOURCES.iter().copied())
            || !binding
                .sources
                .values()
                .all(|sha| integrity::is_digest(sha))
        {
            return Err(error(
                "wrong checker target, source closure, proof scope or payload",
            ));
        }
        let mut keys = BTreeSet::new();
        let mut actions = BTreeMap::new();
        for row in &binding.executed {
            if row.cache_hit
                || row.exit_code != 0
                || !integrity::is_digest(&row.action_key)
                || !integrity::is_digest(&row.sha256)
                || !keys.insert(&row.action_key)
                || actions
                    .insert((row.target.as_str(), row.mnemonic.as_str()), row)
                    .is_some()
            {
                return Err(error("invalid, cached or duplicate checker action"));
            }
        }
        let mut get = |target, mnemonic| {
            actions
                .remove(&(target, mnemonic))
                .ok_or_else(|| error("missing required checker action"))
        };
        get(TARGET, "RattleBodies")?;
        get(TARGET, "RattleTheorem")?;
        get("//acceptance:acceptance.tests", "RattleTheorem")?;
        let verdict = get(TARGET, "RattleVerdict")?;
        let publish = get(TARGET, "RattlePublish")?;
        if !actions.is_empty()
            || verdict.sha256 != binding.verdict_sha256
            || publish.sha256 != binding.published_sha256
        {
            return Err(error(
                "unexpected checker action or mismatched action payload",
            ));
        }
        Ok(Self {
            path: executable.into(),
            binding: authenticated,
            compiler: Digest::parse(binding.compiler_sha256)?,
            verdict_action: Digest::parse(verdict.action_key.clone())?,
            publish_action: Digest::parse(publish.action_key.clone())?,
            elf: Digest::parse(binding.archived_sha256)?,
        })
    }

    pub fn identity(&self) -> &Digest {
        &self.binding
    }

    pub fn executable_digest(&self) -> &Digest {
        &self.elf
    }
}

fn direct(path: &Path) -> bool {
    path.is_absolute() && path.canonicalize().is_ok_and(|p| p == path)
}

#[derive(Debug, Eq, PartialEq)]
struct Fingerprint {
    device: u64,
    inode: u64,
    size: u64,
    changed: (i64, i64),
    modified: (i64, i64),
}

impl Fingerprint {
    fn checked(meta: Metadata) -> Result<Self, Failure> {
        if !meta.is_file() || meta.mode() & 0o111 == 0 || meta.mode() & 0o6022 != 0 {
            return Err(error(
                "expected a direct executable without privileged or unsafe permissions",
            ));
        }
        Ok(Self {
            device: meta.dev(),
            inode: meta.ino(),
            size: meta.len(),
            changed: (meta.ctime(), meta.ctime_nsec()),
            modified: (meta.mtime(), meta.mtime_nsec()),
        })
    }

    fn from_path(path: &Path) -> Result<Self, Failure> {
        if !direct(path) {
            return Err(error("checker must have a direct absolute path"));
        }
        Self::checked(
            path.symlink_metadata()
                .map_err(|_| error("checker unavailable"))?,
        )
    }
}

/// Keep the same open file description from hashing through exec and exit.
/// The operator mounts the containing SDK read-only for the whole call.
pub(super) struct Executable<'a> {
    pin: &'a CheckerPin,
    file: File,
    original: Fingerprint,
}

impl<'a> Executable<'a> {
    pub fn open(pin: &'a CheckerPin) -> Result<Self, Failure> {
        let original = Fingerprint::from_path(&pin.path)?;
        integrity::check_elf(&pin.path).map_err(|_| error("missing or non-x86-64 checker"))?;
        let file = File::open(&pin.path).map_err(|_| error("cannot open checker"))?;
        let mut result = Self {
            pin,
            file,
            original,
        };
        result.verify()?;
        Ok(result)
    }

    pub fn descriptor_path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.file.as_raw_fd()))
    }

    pub fn verify(&mut self) -> Result<(), Failure> {
        let stat = || error("cannot inspect checker descriptor");
        if Fingerprint::checked(self.file.metadata().map_err(|_| stat())?)? != self.original
            || self.file.as_raw_fd() < 3
        {
            return Err(error("checker descriptor changed or conflicts with stdio"));
        }
        let read = || error("could not read checker payload");
        self.file.rewind().map_err(|_| read())?;
        let mut hash = Sha256::new();
        let mut buffer = [0; 32768];
        loop {
            let count = self.file.read(&mut buffer).map_err(|_| read())?;
            if count == 0 {
                break;
            }
            hash.update(&buffer[..count]);
        }
        if format!("{:x}", hash.finalize()) != self.pin.elf.as_str()
            || Fingerprint::checked(self.file.metadata().map_err(|_| stat())?)? != self.original
            || Fingerprint::from_path(&self.pin.path)? != self.original
        {
            return Err(error(
                "checker identity differs from the verified publication",
            ));
        }
        Ok(())
    }
}
