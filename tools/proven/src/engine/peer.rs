//! Explicit, unsigned hosted engineering profile. One dropped peer runs a
//! fixed Bazel schedule. Neither the transport nor a receipt authorizes a
//! source edit, proves an action, publishes a binary or gives release credit.
//! The operator must independently enforce the enrolled source and cache
//! policy, exclusive namespaces, application listeners and final drain.

mod commission;
mod companion;
pub use companion::Authority as ProgramAuthority;
pub(in crate::engine) use companion::Chain as CompilerChain;
pub mod dispatch;
mod identity;
mod journal;
mod lanes;
mod network;
mod protocol;
mod serve;
#[cfg(test)]
mod tests;

use super::{Poll, bad, create, directory, file_digest, fs, invoke, io, require, tools};
use crate::integrity::{digest, resident::Session};
use identity::{Context, Guard};
pub(super) use journal::History;
type Roster = BTreeMap<String, lanes::Idle>;
use protocol::{Frame, Wire};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Selected only by the measured operator plan. The first graph is always JSON.
/// The socket packet remains one role and a fresh UUID, with no format input.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum GraphFormat {
    #[default]
    Json,
    Proto,
}
impl GraphFormat {
    pub(crate) fn for_warm(self, warm: bool) -> Self {
        if warm { self } else { Self::Json }
    }
    pub(crate) fn file(self) -> &'static str {
        match self {
            Self::Json => "program.json",
            Self::Proto => "program.pb",
        }
    }
    pub(crate) fn option(self) -> &'static str {
        match self {
            Self::Json => "--output=jsonproto",
            Self::Proto => "--output=proto",
        }
    }
}

const SDK: &str = "/sdk";
const CLI: &str = "/sdk/bin/proven";
const OPTION: &str = "--operator-bazel-peer";
const BAZEL: &str = "/sdk/bin/bazel";
const ROOT: &str = "/work/broker";
const REQUESTS: &str = "/work/broker/requests";
const CONTROL: &str = "/work/broker/control";
const WORKSPACE: &str = "/work/module";
const HOME: &str = "/work/guest/home";
const CACHE: &str = "/work/cache";
const MAXIMUM: Duration = Duration::from_secs(5400);
const HANDSHAKE: Duration = Duration::from_secs(120);
const TICK: Duration = Duration::from_millis(10);

// A reload spans requests in one supervisor. A strict one-shot client
// enrollment alone never permits preserving the measured SDK in dev.
fn reload_profile(plan: &serde_json::Value) -> io::Result<()> {
    let name = identity::project(plan)?;
    require(
        plan["signed"] == false
            && plan["releaseCredit"] == false
            && plan["reload"]
                == serde_json::json!({
                    "format":"proven.reload.v1", "project":name, "releaseCredit":false
                })
            && plan["loopbackProbe"]["tools"]["rust_reload.py"]
                .as_str()
                .is_some_and(crate::integrity::is_digest)
            && plan.get("rattleTicket").is_none()
            && plan.get("rattleAction").is_none(),
        "unapproved developer profile",
    )
}

/// Require a live, separately enrolled reload supervisor in this process.
pub fn verify_reload(session: &Session) -> io::Result<()> {
    require(
        session.is_sealed() && std::env::var_os("PROVEN_RESIDENT_BAZEL").is_none(),
        "ambiguous Bazel supervision",
    )?;
    reload_profile(&serde_json::from_slice(&session.peer_plan(false)?.raw)?)
}

pub(super) fn selected(session: &Session, name: &str) -> io::Result<bool> {
    if !session.is_sealed() && std::env::var_os("PROVEN_RESIDENT_BAZEL").is_none() {
        return Ok(false);
    }
    let data: serde_json::Value = serde_json::from_slice(&session.peer_plan(false)?.raw)?;
    if data.get("rustPeer").is_none()
        && data.get("workerProgram").is_none()
        && data.get("warmGraphProto").is_none()
        && std::env::var_os("PROVEN_RESIDENT_BAZEL").is_none()
    {
        return Ok(false);
    }
    require(
        identity::project(&data)? == name,
        "selected project differs from plan",
    )?;
    Ok(true)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Role {
    Graph,
    Upstream,
    Program,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Identity {
    pub pid: u32,
    /// Kernel clock ticks from /proc/<pid>/stat.
    pub start: u64,
    pub parent: u32,
    pub uid: u32,
    pub gid: u32,
    pub network: String,
    pub pid_namespace: String,
    pub mount: String,
    pub user_namespace: String,
    pub exe: PathBuf,
    pub exe_sha256: String,
    pub device: u64,
    pub inode: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Listener {
    pub family: String,
    pub address: String,
    pub inode: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Memory {
    pub server_pgid: u32,
    pub samples: u64,
    #[serde(rename = "peakKiB")]
    pub peak_kib: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Receipt {
    pub memory: Option<Memory>,
    /// One-based. The first command has no predecessor. The live peer
    /// retains only the SHA-256 of the precise last acknowledgement.
    pub sequence: u64,
    pub previous_sha256: Option<String>,
    pub files: super::Digests,
    pub inputs_sha256: String,
    pub role: Role,
    pub invocation: String,
    pub name: String,
    pub directory: PathBuf,
    pub stdout: PathBuf,
    pub stderr: PathBuf,
    pub metadata: PathBuf,
    pub events: PathBuf,
    /// Complete aquery for Graph, unsorted execution log for either build.
    pub output: PathBuf,
    pub argv: Vec<String>,
    pub cwd: PathBuf,
    pub environment: BTreeMap<String, String>,
    pub code: i32,
    pub start: String,
    pub end: String,
    /// UNIX wall clock. elapsed_ns is measured separately via Instant.
    pub start_ns: u64,
    pub stop_ns: u64,
    pub elapsed_ns: u64,
    pub plan_sha256: String,
    pub observer: Identity,
    pub peer: Identity,
    pub client: Identity,
    pub command: Identity,
    pub server: Identity,
    pub listener: Listener,
}

/// Available only to installed callers with a current process-local session,
/// after the trusted launcher explicitly enrolled this project. The installed
/// client must independently audit every action and artifact before use.
pub fn request_in(
    session: &Session,
    role: Role,
    invocation: &str,
    name: &str,
    poll: Poll<'_>,
) -> io::Result<Receipt> {
    request_authorized(session, role, invocation, name, poll, None)
}

pub(super) fn request_authorized(
    session: &Session,
    role: Role,
    invocation: &str,
    name: &str,
    poll: Poll<'_>,
    history: Option<&History>,
) -> io::Result<Receipt> {
    poll()?;
    let frame = Frame::new(role, invocation)?;
    let ctx = Context::open(session, false)?;
    require(name == ctx.name, "project not enrolled by observer")?;
    ctx.workspace(session)?;
    let sources = journal::inputs()?;
    let control = ctx.socket()?;
    let mut wire = Wire::open(UnixStream::connect(CONTROL)?)?;
    let peer = Guard::remote(&ctx, &wire.socket, true)?;
    require(ctx.socket()? == control, "peer control socket replaced")?;
    network::control(&peer.identity)?;
    require(
        ctx.program.is_none() || history.is_some(),
        "missing worker history",
    )?;
    let idle = history
        .map(|h| h.idle(&ctx))
        .transpose()?
        .unwrap_or_default();
    let before = network::observe_idle(&ctx, &peer.identity, &idle)?;
    require(
        before.is_some() || role == Role::Graph,
        "missing warm daemon",
    )?;
    let frame = frame.select(ctx.warm_graph, before.is_some());
    let directory = frame.directory();
    require(
        matches!(directory.symlink_metadata(),Err(e) if e.kind()==io::ErrorKind::NotFound),
        "existing invocation directory",
    )?;
    poll()?;
    let earliest = protocol::now()?;
    let began = Instant::now();
    wire.send(&frame.encode(), poll)?;
    let raw = wire.receive(poll)?;
    let latest = protocol::now()?;
    let receipt: Receipt = serde_json::from_slice(&raw)?;
    let idle = if role == Role::Program && ctx.program.is_some() {
        require(
            receipt.directory == directory
                && receipt.role == role
                && receipt.invocation == invocation
                && receipt.plan_sha256 == ctx.plan,
            "unbound dispatch authority",
        )?;
        receipt.dispatch()?.idle
    } else {
        idle
    };
    let after = network::observe_idle(&ctx, &peer.identity, &idle)?
        .ok_or_else(|| bad("Bazel did not remain live"))?;
    if let Some(stats) = &receipt.memory {
        require(
            stats.server_pgid == serve::server_group(after.server.pid)?,
            "server group changed",
        )?;
    }
    require(
        before.as_ref().is_none_or(|old| old == &after),
        "Bazel daemon changed",
    )?;
    let bazel = fs::metadata(BAZEL)?;
    receipt.check(
        &ctx,
        &peer.identity,
        &frame,
        &after,
        (bazel.dev(), bazel.ino()),
    )?;
    require(
        receipt.start_ns >= earliest
            && receipt.stop_ns <= latest
            && u128::from(receipt.elapsed_ns) <= began.elapsed().as_nanos()
            && receipt.encode()? == raw,
        "unexpected peer command interval or encoding",
    )?;
    ctx.outputs(&receipt, &raw)?;
    require(
        receipt.inputs_sha256 == sources
            && journal::inputs()? == sources
            && receipt.files == journal::logs(&frame, &ctx)?,
        "request inputs or original output hashes changed",
    )?;
    ctx.check(session)?;
    ctx.workspace(session)?;
    peer.check(&ctx, &wire.socket, true)?;
    network::control(&peer.identity)?;
    require(ctx.socket()? == control, "control endpoint changed")?;
    poll()?;
    wire.send(b"A", poll)?;
    wire.confirm(poll)?;
    Ok(receipt)
}

/// Private dispatch before the ordinary CLI parser. A recognized request
/// never falls back to another command, even in an unavailable profile.
pub fn operator_request() -> Option<u8> {
    if std::env::args_os().nth(1).as_deref() == Some(OsStr::new(commission::OPTION)) {
        return Some(match commission::run() {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("library commissioning refused: {e}");
                3
            }
        });
    }
    if std::env::args_os().nth(1).as_deref() != Some(OsStr::new(OPTION)) {
        return None;
    }
    Some(match serve::run() {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("operator Bazel peer failed: {e}");
            3
        }
    })
}
