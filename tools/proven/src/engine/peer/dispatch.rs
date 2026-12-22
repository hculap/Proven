//! Single-use compiler calls in a measured processwrapper sandbox.
//! Dispatch authenticates a live request. Only the separate graph, execution,
//! proof, publication and evidence audits can accept the resulting program.
use super::{CLI, Frame, Role, bad, digest, io, require};
use crate::integrity::is_digest;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

mod client;
#[cfg(test)]
use super::lanes as records;
use super::lanes::{Entered, Offer, Process, Returned};
pub use client::invoke;
#[cfg(test)]
mod tests;

pub const SOCKET: &str = "/work/actions/control";
pub(super) const ACTIONS: &str = "/work/actions";
pub const WORKER: &str = "/sdk/lib/worker/engine";
pub const DRIVER: &str = "bazel-out/k8-fastbuild/bin/external/rattle+/rattle";
pub const ORIGINAL: &str = "/sdk/lib/upstream/rattle/build/rattle";
pub const SANDBOX: &str = "/work/guest/home/.cache/bazel/_bazel_tester/ec754d40a506e7809bd8b5ea8888a4f2/sandbox/processwrapper-sandbox";
pub const TUNING: &str =
    "glibc.malloc.top_pad=67108864:glibc.malloc.hugetlb=1:glibc.malloc.tcache_count=1000";
const MAX_FRAME: usize = 4 << 20;
const MAX_ARGS: usize = 8192;
const MAX_ARG_BYTES: usize = 256 << 10;
const MAX_STDERR: usize = 1 << 20;

pub fn encode<T: Serialize>(record: &T) -> io::Result<Vec<u8>> {
    let buf = serde_json::to_vec(record)?;
    require(
        !buf.is_empty() && buf.len() <= MAX_FRAME,
        "oversized dispatch",
    )?;
    Ok(buf)
}

pub fn hash<T: Serialize>(record: &T) -> io::Result<String> {
    Ok(digest(&encode(record)?))
}

pub fn frame<T: Serialize>(record: &T) -> io::Result<Vec<u8>> {
    let buf = encode(record)?;
    let mut result = Vec::with_capacity(buf.len() + 4);
    result.extend_from_slice(&(buf.len() as u32).to_be_bytes());
    result.extend_from_slice(&buf);
    Ok(result)
}

pub fn send<T: Serialize>(stream: &mut impl Write, value: &T) -> io::Result<()> {
    stream.write_all(&frame(value)?)
}

pub fn parse<T: serde::de::DeserializeOwned + Serialize>(data: &[u8]) -> io::Result<T> {
    require(
        !data.is_empty() && data.len() <= MAX_FRAME,
        "invalid dispatch size",
    )?;
    let item: T = serde_json::from_slice(data)?;
    require(encode(&item)? == data, "noncanonical dispatch")?;
    Ok(item)
}

pub fn receive<T: serde::de::DeserializeOwned + Serialize>(
    stream: &mut impl Read,
) -> io::Result<T> {
    let mut count = [0; 4];
    stream.read_exact(&mut count)?;
    let size = u32::from_be_bytes(count) as usize;
    require((1..=MAX_FRAME).contains(&size), "invalid dispatch size")?;
    let mut buf = vec![0; size];
    stream.read_exact(&mut buf)?;
    parse(&buf)
}

pub fn sandbox(id: u32) -> io::Result<PathBuf> {
    require(id > 0, "missing sandbox number")?;
    Ok(Path::new(SANDBOX)
        .join(id.to_string())
        .join("execroot/_main"))
}

fn number(cwd: &Path) -> io::Result<u32> {
    let id = cwd
        .strip_prefix(SANDBOX)
        .ok()
        .and_then(|p| p.iter().next())
        .and_then(|v| v.to_str())
        .and_then(|v| v.parse::<u32>().ok())
        .ok_or_else(|| bad("unrecognized sandbox"))?;
    require(
        sandbox(id)?.as_os_str() == cwd.as_os_str(),
        "incorrect sandbox",
    )?;
    Ok(id)
}

fn value<'a>(argv: &'a [String], key: &str) -> io::Result<&'a str> {
    let mut occur = argv.iter().enumerate().filter(|(_, s)| *s == key);
    let at = occur
        .next()
        .ok_or_else(|| bad("missing compiler option"))?
        .0;
    require(occur.next().is_none(), "duplicated compiler option")?;
    argv.get(at + 1)
        .map(String::as_str)
        .filter(|s| !s.is_empty() && !s.starts_with('-'))
        .ok_or_else(|| bad("missing compiler option value"))
}

/// Select a role *after* verifying the complete ordered vector against the
/// current graph. A tests-linked theorem is a different action.
pub fn lane(project: &str, argv: &[String]) -> io::Result<Option<String>> {
    require(
        crate::manifest::identifier(project) && project != "runtime" && project.len() <= 255,
        "invalid dispatch project",
    )?;
    require(
        argv.len() >= 3
            && argv.len() <= MAX_ARGS
            && argv[0] == DRIVER
            && argv.iter().all(|word| !word.as_bytes().contains(&0))
            && argv.iter().map(String::len).sum::<usize>() <= MAX_ARG_BYTES,
        "invalid dispatch argv",
    )?;
    if !matches!(argv[1].as_str(), "theorem" | "verdict") || value(argv, "--crate-name")? != project
    {
        return Ok(None);
    }
    let output = value(argv, "--output")?;
    let suffix = match (
        argv[1].as_str(),
        argv.iter().filter(|s| *s == "--tests").count(),
    ) {
        ("theorem", 0) => "theorem",
        ("theorem", 1) => "tests.theorem",
        ("verdict", 0) => "verdict",
        _ => return Err(bad("ambiguous role")),
    };
    let role = format!("{project}.{suffix}");
    if output != format!("bazel-out/k8-fastbuild/bin/app/{role}") {
        return Ok(None);
    }
    Ok(Some(role))
}

macro_rules! record {
    ($name:ident { $($(#[$attr:meta])* $key:ident: $ty:ty,)+ }) => {
        #[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
        #[serde(deny_unknown_fields, rename_all = "camelCase")]
        pub struct $name { $($(#[$attr])* pub $key: $ty,)+ }
    };
}

record!(Request {
    protocol: u8,
    nonce: String,
    pid: u32,
    start: u64,
    sandbox: u32,
    device: u64,
    inode: u64,
    executable: String,
    driver_sha256: String,
    peer_pid: u32,
    peer_start: u64,
    argv: Vec<String>,
});

record!(Grant {
    request_sha256: String,
    challenge: String,
    project: String,
    plan_sha256: String,
    graph_sha256: String,
    command_sha256: String,
    action_sha256: String,
    inputs_sha256: String,
    invocation: String,
    compiler_sha256: String,
    generation: Option<Offer>,
    entered: Option<Entered>,
});

record!(Ready {
    grant_sha256: String,
    request_sha256: String,
    challenge: String,
});

record!(ResultFrame {
    ready_sha256: String,
    returned: Returned,
});

record!(Completion {
    grant_sha256: String,
    ready_sha256: String,
    result_sha256: Option<String>,
    process: Process,
    exit: u8,
});

record!(Acknowledged {
    completion_sha256: String,
    nonce: String,
});

mod audit;
mod broker;
mod continuity;
pub(super) use broker::Journal;
pub(super) use broker::{Pool, Principal, Service};
pub(super) use continuity::Continuity;
mod custody;
mod files;
pub(in crate::engine) mod frozen;
mod link;
mod scope;
pub(in crate::engine) use scope::Approval;

impl Request {
    pub fn check(&self) -> io::Result<()> {
        let cwd = sandbox(self.sandbox)?;
        require(
            self.protocol == 1
                && self.pid > 1
                && self.peer_pid > 1
                && self.pid != self.peer_pid
                && self.start > 0
                && self.peer_start > 0
                && self.inode != 0
                && self.device != 0
                && is_digest(&self.nonce)
                && is_digest(&self.driver_sha256)
                && (self.executable == DRIVER
                    || cwd.join(DRIVER).to_str() == Some(&self.executable))
                && self.argv.first().is_some_and(|s| s == DRIVER),
            "invalid compiler request",
        )
    }
}

impl Grant {
    pub fn ready(&self, req: &Request) -> io::Result<Ready> {
        req.check()?;
        Frame::new(Role::Program, &self.invocation)?;
        require(
            self.request_sha256 == hash(req)?
                && self.challenge != req.nonce
                && [
                    &self.challenge,
                    &self.plan_sha256,
                    &self.graph_sha256,
                    &self.action_sha256,
                    &self.inputs_sha256,
                    &self.command_sha256,
                    &self.compiler_sha256,
                ]
                .into_iter()
                .all(|d| is_digest(d)),
            "invalid dispatch binding",
        )?;
        match (
            lane(&self.project, &req.argv)?,
            &self.generation,
            &self.entered,
        ) {
            (None, None, None) => {}
            (Some(role), Some(token), Some(entered)) => {
                let id = &entered.identity;
                let mut expected = vec![WORKER.to_owned(), "--proven-session-v2".to_owned()];
                expected.extend_from_slice(&req.argv[1..]);
                Frame::new(Role::Program, &token.session)?;
                require(
                    token.generation > 0
                        && (1..=7).contains(&token.ticket)
                        && token.role == role
                        && token.driver_argv_sha256 == hash(&req.argv)?
                        && token.argv_sha256 == hash(&expected)?
                        && token.session == id.session
                        && id.argv_sha256 == token.argv_sha256
                        && id.compiler_sha256 == self.compiler_sha256
                        && id.pid > 1
                        && id.pid != req.pid
                        && id.pid != req.peer_pid
                        && id.owner_pid == req.peer_pid
                        && id.start > 0
                        && entered.answer == format!("504102{:02x}{}", token.ticket, req.nonce),
                    "unbound session claim",
                )?;
            }
            _ => return Err(bad("wrong compiler role")),
        }
        Ok(Ready {
            grant_sha256: hash(self)?,
            request_sha256: self.request_sha256.clone(),
            challenge: self.challenge.clone(),
        })
    }
}

impl ResultFrame {
    pub fn validate(&self, req: &Request, grant: &Grant) -> io::Result<Vec<u8>> {
        let ready = grant.ready(req)?;
        let offer = grant
            .generation
            .as_ref()
            .ok_or_else(|| bad("unexpected worker result"))?;
        let id = &grant
            .entered
            .as_ref()
            .ok_or_else(|| bad("missing worker"))?
            .identity;
        let result = &self.returned;
        let proc = &result.process;
        let kind = match result.exit {
            0 => "56",
            1 => "46",
            _ => return Err(bad("unknown worker outcome")),
        };
        require(
            self.ready_sha256 == hash(&ready)?
                && proc.pid == id.pid
                && proc.start == id.start
                && proc.compiler == WORKER
                && proc.observed_image
                && proc.compiler_sha256 == grant.compiler_sha256
                && proc.start_ns <= proc.stop_ns
                && proc.elapsed_ns > 0
                && result.answer == format!("50{kind}02{:02x}{}", offer.ticket, req.nonce)
                && result.stderr_hex.len() <= 2 * MAX_STDERR
                && result.stderr_hex.len().is_multiple_of(2)
                && result
                    .stderr_hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')),
            "unbound compiler response",
        )?;
        let mut bytes = vec![0; result.stderr_hex.len() / 2];
        for (byte, offset) in bytes.iter_mut().zip((0..).step_by(2)) {
            *byte = u8::from_str_radix(&result.stderr_hex[offset..offset + 2], 16)
                .map_err(|_| bad("invalid stderr octet"))?;
        }
        Ok(bytes)
    }
}
