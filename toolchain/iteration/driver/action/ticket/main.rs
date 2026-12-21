//! Closed, unsigned engineering profile. Only PID 1 can issue a permit.
//! This is an action driver and has no proof or publication authority.
#![forbid(unsafe_code)]
#![feature(peer_credentials_unix_socket)]

#[path = "../src/cache.rs"]
mod cache;
mod files;
mod guest;
#[path = "../src/protocol.rs"]
mod protocol;
#[cfg(test)]
mod tests;
mod ticket;

use protocol::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const BIN: &str = "bazel-out/k8-fastbuild/bin/";
const APP: &str = "bazel-out/k8-fastbuild/bin/app/";
const DRIVER: &str = "bazel-out/k8-fastbuild/bin/trusted/compiler";
const COMPILER: &str = "/operator/worker/rattle";
const ORIGINAL: &str = "/sdk/lib/upstream/rattle/build/rattle";
const PROJECTION: &str = "1bd89fae7f66ba9bbeed51c9d4d02cd785ed9648fa42427eade75acb5647c42f";
const ORIGINAL_ROSTER: &str = "9f07e1d82b1fdfce53d35194db7f548aaf8e9d2211cf3205237ae57de287d469";
const PIN: &str = include_str!("worker.pin");
const PRISTINE: &str = "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0";
const GRAPH: &str = "d77cc1ff3b97e7aa3d39ac75813b084a77b7204465b991a277dd80ff4f8e1a16";
const ROSTER: &str = include_str!("roster.sha256");
const COMMITMENTS: &[u8] = include_bytes!("pins.json");
const PROFILE: &str = "proven.rattle-ticket.v2";
const ROOT: &str = "/work/actions";
const SOCKET: &str = "/work/actions/control";
const TUNING: &str =
    "glibc.malloc.top_pad=67108864:glibc.malloc.hugetlb=1:glibc.malloc.tcache_count=1000";
const SECOND: Duration = Duration::from_secs(1);

type Map<T> = BTreeMap<String, T>;
type Files = Map<(String, u64)>;
type Result<T> = io::Result<T>;
fn bad(message: &'static str) -> io::Error {
    io::Error::other(message)
}
fn require(ok: bool, message: &'static str) -> Result<()> {
    ok.then_some(()).ok_or_else(|| bad(message))
}
fn digest(data: impl AsRef<[u8]>) -> String {
    format!("{:x}", Sha256::digest(data))
}
fn fingerprint<T: Serialize + ?Sized>(v: &T) -> Result<String> {
    Ok(digest(serde_json::to_vec(&serde_json::to_value(v)?)?))
}
fn hex(text: &str, n: usize) -> bool {
    text.len() == n
        && text
            .bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
}
fn wall() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| d.as_nanos().try_into().ok())
        .ok_or_else(|| bad("clock"))
}

// Bind to the unreaped child. If /proc still reports the driver's own
// image, wait for the exec boundary. No other intermediate image is valid.
fn observe_child(pid: u32, ticks: u64, compiler: &Path) -> Result<bool> {
    let exe = format!("/proc/{pid}/exe");
    let stat = format!("/proc/{pid}/stat");
    let start = Instant::now();
    let expected = fs::metadata(compiler)?;
    let mut transitioning = false;
    loop {
        let observed = fs::read_link(&exe);
        let line = fs::read_to_string(&stat)?;
        let (parent, since, state) = guest::task(&line, pid, true)?;
        require(
            parent == std::process::id() && since == ticks,
            "different child",
        )?;
        match observed {
            Ok(path) if path == compiler => match fs::metadata(&exe) {
                Ok(current) => {
                    require(
                        current.dev() == expected.dev() && current.ino() == expected.ino(),
                        "different compiler inode",
                    )?;
                    return Ok(true);
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e),
            },
            Ok(path) => {
                if path != fs::read_link("/proc/self/exe")? {
                    eprintln!(
                        "unexpected child path sha256={}",
                        digest(path.as_os_str().as_encoded_bytes())
                    );
                    return Err(bad("changed compiler"));
                }
                if !transitioning {
                    eprintln!("observed driver image before compiler exec");
                    transitioning = true;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound && state == "Z" => {
                require(!transitioning, "unobserved exec transition")?;
                return Ok(false);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
        require(
            start.elapsed() < SECOND,
            "compiler image observation timed out",
        )?;
        std::thread::sleep(Duration::from_micros(100));
    }
}

fn child(words: &[String], cwd: &Path, link: &mut UnixStream) -> Result<(u8, Value)> {
    let before = Instant::now();
    let start = wall()?;
    let mut child = Command::new(COMPILER)
        .args(&words[1..])
        .current_dir(cwd)
        .env_clear()
        .env("GLIBC_TUNABLES", TUNING)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()?;
    let pid = child.id();
    let wait = || -> Result<(u8, Value)> {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
        let (parent, ticks, _) = guest::task(&stat, pid, true)?;
        require(parent == std::process::id(), "foreign child")?;
        // A very short command may have exited before /proc/<pid>/exe can be sampled.
        // Its unreaped zombie still binds the PID and start ticks to this Child.
        let live = observe_child(pid, ticks, Path::new(COMPILER))?;
        loop {
            if let Some(exit) = child.try_wait()? {
                let code = exit
                    .code()
                    .and_then(|c| u8::try_from(c).ok())
                    .ok_or_else(|| bad("compiler signal"))?;
                return Ok((
                    code,
                    json!({"pid":pid,"start":ticks,"observedImage":live,"startNs":start,
                    "stopNs":wall()?,"elapsedNs":before.elapsed().as_nanos() as u64,
                    "compiler":COMPILER,"compilerSha256":PIN}),
                ));
            }
            require(before.elapsed() < SECOND * 5400, "compiler timeout")?;
            alive(link)?;
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    let mut wait = wait;
    let result = wait();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn run() -> Result<u8> {
    let here = guest::Guest::open()?;
    let words = guest::words(&here.cwd)?;
    let args = fingerprint(&words)?;
    let mut wire = here.link()?;
    let nonce = random()?;
    let hello = json!({"format":PROFILE,"nonce":nonce,"pid":std::process::id(),"start":here.start,"cwd":here.cwd,
        "argvSha256":args,"planSha256":here.plan,"driverSha256":here.driver,"rosterSha256":ROSTER});
    send(&mut wire, &hello)?;
    let permit: Permit = receive(&mut wire)?;
    permit.validate(&hello, &words)?;
    let scope = &permit.scope;
    let inputs = files::snapshot(&here, scope, true)?;
    files::empty(&here, scope)?;
    if let Some(seed) = &permit.seed {
        cache::transfer(&here, scope, seed, true)?;
    }
    require(here == guest::Guest::open()?, "operator or sandbox changed")?;
    alive(&mut wire)?;
    let (exit, process, ticket) = ticket::execute(&here, &permit, &words, &mut wire, &inputs)?;
    require(exit == scope.exit, "unexpected compiler status")?;
    if let Some(seed) = &permit.seed {
        cache::transfer(&here, scope, seed, false)?;
    }
    require(
        inputs == files::snapshot(&here, scope, false)?,
        "action inputs changed",
    )?;
    let outputs = files::outputs(&here, scope)?;
    require(here == guest::Guest::open()?, "operator or sandbox changed")?;
    let (transferable, excluded) = cache::partition(&scope.role, &outputs)?;
    let receipt = json!({"format":PROFILE,"releaseCredit":false,"nonce":nonce,"phase":permit.phase,
        "build":permit.build,"scopeSha256":fingerprint(scope)?,"permitSha256":fingerprint(&permit)?,
        "process":process,"ticketSha256":ticket,"exit":exit,"inputsSha256":fingerprint(&scope.inputs)?,
        "outputsSha256":fingerprint(&outputs)?,"transferable":transferable,"excluded":excluded});
    send(&mut wire, &receipt)?;
    let ack: Value = receive(&mut wire)?;
    require(
        ack == json!({"nonce":nonce,"received":fingerprint(&receipt)?}),
        "dropped receipt",
    )?;
    let mut eof = [0];
    require(wire.read(&mut eof)? == 0, "unconsumed control data")?;
    Ok(exit)
}

fn main() -> ExitCode {
    match run() {
        Ok(exit) => ExitCode::from(exit),
        Err(e) => {
            eprintln!("proven action refused: {e}");
            ExitCode::from(125)
        }
    }
}
