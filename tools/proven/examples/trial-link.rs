//! Test harness transport for an isolated model client on a different CPU.
//! It conveys argv, MCP lines and output only. No project logic, acceptance
//! decisions, SDK keys, repository credentials or network access live here.
//! The operator (outside the sandbox) measures the workspace independently.
//! Only the remote records are authoritative, never this untrusted channel.

use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::{Duration, Instant};

const EXCHANGE: &str = "/exchange";
// O_NOFOLLOW | O_NONBLOCK on Linux, the only supported study host.
#[cfg(target_arch = "aarch64")]
const INPUT_FLAGS: i32 = 0x8000 | 0x800;
#[cfg(not(target_arch = "aarch64"))]
const INPUT_FLAGS: i32 = 0x20000 | 0x800;
const LIMIT: u64 = 8 * 1024 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    id: String,
    code: u8,
    stdout: String,
    stderr: String,
}
fn bad(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}
fn identity() -> io::Result<String> {
    let mut random = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut random)?;
    Ok(random.iter().map(|b| format!("{b:02x}")).collect())
}
fn submit(exchange: &Path, request: &Value) -> io::Result<Response> {
    let id = identity()?;
    let cwd = std::env::current_dir()?;
    let input = serde_json::to_vec(&json!({"id":id,"cwd":cwd,"request":request}))?;
    if input.len() > 1024 * 1024 {
        return Err(bad("oversized trial frame"));
    }
    let path = exchange.join(format!("{id}.tmp"));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&path)?;
    file.write_all(&input)?;
    drop(file);
    fs::rename(path, exchange.join(format!("{id}.call")))?;
    let result = exchange.join(format!("{id}.reply"));
    let start = Instant::now();
    loop {
        match OpenOptions::new()
            .read(true)
            .custom_flags(INPUT_FLAGS)
            .open(&result)
        {
            Ok(raw) => {
                let info = raw.metadata()?;
                if !info.is_file() || info.nlink() != 1 || info.len() > LIMIT {
                    return Err(bad("invalid operator reply"));
                }
                let mut bytes = Vec::new();
                raw.take(LIMIT + 1).read_to_end(&mut bytes)?;
                if bytes.len() as u64 != info.len() {
                    return Err(bad("operator reply changed"));
                }
                let response: Response = serde_json::from_slice(&bytes)?;
                if response.id != id || !matches!(response.code, 0 | 2..=6) {
                    return Err(bad("operator response identity"));
                }
                fs::remove_file(result)?;
                return Ok(response);
            }
            Err(e)
                if e.kind() == io::ErrorKind::NotFound
                    && start.elapsed() < Duration::from_secs(7200) =>
            {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(e),
        }
    }
}
fn forward(exchange: &Path, reader: impl BufRead, writer: &mut impl Write) -> io::Result<u8> {
    // A changed project gets a fresh isolated server, so replay the original
    // initialization exchange before each call. The installed server performs
    // the negotiation and validates every input. Notifications have no reply.
    let mut handshake = BTreeMap::new();
    for frame in reader.lines() {
        let frame = frame?;
        if frame.len() > 262144 {
            return Err(bad("oversized MCP input"));
        }
        let parsed: Value = serde_json::from_str(&frame)?;
        let method = parsed["method"].as_str().unwrap_or("");
        if parsed.get("id").is_none() {
            if method == "notifications/initialized" {
                handshake.insert("ready", frame);
            }
            continue;
        }
        let answer = submit(exchange, &json!({"mcp":frame,"handshake":handshake}))?;
        if !answer.stderr.is_empty() {
            eprint!("{}", answer.stderr);
        }
        if answer.code != 0 {
            return Ok(answer.code);
        }
        let response: Value = serde_json::from_str(&answer.stdout)?;
        if response["id"] != parsed["id"] || response["jsonrpc"] != "2.0" {
            return Err(bad("MCP reply identity"));
        }
        if method == "initialize" && response.get("result").is_some() {
            handshake.clear();
            handshake.insert("initialize", frame);
        }
        writeln!(writer, "{}", answer.stdout.trim_end())?;
        writer.flush()?;
    }
    Ok(0)
}
fn run() -> io::Result<u8> {
    let exchange = Path::new(EXCHANGE);
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["mcp"] {
        forward(exchange, io::stdin().lock(), &mut io::stdout().lock())
    } else {
        let response = submit(exchange, &json!({"argv":args}))?;
        io::stdout().write_all(response.stdout.as_bytes())?;
        io::stderr().write_all(response.stderr.as_bytes())?;
        Ok(response.code)
    }
}
fn main() -> std::process::ExitCode {
    match run() {
        Ok(code) => code.into(),
        Err(e) => {
            eprintln!("Trial connection failed ({e})");
            6.into()
        }
    }
}
