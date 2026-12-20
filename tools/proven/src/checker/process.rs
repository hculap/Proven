//! Execute only the measured file description. The fixed checker does
//! no external I/O beyond its three private standard descriptors.
use super::pin::Executable;
use super::{Challenge, Failure, Kind, Reason, Stage};
use serde::Serialize;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const OUT_LIMIT: usize = 64;
const ERR_LIMIT: usize = 4096;

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Capture {
    pub sent: usize,
    pub exit: Option<i32>,
    pub signal: Option<i32>,
    pub elapsed_micros: u128,
    pub failure: Option<Failure>,
    #[serde(skip)]
    pub stdout: Vec<u8>,
    #[serde(skip)]
    pub stderr: Vec<u8>,
}

fn channel(message: &'static str) -> Failure {
    Failure::new(Kind::Transport, message)
}

fn protocol(message: &'static str) -> Failure {
    Failure::new(Kind::Protocol, message)
}

fn pair(direction: Shutdown) -> io::Result<(UnixStream, Stdio)> {
    let (parent, child) = UnixStream::pair()?;
    parent.shutdown(direction)?;
    parent.set_nonblocking(true)?;
    Ok((parent, Stdio::from(OwnedFd::from(child))))
}

struct Channels {
    input: UnixStream,
    output: UnixStream,
    errors: UnixStream,
}

impl Channels {
    fn open(command: &mut Command) -> io::Result<Self> {
        let (input, stdin) = pair(Shutdown::Read)?;
        let (output, stdout) = pair(Shutdown::Write)?;
        let (errors, stderr) = pair(Shutdown::Write)?;
        command.stdin(stdin).stdout(stdout).stderr(stderr);
        Ok(Self {
            input,
            output,
            errors,
        })
    }

    fn drive(
        &mut self,
        child: &mut Child,
        bytes: &[u8],
        start: Instant,
        timeout: Duration,
        record: &mut Capture,
    ) -> Result<ExitStatus, Failure> {
        let mut status = None;
        let mut out_closed = false;
        let mut err_closed = false;
        loop {
            let elapsed = start.elapsed();
            if elapsed >= timeout {
                return Err(Failure::new(
                    Kind::Timeout,
                    "checker process deadline expired",
                ));
            }
            let mut progress = false;
            if record.sent < bytes.len() {
                match self.input.write(&bytes[record.sent..]) {
                    Ok(0) => return Err(channel("short checker input write")),
                    Ok(n) => {
                        record.sent += n;
                        progress = true;
                        if record.sent == bytes.len() {
                            self.input
                                .shutdown(Shutdown::Write)
                                .map_err(|_| channel("could not finish checker input"))?;
                        }
                    }
                    Err(e) if transient(&e) => {}
                    Err(_) => return Err(channel("checker input channel failed")),
                }
            }
            progress |= receive(
                &mut self.output,
                &mut record.stdout,
                OUT_LIMIT,
                &mut out_closed,
            )?;
            progress |= receive(
                &mut self.errors,
                &mut record.stderr,
                ERR_LIMIT,
                &mut err_closed,
            )?;
            if record.sent < bytes.len() && (!record.stdout.is_empty() || out_closed) {
                return Err(protocol(
                    "checker replied before receiving the full request",
                ));
            }
            if status.is_none() {
                status = child
                    .try_wait()
                    .map_err(|_| channel("cannot collect checker exit"))?;
            }
            if let Some(done) = status {
                if record.sent != bytes.len() {
                    return Err(channel("checker exited before receiving the request"));
                }
                if out_closed && err_closed {
                    if start.elapsed() >= timeout {
                        return Err(Failure::new(Kind::Timeout, "late checker response"));
                    }
                    return Ok(done);
                }
            }
            if !progress {
                thread::sleep((timeout - elapsed).min(Duration::from_millis(2)));
            }
        }
    }
}

fn transient(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

fn receive(
    socket: &mut UnixStream,
    log: &mut Vec<u8>,
    max: usize,
    closed: &mut bool,
) -> Result<bool, Failure> {
    if *closed {
        return Ok(false);
    }
    let mut buffer = [0; 1024];
    let room = buffer.len().min(max + 1 - log.len());
    match socket.read(&mut buffer[..room]) {
        Ok(0) => *closed = true,
        Ok(n) => {
            log.extend_from_slice(&buffer[..n]);
            if log.len() > max {
                return Err(protocol("checker output limit exceeded"));
            }
        }
        Err(e) if transient(&e) => return Ok(false),
        Err(_) => return Err(channel("cannot read checker output")),
    }
    Ok(true)
}

fn exchange(
    mut command: Command,
    work: &Path,
    bytes: &[u8],
    timeout: Duration,
) -> Result<Capture, Failure> {
    let mut channels = Channels::open(&mut command)
        .map_err(|_| channel("cannot open private checker channels"))?;
    let start = Instant::now();
    let mut child = command
        .env_clear()
        .current_dir(work)
        .spawn()
        .map_err(|_| channel("cannot start verified checker"))?;
    // Close the controller's copies of the child endpoints before reading.
    drop(command);
    let mut record = Capture::default();
    let status = match channels.drive(&mut child, bytes, start, timeout, &mut record) {
        Ok(done) => Some(done),
        Err(failure) => {
            record.failure = Some(failure);
            // The pinned program has no subprocesses. No shell is involved.
            let _ = child.kill();
            child.wait().ok()
        }
    };
    if let Some(done) = status {
        record.exit = done.code();
        record.signal = done.signal();
    }
    record.elapsed_micros = start.elapsed().as_micros();
    Ok(record)
}

pub(super) fn run(
    executable: &Executable<'_>,
    work: &Path,
    bytes: &[u8],
    timeout: Duration,
) -> Result<Capture, Failure> {
    exchange(
        Command::new(executable.descriptor_path()),
        work,
        bytes,
        timeout,
    )
}

pub(super) fn response(record: &Capture, stage: Stage, ids: Challenge) -> Result<(), Failure> {
    if let Some(error) = &record.failure {
        return Err(error.clone());
    }
    if record.exit != Some(0) || record.signal.is_some() || !record.stderr.is_empty() {
        return Err(channel("checker did not finish cleanly"));
    }
    let line = |reason: u8| {
        format!(
            "1 {} {} {} {reason}\n",
            stage as u64, ids.nonce, ids.request
        )
    };
    if record.stdout == line(0).as_bytes() {
        return Ok(());
    }
    for reason in [
        Reason::Authority,
        Reason::Shape,
        Reason::Build,
        Reason::Tests,
    ] {
        if record.stdout == line(reason as u8).as_bytes() {
            return Err(Failure::new(
                Kind::Refused(reason),
                "checker refused the requested stage",
            ));
        }
    }
    Err(protocol(
        "response is missing, malformed or bound to another request",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::os::fd::AsRawFd;

    #[test]
    fn private_descriptor_duplex_and_limits() {
        // This exercises Linux file descriptor execution and transport.
        // The helper is an ordinary test utility, never an accepted checker.
        let cat = File::open("/usr/bin/cat").unwrap();
        let launch = || Command::new(format!("/proc/self/fd/{}", cat.as_raw_fd()));
        let payload = b"private transport probe\n";
        let result =
            exchange(launch(), Path::new("/tmp"), payload, Duration::from_secs(2)).unwrap();
        assert_eq!(result.sent, payload.len());
        assert_eq!(result.exit, Some(0));
        assert_eq!(result.stdout, payload);
        assert!(result.stderr.is_empty() && result.failure.is_none());
        let long = vec![b'x'; 200_000];
        let result = exchange(launch(), Path::new("/tmp"), &long, Duration::from_secs(2)).unwrap();
        assert!(result.stdout.len() <= OUT_LIMIT + 1);
        assert!(result.failure.is_some());
    }

    #[test]
    fn private_process_deadline_covers_blocked_io() {
        let mut sleep = Command::new("/usr/bin/sleep");
        sleep.arg("8");
        let bytes = vec![0; 1_000_000];
        let result = exchange(sleep, Path::new("/tmp"), &bytes, Duration::from_millis(50)).unwrap();
        assert_eq!(result.failure.unwrap().kind, Kind::Timeout);
        assert_ne!(result.exit, Some(0));
    }
}
