//! Linux-only custody of the private worker streams, using safe std.
//! Children keep the original blocking descriptors. Reopen just the
//! owner's opposite ends with O_NONBLOCK, then close the originals.
use super::*;
use std::process::Child;
const NONBLOCK: i32 = 0o4000;
const CLOEXEC: u32 = 0o2000000;
const OWNER: &str = "/proc/self";

fn flags(root: &Path, fd: u32) -> io::Result<u32> {
    let info = boundary::file_text(&root.join(format!("fdinfo/{fd}")))?;
    u32::from_str_radix(boundary::field(&info, "flags")?, 8)
        .map_err(|_| bad("invalid descriptor flags"))
}
pub(super) fn held(fd: u32) -> io::Result<()> {
    require(
        flags(Path::new(OWNER), fd)? & CLOEXEC != 0,
        "inheritable custody descriptor",
    )
}
pub(super) fn direction(
    root: &Path,
    fd: u32,
    ino: u64,
    write: bool,
    owner: bool,
) -> io::Result<()> {
    let path = root.join(format!("fd/{fd}"));
    let fd_flags = flags(root, fd)?;
    let m = path.metadata()?;
    require(
        ino > 0
            && m.file_type().is_fifo()
            && m.ino() == ino
            && fs::read_link(path)? == Path::new(&format!("pipe:[{ino}]"))
            && (fd_flags & 3) == u32::from(write)
            && (fd_flags & CLOEXEC != 0) == owner
            && (fd_flags & NONBLOCK as u32 != 0) == owner,
        "worker pipe ownership, type or direction",
    )
}
fn nonblocking(stream: impl AsRawFd, write: bool) -> io::Result<File> {
    let path = Path::new(OWNER).join(format!("fd/{}", stream.as_raw_fd()));
    let initial = path.metadata()?;
    require(
        initial.file_type().is_fifo(),
        "expected anonymous worker pipe",
    )?;
    let reopened = File::options()
        .read(!write)
        .write(write)
        .custom_flags(NONBLOCK)
        .open(path)?;
    require(
        boundary::pair(&reopened.metadata()?) == boundary::pair(&initial),
        "changed worker pipe",
    )?;
    drop(stream);
    Ok(reopened)
}
pub(super) struct Pipes {
    input: Option<File>,
    output: File,
    error: File,
}
impl Pipes {
    pub fn new(child: &mut Child) -> io::Result<Self> {
        let input = nonblocking(
            child.stdin.take().ok_or_else(|| bad("no worker stdin"))?,
            true,
        )?;
        let output = nonblocking(
            child.stdout.take().ok_or_else(|| bad("no worker stdout"))?,
            false,
        )?;
        let error = nonblocking(
            child.stderr.take().ok_or_else(|| bad("no worker stderr"))?,
            false,
        )?;
        let pipes = Self {
            input: Some(input),
            output,
            error,
        };
        pipes.verify()?;
        Ok(pipes)
    }
    pub fn verify(&self) -> io::Result<([u64; 3], [u32; 3])> {
        let input = self
            .input
            .as_ref()
            .ok_or_else(|| bad("worker input closed"))?;
        let mut fds = [0u32; 3];
        let mut inodes = [0u64; 3];
        for (i, f) in [input, &self.output, &self.error].into_iter().enumerate() {
            fds[i] = f.as_raw_fd() as u32;
            inodes[i] = f.metadata()?.ino();
            direction(Path::new(OWNER), fds[i], inodes[i], i == 0, true)?;
        }
        require(BTreeSet::from(inodes).len() == 3, "duplicate worker pipes")?;
        Ok((inodes, fds))
    }
    pub fn send(&mut self, raw: &[u8]) -> io::Result<()> {
        let pipe = self
            .input
            .as_mut()
            .ok_or_else(|| bad("no open worker input"))?;
        require(pipe.write(raw)? == raw.len(), "short worker request")
    }
    pub fn close_input(&mut self) {
        self.input.take();
    }
    pub fn quiet(&mut self) -> io::Result<()> {
        for fd in [&mut self.output, &mut self.error] {
            let mut first = [0];
            match fd.read(&mut first) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                Err(e) => return Err(e),
                Ok(0) => return Err(bad("early worker EOF")),
                Ok(_) => return Err(bad("unsolicited worker output")),
            }
        }
        Ok(())
    }
    pub fn pump(&mut self, r: &mut Replies, limit: usize) -> io::Result<()> {
        if !r.err_eof {
            r.err_eof = collect(&mut self.error, &mut r.stderr, DIAGNOSTIC_LIMIT)?;
        }
        if !r.out_eof {
            r.out_eof = collect(&mut self.output, &mut r.stdout, limit)?;
        }
        Ok(())
    }
}
#[derive(Default)]
pub(super) struct Replies {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub out_eof: bool,
    pub err_eof: bool,
}
impl Replies {
    pub fn eof(&self) -> bool {
        self.out_eof && self.err_eof
    }
}
fn collect(f: &mut File, buf: &mut Vec<u8>, limit: usize) -> io::Result<bool> {
    let mut tmp = [0; 8192];
    loop {
        require(buf.len() <= limit, "oversized worker stream")?;
        let space = (limit + 1 - buf.len()).min(tmp.len());
        match f.read(&mut tmp[..space]) {
            Ok(0) => return Ok(true),
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(e) => return Err(e),
        }
    }
}
