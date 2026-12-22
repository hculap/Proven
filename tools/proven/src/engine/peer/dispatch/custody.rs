//! Live ancestry and filesystem authority for one Bazel action.
use super::super::{Identity, identity};
use super::*;
use crate::integrity::file_digest;
use std::fs::{self, File};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;

pub(super) const WRAPPER: &str = "/work/guest/home/.cache/bazel/_bazel_tester/install/1fa1a41c88a552221379e9a42f282033/process-wrapper";
pub(super) const WRAPPER_SHA: &str =
    "d617093642d9b3647c5623e2f9cef6e6836eaf409b598be908b960297a346482";

fn proc(pid: u32) -> PathBuf {
    Path::new("/proc").join(pid.to_string())
}
pub(super) fn base() -> io::Result<&'static Path> {
    Path::new(SANDBOX)
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| bad("invalid output root"))
}
pub(super) fn exec() -> io::Result<PathBuf> {
    Ok(base()?.join("execroot/_main"))
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(in crate::engine::peer) struct Family {
    pub driver: Identity,
    pub wrapper: Identity,
    pub daemon: Identity,
}

fn path(image: &Identity) -> io::Result<&str> {
    image
        .exe
        .to_str()
        .ok_or_else(|| bad("invalid executable path"))
}

impl Family {
    fn read(
        socket: &UnixStream,
        request: &Request,
        peer: &Identity,
        server: &Identity,
        driver_pin: &str,
    ) -> io::Result<Self> {
        request.check()?;
        let cred = socket.peer_cred()?;
        let user = (peer.uid, peer.gid);
        require(
            cred.pid == Some(request.pid as i32)
                && (cred.uid, cred.gid) == user
                && peer.pid == request.peer_pid
                && peer.start == request.peer_start
                && request.driver_sha256 == driver_pin
                && peer.pid == std::process::id(),
            "unrelated driver connection",
        )?;
        let driver_path = exec()?.join(DRIVER);
        let driver = Identity::task(
            request.pid,
            user,
            driver_path.to_str().ok_or_else(|| bad("invalid driver"))?,
            driver_pin,
            false,
        )?;
        require(
            driver.start == request.start
                && driver.parent > 1
                && driver.parent != peer.pid
                && driver.same_guest(peer)
                && driver.network == peer.network,
            "unrelated driver task",
        )?;
        let wrapper = Identity::task(driver.parent, user, WRAPPER, WRAPPER_SHA, false)?;
        let daemon = Identity::task(server.pid, user, path(server)?, &server.exe_sha256, false)?;
        require(
            wrapper.parent == server.pid
                && wrapper.start >= server.start
                && wrapper.start <= driver.start
                && wrapper.network == peer.network
                && wrapper.same_guest(peer)
                && daemon == *server
                && daemon.same_guest(peer)
                && daemon.network == peer.network,
            "changed server ancestry",
        )?;
        for task in [&driver, &wrapper] {
            let entries = fs::read_dir(proc(task.pid).join("task"))?
                .map(|r| r.map(|e| e.file_name()))
                .collect::<io::Result<Vec<_>>>()?;
            require(
                entries.len() == 1 && entries[0] == task.pid.to_string().as_str(),
                "unexpected driver or wrapper threads",
            )?;
        }
        let cwd = sandbox(request.sandbox)?;
        let root = proc(driver.pid);
        let mut words = request.argv.clone();
        words[0].clone_from(&request.executable);
        let meta = cwd.symlink_metadata()?;
        let image = cwd.join(DRIVER).metadata()?;
        require(
            cwd.canonicalize()? == cwd
                && meta.is_dir()
                && (meta.uid(), meta.gid()) == user
                && (meta.dev(), meta.ino()) == (request.device, request.inode)
                && (image.dev(), image.ino()) == (driver.device, driver.inode)
                && cwd.join(DRIVER).canonicalize()? == driver_path
                && fs::read_link(root.join("cwd"))? == cwd
                && fs::read(root.join("cmdline"))? == format!("{}\0", words.join("\0")).as_bytes(),
            "incorrect driver sandbox or command",
        )?;
        Ok(Self {
            driver,
            wrapper,
            daemon,
        })
    }
}

pub(super) struct Held {
    pub family: Family,
    pub cwd: File,
    driver: File,
    wrapper: File,
    image: File,
}

impl Held {
    pub fn open(
        socket: &UnixStream,
        request: &Request,
        peer: &Identity,
        server: &Identity,
        pin: &str,
    ) -> io::Result<Self> {
        let driver = File::open(proc(request.pid))?;
        let cwd = File::open(sandbox(request.sandbox)?)?;
        let family = Family::read(socket, request, peer, server, pin)?;
        let wrapper = File::open(proc(family.wrapper.pid))?;
        let image = File::open(&family.driver.exe)?;
        require(
            file_digest(&family.driver.exe)? == pin
                && file_digest(Path::new(WRAPPER))? == WRAPPER_SHA,
            "driver or wrapper changed",
        )?;
        let held = Self {
            family,
            cwd,
            driver,
            wrapper,
            image,
        };
        held.check(socket, request, peer)?;
        Ok(held)
    }

    pub fn check(&self, socket: &UnixStream, request: &Request, peer: &Identity) -> io::Result<()> {
        identity::still(&self.driver, &proc(self.family.driver.pid))?;
        identity::still(&self.wrapper, &proc(self.family.wrapper.pid))?;
        identity::still(&self.image, &self.family.driver.exe)?;
        identity::still(&self.cwd, &sandbox(request.sandbox)?)?;
        identity::still(&self.cwd, &proc(request.pid).join("cwd"))?;
        require(
            Family::read(
                socket,
                request,
                peer,
                &self.family.daemon,
                &self.family.driver.exe_sha256,
            )? == self.family,
            "driver, wrapper or daemon changed",
        )
    }
}
