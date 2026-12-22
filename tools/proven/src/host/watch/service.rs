//! A single Rattle process owns the listener. Keep the executable open
//! across spawn, then observe the kernel's live image and TCP ownership
//! before publishing either the digest or the address to the CLI. Only a
//! Checked program can become the latest publication. The unverified
//! preview shares the launch and nothing else.
use super::*;
use sha2::{Digest, Sha256};
use std::os::fd::AsRawFd;
use std::os::unix::{fs::MetadataExt, process::CommandExt};
use std::process::{Child, Stdio};

pub(super) const PORT: u16 = 8080;

pub(super) struct Process(Child, &'static str);

impl Process {
    /// Start the image and wait until this process alone owns the port.
    pub(super) fn launch(
        image: &Image,
        app: &Path,
        name: &'static str,
        control: &Control,
    ) -> Checks<Self> {
        let mut process = Self(image.command(app)?.spawn().map_err(tool)?, name);
        let began = Instant::now();
        loop {
            control.check()?;
            if let Err(errors) = process.alive() {
                // It cannot have opened the port. Another program may own it.
                return Err(if taken()? { occupied() } else { errors });
            }
            if listening(process.id())? {
                return Ok(process);
            }
            if began.elapsed() >= Duration::from_secs(8) {
                return Err(tool(format!("{name} did not open 127.0.0.1:{PORT}")));
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    pub(super) fn id(&self) -> u32 {
        self.0.id()
    }

    pub(super) fn alive(&mut self) -> Checks<()> {
        if let Some(status) = self.0.try_wait().map_err(tool)? {
            return Err(tool(format!("{} stopped ({status})", self.1)));
        }
        Ok(())
    }

    pub(super) fn reap(&mut self) -> Checks<()> {
        if self.0.try_wait().map_err(tool)?.is_none()
            && let Err(error) = self.0.kill()
            && self.0.try_wait().map_err(tool)?.is_none()
        {
            return Err(tool(error));
        }
        self.0.wait().map_err(tool)?;
        Ok(())
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        // Includes cancellation during startup and failure writing an event.
        let _ = self.reap();
    }
}

fn same_file(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    left.dev() == right.dev() && left.ino() == right.ino()
}

// Unlike project paths, the kernel magic links for an open fd and a
// running image must be followed. Hash their contents with bounded memory.
fn proc_digest(path: &Path) -> Checks<String> {
    let mut hash = Sha256::new();
    io::copy(&mut fs::File::open(path).map_err(tool)?, &mut hash).map_err(tool)?;
    Ok(format!("{:x}", hash.finalize()))
}

pub(super) struct Image {
    path: PathBuf,
    file: fs::File,
    pub(super) sha256: String,
}

impl Image {
    pub(super) fn open(root: &Path, binary: &str, digest: &str) -> Checks<Self> {
        let path = checked_file(root, binary)?;
        let file = fs::File::open(&path).map_err(tool)?;
        let image = Self {
            path,
            file,
            sha256: digest.to_owned(),
        };
        image.validate()?;
        Ok(image)
    }

    fn validate(&self) -> Checks<()> {
        direct(&self.path)?;
        let file = self.file.metadata().map_err(tool)?;
        require(
            file.is_file()
                && file.nlink() == 1
                && file.mode() & 0o7777 == 0o500
                && same_file(&file, &self.path.symlink_metadata().map_err(tool)?)
                && proc_digest(Path::new(&self.descriptor()))? == self.sha256,
            "ELF_MISMATCH",
            "The selected executable is missing, replaced, writable or changed",
        )
    }

    fn descriptor(&self) -> String {
        format!("/proc/self/fd/{}", self.file.as_raw_fd())
    }

    fn command(&self, app: &Path) -> Checks<std::process::Command> {
        // The kernel resolves the inherited file descriptor at exec. The
        // executable never inherits the descriptor past that point.
        self.validate()?;
        let mut command = std::process::Command::new(self.descriptor());
        command
            .arg0(&self.path)
            .current_dir(app)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        Ok(command)
    }

    pub(super) fn observe(&self, pid: u32) -> Checks<()> {
        let live = PathBuf::from(format!("/proc/{pid}/exe"));
        require(
            fs::read_link(&live).map_err(tool)? == self.path
                && same_file(
                    &self.file.metadata().map_err(tool)?,
                    &live.metadata().map_err(tool)?,
                )
                && proc_digest(&live)? == self.sha256,
            "LIVE_IMAGE",
            "The listening process differs from the selected executable",
        )
    }
}

fn owns_listener(table: &str, sockets: &BTreeSet<String>) -> Checks<bool> {
    let mut found = false;
    for row in table.lines().skip(1) {
        let fields: Vec<_> = row.split_ascii_whitespace().collect();
        if fields.get(3) != Some(&"0A") {
            continue;
        }
        let inode = fields
            .get(9)
            .ok_or_else(|| tool("Incomplete TCP listener record"))?;
        if sockets.contains(*inode) {
            require(
                !found && fields[1] == format!("0100007F:{PORT:04X}"),
                "DEV_ADDRESS",
                "Expected one listener on 127.0.0.1:8080",
            )?;
            found = true;
        }
    }
    Ok(found)
}

fn listening(pid: u32) -> Checks<bool> {
    let root = PathBuf::from(format!("/proc/{pid}"));
    let mut sockets = BTreeSet::new();
    for fd in fs::read_dir(root.join("fd")).map_err(tool)? {
        let target = match fs::read_link(fd.map_err(tool)?.path()) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            other => other.map_err(tool)?,
        };
        if let Some(inode) = target
            .to_str()
            .and_then(|v| v.strip_prefix("socket:["))
            .and_then(|v| v.strip_suffix(']'))
        {
            sockets.insert(inode.to_owned());
        }
    }
    owns_listener(
        &fs::read_to_string(root.join("net/tcp")).map_err(tool)?,
        &sockets,
    )
}

/// Whether a program in this network accepts connections where ours would.
fn taken() -> Checks<bool> {
    let tables = ["tcp", "tcp6"].map(|name| fs::read_to_string(format!("/proc/net/{name}")));
    Ok(tables.iter().flatten().any(|table| accepts(table)))
}

fn accepts(table: &str) -> bool {
    let wanted = format!("{PORT:04X}");
    table.lines().skip(1).any(|row| {
        let fields: Vec<_> = row.split_ascii_whitespace().collect();
        let Some((address, port)) = fields.get(1).and_then(|local| local.split_once(':')) else {
            return false;
        };
        let everywhere = address.bytes().all(|digit| digit == b'0');
        fields.get(3) == Some(&"0A")
            && port == wanted
            && (everywhere || address.ends_with("0100007F"))
    })
}

fn occupied() -> Vec<Diagnostic> {
    vec![Diagnostic::error(
        6,
        "host",
        "PORT_IN_USE",
        format!("Another program already listens on port {PORT}"),
        format!("Stop the program that uses 127.0.0.1:{PORT}, then run proven dev again."),
    )]
}

/// A proved run whose complete evidence has just been confirmed. Holding it
/// keeps the operator lock until its program runs or a newer edit wins.
pub(super) struct Checked {
    image: Image,
    context: Context,
    run: Run,
    links: Vec<interface::Artifact>,
    _lock: fs::File,
}

impl Checked {
    /// Do the slow checks here, while a preview may still own the port.
    pub(super) fn admit(
        ctx: Context,
        run: Run,
        lock: fs::File,
        control: &Control,
        reply: &Reply,
    ) -> Checks<Self> {
        let proof = run
            .state
            .proof
            .as_ref()
            .ok_or_else(|| deny("MISSING_PROOF", "Dev requires a full checked program"))?;
        require(
            run.state.subset.is_none()
                && proof.status == "PROVED"
                && proof.input_sha256 == sha(&run.state.inputs)?
                && reply.run_id.as_deref() == Some(run.id())
                && reply.proof.as_ref() == Some(&proof.status)
                && reply.sha256.as_ref() == Some(&proof.identity)
                && reply.elf == Some(format!("out/{}/{}", run.id(), proof.executable)),
            "DEV_PROOF",
            "Missing or inconsistent full-program evidence",
        )?;
        let links = ["bin/publication.json", &proof.receipt]
            .into_iter()
            .map(|name| {
                reply
                    .artifacts
                    .iter()
                    .find(|row| row.path == name)
                    .cloned()
                    .ok_or_else(|| deny("DEV_PROOF", "Missing publication or proof receipt"))
            })
            .collect::<Checks<Vec<_>>>()?;
        let image = Image::open(&run.directory, &proof.executable, &proof.identity)?;
        // Confirm the entire sealed inventory (including the action logs)
        // after the normal prove/replay path and before handing off the fd.
        control.check()?;
        Run::open(&ctx, run.id())?;
        control.check()?;
        Ok(Self {
            image,
            context: ctx,
            run,
            links,
            _lock: lock,
        })
    }

    pub(super) fn start(self, control: &Control, reply: &mut Reply) -> Checks<Service> {
        let mut process =
            Process::launch(&self.image, &self.context.app, "Checked service", control)?;
        let pid = process.id();
        self.run.remeasure(&self.context)?;
        self.image.validate()?;
        self.image.observe(pid)?;
        process.alive()?;
        control.check()?;
        self.context.mark_latest(&self.run)?;
        reply.port = Some(PORT);
        reply.address = Some(format!("127.0.0.1:{PORT}"));
        reply.data.insert("servicePid".into(), json!(pid));
        Ok(Service {
            process,
            image: self.image,
            context: self.context,
            directory: self.run.directory,
            links: self.links,
            observed: Instant::now(),
        })
    }
}

pub(super) struct Service {
    process: Process,
    image: Image,
    context: Context,
    directory: PathBuf,
    links: Vec<interface::Artifact>,
    observed: Instant,
}

impl rounds::Program for Service {
    fn poll(&mut self) -> Checks<bool> {
        self.process.alive()?;
        if self.observed.elapsed() >= Duration::from_secs(1) {
            match self.context.measure_sources() {
                Ok(files) if files == self.context.sources => (),
                Ok(_) => return Ok(false),
                Err(_) if sample(&self.context.app).as_ref() != Ok(&self.context.sources) => {
                    return Ok(false);
                }
                Err(errors) => return Err(errors),
            }
            self.image.validate()?;
            self.image.observe(self.process.id())?;
            for record in &self.links {
                require(
                    one(&self.directory, &record.path)? == record.sha256,
                    "RECEIPT_MISMATCH",
                    "A live publication or proof receipt changed",
                )?;
            }
            self.observed = Instant::now();
        }
        Ok(true)
    }

    fn stop(mut self) -> Checks<()> {
        self.process.reap()
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::Scratch;
    use super::*;
    use std::os::unix::{fs::PermissionsExt, process::ExitStatusExt};

    #[test]
    fn a_port_is_taken_only_by_a_listener_that_would_answer_in_our_place() {
        let row = |local: &str, state: &str| {
            format!("header\n 0: {local} 00000000:0000 {state} 0:0 00:0 0 1000 0 244 1\n")
        };
        for (local, state, expected) in [
            ("0100007F:1F90", "0A", true),
            ("00000000:1F90", "0A", true),
            ("00000000000000000000000000000000:1F90", "0A", true),
            ("0000000000000000FFFF00000100007F:1F90", "0A", true),
            ("0100007F:1F91", "0A", false),
            ("0100007F:1F90", "01", false),
            ("0100007F:1F90", "06", false),
            ("0200A8C0:1F90", "0A", false),
            ("00000000000000000000000001000000:1F90", "0A", false),
        ] {
            assert_eq!(accepts(&row(local, state)), expected, "{local} {state}");
        }
        assert!(!accepts("header\n"));
        assert_eq!(occupied()[0].exit, 6);
    }

    #[test]
    fn only_a_matching_socket_inode_on_the_exclusive_address_is_ready() {
        let owned = BTreeSet::from(["244".to_string()]);
        // Local address, TCP state and inode fields in /proc/PID/net/tcp.
        let table = "header\n 0: 0100007F:1F90 00000000:0000 0A 0:0 00:0 0 1000 0 244 1\n";
        assert!(owns_listener(table, &owned).unwrap());
        assert!(!owns_listener(&table.replace("244", "245"), &owned).unwrap());
        assert!(!owns_listener(&table.replace(" 0A ", " 01 "), &owned).unwrap());
        for invalid in [
            table.repeat(2),
            table.replace("0100007F", "00000000"),
            table.replace("1F90", "1F91"),
            table.replace(" 244 1", ""),
        ] {
            assert!(owns_listener(&invalid, &owned).is_err());
        }
    }

    #[test]
    fn writable_replaced_or_unapproved_files_never_make_a_launch_command() {
        let app = Scratch::new();
        let file = app.0.join("program");
        let expected = digest(b"reviewed");
        write(&app.0, "program", b"reviewed").unwrap();
        assert!(Image::open(&app.0, "program", &expected).is_err());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o500)).unwrap();
        assert!(Image::open(&app.0, "program", &digest(b"other")).is_err());
        let image = Image::open(&app.0, "program", &expected).unwrap();
        assert!(image.command(&app.0).is_ok());
        fs::rename(&file, app.0.join("previous")).unwrap();
        write(&app.0, "program", b"reviewed").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o500)).unwrap();
        assert!(image.command(&app.0).is_err());
        assert!(image.observe(std::process::id()).is_err());
    }

    // Run only this test in an isolated child of the unit-test binary.
    // The test executable stands in for a process, never for a proof,
    // an SDK acceptance observation or an application.
    const MODE: &str = "PROVEN_UNIT_TEST_DEV_MODE";
    const THIS: &str = "host::watch::service::tests::supervisor_signals_reap_the_direct_child";

    #[test]
    fn supervisor_signals_reap_the_direct_child() {
        match std::env::var(MODE).as_deref() {
            Ok("idle") => thread::sleep(Duration::from_secs(30)),
            Ok("interrupt" | "terminate") => {
                let stop = Shutdown::install().unwrap();
                let signal = if std::env::var(MODE).unwrap() == "interrupt" {
                    SIGINT
                } else {
                    SIGTERM
                };
                {
                    let path = std::env::current_exe().unwrap();
                    let root = path.parent().unwrap();
                    let image = Image::open(root, "unit", &file_digest(&path).unwrap()).unwrap();
                    let mut process = Process(
                        image
                            .command(root)
                            .unwrap()
                            .args(["--exact", THIS])
                            .env(MODE, "idle")
                            .spawn()
                            .unwrap(),
                        "Stand-in",
                    );
                    process.alive().unwrap();
                    let pid = process.id();
                    image.observe(pid).unwrap();
                    println!("service-pid={pid}");
                    signal_hook::low_level::raise(signal).unwrap();
                    assert!(stop.check(&Control::new(None)).is_err());
                }
                stop.finish().unwrap();
                panic!("unexpected signal disposition");
            }
            _ => {
                let scratch = Scratch::new();
                let path = scratch.0.join("unit");
                fs::copy(std::env::current_exe().unwrap(), &path).unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(0o500)).unwrap();
                for (mode, signal) in [("interrupt", SIGINT), ("terminate", SIGTERM)] {
                    let result = std::process::Command::new(&path)
                        .args(["--exact", THIS, "--nocapture"])
                        .env_clear()
                        .env(MODE, mode)
                        .output()
                        .unwrap();
                    assert_eq!(result.status.signal(), Some(signal), "{result:?}");
                    let output = String::from_utf8(result.stdout).unwrap();
                    let pid: u32 = output
                        .split_once("service-pid=")
                        .unwrap()
                        .1
                        .lines()
                        .next()
                        .unwrap()
                        .trim()
                        .parse()
                        .unwrap();
                    assert!(!Path::new(&format!("/proc/{pid}")).exists());
                }
            }
        }
    }
}
