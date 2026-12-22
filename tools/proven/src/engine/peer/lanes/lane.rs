//! Exclusive lifecycle of one worker generation. A failed operation
//! invalidates the enclosing fleet, including sibling transactions.
use super::*;
use pipes::{Pipes, Replies};
use std::os::linux::process::{ChildExt, CommandExt};
use std::os::unix::process::CommandExt as _;
use std::process::{Child, Command, Stdio};

struct Owned(Child);
impl Drop for Owned {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Stage {
    Idle,
    Reserved,
    Waiting,
    Entering,
    Entered,
    Running,
    Returning,
    Failing,
    Returned,
}

struct Site {
    path: PathBuf,
    held: File,
    number: u32,
    nonce: [u8; 32],
}
impl Site {
    fn token(&self, ticket: u8) -> [u8; 37] {
        let mut bytes = [0u8; 37];
        bytes[0] = ticket;
        bytes[1..5].copy_from_slice(&self.number.to_be_bytes());
        bytes[5..].copy_from_slice(&self.nonce);
        bytes
    }
    fn frame(&self, code: u8, ticket: u8) -> [u8; 36] {
        let mut bytes = [0u8; 36];
        bytes[..4].copy_from_slice(&[b'P', code, 2, ticket]);
        bytes[4..].copy_from_slice(&self.nonce);
        bytes
    }
}
#[derive(Default)]
struct Turn {
    site: Option<Site>,
    activated: Option<When>,
    entered_at: Option<When>,
    entered: Option<Entered>,
    released: Option<When>,
    returned_at: Option<When>,
    returned: Option<Returned>,
    stopped: Option<Stopped>,
    replies: Replies,
}

pub(super) struct Lane {
    pub offer: Offer,
    pub argv: Vec<String>,
    driver_argv: Vec<String>,
    child: Owned,
    pub pipes: Pipes,
    pub proc: File,
    pub idle: File,
    pub home: PathBuf,
    identity: Option<Identity>,
    born: When,
    deadline: Instant,
    settling: Instant,
    stage: Stage,
    turn: Turn,
}

impl Lane {
    pub fn spawn(
        guard: &Guard,
        role: &str,
        driver_argv: &[String],
        argv: Vec<String>,
        generation: u64,
    ) -> io::Result<Self> {
        let offer = Offer {
            role: role.to_owned(),
            session: uuid()?,
            generation,
            ticket: 1,
            driver_argv_sha256: fingerprint(driver_argv)?,
            argv_sha256: fingerprint(&argv)?,
        };
        let home = Path::new(ROOT).join(role);
        let idle = guard.idle_dir(role)?;
        let born = clock(guard.epoch)?;
        let mut child = Owned(
            Command::new(ENGINE)
                .args(&argv[1..])
                .current_dir(&home)
                .env_clear()
                .env("GLIBC_TUNABLES", TUNING)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .setsid(true)
                .create_pidfd(true)
                .spawn()?,
        );
        let _ = child.0.pidfd()?;
        let proc = File::open(format!("/proc/{}", child.0.id()))?;
        let pipes = Pipes::new(&mut child.0)?;
        Ok(Self {
            offer,
            argv,
            driver_argv: driver_argv.to_vec(),
            child,
            pipes,
            proc,
            idle,
            home,
            identity: None,
            born,
            deadline: Instant::now() + DEADLINE,
            settling: Instant::now() + SETTLE,
            stage: Stage::Reserved,
            turn: Turn::default(),
        })
    }
    pub fn pid(&self) -> u32 {
        self.child.0.id()
    }
    pub fn pid_fd(&self) -> io::Result<u32> {
        Ok(self.child.0.pidfd()?.as_raw_fd() as u32)
    }
    pub fn reaped(&self) -> bool {
        self.turn.stopped.is_some()
    }
    fn site(&self) -> io::Result<&Site> {
        self.turn
            .site
            .as_ref()
            .ok_or_else(|| bad("no current worker sandbox"))
    }
    fn alive(&mut self) -> io::Result<()> {
        require(self.child.0.try_wait()?.is_none(), "unexpected worker exit")
    }
    fn limit(&self) -> io::Result<()> {
        require(Instant::now() < self.deadline, "worker turn timed out")
    }
    fn settled(&mut self) -> io::Result<bool> {
        self.alive()?;
        let tasks = boundary::names(&Path::new("/proc").join(format!("{}/task", self.pid())))?;
        require(
            tasks.len() == 2 || Instant::now() < self.settling,
            "worker did not join",
        )?;
        Ok(tasks.len() == 2)
    }
    fn identity(&self) -> io::Result<Identity> {
        self.identity
            .clone()
            .ok_or_else(|| bad("worker identity unavailable"))
    }
    fn current_site(&self, guard: &Guard) -> io::Result<()> {
        let site = self.site()?;
        require(
            boundary::active(&site.held, site.number, guard.user)? == site.path,
            "worker sandbox replaced",
        )
    }
    fn observe(&mut self, guard: &Guard, active: bool) -> io::Result<Identity> {
        self.alive()?;
        self.pipes.quiet()?;
        let (path, held) = if active {
            self.current_site(guard)?;
            let s = self.site()?;
            (&s.path, &s.held)
        } else {
            (&self.home, &self.idle)
        };
        let observed = guard.boundary(self, path, held)?;
        require(
            self.identity.as_ref().is_none_or(|old| old == &observed),
            "worker generation identity changed",
        )?;
        self.pipes.quiet()?;
        self.alive()?;
        self.identity.get_or_insert_with(|| observed.clone());
        Ok(observed)
    }
    pub fn idle(&mut self, guard: &Guard) -> io::Result<Identity> {
        require(self.stage == Stage::Idle, "unfinished worker ticket")?;
        self.observe(guard, false)
    }
    pub fn reserve(
        &mut self,
        guard: &Guard,
        driver: &[String],
        argv: &[String],
    ) -> io::Result<Offer> {
        self.idle(guard)?;
        require(
            self.offer.ticket < 7 && self.driver_argv == driver && self.argv == argv,
            "worker command changed or generation exhausted",
        )?;
        self.offer.ticket += 1;
        self.deadline = Instant::now() + DEADLINE;
        self.stage = Stage::Reserved;
        Ok(self.offer.clone())
    }
    pub fn separate(&self, number: u32, id: (u64, u64)) -> io::Result<()> {
        if let Some(active) = &self.turn.site {
            require(
                active.number != number && boundary::pair(&active.held.metadata()?) != id,
                "worker sandbox already active",
            )?;
        }
        Ok(())
    }
    pub fn enter(
        &mut self,
        guard: &Guard,
        number: u32,
        held: &File,
        nonce: [u8; 32],
    ) -> io::Result<()> {
        require(self.stage == Stage::Reserved, "unreserved worker entry")?;
        self.limit()?;
        let path = boundary::active(held, number, guard.user)?;
        let held = held.try_clone()?;
        boundary::same(&held, &path)?;
        self.turn.site = Some(Site {
            path,
            held,
            number,
            nonce,
        });
        self.stage = Stage::Waiting;
        Ok(())
    }
    pub fn poll_entered(&mut self, guard: &Guard) -> io::Result<Option<Entered>> {
        self.limit()?;
        if self.stage == Stage::Waiting {
            if self.identity.is_none() && !self.settled()? {
                return Ok(None);
            }
            self.observe(guard, false)?;
            self.current_site(guard)?;
            let token = self.site()?.token(self.offer.ticket);
            let activated = clock(guard.epoch)?;
            ordered(&self.born, &activated)?;
            self.pipes.send(&token)?;
            self.turn.activated = Some(activated);
            self.stage = Stage::Entering;
        }
        require(
            self.stage == Stage::Entering,
            "unexpected worker entry poll",
        )?;
        self.pipes.pump(&mut self.turn.replies, 36)?;
        let r = &self.turn.replies;
        let answer = self.site()?.frame(b'A', self.offer.ticket);
        require(
            !r.out_eof && !r.err_eof && r.stderr.is_empty() && answer.starts_with(&r.stdout),
            "partial or unrelated worker entry",
        )?;
        if r.stdout.len() != 36 {
            return Ok(None);
        }
        let identity = self.observe(guard, true)?;
        let entered = Entered {
            identity,
            answer: encode(&answer),
        };
        self.turn.entered = Some(entered.clone());
        self.turn.entered_at = Some(clock(guard.epoch)?);
        self.turn.replies = Replies::default();
        self.stage = Stage::Entered;
        Ok(Some(entered))
    }
    pub fn release(&mut self, guard: &Guard) -> io::Result<()> {
        self.limit()?;
        require(
            self.stage == Stage::Entered,
            "worker release before validated entry",
        )?;
        self.observe(guard, true)?;
        let go = self.site()?.frame(b'G', self.offer.ticket);
        self.turn.released = Some(clock(guard.epoch)?);
        self.pipes.send(&go)?;
        self.stage = Stage::Running;
        Ok(())
    }

    fn terminal(
        &mut self,
        guard: &Guard,
        status: u8,
        reply: &Replies,
    ) -> io::Result<Option<Stopped>> {
        if !reply.eof() {
            return Ok(None);
        }
        let Some(exit) = self.child.0.try_wait()? else {
            return Ok(None);
        };
        require(
            exit.code() == Some(i32::from(status)) && (status == 1 || reply.stderr.is_empty()),
            "unexpected terminal status or diagnostic",
        )?;
        boundary::empty(&self.idle, &self.home, guard.user)?;
        guard.check()?;
        Ok(Some(Stopped {
            identity: self.identity()?,
            offer: self.offer.clone(),
            exit: status,
            requests: self.offer.ticket,
            stderr_bytes: reply.stderr.len() as u64,
            stderr_sha256: digest(&reply.stderr),
            stopped_at: clock(guard.epoch)?,
        }))
    }
    pub fn retire(&mut self, guard: &Guard) -> io::Result<Stopped> {
        require(
            matches!(self.stage, Stage::Idle | Stage::Returned) && !self.reaped(),
            "retiring active or dead worker",
        )?;
        self.observe(guard, false)?;
        self.pipes.send(&[0])?;
        self.pipes.close_input();
        let limit = Instant::now() + TERMINAL;
        let mut tail = Replies::default();
        loop {
            require(Instant::now() < limit, "worker retirement deadline")?;
            self.pipes.pump(&mut tail, 0)?;
            require(tail.stderr.is_empty(), "late worker diagnostic")?;
            if let Some(record) = self.terminal(guard, 0, &tail)? {
                return Ok(record);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    pub fn poll_returned(&mut self, guard: &Guard) -> io::Result<Option<Returned>> {
        self.limit()?;
        require(
            matches!(
                self.stage,
                Stage::Running | Stage::Returning | Stage::Failing
            ),
            "unexpected worker completion poll",
        )?;
        if self.stage == Stage::Running {
            self.pipes.pump(&mut self.turn.replies, 36)?;
            let r = &self.turn.replies;
            let good = self.site()?.frame(b'V', self.offer.ticket);
            let failure = self.site()?.frame(b'F', self.offer.ticket);
            require(
                good.starts_with(&r.stdout) || failure.starts_with(&r.stdout),
                "unrelated worker answer",
            )?;
            if r.stdout.len() < 36 {
                require(!r.out_eof, "incomplete worker frame")?;
                return Ok(None);
            }
            if r.stdout == good {
                require(!r.out_eof && !r.err_eof, "terminated successful worker")?;
                self.settling = Instant::now() + SETTLE;
                self.stage = Stage::Returning;
            } else {
                self.pipes.close_input();
                self.deadline = self.deadline.min(Instant::now() + TERMINAL);
                self.stage = Stage::Failing;
            }
        }
        let exit = if self.stage == Stage::Returning {
            if !self.settled()? {
                return Ok(None);
            }
            self.observe(guard, false)?;
            0
        } else {
            let mut replies = std::mem::take(&mut self.turn.replies);
            self.pipes.pump(&mut replies, 36)?;
            let stopped = self.terminal(guard, 1, &replies)?;
            self.turn.replies = replies;
            let Some(stopped) = stopped else {
                return Ok(None);
            };
            require(
                !self.turn.replies.stderr.is_empty(),
                "missing worker refusal diagnostic",
            )?;
            self.turn.stopped = Some(stopped);
            1
        };
        self.current_site(guard)?;
        let identity = self.identity()?;
        let start = self
            .turn
            .released
            .as_ref()
            .ok_or_else(|| bad("missing worker release"))?;
        let stop = clock(guard.epoch)?;
        ordered(start, &stop)?;
        let process = Process {
            pid: identity.pid,
            start: identity.start,
            observed_image: true,
            start_ns: start.wall_ns,
            stop_ns: stop.wall_ns,
            elapsed_ns: stop.elapsed_ns - start.elapsed_ns,
            compiler: ENGINE.into(),
            compiler_sha256: guard.pin.clone(),
        };
        let result = Returned {
            process,
            answer: encode(&self.turn.replies.stdout),
            exit,
            stderr_hex: encode(&self.turn.replies.stderr),
        };
        self.turn.returned = Some(result.clone());
        self.turn.returned_at = Some(stop);
        self.stage = Stage::Returned;
        Ok(Some(result))
    }
    pub fn finish(
        &mut self,
        guard: &Guard,
        empty_test: bool,
        previous_sha256: Option<String>,
    ) -> io::Result<Trace> {
        require(self.stage == Stage::Returned, "missing worker return")?;
        self.current_site(guard)?;
        if empty_test {
            require(
                !self.reaped() && self.offer.role.ends_with(".tests.theorem"),
                "unrecognized empty test output",
            )?;
        }
        if !self.reaped() {
            if self.offer.ticket == 7 || empty_test {
                self.turn.stopped = Some(self.retire(guard)?);
            } else {
                self.observe(guard, false)?;
            }
        }
        let t = std::mem::take(&mut self.turn);
        let s = t.site.ok_or_else(|| bad("missing worker site"))?;
        let (device, inode) = boundary::pair(&s.held.metadata()?);
        boundary::same(&s.held, &s.path)?;
        let trace = Trace {
            offer: self.offer.clone(),
            nonce: encode(&s.nonce),
            sandbox: s.number,
            device,
            inode,
            driver_argv: self.driver_argv.clone(),
            argv: self.argv.clone(),
            previous_sha256,
            born: self.born.clone(),
            activated: t.activated.ok_or_else(|| bad("missing activation"))?,
            entered_at: t.entered_at.ok_or_else(|| bad("missing entry time"))?,
            released: t.released.ok_or_else(|| bad("missing release time"))?,
            returned_at: t
                .returned_at
                .ok_or_else(|| bad("missing completion time"))?,
            finished: clock(guard.epoch)?,
            token: encode(&s.token(self.offer.ticket)),
            entered: t.entered.ok_or_else(|| bad("missing worker entry"))?,
            go: encode(&s.frame(b'G', self.offer.ticket)),
            returned: t.returned.ok_or_else(|| bad("missing worker result"))?,
            stopped: t.stopped,
            empty_test,
        };
        ordered(&trace.activated, &trace.entered_at)?;
        ordered(&trace.entered_at, &trace.released)?;
        ordered(&trace.released, &trace.returned_at)?;
        ordered(&trace.returned_at, &trace.finished)?;
        self.stage = Stage::Idle;
        Ok(trace)
    }
}
