//! Single-connection authority per spawn. The peer event loop advances
//! unrelated compiler requests concurrently with the Bazel client.
use super::super::{
    Identity,
    lanes::{Fleet, Idle, Stopped, Trace},
    protocol,
};
use super::*;
use crate::integrity::resident::Session;
use continuity::Continuity;
use custody::{Family, Held};
use files::Snapshot;
use link::Link;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::net::Shutdown;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::Duration;

const LANES: &str = "/work/actions/lanes";

record!(Observation {
    request:Request,
    grant:Grant,
    ready:Ready,
    result:Option<ResultFrame>,
    completion:Completion,
    acknowledged:Acknowledged,
    primary:String,
    family:Family,
    accepted_ns:u64,
    issued_ns:u64,
    started_ns:u64,
    received_ns:u64,
    closed_ns:Option<u64>,
    inputs_sha256:String,
    outputs_sha256:String,
    trace:Option<Trace>,
    #[serde(default,skip_serializing_if="Vec::is_empty")]
    bindings:Vec<frozen::Binding>,
});

record!(Journal {
    format:String,
    approval_sha256:String,
    invocation:String,
    commands:BTreeMap<String,Observation>,
    idle:BTreeMap<String,Idle>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    enrollment:Option<frozen::Enrollment>,
});

pub(super) fn nonce() -> io::Result<String> {
    let mut buffer = [0u8; 32];
    File::open("/dev/urandom")?.read_exact(&mut buffer)?;
    Ok(digest(&buffer))
}

#[derive(Default)]
struct Seen {
    pid: BTreeSet<u32>,
    nonce: BTreeSet<String>,
    number: BTreeSet<u32>,
    dirs: BTreeSet<(u64, u64)>,
}

pub(in crate::engine::peer) struct Principal {
    pub peer: Identity,
    pub plan: String,
    pub driver: String,
    pub engine: String,
}

pub(in crate::engine::peer) struct Pool {
    epoch: Option<frozen::Epoch>,
    principal: Principal,
    fleet: Fleet,
    history: Continuity,
    root: File,
    seen: Seen,
}
impl Pool {
    pub fn new(principal: Principal, name: &str) -> io::Result<Self> {
        let id = &principal.peer;
        require(
            id.pid == std::process::id()
                && [&principal.driver, &principal.engine, &principal.plan]
                    .into_iter()
                    .all(|d| is_digest(d)),
            "wrong broker identity",
        )?;
        for dir in [ACTIONS, LANES] {
            fs::create_dir(dir)?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        let root = File::open(ACTIONS)?;
        let fleet = Fleet::new(name, &principal.engine, (id.uid, id.gid))?;
        Ok(Self {
            epoch: None,
            principal,
            fleet,
            history: Continuity::default(),
            root,
            seen: Seen::default(),
        })
    }

    pub fn for_program(principal: Principal, name: &str, epoch: frozen::Epoch) -> io::Result<Self> {
        let mut pool = Self::new(principal, name)?;
        pool.epoch = Some(epoch);
        Ok(pool)
    }

    fn root(&self) -> io::Result<()> {
        super::super::identity::still(&self.root, Path::new(ACTIONS))?;
        let names = fs::read_dir(ACTIONS)?
            .map(|e| e.map(|d| d.file_name()))
            .collect::<io::Result<Vec<_>>>()?;
        require(
            names.len() == 1 && names[0] == "lanes",
            "unexpected action authority file",
        )
    }

    fn observed_idle(&mut self) -> io::Result<BTreeMap<String, Idle>> {
        self.root()?;
        let idle = self.fleet.idle()?;
        require(
            self.fleet.pids() == idle.values().map(|s| s.identity.pid).collect(),
            "worker roster mismatch",
        )?;
        Ok(idle)
    }

    pub fn idle(&mut self) -> io::Result<BTreeMap<String, Idle>> {
        let current = self.observed_idle()?;
        self.history.roster(&current)?;
        Ok(current)
    }

    pub fn retire(&mut self, session: &Session) -> io::Result<Vec<Stopped>> {
        if let Some(epoch) = &self.epoch {
            epoch.verify(session)?;
        }
        self.idle()?;
        let records = self.fleet.retire()?;
        self.history.retire(&records)?;
        require(self.idle()?.is_empty(), "surviving worker")?;
        Ok(records)
    }

    pub fn open<'a>(
        &'a mut self,
        approval: &'a Approval,
        daemon: &'a Identity,
        session: &'a Session,
    ) -> io::Result<Service<'a>> {
        self.idle()?;
        require(
            approval.publication_sha256.is_some() == self.epoch.is_some(),
            "mismatched Program enrollment",
        )?;
        if let Some(epoch) = &self.epoch {
            epoch.verify(session)?;
        }
        let pin = approval.commitment()?;
        let listener = UnixListener::bind(SOCKET)?;
        fs::set_permissions(SOCKET, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        let meta = Path::new(SOCKET).symlink_metadata()?;
        let stamp = (meta.dev(), meta.ino());
        Ok(Service {
            pool: self,
            session,
            daemon,
            approval,
            stamp,
            pin,
            listener,
            finished: false,
            active: BTreeMap::new(),
            queued: BTreeSet::new(),
            retained: Vec::new(),
            observations: BTreeMap::new(),
        })
    }
}

struct Pending {
    bindings: Option<frozen::Call>,
    held: Held,
    input: Snapshot,
    primary: String,
    accepted: u64,
    issued: u64,
    released: u64,
    request: Request,
    grant: Grant,
    result: Option<ResultFrame>,
}
enum State {
    Connected,
    Entering(Box<Pending>),
    Ready(Box<Pending>),
    Running(Box<Pending>),
    Finishing(Box<Pending>),
    Shutdown(Box<Pending>, Completion),
    Draining(Box<Observation>),
}

struct Connection {
    link: Link,
    step: State,
}

pub(in crate::engine::peer) struct Service<'a> {
    pool: &'a mut Pool,
    session: &'a Session,
    daemon: &'a Identity,
    approval: &'a Approval,
    stamp: (u64, u64),
    pin: String,
    listener: UnixListener,
    active: BTreeMap<u32, Connection>,
    queued: BTreeSet<String>,
    // Bazel may move a directory to a new sandbox after the old driver
    // exits. Hold each opened directory until this command ends so that
    // deletion and inode recycling cannot imitate that transition.
    retained: Vec<File>,
    observations: BTreeMap<String, Observation>,
    finished: bool,
}

impl Drop for Service<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.pool.fleet.abort();
        }
    }
}

impl Service<'_> {
    fn accept(&mut self, socket: UnixStream) -> io::Result<()> {
        let auth = socket.peer_cred()?;
        let peer = &self.pool.principal.peer;
        let pid = auth
            .pid
            .and_then(|pid| u32::try_from(pid).ok())
            .filter(|p| *p > 1)
            .ok_or_else(|| bad("no compiler client credential"))?;
        require(
            (auth.uid, auth.gid) == (peer.uid, peer.gid)
                && self.active.len() < 4
                && self.pool.seen.pid.insert(pid)
                && self.observations.len() + self.active.len() < self.approval.rules.len(),
            "unexpected compiler client",
        )?;
        self.active.insert(
            pid,
            Connection {
                link: Link::new(socket)?,
                step: State::Connected,
            },
        );
        Ok(())
    }

    fn begin(&mut self, link: &Link, request: Request) -> io::Result<State> {
        let accepted = protocol::now()?;
        let p = &self.pool.principal;
        let rule = self.approval.select(&request.argv)?;
        let held = Held::open(&link.socket, &request, &p.peer, self.daemon, &p.driver)?;
        let seen = &mut self.pool.seen;
        let challenge = nonce()?;
        require(
            self.queued.insert(rule.primary.clone())
                && seen.nonce.insert(request.nonce.clone())
                && seen.nonce.insert(challenge.clone())
                && seen.number.insert(request.sandbox)
                && seen.dirs.insert((request.device, request.inode)),
            "reused action or sandbox",
        )?;
        self.retained.push(held.cwd.try_clone()?);
        let cwd = sandbox(request.sandbox)?;
        let bindings = self
            .pool
            .epoch
            .as_ref()
            .map(|epoch| epoch.begin(self.session, &request, rule, &held.cwd))
            .transpose()?;
        let input = match &bindings {
            None => files::inputs(&cwd, rule, &p.driver)?,
            Some(call) => files::inputs_with(&cwd, rule, &p.driver, Some(call))?,
        };
        files::initial(&cwd, rule, &input)?;
        link.quiet()?;
        let role = lane(&self.approval.project, &request.argv)?;
        let generation = if let Some(role) = role {
            let offer = self.pool.fleet.ensure(&role, &request.argv)?;
            self.pool
                .fleet
                .enter(&offer, request.sandbox, &held.cwd, &request.nonce)?;
            Some(offer)
        } else {
            None
        };
        let grant = Grant {
            request_sha256: hash(&request)?,
            challenge,
            project: self.approval.project.clone(),
            plan_sha256: p.plan.clone(),
            graph_sha256: self.approval.graph_sha256.clone(),
            command_sha256: self.pin.clone(),
            action_sha256: rule.action_sha256.clone(),
            inputs_sha256: input.commitment()?,
            invocation: self.approval.invocation.clone(),
            compiler_sha256: p.engine.clone(),
            generation,
            entered: None,
        };
        Ok(State::Entering(Box::new(Pending {
            held,
            bindings,
            input,
            primary: rule.primary.clone(),
            accepted,
            issued: 0,
            released: 0,
            request,
            grant,
            result: None,
        })))
    }

    fn settle(
        &mut self,
        link: &mut Link,
        call: Box<Pending>,
        completion: Completion,
    ) -> io::Result<State> {
        let received_ns = protocol::now()?;
        let p = &self.pool.principal;
        let ready = call.grant.ready(&call.request)?;
        let proc = &completion.process;
        require(
            completion.ready_sha256 == hash(&ready)?
                && completion.grant_sha256 == hash(&call.grant)?
                && completion.result_sha256 == call.result.as_ref().map(hash).transpose()?
                && completion.exit <= 1
                && proc.compiler == WORKER
                && proc.compiler_sha256 == p.engine
                && proc.pid > 1
                && proc.pid != call.request.pid
                && proc.pid != p.peer.pid
                && proc.start > 0
                && proc.start_ns > 0
                && proc.start_ns <= proc.stop_ns
                && proc.elapsed_ns > 0
                && proc.stop_ns <= received_ns
                && call.accepted <= call.issued
                && call.issued <= call.released
                && call.released <= received_ns,
            "different command completion",
        )?;
        call.held.check(&link.socket, &call.request, &p.peer)?;
        let cwd = sandbox(call.request.sandbox)?;
        let rule = self.approval.select(&call.request.argv)?;
        let outputs = files::outputs(&cwd, rule, completion.exit)?;
        let current = match &call.bindings {
            None => files::inputs(&cwd, rule, &p.driver)?,
            Some(view) => files::inputs_with(&cwd, rule, &p.driver, Some(view))?,
        };
        require(current == call.input, "command changed inputs")?;
        let trace = match (&call.grant.generation, &call.result) {
            (Some(offer), Some(result)) => {
                require(
                    &result.returned.process == proc && result.returned.exit == completion.exit,
                    "worker and client disagree",
                )?;
                let trace = self.pool.fleet.finish(offer, outputs.empty_tests(rule))?;
                require(
                    trace.entered
                        == *call
                            .grant
                            .entered
                            .as_ref()
                            .ok_or_else(|| bad("missing entry"))?
                        && trace.returned == result.returned
                        && trace.nonce == call.request.nonce
                        && trace.sandbox == call.request.sandbox
                        && trace.device == call.request.device
                        && trace.inode == call.request.inode
                        && trace.driver_argv == call.request.argv,
                    "unbound session trace",
                )?;
                Some(trace)
            }
            (None, None) => {
                require(
                    proc.start >= call.request.start
                        && proc.start_ns >= call.released
                        && !Path::new("/proc").join(proc.pid.to_string()).try_exists()?,
                    "batch compiler not reaped or out of order",
                )?;
                None
            }
            _ => return Err(bad("ambiguous completion")),
        };
        call.held.check(&link.socket, &call.request, &p.peer)?;
        let bindings = match (call.bindings, &self.pool.epoch) {
            (Some(view), Some(epoch)) => view.finish(epoch, self.session)?,
            (None, None) => Vec::new(),
            _ => return Err(bad("lost immutable library enrollment")),
        };
        // The driver must still own the socket and sandbox after restoring
        // the original links and immediately before the acknowledgment.
        call.held.check(&link.socket, &call.request, &p.peer)?;
        let acknowledged = Acknowledged {
            completion_sha256: hash(&completion)?,
            nonce: call.request.nonce.clone(),
        };
        link.queue(&acknowledged)?;
        Ok(State::Draining(Box::new(Observation {
            request: call.request,
            grant: call.grant,
            ready,
            result: call.result,
            completion,
            acknowledged,
            primary: call.primary,
            family: call.held.family,
            accepted_ns: call.accepted,
            issued_ns: call.issued,
            started_ns: call.released,
            received_ns,
            closed_ns: None,
            inputs_sha256: call.input.commitment()?,
            outputs_sha256: outputs.commitment()?,
            trace,
            bindings,
        })))
    }

    fn advance(&mut self, link: &mut Link, step: State) -> io::Result<Option<State>> {
        let peer = &self.pool.principal.peer;
        let next = match step {
            State::Connected => {
                let Some(req) = link.read::<Request>()? else {
                    return Ok(Some(State::Connected));
                };
                self.begin(link, req)?
            }
            State::Entering(mut call) => {
                link.quiet()?;
                if let Some(offer) = &call.grant.generation {
                    let Some(entered) = self.pool.fleet.poll_entered(offer)? else {
                        return Ok(Some(State::Entering(call)));
                    };
                    call.grant.entered = Some(entered);
                }
                call.held.check(&link.socket, &call.request, peer)?;
                call.grant.ready(&call.request)?;
                call.issued = protocol::now()?;
                link.queue(&call.grant)?;
                State::Ready(call)
            }
            State::Ready(mut call) => {
                let Some(ready) = link.read::<Ready>()? else {
                    return Ok(Some(State::Ready(call)));
                };
                require(
                    ready == call.grant.ready(&call.request)?,
                    "client did not accept grant",
                )?;
                call.held.check(&link.socket, &call.request, peer)?;
                if let Some(offer) = &call.grant.generation {
                    link.quiet()?;
                    call.released = protocol::now()?;
                    self.pool.fleet.release(offer)?;
                    State::Running(call)
                } else {
                    // A batch grant authorizes only the fresh direct child.
                    // It may already have exited by the time Ready is observed.
                    call.released = call.issued;
                    State::Finishing(call)
                }
            }
            State::Running(mut call) => {
                link.quiet()?;
                let offer = call
                    .grant
                    .generation
                    .as_ref()
                    .ok_or_else(|| bad("missing worker"))?;
                let Some(returned) = self.pool.fleet.poll_returned(offer)? else {
                    return Ok(Some(State::Running(call)));
                };
                call.held.check(&link.socket, &call.request, peer)?;
                let item = ResultFrame {
                    ready_sha256: hash(&call.grant.ready(&call.request)?)?,
                    returned,
                };
                item.validate(&call.request, &call.grant)?;
                link.queue(&item)?;
                call.result = Some(item);
                State::Finishing(call)
            }
            State::Finishing(call) => {
                let Some(receipt) = link.read::<Completion>()? else {
                    return Ok(Some(State::Finishing(call)));
                };
                State::Shutdown(call, receipt)
            }
            State::Shutdown(call, receipt) => {
                if !link.eof()? {
                    return Ok(Some(State::Shutdown(call, receipt)));
                }
                self.settle(link, call, receipt)?
            }
            State::Draining(mut observation) => {
                // The driver waits for both this ack and EOF before it exits.
                link.socket.shutdown(Shutdown::Write)?;
                let closed = protocol::now()?;
                require(
                    closed >= observation.received_ns
                        && observation.closed_ns.replace(closed).is_none(),
                    "invalid compiler connection close",
                )?;
                require(
                    self.pool
                        .seen
                        .dirs
                        .remove(&(observation.request.device, observation.request.inode))
                        && self
                            .observations
                            .insert(observation.primary.clone(), *observation)
                            .is_none(),
                    "duplicate action receipt",
                )?;
                return Ok(None);
            }
        };
        Ok(Some(next))
    }

    fn custody(&self) -> io::Result<()> {
        let meta = Path::new(SOCKET).symlink_metadata()?;
        let owner = &self.pool.principal.peer;
        require(
            (meta.dev(), meta.ino()) == self.stamp
                && (meta.uid(), meta.gid()) == (owner.uid, owner.gid)
                && meta.mode() & 0o7777 == 0o600
                && meta.nlink() == 1,
            "changed action socket",
        )
    }

    pub fn tick(&mut self) -> io::Result<()> {
        self.custody()?;
        loop {
            match self.listener.accept() {
                Ok((socket, _)) => self.accept(socket)?,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        'clients: for (pid, mut conn) in std::mem::take(&mut self.active) {
            conn.link.deadline(Duration::from_secs(5400))?;
            // Bounded eager progress reduces extra scheduling turns at idle boundaries.
            for _ in 0..10 {
                if !conn.link.flush()? {
                    break;
                }
                let old = std::mem::discriminant(&conn.step);
                let current = std::mem::replace(&mut conn.step, State::Connected);
                let Some(step) = self.advance(&mut conn.link, current)? else {
                    continue 'clients;
                };
                let stop = old == std::mem::discriminant(&step);
                conn.step = step;
                if stop {
                    break;
                }
            }
            self.active.insert(pid, conn);
        }
        Ok(())
    }

    pub fn finish(mut self, exit: i32) -> io::Result<Journal> {
        self.custody()?;
        require(
            matches!(self.listener.accept(),Err(e) if e.kind()==io::ErrorKind::WouldBlock)
                && self.active.is_empty()
                && self.pool.seen.dirs.is_empty()
                && self.observations.len() == self.queued.len()
                && !self.observations.is_empty(),
            "unfinished or missing action",
        )?;
        let failures = self
            .observations
            .values()
            .filter(|e| e.completion.exit != 0)
            .count();
        require(
            match exit {
                0 => failures == 0 && self.observations.len() == self.approval.rules.len(),
                1 => failures > 0,
                _ => false,
            },
            "action outcome does not explain Bazel result",
        )?;
        fs::remove_file(SOCKET)?;
        let idle = self.pool.observed_idle()?;
        let journal = Journal {
            enrollment: self.pool.epoch.as_ref().map(|e| e.enrollment().clone()),
            format: "proven.compiler-actions.v1".into(),
            approval_sha256: self.pin.clone(),
            invocation: self.approval.invocation.clone(),
            commands: std::mem::take(&mut self.observations),
            idle,
        };
        let principal = &self.pool.principal;
        self.pool.history.append(
            &journal,
            &self.approval.project,
            principal.peer.pid,
            &principal.engine,
        )?;
        self.finished = true;
        Ok(journal)
    }
}
