//! The order of a development session. An edit retires the running program.
//! The unverified preview of the new source starts once it compiles, and
//! the full proof of the same source follows on its own thread. Only this
//! loop starts or stops a program, so at most one can own the port, and
//! only a proved program replaces a preview.
use super::*;

/// The proof waits for the preview, which needs the same processors for a
/// moment. Do not wait longer for a compiler that is still starting.
const YIELD: Duration = Duration::from_secs(3);

pub(super) trait Program: Send {
    /// False if the sources changed. An error if the program stopped or
    /// differs from the image that was started.
    fn poll(&mut self) -> Checks<bool>;
    fn stop(self) -> Checks<()>;
}

/// How the proof stage of one source ended.
pub(super) enum Proof<C> {
    /// Proved, with its evidence confirmed. Not started yet.
    Checked(Reply, C),
    Rejected(Reply),
    /// No review covers the source. Nothing was tried, so nothing failed.
    Unreviewed(Reply),
}

/// The slow stages of a session. The installed SDK is one implementation.
/// The tests supply another, so this order can be checked without it.
pub(super) trait Work: Sync {
    type Builder: Send;
    type Image: Send;
    type Preview: Program;
    type Checked: Send;
    type Service: Program;

    /// Compile without a proof. A reply without an image is a failure.
    fn build(
        &self,
        builder: &mut Self::Builder,
        inputs: &Map,
        poll: engine::Poll<'_>,
    ) -> (Reply, Option<Self::Image>);
    fn show(
        &self,
        image: Self::Image,
        control: &Control,
        reply: &mut Reply,
    ) -> Checks<Self::Preview>;
    /// Prove the full program and confirm its evidence. Do not start it.
    fn prove(&self, inputs: &Map, first: bool, control: &Control) -> Checks<Proof<Self::Checked>>;
    fn serve(
        &self,
        checked: Self::Checked,
        control: &Control,
        reply: &mut Reply,
    ) -> Checks<Self::Service>;
}

enum Live<P, S> {
    Preview(P),
    Checked(S),
}

impl<P: Program, S: Program> Live<P, S> {
    fn stop(self) -> Checks<()> {
        match self {
            Self::Preview(program) => program.stop(),
            Self::Checked(program) => program.stop(),
        }
    }
}

enum News<W: Work> {
    Preview(u64, Reply, Option<W::Image>),
    Proof(u64, Checks<Option<Proof<W::Checked>>>),
    Lost,
}

/// Report a worker that panics. The loop would otherwise wait for it.
struct Courier<W: Work>(mpsc::Sender<News<W>>);

impl<W: Work> Drop for Courier<W> {
    fn drop(&mut self) {
        if thread::panicking() {
            let _ = self.0.send(News::Lost);
        }
    }
}

/// Counts the workers that may still own a child process or private files.
#[derive(Default)]
pub(super) struct Crew(AtomicUsize);

struct Seat<'a>(&'a Crew);

impl Crew {
    fn seat(&self) -> Seat<'_> {
        self.0.fetch_add(1, Ordering::AcqRel);
        Seat(self)
    }

    fn idle(&self) -> bool {
        self.0.load(Ordering::Acquire) == 0
    }
}

impl Drop for Seat<'_> {
    fn drop(&mut self) {
        self.0.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Stops the work it controls when a round or the session ends.
struct Cancel(Control);

impl Drop for Cancel {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// Name the preview that keeps running beside this outcome of the proof.
fn beside(reply: &mut Reply, shown: &Option<Reply>) {
    if let Some(preview) = shown.as_ref().and_then(|built| built.data.get("preview")) {
        reply.data.insert("preview".into(), preview.clone());
    }
}

struct Session<'env, W: Work> {
    work: &'env W,
    app: &'env Path,
    outer: &'env Control,
    stop: &'env Shutdown,
    crew: &'env Crew,
    events: Events<'env>,
    news: mpsc::Sender<News<W>>,
    inbox: mpsc::Receiver<News<W>>,
    jobs: mpsc::Sender<(u64, Map)>,
}

type Running<W> = Option<Live<<W as Work>::Preview, <W as Work>::Service>>;

impl<'env, W: Work> Session<'env, W> {
    /// Returns false if an edit retired the program while a slow reader
    /// held up this event.
    fn emit(
        &mut self,
        number: u64,
        inputs: &Checks<Map>,
        live: &mut Running<W>,
        mut reply: Reply,
    ) -> Checks<bool> {
        generation(&mut reply, number);
        let running = live.is_some();
        let (app, outer, stop, crew) = (self.app, self.outer, self.stop, self.crew);
        *live = deliver(
            live.take(),
            stop,
            |program| {
                stop.check(outer)?;
                Ok(&sample(app) == inputs
                    && match program {
                        Live::Checked(service) => service.poll()?,
                        // The loop reports a preview that stopped.
                        Live::Preview(_) => true,
                    })
            },
            Live::stop,
            || crew.idle(),
            || (self.events)(&reply),
        )?;
        Ok(!running || live.is_some())
    }

    fn prove<'scope>(
        &self,
        scope: &'scope thread::Scope<'scope, 'env>,
        number: u64,
        inputs: &Map,
        control: &Control,
    ) -> Checks<()> {
        let (work, app, stop) = (self.work, self.app, self.stop);
        let (seat, courier) = (self.crew.seat(), Courier(self.news.clone()));
        let (inputs, control) = (Ok(inputs.clone()), control.clone());
        thread::Builder::new()
            .name("proven-proof".into())
            .spawn_scoped(scope, move || {
                let _seat = seat;
                let result = supervised(app, &inputs, &control, stop, |control| {
                    let inputs = inputs.as_ref().map_err(Clone::clone)?;
                    work.prove(inputs, number == 1, control)
                });
                let _ = courier.0.send(News::Proof(number, result));
            })
            .map_err(tool)?;
        Ok(())
    }

    /// Follow one source until the next edit. The first round can end the
    /// session with a reply when nothing could be shown or proved.
    fn round<'scope>(
        &mut self,
        scope: &'scope thread::Scope<'scope, 'env>,
        number: u64,
        inputs: &Checks<Map>,
    ) -> Checks<Option<Reply>> {
        let first = number == 1;
        let began = Instant::now();
        let proof = Cancel(Control::new(self.outer.remaining()));
        let mut live: Running<W> = None;
        // What the reader knows about the preview, while it runs.
        let mut shown: Option<Reply> = None;
        // The proof is pending until the reader hears how it ended.
        let (mut building, mut proving, mut pending) = (false, false, true);
        // Whether the source itself did not compile. Repairing it helps.
        let mut rejected = false;
        // Why no preview can run at all, if the source is not the reason.
        let mut setback = None;
        match inputs {
            Ok(map) => {
                self.jobs
                    .send((number, map.clone()))
                    .map_err(|_| tool("The preview worker stopped unexpectedly"))?;
                building = true;
            }
            Err(errors) => {
                // An unreadable project has no source to preview or prove.
                let mut reply = failed(Reply::failure(errors.clone()));
                reply.result = "RELOAD_FAILED".into();
                self.emit(number, inputs, &mut live, reply)?;
                pending = false;
            }
        }
        loop {
            self.stop.check(self.outer)?;
            if let Ok(map) = inputs
                && !proving
                && (!building || first || began.elapsed() >= YIELD)
            {
                self.prove(scope, number, map, &proof.0)?;
                proving = true;
            }
            let scan = Instant::now();
            if &sample(self.app) != inputs {
                break;
            }
            match &mut live {
                Some(Live::Checked(service)) => {
                    if !service.poll()? {
                        break;
                    }
                }
                Some(Live::Preview(program)) => {
                    if let Err(errors) = program.poll() {
                        live = None;
                        let reply = match shown.take() {
                            Some(built) => preview::stopped(built, errors),
                            None => preview::failure(errors),
                        };
                        self.emit(number, inputs, &mut live, reply)?;
                    }
                }
                None => (),
            }
            let news = match self.inbox.recv_timeout(idle_pause(scan.elapsed())) {
                Ok(news) => news,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => News::Lost,
            };
            // A signal also stops the tools. Their failure is no news.
            self.stop.check(self.outer)?;
            let mut reply = match news {
                News::Lost => return Err(tool("A development worker stopped unexpectedly")),
                News::Preview(from, mut reply, image) if from == number => {
                    building = false;
                    if matches!(live, Some(Live::Checked(_))) {
                        continue;
                    }
                    if image.is_none() && &sample(self.app) != inputs {
                        // The edit can be the reason of the failure.
                        break;
                    }
                    if let Some(image) = image {
                        let started = supervised(self.app, inputs, self.outer, self.stop, |c| {
                            self.work.show(image, c, &mut reply)
                        });
                        self.stop.check(self.outer)?;
                        match started {
                            Ok(Some(program)) => live = Some(Live::Preview(program)),
                            Ok(None) => break,
                            Err(errors) => reply = preview::stopped(reply, errors),
                        }
                    }
                    rejected = reply.exit_code() == 2;
                    if first && live.is_none() && !rejected {
                        if !pending {
                            return Ok(Some(reply));
                        }
                        setback = Some(reply.clone());
                    }
                    shown = reply.data.contains_key("preview").then(|| reply.clone());
                    if !self.emit(number, inputs, &mut live, reply)? {
                        break;
                    }
                    continue;
                }
                News::Proof(from, result) if from == number => {
                    let (mut reply, checked) = match result {
                        Ok(Some(Proof::Checked(reply, checked))) => (reply, Some(checked)),
                        Ok(Some(Proof::Rejected(reply))) => (reply, None),
                        Ok(Some(Proof::Unreviewed(mut reply))) => {
                            pending = false;
                            if let Some(failure) = setback.take() {
                                return Ok(Some(failure));
                            }
                            beside(&mut reply, &shown);
                            if !self.emit(number, inputs, &mut live, reply)? {
                                break;
                            }
                            continue;
                        }
                        // The proof saw the edit before this loop did.
                        Ok(None) => break,
                        Err(errors) => (Reply::failure(errors), None),
                    };
                    if let Some(checked) = checked {
                        // Everything slow is done. Free the port only now.
                        let preview = live.take();
                        shown = None;
                        let started = supervised(self.app, inputs, self.outer, self.stop, |c| {
                            preview.map_or(Ok(()), Live::stop)?;
                            self.work.serve(checked, c, &mut reply)
                        });
                        self.stop.check(self.outer)?;
                        match started {
                            Ok(Some(program)) => {
                                pending = false;
                                live = Some(Live::Checked(program));
                                reply.result = if first { "STARTING" } else { "RELOADED" }.into();
                                if !self.emit(number, inputs, &mut live, reply)? {
                                    break;
                                }
                                continue;
                            }
                            Ok(None) => break,
                            Err(errors) => reply.diagnostics.extend(errors),
                        }
                    }
                    pending = false;
                    reply.result = "REJECTED".into();
                    failed(reply)
                }
                // Work on an earlier source. Dropping it releases its lock.
                News::Preview(..) | News::Proof(..) => continue,
            };
            // The proof failed. A preview keeps running under its label.
            // Without one the first failure ends the command, unless the
            // source can still compile or be repaired.
            let hopeless = !building && live.is_none() && !rejected;
            if first && (reply.exit_code() == 3 || hopeless) {
                return Ok(Some(reply));
            }
            reply.result = "RELOAD_FAILED".into();
            beside(&mut reply, &shown);
            if !self.emit(number, inputs, &mut live, reply)? {
                break;
            }
        }
        drop(proof);
        if let Some(program) = live {
            program.stop()?;
        }
        self.stop.check(self.outer)?;
        if pending {
            self.emit(number, inputs, &mut None, Reply::new("SUPERSEDED"))?;
        }
        Ok(None)
    }
}

pub(super) fn run<W: Work>(
    work: &W,
    builder: W::Builder,
    app: &Path,
    sources: Map,
    (outer, stop): (&Control, &Shutdown),
    events: Events<'_>,
) -> Checks<Reply> {
    let crew = Crew::default();
    thread::scope(|scope| {
        let (news, inbox) = mpsc::channel();
        let (jobs, queue) = mpsc::channel::<(u64, Map)>();
        let quit = Cancel(Control::new(outer.remaining()));
        let (seat, courier) = (crew.seat(), Courier(news.clone()));
        let over = quit.0.clone();
        thread::Builder::new()
            .name("proven-preview".into())
            .spawn_scoped(scope, move || {
                let _seat = seat;
                // Give up the compiler and its files before the seat.
                let mut builder = builder;
                let poll = || {
                    if stop.signal() != 0 {
                        return Err(io::ErrorKind::Interrupted.into());
                    }
                    over.poll()
                };
                loop {
                    let mut job = match queue.recv_timeout(POLL) {
                        Ok(job) => job,
                        Err(mpsc::RecvTimeoutError::Timeout) if poll().is_ok() => continue,
                        Err(_) => return,
                    };
                    while let Ok(newer) = queue.try_recv() {
                        job = newer;
                    }
                    let (number, inputs) = job;
                    let (reply, image) = work.build(&mut builder, &inputs, &poll);
                    let _ = courier.0.send(News::Preview(number, reply, image));
                }
            })
            .map_err(tool)?;
        let mut session = Session {
            work,
            app,
            outer,
            stop,
            crew: &crew,
            events,
            news,
            inbox,
            jobs,
        };
        let mut inputs = Ok(sources);
        let mut number = 1u64;
        loop {
            if let Some(reply) = session.round(scope, number, &inputs)? {
                return Ok(reply);
            }
            number = number
                .checked_add(1)
                .ok_or_else(|| tool("Too many reloads"))?;
            session.emit(number, &inputs, &mut None, Reply::new("RELOADING"))?;
            inputs = settle(app, outer, stop)?;
        }
    })
}

#[cfg(test)]
mod tests;
