//! The installed CLI owns the listener lifetime. A change retires the
//! previous program *before* settling a new input map. An unverified
//! preview can run first. Every reload then opens the SDK policy again and
//! takes the ordinary full-program path.
mod preview;
mod rounds;
mod service;

use super::*;
use preview::{Builder, Preview};
use rounds::Proof;
use service::{Checked, Image, Service};
use signal_hook::consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread;

const POLL: Duration = Duration::from_millis(100);
const SETTLE: Duration = Duration::from_millis(250);
const UNREVIEWED: &str = "This SDK has no review for this source, so there is no proof to run. The unverified preview still follows every save. The commands build, prove and test refuse this source.";

type Events<'a> = &'a mut dyn FnMut(&Reply) -> io::Result<()>;

// Keep the service in the caller's foreground process group. For forcible
// termination the launcher must kill the group (SIGKILL cannot be caught).
// A signal to just the supervisor cancels the build or reaps the service
// before restoring the conventional Unix termination status.
#[derive(Default)]
struct Shutdown {
    caught: Arc<AtomicUsize>,
    hooks: Vec<signal_hook::SigId>,
}

impl Shutdown {
    fn install() -> Checks<Self> {
        Self::heed(|_| true)
    }

    fn heed(wanted: impl Fn(i32) -> bool) -> Checks<Self> {
        let mut stop = Self::default();
        let signals = [SIGHUP, SIGINT, SIGQUIT, SIGTERM];
        for signal in signals.into_iter().filter(|signal| wanted(*signal)) {
            let id = signal_hook::flag::register_usize(
                signal,
                Arc::clone(&stop.caught),
                signal as usize,
            )
            .map_err(tool)?;
            stop.hooks.push(id);
        }
        Ok(stop)
    }

    fn signal(&self) -> i32 {
        self.caught.load(Ordering::Acquire) as i32
    }

    fn check(&self, control: &Control) -> Checks<()> {
        if self.signal() != 0 {
            return Err(tool("Developer session interrupted"));
        }
        control.check()
    }

    fn finish(&self) -> Checks<()> {
        let signal = self.signal();
        if signal != 0 {
            signal_hook::low_level::emulate_default_handler(signal).map_err(tool)?;
        }
        Ok(())
    }
}

impl Drop for Shutdown {
    fn drop(&mut self) {
        for id in self.hooks.drain(..) {
            signal_hook::low_level::unregister(id);
        }
    }
}

/// Whether the caller told this process to ignore the signal. That is how
/// nohup keeps a command alive after its terminal is gone.
fn ignored(signal: i32) -> bool {
    fs::read_to_string("/proc/self/status").is_ok_and(|status| {
        status
            .lines()
            .find_map(|line| line.strip_prefix("SigIgn:"))
            .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
            .is_some_and(|mask| mask >> (signal - 1) & 1 == 1)
    })
}

/// How long the work may take to see that it was cancelled.
const NOTICE: Duration = Duration::from_millis(500);

/// Bazel runs in a process group of its own, so Ctrl-C in a terminal does not
/// reach it. Let a one-shot command stop its tools, then end the way the
/// signal asks. A command that waits for no tool still ends at once.
pub(super) fn interruptible<T>(control: &Control, action: impl FnOnce() -> T) -> Checks<T> {
    let stop = Shutdown::heed(|signal| !ignored(signal))?;
    let result = thread::scope(|scope| -> Checks<T> {
        let (done, receive) = mpsc::channel::<()>();
        let watch = &stop;
        thread::Builder::new()
            .name("proven-signals".into())
            .spawn_scoped(scope, move || {
                let pause =
                    |time| receive.recv_timeout(time) == Err(mpsc::RecvTimeoutError::Timeout);
                while pause(POLL) {
                    if watch.signal() == 0 {
                        continue;
                    }
                    control.cancel();
                    let begin = Instant::now();
                    while !control.noticed() && pause(Duration::from_millis(10)) {
                        if begin.elapsed() > NOTICE {
                            let _ = watch.finish();
                        }
                    }
                }
            })
            .map_err(tool)?;
        let result = action();
        drop(done);
        Ok(result)
    })?;
    stop.finish()?;
    Ok(result)
}

fn sample(app: &Path) -> Checks<Map> {
    project_files(app)
}

/// Poll through slow toolchain operations too. Once an edit is observed, this
/// attempt can never activate, even if the editor restores the old bytes.
/// The calling thread retains the actual build or the Rattle child. The
/// scoped monitor can cancel only this attempt, never a later repair.
fn supervised<T>(
    app: &Path,
    inputs: &Checks<Map>,
    outer: &Control,
    stop: &Shutdown,
    action: impl FnOnce(&Control) -> Checks<T>,
) -> Checks<Option<T>> {
    stop.check(outer)?;
    if &sample(app) != inputs {
        return Ok(None);
    }
    let control = Control::new(outer.remaining());
    let (result, changed) = thread::scope(|scope| {
        let cancel = control.clone();
        let (done, receive) = mpsc::channel::<()>();
        let monitor = thread::Builder::new()
            .name("proven-watch".into())
            .spawn_scoped(scope, move || {
                while let Err(mpsc::RecvTimeoutError::Timeout) = receive.recv_timeout(POLL) {
                    let changed = &sample(app) != inputs;
                    if changed || stop.signal() != 0 || outer.poll().is_err() {
                        cancel.cancel();
                        return changed;
                    }
                }
                false
            })
            .map_err(tool)?;
        let result = action(&control);
        drop(done);
        monitor
            .join()
            .map(|changed| (result, changed))
            .map_err(|_| tool("Dev monitor stopped unexpectedly"))
    })?;
    stop.check(outer)?;
    if changed || &sample(app) != inputs {
        return Ok(None);
    }
    result.map(Some)
}

/// Obtain the same private lock as one-shot commands, but let a simultaneous
/// check finish. Do not lose the only edit notification to a transient lock.
fn acquire(ctx: &Context, control: &Control) -> Checks<fs::File> {
    loop {
        control.check()?;
        match store::lock(ctx) {
            Err(e) if matches!(e.as_slice(), [d] if d.code == "RUN_BUSY") => thread::sleep(POLL),
            other => return other,
        }
    }
}

/// A session stays with one SDK and one reviewed project. Reviewed edits
/// can still select another revision of the policy of the same project.
/// The first reviewed source fixes the project. Others belong to none.
fn session_scope(ctx: &Context, request: &Request, project: &OnceLock<String>) -> Checks<()> {
    workflow::review_scope(ctx, &request.command)?;
    let id = ctx.private_id()?;
    require(
        ctx.sdk.is_some()
            && ctx.plan.prepared.is_none()
            && (ctx.unreviewed() || *project.get_or_init(|| id.clone()) == id),
        "DEV_SCOPE",
        "The project or its trusted inputs changed. Start a new development session.",
    )
}

/// No review covers this source, so the proof would be refused. Say so once
/// instead, with the files that differ from the reviewed starter.
fn unreviewed(ctx: &Context) -> Reply {
    let mut reply = Reply::new("UNREVIEWED");
    reply.complete = Some(false);
    reply.snapshot = ctx.source_id().ok();
    reply.limitations = vec![UNREVIEWED.into()];
    let differs = ctx
        .sources
        .keys()
        .chain(ctx.plan.reviewed.keys())
        .filter(|path| ctx.sources.get(*path) != ctx.plan.reviewed.get(*path))
        .collect::<BTreeSet<_>>();
    reply.data.insert(
        "unreviewed".into(),
        json!({
            "comparedWith": ctx.rules.project,
            "files": differs.len(),
            "first": differs.into_iter().take(8).collect::<Vec<_>>(),
        }),
    );
    reply
}

/// Startup can consume an existing checked run only through the usual
/// replay, checker and publication audit. Reloads always start fresh, even
/// on an exact repair. Never rebuild to mask a contested prior publication.
/// The result is ready to start, but a preview may still own the port.
fn attempt(
    ctx: Context,
    request: &Request,
    project: &OnceLock<String>,
    inputs: &Map,
    first: bool,
    control: &Control,
) -> Checks<Proof<Checked>> {
    session_scope(&ctx, request, project)?;
    let bounded = control.bounded(Duration::from_secs(ctx.plan.timeout_seconds));
    let control = &bounded;
    let lock = acquire(&ctx, control)?;
    require(
        &ctx.sources == inputs && &ctx.fresh()? == inputs,
        "INPUT_DRIFT",
        "Project changed while opening the development snapshot",
    )?;
    let previous = if let Some(id) = ctx.latest()? {
        ctx.validate_review()?;
        let prior = Run::open(&ctx, &id)?;
        require(
            prior.state.proof.is_some() && prior.state.subset.is_none(),
            "MISSING_PROOF",
            "Latest publication must contain a complete checked executable",
        )?;
        Some(prior)
    } else {
        None
    };
    let mut run = match previous {
        Some(prior) if first => prior,
        _ => Run::start(&ctx)?,
    };
    let mut reply = workflow::stage(&ctx, request, control, &mut run)?;
    reply
        .data
        .insert("inputSha256".into(), json!(sha(&run.state.inputs)?));
    if reply.exit_code() != 0 {
        return Ok(Proof::Rejected(reply));
    }
    control.check()?;
    match Checked::admit(ctx, run, lock, control, &reply) {
        Ok(checked) => Ok(Proof::Checked(reply, checked)),
        Err(errors) => {
            reply.diagnostics.extend(errors);
            reply.result = "REJECTED".into();
            Ok(Proof::Rejected(reply))
        }
    }
}

fn generation(reply: &mut Reply, number: u64) {
    reply.data.insert("generation".into(), json!(number));
}

fn failed(mut reply: Reply) -> Reply {
    // A replay rejection can include links to a historical publication.
    // Keep diagnostics, input and run identifiers for inspection, never
    // describe any executable as active after a failed attempt.
    reply.complete = Some(false);
    reply.proof = None;
    reply.elf = None;
    reply.sha256 = None;
    reply.address = None;
    reply.port = None;
    reply.data.remove("servicePid");
    reply
}

// Check small, idle projects more often. Allow twenty times the last
// scan duration between checks, capped at the original polling interval.
// In-flight builds, output guards and lock retries use their own cadence.
fn idle_pause(scan: Duration) -> Duration {
    scan.saturating_mul(20)
        .clamp(Duration::from_millis(25), POLL)
}

// Keep checking complete byte maps until the quiet interval ends.
// Avoid waiting another full poll when only a fraction of it remains.
fn settle_pause(stable: Duration) -> Duration {
    POLL.min(SETTLE.saturating_sub(stable))
}

/// No service exists during this interval. Read the actual byte map, including
/// additions and deletions. A persistent invalid path is itself an observable
/// state, so removing that path wakes the failed session up again.
fn settle(app: &Path, outer: &Control, stop: &Shutdown) -> Checks<Checks<Map>> {
    let mut candidate = sample(app);
    let mut observed = Instant::now();
    loop {
        thread::sleep(settle_pause(observed.elapsed()));
        stop.check(outer)?;
        let next = sample(app);
        if next != candidate {
            candidate = next;
            observed = Instant::now();
        } else if observed.elapsed() >= SETTLE {
            return Ok(candidate);
        }
    }
}

/// A slow reader of stdout must not keep an old service alive after an
/// edit. The event writer stays on its original thread. Its guard owns the
/// child until delivery finishes, so an error in the guard also reaps it.
/// A signal ends the process from here once other workers have cleaned up.
fn deliver<T: Send>(
    active: Option<T>,
    stop: &Shutdown,
    mut current: impl FnMut(&mut T) -> Checks<bool> + Send,
    retire: impl FnOnce(T) -> Checks<()> + Send,
    idle: impl Fn() -> bool + Send,
    emit: impl FnOnce() -> io::Result<()>,
) -> Checks<Option<T>> {
    thread::scope(|scope| {
        let (done, receive) = mpsc::channel::<()>();
        let guard = thread::Builder::new()
            .name("proven-service-guard".into())
            .spawn_scoped(scope, move || -> Checks<Option<T>> {
                let mut live = active;
                let mut retire = Some(retire);
                while let Err(mpsc::RecvTimeoutError::Timeout) = receive.recv_timeout(POLL) {
                    if let Some(service) = &mut live
                        && (stop.signal() != 0 || !current(service)?)
                        && let (Some(service), Some(reap)) = (live.take(), retire.take())
                    {
                        reap(service)?;
                    }
                    if idle() {
                        stop.finish()?;
                    }
                }
                Ok(live)
            })
            .map_err(tool)?;
        let result = emit();
        drop(done);
        let service = guard
            .join()
            .map_err(|_| tool("Event guard stopped unexpectedly"))??;
        result.map_err(tool)?;
        Ok(service)
    })
}

fn session(
    request: &Request,
    outer: &Control,
    events: Events<'_>,
    stop: &Shutdown,
) -> Checks<Reply> {
    // Resolve the application through the host before taking any samples.
    // Pin its canonical root and protected project scope. Reviewed edits
    // can select a different revision of the same project's policy.
    // The operator may opt in to keeping the fully measured SDK on a
    // dedicated immutable filesystem. Never carry an external grant across
    // reloads. Ordinary installations continue with full verification.
    let custody = if let Some(session) =
        integrity::resident::Session::sealed().map_err(|e| deny("SDK_MODE", e.to_string()))?
    {
        engine::peer::verify_reload(&session).map_err(|e| deny("SDK_MODE", e.to_string()))?;
        Some(Arc::new(session))
    } else if let Some(selected) = std::env::var_os("PROVEN_RESIDENT_SDK") {
        require(
            selected == "1"
                && std::env::var_os("PROVEN_AUTHORITY").is_none()
                && std::env::var_os("PROVEN_AUTHORITY_SHA256").is_none(),
            "SDK_MODE",
            "The resident profile requires the installed policy and an explicit value of 1",
        )?;
        let session = integrity::resident::Session::acquire()
            .map_err(|e| deny("SDK_PIN", e.to_string()))?
            .ok_or_else(|| {
                deny(
                    "SDK_MODE",
                    "The requested immutable SDK profile is unavailable",
                )
            })?;
        Some(Arc::new(session))
    } else {
        None
    };
    let poll = || {
        if stop.signal() != 0 {
            return Err(io::ErrorKind::Interrupted.into());
        }
        outer.poll()
    };
    let initial = Context::open_watched(&request.app, custody.clone(), &poll)?;
    workflow::review_scope(&initial, &request.command)?;
    let mut request = request.clone();
    request.app = initial.app.clone();
    let builder = Builder::new(&initial)?;
    let sources = initial.sources.clone();
    let installed = Installed {
        project: OnceLock::new(),
        opening: Mutex::new(Some(initial)),
        request,
        custody,
    };
    let app = &installed.request.app;
    rounds::run(&installed, builder, app, sources, (outer, stop), events)
}

/// The stages of a session with the installed SDK. Each one opens the
/// project and its review policy again.
struct Installed {
    request: Request,
    project: OnceLock<String>,
    custody: Option<Arc<integrity::resident::Session>>,
    opening: Mutex<Option<Context>>,
}

impl Installed {
    /// Measure only what a preview needs. This takes a moment, while a full
    /// opening reads the whole SDK.
    fn glance(&self) -> Checks<Context> {
        let custody = self.custody.clone().filter(|session| session.is_sealed());
        let ctx = Context::open_preview(&self.request.app, custody)?;
        session_scope(&ctx, &self.request, &self.project)?;
        Ok(ctx)
    }
}

impl rounds::Work for Installed {
    type Builder = Builder;
    type Image = Image;
    type Preview = Preview;
    type Checked = Checked;
    type Service = Service;

    fn build(
        &self,
        builder: &mut Builder,
        inputs: &Map,
        poll: engine::Poll<'_>,
    ) -> (Reply, Option<Image>) {
        let open = || {
            let ctx = self.glance()?;
            require(
                &ctx.sources == inputs,
                "INPUT_DRIFT",
                "Project changed while opening the preview",
            )?;
            Ok(ctx)
        };
        match open() {
            Ok(ctx) => builder.build(&ctx, poll),
            Err(errors) => (preview::failure(errors), None),
        }
    }

    fn show(&self, image: Image, control: &Control, reply: &mut Reply) -> Checks<Preview> {
        Preview::start(image, &self.request.app, control, reply)
    }

    fn prove(&self, inputs: &Map, first: bool, control: &Control) -> Checks<Proof<Checked>> {
        // Only the first attempt can use the context that opened the
        // session, even if an edit superseded it before this point.
        let opening = self
            .opening
            .lock()
            .map_err(|_| tool("The opening context was lost"))?
            .take()
            .filter(|_| first);
        let poll = || control.poll();
        let open = || Context::open_watched(&self.request.app, self.custody.clone(), &poll);
        let ctx = match opening {
            Some(ctx) => ctx,
            None => {
                let ctx = self.glance()?;
                if ctx.unreviewed() { ctx } else { open()? }
            }
        };
        if ctx.unreviewed() {
            ctx.admit_machine()?;
            return Ok(Proof::Unreviewed(unreviewed(&ctx)));
        }
        attempt(ctx, &self.request, &self.project, inputs, first, control)
    }

    fn serve(&self, checked: Checked, control: &Control, reply: &mut Reply) -> Checks<Service> {
        checked.start(control, reply)
    }
}

pub(super) fn serve(request: &Request, control: &Control, events: Events<'_>) -> Checks<Reply> {
    require(
        matches!(request.client, interface::Client::Cli) && request.command == Command::Dev,
        "DEV_SCOPE",
        "Watching is available only through the installed dev command",
    )?;
    let stop = Shutdown::install()?;
    let outcome = session(request, control, events, &stop);
    stop.finish()?;
    outcome
}

#[cfg(test)]
mod tests;
