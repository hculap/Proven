//! Live operator-enrolled builds only. An ordinary project cannot select
//! a broker, supply a path, inject a runtime receipt or change this profile.
mod capture;
mod replay;
pub(crate) use capture::Snapshot;
#[cfg(test)]
mod tests;
use super::*;
use crate::{
    action::persistent::{Audit, Decision},
    integrity::resident::Session,
};
use peer::{History, Receipt, Role};
use serde::Deserialize;

const MODULE: &str = "/work/module";
const HOME: &str = "/work/guest/home";
const CACHE: &str = "/work/cache";
const INDEX: &str = "/work/cache/ac";
const JOURNAL: &str = "/work/chronicle";
const BROKER: &str = "/work/broker";
const RETIRED: &str = "/work/retired";

pub fn enrolled(tools: Tools<'_>, name: &str) -> io::Result<bool> {
    match tools {
        Tools::Resident { custody, .. } => peer::selected(custody, name),
        _ => {
            require(
                std::env::var_os("PROVEN_RESIDENT_BAZEL").is_none(),
                "no resident custody",
            )?;
            Ok(false)
        }
    }
}

fn custody<'a>(tools: Tools<'a>) -> io::Result<&'a Session> {
    match tools {
        Tools::Resident { sdk, custody, .. } if sdk == Path::new("/sdk") => Ok(custody),
        _ => Err(bad("operator custody required")),
    }
}
pub fn authority(tools: Tools<'_>, name: &str) -> io::Result<Option<peer::ProgramAuthority>> {
    peer::ProgramAuthority::lookup(custody(tools)?, name)
}

pub(super) fn program(build: &Build<'_>) -> io::Result<Option<peer::ProgramAuthority>> {
    if build.library_lock == include_bytes!("../../../../toolchain/library.lock.json") {
        return Ok(None);
    }
    require(
        build.workspace == Path::new(MODULE) && build.home == Path::new(HOME),
        "non-pristine lock outside peer workspace",
    )?;
    let auth =
        authority(build.tools, build.name)?.ok_or_else(|| bad("no supplemental library grant"))?;
    require(
        build.library_lock == auth.bytes()
            && build.compiler_sha256 == auth.client()
            && build.cache_archive_sha256 == Some(auth.archive()),
        "wrong compiler authority",
    )?;
    Ok(Some(auth))
}
fn absent(p: &Path) -> io::Result<()> {
    require(
        matches!(p.symlink_metadata(),Err(e) if e.kind()==io::ErrorKind::NotFound),
        "unexpected previous session entry",
    )
}

pub struct Workspace {
    _exclusive: fs::File,
    history: History,
    ready: bool,
}

impl Workspace {
    fn inspect(tools: Tools<'_>, name: &str, poll: Poll<'_>) -> io::Result<Self> {
        let broker = Path::new(BROKER);
        tools::direct(broker)?;
        let exclusive = fs::File::open(broker)?;
        exclusive
            .try_lock()
            .map_err(|_| bad("overlapping build session"))?;
        let history = History::inspect(custody(tools)?, name, poll)?;
        Ok(Self {
            _exclusive: exclusive,
            history,
            ready: false,
        })
    }
    pub fn open(tools: Tools<'_>, name: &str, poll: Poll<'_>) -> io::Result<Option<Self>> {
        if !enrolled(tools, name)? {
            return Ok(None);
        }
        let state = Self::inspect(tools, name, poll)?;
        if state.warm() {
            for path in [MODULE, HOME, CACHE, JOURNAL, RETIRED] {
                tools::direct(Path::new(path))?;
            }
            let last = state
                .history
                .rows()
                .last()
                .ok_or_else(|| bad("lost origin"))?;
            let old = Path::new(RETIRED).join(&last.invocation);
            directory(&old)?;
            let index = Path::new(INDEX);
            tools::direct(index)?;
            fs::rename(index, old.join("ac"))?;
        } else {
            for path in [MODULE, CACHE, JOURNAL, RETIRED, HOME] {
                absent(Path::new(path))?;
            }
            for path in [HOME, JOURNAL, RETIRED] {
                directory(Path::new(path))?;
            }
        }
        Ok(Some(state))
    }
    pub fn warm(&self) -> bool {
        !self.history.rows().is_empty()
    }
    pub fn destination(&self) -> &'static Path {
        Path::new(if self.warm() { INDEX } else { CACHE })
    }
    pub fn module(&self) -> &'static Path {
        Path::new(MODULE)
    }
    pub fn home(&self) -> &'static Path {
        Path::new(HOME)
    }
    /// Rotate the whole previous app directory including all Bazel tree
    /// artifacts. The caller has restored only the original SDK cache index.
    pub fn activate(&mut self, build: &Build<'_>, staged: &Path) -> io::Result<()> {
        require(
            !self.ready
                && build.workspace == self.module()
                && build.home == self.home()
                && build.cache_archive_sha256.is_some(),
            "different peer workspace",
        )?;
        tools::direct(staged)?;
        tools::direct(Path::new(CACHE))?;
        tools::direct(Path::new(INDEX))?;
        let root = self.module();
        if let Some(last) = self.history.rows().last() {
            let retired = Path::new(RETIRED).join(&last.invocation);
            let dir = tools::output(build, "bazel-bin", "bin")?.join("app");
            tools::direct(&dir)?;
            tools::direct(&retired)?;
            let source = root.join("app");
            tools::direct(&source)?;
            for name in [
                ".bazelrc",
                ".bazelversion",
                "MODULE.bazel",
                "MODULE.bazel.lock",
            ] {
                require(
                    file_digest(&root.join(name))? == file_digest(&staged.join(name))?,
                    "changed module configuration",
                )?;
            }
            fs::rename(&dir, retired.join("products"))?;
            fs::rename(&source, retired.join("app"))?;
            fs::rename(staged.join("app"), &source)?;
            absent(&dir)?;
        } else {
            absent(root)?;
            fs::rename(staged, root)?;
        }
        tools::verify_workspace(build)?;
        self.ready = true;
        Ok(())
    }
    fn invoke(
        &mut self,
        build: &Build<'_>,
        profile: &LinkedProfile,
        role: Role,
        poll: Poll<'_>,
    ) -> io::Result<()> {
        require(self.ready, "inactive peer workspace")?;
        build.recheck(profile)?;
        let receipt = peer::request_authorized(
            custody(build.tools)?,
            role,
            &invoke::uuid()?,
            build.name,
            poll,
            Some(&self.history),
        )?;
        require(
            receipt.inputs_sha256 == digest(&serde_json::to_vec(build.inputs)?),
            "command input map differs from authorized snapshot",
        )?;
        self.history.extend(receipt)?;
        build.recheck(profile)?;
        poll()
    }
}

impl Workspace {
    fn run(&mut self, build: &Build<'_>, poll: Poll<'_>) -> Result<Run, BuildError> {
        fn preflight(build: &Build<'_>, poll: Poll<'_>) -> io::Result<LinkedProfile> {
            let profile = build.profile(build.inputs)?;
            tools::verify_tools(build, poll)?;
            tools::direct(build.home)?;
            tools::direct(build.evidence.parent().ok_or_else(|| bad("invalid link"))?)?;
            directory(build.evidence)?;
            write_json(&build.evidence.join("inputs.json"), build.inputs)?;
            build.recheck(&profile)?;
            Ok(profile)
        }
        let profile = preflight(build, poll).map_err(|e| Stage::Preflight.stopped(&e))?;
        let mut chain = replay::Chain::new(&self.history);
        chain
            .recover(build, &self.history, false, poll)
            .map_err(|e| Stage::Audit.error(e))?;
        let cold = !self.warm();
        self.invoke(build, &profile, Role::Graph, poll)
            .map_err(|e| Stage::ProgramGraph.error(e))?;
        let query = self
            .history
            .rows()
            .last()
            .ok_or_else(|| Stage::ProgramGraph.error("no peer response"))?;
        let view = chain
            .graph(build, &profile, query, capture::Mode::Live)
            .map_err(|e| Stage::ProgramGraph.error(e))?;
        if cold {
            self.invoke(build, &profile, Role::Upstream, poll)
                .map_err(|e| Stage::Upstream.error(e))?;
        }
        chain
            .library(build, &profile, &view, &self.history.rows()[1])
            .map_err(|e| Stage::Upstream.error(e))?;
        self.invoke(build, &profile, Role::Program, poll)
            .map_err(|e| Stage::Program.error(e))?;
        let row = self
            .history
            .rows()
            .last()
            .ok_or_else(|| Stage::Program.error("no program"))?;
        if row.code == 0 {
            tools::archive_program(build).map_err(|e| Stage::Program.error(e))?;
        } else {
            tools::no_program(build).map_err(|e| Stage::Program.error(e))?;
        }
        let result = chain
            .complete(build, &profile, view, self.history.rows())
            .map_err(|e| Stage::Audit.error(e))?;
        let upstream = chain.take().map_err(|e| Stage::Audit.error(e))?;
        check_control(Stage::Audit, poll)?;
        build
            .recheck(&profile)
            .and_then(|()| tools::verify_tools(build, poll))
            .map_err(|e| Stage::Audit.stopped(&e))?;
        match result {
            Decision::Built(program) => Ok(Run::Built {
                program,
                tests: None,
                upstream,
            }),
            Decision::Failed(observed) => {
                let record = dev::rejection::attribute(build, &profile, *observed, &upstream, poll)
                    .map_err(|e| Stage::Audit.stopped(&e))?;
                Err(BuildError {
                    stage: Stage::Program,
                    exit_code: Some(1),
                    timeout: false,
                    log: Some("program/launch.log".into()),
                    message: "Bazel process exited with status 1".into(),
                    rejection: Some(Box::new(record)),
                })
            }
        }
    }

    pub fn compile(&mut self, build: &Build<'_>, poll: Poll<'_>) -> Result<Run, BuildError> {
        check_control(Stage::Preflight, poll)?;
        let result = self.run(build, poll);
        check_control(Stage::Audit, poll)?;
        match &result {
            Ok(run) => write_json(&build.evidence.join("engine.json"), run),
            Err(error) => write_json(&build.evidence.join("engine.error.json"), error),
        }
        .map_err(|e| Stage::Audit.error(e))?;
        result
    }
}

/// A separate read after the primary compile, rooted in the original peer
/// and current approved inputs. Captures without the live session cannot be
/// used through this API.
pub fn replay(build: &Build<'_>, current: &Path) -> io::Result<LinkedProgram> {
    let poll = || Ok(());
    let state = Workspace::inspect(build.tools, build.name, &poll)?;
    let profile = build.profile(build.inputs)?;
    profile.verify_inputs(current, build.evidence)?;
    tools::verify_tools(build, &poll)?;
    let result = replay::Chain::new(&state.history)
        .recover(build, &state.history, true, &poll)?
        .ok_or_else(|| bad("no current run"))?;
    Ok(*result)
}
