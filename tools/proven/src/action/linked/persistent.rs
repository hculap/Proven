//! Authenticated peer captures are a separate execution profile. Reconstruct
//! the cold graph and the six runtime dependencies from the original logs
//! before consuming any later program. Never deserialize a RuntimeOrigin.
use super::{
    Digests, Invocation, LinkedPlan, LinkedProfile, LinkedProgram, Outcome, Path, archive, bad,
    capture::Capture, check, events, execute, hash_json, io, persistent_events as bep,
    program_receipt, resident::RuntimeOrigin,
};
use crate::action::{ProgramFailure, failure};
use crate::engine::peer::{Receipt, Role};
use crate::integrity::file_digest;

pub(crate) enum Decision {
    Built(Box<LinkedProgram>),
    Failed(Box<ProgramFailure>),
}

#[derive(Default)]
pub(crate) struct Audit {
    last: Option<bep::Evidence>,
    origin: Option<RuntimeOrigin>,
}

impl Audit {
    pub(crate) fn origin(&self) -> Option<serde_json::Value> {
        self.origin.as_ref().map(|o| serde_json::json!(o))
    }
    pub(crate) fn advance(
        &mut self,
        envelope: &Receipt,
        folder: &Path,
        profile: &LinkedProfile,
        plan: &LinkedPlan,
    ) -> io::Result<Invocation> {
        let role = match (envelope.role, envelope.code) {
            (Role::Graph, 0) => bep::Role::Graph,
            (Role::Upstream, 0) => bep::Role::Upstream,
            (Role::Program, 0) => bep::Role::Program(Outcome::Success),
            (Role::Program, 1) => bep::Role::Program(Outcome::Failure),
            _ => return Err(bad("unrecognized process termination")),
        };
        check(
            hash_json(&profile.inputs)? == envelope.inputs_sha256 && profile.name == envelope.name,
            "command bound to another workspace",
        )?;
        let evidence = bep::audit(
            bep::Request {
                role,
                events: &folder.join("events.jsonl"),
                original: &envelope.directory,
                workspace: Path::new("/work/module"),
                cache: Path::new("/work/cache"),
                id: &envelope.invocation,
                profile,
                checksum: &plan.checksum,
                server_pid: envelope.server.pid,
            },
            self.last.as_ref(),
        )?;
        let invocation = evidence.invocation.clone();
        check(
            evidence.events_sha256 == envelope.files["events.jsonl"]
                && archive::utc(&envelope.start)? <= archive::utc(&invocation.start)?
                && archive::utc(&invocation.finish)? <= archive::utc(&envelope.end)?,
            "Bazel events outside authenticated invocation",
        )?;
        self.last = Some(evidence);
        Ok(invocation)
    }
    pub(crate) fn decide(
        &mut self,
        link: &Path,
        profile: &LinkedProfile,
        plan: LinkedPlan,
        envelope: &Receipt,
        logs: Digests,
    ) -> io::Result<Decision> {
        check(envelope.role == Role::Program, "not a program invocation")?;
        let last = self
            .last
            .as_ref()
            .ok_or_else(|| bad("no current program"))?;
        let folder = link.join("program");
        let invocation = last.invocation.clone();
        let key = envelope.session()?;
        check(
            invocation.invocation_id == envelope.invocation
                && file_digest(&folder.join("spawns.json"))? == envelope.files["spawns.json"],
            "missing current program execution",
        )?;
        let capture = Capture {
            invocation,
            graph: plan,
            logs,
            sources: profile.sources(),
        };
        let spawns = folder.join("spawns.json");
        let fresh = if let Some(origin) = &self.origin {
            execute::retained(
                &spawns,
                &capture,
                profile,
                origin.bind(&capture, profile, &key)?,
            )?
        } else {
            check(
                envelope.code == 0 && envelope.sequence == 3,
                "first view must be fully proved",
            )?;
            execute::observe(&spawns, &capture, profile, None, None)?
        };
        if envelope.code == 1 {
            check(
                last.published_sha256.is_none()
                    && last.published_length.is_none()
                    && folder.join("stdout").symlink_metadata()?.len() == 0,
                "publication or stdout on rejection",
            )?;
            super::check_absent(link, "products")?;
            let failure = failure::ordinary(
                &folder,
                &profile.target(),
                &profile.compiler,
                failure::FailedBuild {
                    actions: fresh.actions,
                    invocation: capture.invocation,
                    logs: capture.logs,
                    sources: capture.sources,
                    graph: &capture.graph.actions,
                    checksum: &capture.graph.checksum,
                    logfile: "stderr",
                },
            )?;
            check(
                failure.sibling_digest(&profile.name)?.is_none(),
                "unexpected partial publication",
            )?;
            return Ok(Decision::Failed(Box::new(failure)));
        }
        events::audit_peer(&folder, &capture.invocation)?;
        let program = program_receipt(link, profile, capture, fresh)?;
        let bytes = link
            .join("products")
            .join(&profile.name)
            .symlink_metadata()?
            .len();
        check(
            last.published_sha256.as_ref() == Some(&program.archived_sha256)
                && last.published_length == Some(bytes),
            "published product differs from event stream",
        )?;
        if self.origin.is_none() {
            let rule = profile.plan(&std::fs::read(link.join("graph/program.json"))?, false)?;
            self.origin = Some(RuntimeOrigin::issue(&program, profile, &rule, &key)?);
        }
        Ok(Decision::Built(Box::new(program)))
    }
}
