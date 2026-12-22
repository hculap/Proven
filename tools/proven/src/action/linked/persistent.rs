//! Authenticated peer captures are a separate execution profile. Reconstruct
//! the cold graph and the six runtime dependencies from the original logs
//! before consuming any later program. Never deserialize a RuntimeOrigin.
use super::{
    Digests, Invocation, LinkedPlan, LinkedProfile, LinkedProgram, Outcome, Path, archive, bad,
    capture::Capture, check, events, execute, hash_json, io, persistent_events as bep,
    program_receipt_with_plan, resident::RuntimeOrigin,
};
use crate::action::{ProgramFailure, failure};
use crate::engine::{
    iteration::Snapshot,
    peer::{GraphFormat, Receipt, Role},
};
use crate::integrity::digest;

mod targeted;
pub(crate) use targeted::Reference;

pub(crate) enum Decision {
    Built(Box<LinkedProgram>),
    Failed(Box<ProgramFailure>),
}

// A caller can inspect the parsed plan but cannot substitute a different
// one between the authenticated graph request and the program decision.
struct Analysis {
    plan: LinkedPlan,
    format: GraphFormat,
    bytes: Snapshot,
    sha256: String,
    context: String,
    inputs_sha256: String,
}

impl Analysis {
    // Graph::parse for a program uses the crate name and the exact set
    // of source paths in Unit::modules. Bind the session, pins, runtime
    // and BUILD too. File contents are checked afresh against *this*
    // authorized input map, command, spawns and verdict on every frame.
    fn context(profile: &LinkedProfile, row: &Receipt) -> io::Result<String> {
        let app = &profile.inputs["app"];
        hash_json(&(
            row.session()?,
            &profile.name,
            &profile.compiler,
            &profile.lock,
            &profile.cache,
            &profile.inputs["runtime"],
            &app["BUILD.bazel"],
            app.keys().collect::<Vec<_>>(),
        ))
    }

    fn matches(&self, profile: &LinkedProfile, row: &Receipt) -> io::Result<()> {
        check(
            self.context == Self::context(profile, row)?
                && self.inputs_sha256 == row.inputs_sha256
                && hash_json(&profile.inputs)? == row.inputs_sha256,
            "graph outside current session or input map",
        )
    }

    fn check_bytes(
        link: &Path,
        snapshot: &mut Snapshot,
        expected: &str,
        format: GraphFormat,
    ) -> io::Result<()> {
        snapshot
            .verify(
                &link.join("graph").join(format.file()),
                expected,
                Role::Graph,
            )
            .map_err(|_| bad("graph changed after analysis"))
    }
}

#[derive(Default)]
pub(crate) struct Audit {
    warm_graph: GraphFormat,
    // This typed reference is internal to one independent replay. Each
    // further view still needs its own fresh, complete, authenticated query.
    reference: Option<targeted::Reference>,
    last: Option<bep::Evidence>,
    origin: Option<RuntimeOrigin>,
    analysis: Option<Analysis>,
    // At most one immutable parse per replay. Never share decisions,
    // command validation, runtime bindings or bytes across Audit instances.
    previous: Option<Analysis>,
}

impl Audit {
    pub(crate) fn new(warm_graph: GraphFormat) -> Self {
        Self {
            warm_graph,
            ..Self::default()
        }
    }

    pub(crate) fn origin(&self) -> Option<serde_json::Value> {
        self.origin.as_ref().map(|o| serde_json::json!(o))
    }
    pub(crate) fn analyze(
        &mut self,
        envelope: &Receipt,
        folder: &Path,
        profile: &LinkedProfile,
    ) -> io::Result<()> {
        check(
            envelope.role == Role::Graph && self.analysis.is_none(),
            "missing or overlapping graph",
        )?;
        let format = self.warm_graph.for_warm(self.origin.is_some());
        let path = folder.join(format.file());
        let sha256 = envelope
            .files
            .get(format.file())
            .ok_or_else(|| bad("missing graph digest"))?;
        let context = Analysis::context(profile, envelope)?;
        let mut next = if format == GraphFormat::Proto {
            // Validate this invocation's raw bytes independently. The retained
            // LinkedPlan depends only on the context and complete configured
            // graph. Never retain the former Snapshot or its raw digest.
            let mut retained = self
                .previous
                .take()
                .ok_or_else(|| bad("missing parsed origin"))?;
            check(
                retained.context == context && envelope.sequence > 1,
                "changed query context",
            )?;
            let mut bytes = Snapshot::default();
            bytes.verify(&path, sha256, Role::Graph)?;
            let raw = bytes
                .bytes(Role::Graph, sha256)?
                .ok_or_else(|| bad("oversized targeted protobuf"))?;
            self.reference
                .as_ref()
                .ok_or_else(|| bad("missing targeted origin"))?
                .verify(raw)?;
            retained.bytes = bytes;
            retained.sha256 = sha256.clone();
            retained.format = format;
            retained
        } else if self
            .previous
            .as_ref()
            .is_some_and(|p| p.context == context && p.sha256 == *sha256)
        {
            let mut retained = self
                .previous
                .take()
                .ok_or_else(|| bad("missing retained plan"))?;
            retained.bytes.verify(&path, sha256, Role::Graph)?;
            retained
        } else {
            let mut bytes = Snapshot::default();
            bytes.verify(&path, sha256, Role::Graph)?;
            if self.warm_graph == GraphFormat::Proto {
                check(
                    envelope.sequence == 1 && self.reference.is_none() && profile.name == "hello",
                    "expected the enrolled cold analysis",
                )?;
                let raw = bytes
                    .bytes(Role::Graph, sha256)?
                    .ok_or_else(|| bad("oversized targeted origin"))?;
                self.reference = Some(targeted::Reference::cold(raw)?);
            }
            let plan = if let Some(raw) = bytes.bytes(Role::Graph, sha256)? {
                profile.plan(raw, false)?
            } else {
                // Keep the original whole-graph parser for a larger
                // graph, but retain no snapshot or parse after use.
                let raw = std::fs::read(&path)?;
                check(digest(&raw) == *sha256, "graph changed before analysis")?;
                profile.plan(&raw, false)?
            };
            Analysis {
                plan,
                format,
                bytes,
                sha256: sha256.clone(),
                context,
                inputs_sha256: String::new(),
            }
        };
        self.observe(envelope, folder, profile, &next.plan.checksum)?;
        next.inputs_sha256 = envelope.inputs_sha256.clone();
        self.previous = None;
        self.analysis = Some(next);
        Ok(())
    }

    pub(crate) fn plan(&self) -> io::Result<&LinkedPlan> {
        self.analysis
            .as_ref()
            .map(|a| &a.plan)
            .ok_or_else(|| bad("no active graph"))
    }

    pub(crate) fn advance(
        &mut self,
        envelope: &Receipt,
        folder: &Path,
        profile: &LinkedProfile,
    ) -> io::Result<Invocation> {
        check(envelope.role != Role::Graph, "missing graph analysis")?;
        let analysis = self
            .analysis
            .as_ref()
            .ok_or_else(|| bad("no active graph"))?;
        analysis.matches(profile, envelope)?;
        let checksum = analysis.plan.checksum.clone();
        self.observe(envelope, folder, profile, &checksum)
    }

    fn observe(
        &mut self,
        envelope: &Receipt,
        folder: &Path,
        profile: &LinkedProfile,
        checksum: &str,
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
                warm_graph: self.warm_graph,
                events: &folder.join("events.jsonl"),
                original: &envelope.directory,
                workspace: Path::new("/work/module"),
                cache: Path::new("/work/cache"),
                id: &envelope.invocation,
                profile,
                checksum,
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
        envelope: &Receipt,
        logs: Digests,
        mut program_log: Snapshot,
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
            invocation.invocation_id == envelope.invocation,
            "missing current program execution",
        )?;
        let mut analysis = self.analysis.take().ok_or_else(|| bad("no active graph"))?;
        analysis.matches(profile, envelope)?;
        let capture = Capture {
            invocation,
            graph: analysis.plan,
            logs,
            sources: profile.sources(),
        };
        let spawns = folder.join("spawns.json");
        let runtime = if let Some(origin) = &self.origin {
            Some(origin.bind(&capture, profile, &key)?)
        } else {
            check(
                envelope.code == 0 && envelope.sequence == 3,
                "first view must be fully proved",
            )?;
            None
        };
        let expected = envelope
            .files
            .get("spawns.json")
            .ok_or_else(|| bad("missing program spawn digest"))?;
        program_log.verify(&spawns, expected, Role::Program)?;
        let fresh = execute::peer(
            &spawns,
            program_log.bytes(Role::Program, expected)?,
            &capture,
            profile,
            runtime,
        )?;
        let remember = analysis
            .bytes
            .bytes(Role::Graph, &analysis.sha256)?
            .is_some();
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
            Analysis::check_bytes(link, &mut analysis.bytes, &analysis.sha256, analysis.format)?;
            self.previous = remember.then_some(Analysis {
                plan: capture.graph,
                ..analysis
            });
            return Ok(Decision::Failed(Box::new(failure)));
        }
        events::audit_peer(&folder, &capture.invocation)?;
        let (program, rule) = program_receipt_with_plan(link, profile, capture, fresh)?;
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
        Analysis::check_bytes(link, &mut analysis.bytes, &analysis.sha256, analysis.format)?;
        if self.origin.is_none() {
            self.origin = Some(RuntimeOrigin::issue(&program, profile, &rule, &key)?);
        }
        self.previous = remember.then_some(Analysis {
            plan: rule,
            ..analysis
        });
        Ok(Decision::Built(Box::new(program)))
    }
}
