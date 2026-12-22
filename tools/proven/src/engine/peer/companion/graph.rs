//! Only SDK-controlled grammar and a fresh invocation may issue a compiler
//! action. The result still needs the program, verdict and publication audits.
use super::*;
use crate::action::{Digests, LinkedPlan, persistent::Reference};
use crate::engine::{Inputs, upstream};
use dispatch::frozen::Epoch;

fn graph_bytes(r: &Receipt, format: GraphFormat, inputs: &Inputs) -> io::Result<(Vec<u8>, String)> {
    require(
        r.role == Role::Graph
            && r.code == 0
            && r.output == r.directory.join(format.file())
            && r.inputs_sha256 == digest(&serde_json::to_vec(inputs)?),
        "stale worker input map",
    )?;
    let raw = fs::read(&r.output)?;
    let pin = digest(&raw);
    require(
        r.files.get(format.file()) == Some(&pin),
        "changed graph before dispatch",
    )?;
    Ok((raw, pin))
}

fn context(r: &Receipt, inputs: &Inputs) -> io::Result<String> {
    let app = inputs
        .get("app")
        .ok_or_else(|| bad("missing application sources"))?;
    let runtime = inputs
        .get("runtime")
        .ok_or_else(|| bad("missing runtime"))?;
    let build = app
        .get("BUILD.bazel")
        .ok_or_else(|| bad("missing package file"))?;
    require(inputs.len() == 2, "unexpected source set")?;
    Ok(digest(&serde_json::to_vec(&(
        r.session()?,
        &r.name,
        runtime,
        build,
        app.keys().collect::<Vec<_>>(),
    ))?))
}

pub(in crate::engine::peer) struct Active {
    reference: Option<Reference>,
    program: LinkedPlan,
    first: Receipt,
    initial: String,
    session: String,
    restored: Restored,
    pub(in crate::engine::peer) pool: dispatch::Pool,
}

impl Active {
    pub(in crate::engine::peer) fn open(
        ctx: &Context,
        session: &Session,
        first: &Receipt,
        library: &Receipt,
    ) -> io::Result<Self> {
        let auth = ctx
            .program
            .as_ref()
            .ok_or_else(|| bad("missing Program authority"))?;
        require(
            ctx.sibling
                && first.sequence == 1
                && first.previous_sha256.is_none()
                && first.plan_sha256 == ctx.plan
                && first.name == ctx.name
                && first.peer == ctx.here
                && first.client == library.client
                && first.inputs_sha256 == library.inputs_sha256
                && first.stamp_hash()? == library.previous_sha256.as_deref().unwrap_or_default()
                && first.session()? == library.session()?
                && first.stop_ns <= library.start_ns
                && file_digest(Path::new(dispatch::ORIGINAL))? == commission::PRISTINE
                && file_digest(&Path::new(commission::MIRROR).join("build/rattle"))?
                    == auth.client()
                && file_digest(Path::new(dispatch::WORKER))? == auth.worker(),
            "unexpected cold origin",
        )?;
        let inputs = journal::packages()?;
        let (raw, initial) = graph_bytes(first, GraphFormat::Json, &inputs)?;
        let program = LinkedPlan::program_query(&raw, &ctx.name, &inputs)?;
        let reference = (ctx.warm_graph == GraphFormat::Proto)
            .then(|| Reference::cold(&raw))
            .transpose()?;
        let restored = Restored::read(auth, &program, library)?;
        let epoch = Epoch::enroll(
            session,
            &ctx.plan,
            library,
            auth.worker(),
            &restored.cas,
            &restored.products,
        )?;
        let pool = dispatch::Pool::for_program(
            dispatch::Principal {
                peer: ctx.here.clone(),
                plan: ctx.plan.clone(),
                driver: auth.client().into(),
                engine: auth.worker().into(),
            },
            &ctx.name,
            epoch,
        )?;
        Ok(Self {
            reference,
            program,
            first: first.clone(),
            initial,
            session: context(first, &inputs)?,
            restored,
            pool,
        })
    }
    pub(in crate::engine::peer) fn authorize(
        &self,
        ctx: &Context,
        query: &Receipt,
        id: &str,
        previous: &str,
    ) -> io::Result<dispatch::Approval> {
        let cold = query.sequence == 1;
        let prior = if cold { &self.restored.receipt } else { query };
        require(
            prior.stamp_hash()? == previous
                && prior.client == query.client
                && query.name == ctx.name
                && query.peer == ctx.here
                && ctx.plan == query.plan_sha256,
            "different worker query or caller",
        )?;
        let inputs = journal::packages()?;
        require(
            self.session == context(query, &inputs)?,
            "different worker project or session",
        )?;
        let format = ctx.warm_graph.for_warm(!cold);
        let (raw, pin) = graph_bytes(query, format, &inputs)?;
        if cold {
            require(
                query.stamp_hash()? == self.first.stamp_hash()? && pin == self.initial,
                "different cold graph",
            )?;
        } else if format == GraphFormat::Proto {
            self.reference
                .as_ref()
                .ok_or_else(|| bad("missing cold graph"))?
                .verify(&raw)?;
        } else {
            // The uncompressed engineering profile pins the entire JSON
            // graph, which depends on package names and files only.
            require(pin == self.initial, "unrecognized JSON graph")?;
        }
        dispatch::Approval::from_graph(
            &self.program,
            &ctx.name,
            id,
            &pin,
            &query.inputs_sha256,
            cold,
        )
    }

    pub(in crate::engine::peer) fn audit(
        &self,
        ctx: &Context,
        approval: &dispatch::Approval,
        r: &Receipt,
    ) -> io::Result<()> {
        let auth = ctx
            .program
            .as_ref()
            .ok_or_else(|| bad("absent compiler grant"))?;
        self.restored.audit(auth, approval, r)?;
        Ok(())
    }
}

/// Independently reconstructed by the CLI from the raw restore log. A sealed
/// library is not evidence that Bazel actually restored all its products.
pub(in crate::engine) struct Restored {
    cas: Digests,
    products: Digests,
    receipt: Receipt,
}
impl Restored {
    pub(in crate::engine) fn read(
        auth: &Authority,
        program: &LinkedPlan,
        r: &Receipt,
    ) -> io::Result<Self> {
        require(
            r.role == Role::Upstream
                && r.sequence == 2
                && r.code == 0
                && r.files.len() == 4
                && r.output == r.directory.join("spawns.json"),
            "different library invocation",
        )?;
        let (_, products) =
            upstream::restored_products(&r.output, program, auth.client(), auth.projection())?;
        require(
            r.files.get("spawns.json") == Some(&file_digest(&r.output)?),
            "changed library execution",
        )?;
        Self::from_products(auth, r, products)
    }

    fn from_products(auth: &Authority, r: &Receipt, products: Digests) -> io::Result<Self> {
        let bytes = fs::read(CACHE_MAP)?;
        require(
            digest(&bytes) == auth.enrollment.cache_manifest_sha256,
            "wrong library cache map",
        )?;
        let mut data: Value = serde_json::from_slice(&bytes)?;
        require(
            data["archiveSha256"] == auth.archive(),
            "wrong physical library",
        )?;
        let cas: Digests = serde_json::from_value(data["files"].take())?;
        Ok(Self {
            cas,
            products,
            receipt: r.clone(),
        })
    }
    fn audit(
        &self,
        auth: &Authority,
        approval: &dispatch::Approval,
        r: &Receipt,
    ) -> io::Result<dispatch::Journal> {
        let actual = r.dispatch()?;
        let enrollment = actual
            .enrollment
            .as_ref()
            .ok_or_else(|| bad("absent action enrollment"))?;
        require(
            r.session()? == self.receipt.session()? && r.role == Role::Program,
            "different action peer",
        )?;
        enrollment.check(
            &r.plan_sha256,
            &self.receipt,
            auth.worker(),
            &self.cas,
            &self.products,
        )?;
        actual.verify(approval, r, auth.client(), auth.worker())?;
        Ok(actual)
    }
}

#[derive(Default)]
pub(in crate::engine) struct Chain {
    continuity: dispatch::Continuity,
    library: Option<Restored>,
    epoch: Option<dispatch::frozen::Enrollment>,
    count: usize,
}
impl Chain {
    pub(in crate::engine) fn restore(
        &mut self,
        auth: &Authority,
        program: &LinkedPlan,
        r: &Receipt,
        products: Option<upstream::VerifiedProducts<'_>>,
    ) -> io::Result<()> {
        if let Some(prior) = &self.library {
            require(products.is_none(), "repeated worker product handoff")?;
            return require(
                prior.receipt.stamp_hash()? == r.stamp_hash()?,
                "different restored library",
            );
        }
        self.library = Some(match products {
            Some(verified) => Restored::from_products(auth, r, verified.take(auth, program, r)?)?,
            None => Restored::read(auth, program, r)?,
        });
        Ok(())
    }
    pub(in crate::engine) fn audit(
        &mut self,
        auth: &Authority,
        program: &LinkedPlan,
        query: &Receipt,
        r: &Receipt,
    ) -> io::Result<()> {
        let pin = query
            .files
            .get(if query.files.contains_key("program.pb") {
                "program.pb"
            } else {
                "program.json"
            })
            .ok_or_else(|| bad("no current aquery"))?;
        let cold = self.count == 0;
        require(
            query.role == Role::Graph
                && query.code == 0
                && query.client == r.client
                && query.session()? == r.session()?
                && query.inputs_sha256 == r.inputs_sha256
                && r.sequence == 3 + 2 * self.count as u64
                && query.sequence + if cold { 2 } else { 1 } == r.sequence,
            "different invocation timeline",
        )?;
        let scope = dispatch::Approval::from_graph(
            program,
            &r.name,
            &r.invocation,
            pin,
            &r.inputs_sha256,
            cold,
        )?;
        let journal = self
            .library
            .as_ref()
            .ok_or_else(|| bad("no library origin"))?
            .audit(auth, &scope, r)?;
        if cold {
            self.epoch = journal.enrollment.clone()
        }
        require(
            self.epoch == journal.enrollment,
            "different library bindings within one peer",
        )?;
        self.continuity
            .append(&journal, &r.name, r.peer.pid, auth.worker())?;
        self.count += 1;
        Ok(())
    }
}
