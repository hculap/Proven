//! Temporary, isolated bootstrap of a second compiler's library cache.
//! The operator seal and the measured guest are mandatory. The only CLI
//! schedule is a fresh query and the two pinned library targets. This path
//! can never request a program verdict or install an unreviewed cache.
use super::*;
use crate::action::LinkedPlan;
mod restore;

pub(super) const OPTION: &str = "--operator-commission-library";
pub(super) const MIRROR: &str = "/sdk/lib/worker/upstream/rattle";
pub(super) const LOG: &str = "dispatch.json";
const COMPONENTS: &str = "/sdk/share/locks/worker.json";
pub(super) const DRIVER: &str = "c5ab771a1c61393e8863e073ed43a2fd4f80b252519f911fd3db9b9ff4845fee";
pub(super) const ENGINE: &str = "c98f560f8c7029dd5d1f641c8505fe7cba04a125c14ee5702c1d6dfc38f44af8";
pub(super) const PRISTINE: &str =
    "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0";
const PROJECTION: &str = "f6b4fbc4cb010665270cb27bc597c95a0d165d8936d8ea0e8f9b94d2aa661eef";
const SOURCE: &str = "2f46b677e431d02d";
const GENERATED: &str = "ba60999043a9f63f81756dd04872c157bb5663548e99c6c255111fa77cc47188";

#[derive(PartialEq, Eq, Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Profile {
    format: String,
    release_credit: bool,
    inputs_sha256: String,
    components_sha256: String,
    client_sha256: String,
    engine_sha256: String,
    mode: String,
    #[serde(skip)]
    restore: Option<restore::Restore>,
}

impl Profile {
    fn authorized(&self, plan: &serde_json::Value) -> io::Result<()> {
        require(
            plan["signed"] == false
                && plan["releaseCredit"] == false
                && plan["rustPeer"]["project"] == "hello"
                && [
                    "rattleTicket",
                    "rattleAction",
                    "warmGraphProto",
                    "reload",
                    "admissionLatency",
                ]
                .iter()
                .all(|k| plan.get(*k).is_none())
                && plan["loopbackProbe"]["tools"]["commission.py"]
                    .as_str()
                    .is_some_and(crate::integrity::is_digest)
                && self.format == "proven.worker-commission.v1"
                && !self.release_credit
                && matches!(
                    (self.mode.as_str(), plan.get("workerRestoration")),
                    ("cold", None) | ("restore", Some(serde_json::Value::Object(_)))
                )
                && self.inputs_sha256 == GENERATED
                && self.client_sha256 == DRIVER
                && self.engine_sha256 == ENGINE
                && crate::integrity::is_digest(&self.components_sha256),
            "unregistered compiler commissioning profile",
        )
    }

    pub fn read(plan: &serde_json::Value) -> io::Result<Option<Self>> {
        let Some(settings) = plan.get("workerCommission") else {
            require(
                plan.get("workerRestoration").is_none(),
                "orphan cache enrollment",
            )?;
            return Ok(None);
        };
        let mut profile: Self = serde_json::from_value(settings.clone())?;
        profile.authorized(plan)?;
        let bytes = fs::read(COMPONENTS)?;
        let receipt: serde_json::Value = serde_json::from_slice(&bytes)?;
        let build = &receipt["plan"];
        require(
            digest(&bytes) == profile.components_sha256
                && receipt["format"] == "proven.worker-components.v1"
                && receipt["releaseCredit"] == false
                && receipt["pristineCompilerSha256"] == PRISTINE
                && build["format"] == "proven.worker-inputs.v1"
                && build["releaseCredit"] == false
                && build["clientSha256"] == DRIVER
                && build["engineSha256"] == ENGINE
                && build["engineSourceId"] == SOURCE
                && build["engineCombinedSourcesSha256"] == PROJECTION,
            "changed supplemental compiler component",
        )?;
        if let Some(record) = plan.get("workerRestoration") {
            profile.restore = Some(restore::Restore::read(
                record,
                &profile.components_sha256,
                plan["session"]
                    .as_str()
                    .ok_or_else(|| bad("no restoration session"))?,
            )?);
        }
        Ok(Some(profile))
    }

    pub fn is_cold(&self) -> bool {
        self.mode == "cold" && self.restore.is_none()
    }

    pub fn before(&self) -> io::Result<()> {
        if let Some(restore) = &self.restore {
            return restore.verify_contents();
        }
        require(
            self.is_cold() && fs::read_dir(CACHE)?.next().is_none(),
            "expected empty commissioning cache",
        )
    }

    pub fn open(&self, ctx: &Context) -> io::Result<dispatch::Pool> {
        require(
            self.is_cold()
                && ctx.sibling
                && ctx.name == "hello"
                && file_digest(Path::new(dispatch::ORIGINAL))? == PRISTINE
                && file_digest(&Path::new(MIRROR).join("build/rattle"))? == DRIVER
                && file_digest(Path::new(dispatch::WORKER))? == ENGINE,
            "wrong commissioning binaries",
        )?;
        dispatch::Pool::new(
            dispatch::Principal {
                peer: ctx.here.clone(),
                plan: ctx.plan.clone(),
                driver: DRIVER.into(),
                engine: ENGINE.into(),
            },
            &ctx.name,
        )
    }

    fn query(&self, first: &Receipt) -> io::Result<(LinkedPlan, String, String)> {
        let inputs = journal::packages()?;
        let pin = digest(&serde_json::to_vec(&inputs)?);
        require(
            first.role == Role::Graph
                && first.sequence == 1
                && first.code == 0
                && first.name == "hello"
                && first.inputs_sha256 == pin
                && pin == self.inputs_sha256,
            "unapproved commissioning query",
        )?;
        let bytes = fs::read(&first.output)?;
        let query = digest(&bytes);
        require(
            first.files.get("program.json") == Some(&query),
            "library query changed",
        )?;
        let plan = LinkedPlan::program_query(&bytes, "hello", &inputs)?;
        Ok((plan, query, pin))
    }

    pub fn authorize(&self, first: &Receipt, id: &str) -> io::Result<dispatch::Approval> {
        let (plan, query, pin) = self.query(first)?;
        let program = dispatch::Approval::from_graph(&plan, "hello", id, &query, &pin, true)?;
        let library = dispatch::Approval::library(&plan, id, &query, &pin)?;
        require(
            library
                .rules
                .keys()
                .all(|key| !program.rules.contains_key(key)),
            "commissioning would grant a local compilation",
        )?;
        Ok(library)
    }
}

pub(super) fn run() -> io::Result<()> {
    require(
        std::env::args_os().eq([CLI, OPTION])
            && cfg!(all(target_os = "linux", target_arch = "x86_64")),
        "invalid commissioning command",
    )?;
    let session = Session::sealed()?.ok_or_else(|| bad("sealed guest required"))?;
    let ctx = Context::open(&session, false)?;
    let policy = ctx
        .commission
        .as_ref()
        .ok_or_else(|| bad("missing commissioning grant"))?;
    require(
        journal::inputs()? == GENERATED,
        "commissioning requires the approved application",
    )?;
    policy.before()?;
    let query = request_in(&session, Role::Graph, &invoke::uuid()?, &ctx.name, &|| {
        Ok(())
    })?;
    let id = invoke::uuid()?;
    let approval = policy.authorize(&query, &id)?;
    let build = request_in(&session, Role::Upstream, &id, &ctx.name, &|| Ok(()))?;
    require(
        build.previous_sha256 == Some(query.stamp_hash()?)
            && build.session()? == query.session()?
            && build.sequence == 2
            && build.code == 0,
        "changed commissioning session",
    )?;
    if let Some(restore) = &policy.restore {
        require(
            build.files.len() == 4 && !Path::new(dispatch::ACTIONS).try_exists()?,
            "compiler endpoint during restoration",
        )?;
        let (plan, _, _) = policy.query(&query)?;
        let observed = super::super::upstream::restore_only(
            &build.output,
            &plan,
            DRIVER,
            restore.projection(),
        )?;
        let execution = file_digest(&build.output)?;
        require(
            build.files.get("spawns.json") == Some(&execution),
            "changed restoration spawns",
        )?;
        restore.verify_contents()?;
        println!(
            "{}",
            serde_json::json!({
                "format":"proven.worker-restoration-observation.v1","releaseCredit":false,
                "graph":query.invocation,"upstream":id,"graphSha256":query.stamp_hash()?,
                "upstreamSha256":build.stamp_hash()?,"executionSha256":execution,
                "upstreamProjectionSha256":observed,
            })
        );
        return Ok(());
    }
    let raw = fs::read(build.directory.join(LOG))?;
    let receipt: dispatch::Journal = serde_json::from_slice(&raw)?;
    receipt.verify(&approval, &build, DRIVER, ENGINE)?;
    require(
        build.files.get(LOG) == Some(&digest(&raw)),
        "commissioning log changed",
    )?;
    println!(
        "{}",
        serde_json::json!({
            "format":"proven.worker-library-observation.v1","releaseCredit":false,
            "graph":query.invocation,"upstream":id,"graphSha256":query.stamp_hash()?,
            "upstreamSha256":build.stamp_hash()?,"executionSha256":digest(&raw)
        })
    );
    Ok(())
}
