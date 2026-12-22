//! Exceptional, externally enrolled compiler for the disposable warm Program
//! study. The pristine profile never reads or trusts these library receipts.
use super::*;
use crate::integrity::is_digest;
use serde_json::Value;
use std::collections::BTreeSet;
mod graph;
pub(super) use graph::Active;
pub(in crate::engine) use graph::Chain;

const COMPONENTS: &str = "/sdk/share/locks/worker.json";
const LIBRARY: &str = "/sdk/share/locks/worker-library.json";
const CACHE_MAP: &str = "/sdk/share/locks/worker-cache.json";
const COMPONENT_PIN: &str = "80398f388e5a01335ac240a9ca26f133111e198bdd4585fa9083f6e43ef42bf1";
const PRISTINE: &[u8] = include_bytes!("../../../../../toolchain/library.lock.json");

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Enrollment {
    format: String,
    signed: bool,
    release_credit: bool,
    immutable_library: bool,
    engine_sha256: String,
    client_sha256: String,
    components_sha256: String,
    library_lock_sha256: String,
    cache_manifest_sha256: String,
    upstream_projection_sha256: String,
    cold_receipt_sha256: String,
    restore_receipt_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Record {
    format: String,
    release_credit: bool,
    compiler_sha256: String,
    engine_sha256: String,
    worker_sha256: String,
    cache_sha256: String,
    cache_manifest_sha256: String,
    upstream_projection_sha256: String,
    cold_receipt_sha256: String,
    restore_receipt_sha256: String,
    library_sha256: String,
    library: Value,
}

/// Construction requires the measured peer plan and a complete library seal.
/// No deserialization exists for the authority itself.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Authority {
    enrollment: Enrollment,
    bytes: Vec<u8>,
    archive: String,
}

fn shape(actual: &Value, expected: &Value) -> io::Result<()> {
    require(
        actual
            .as_object()
            .zip(expected.as_object())
            .is_some_and(|(a, b)| a.keys().eq(b.keys())),
        "different library roster",
    )
}
fn edges(library: &Value) -> io::Result<Vec<(&str, &str)>> {
    let list = library["proof-edges.json"]
        .as_array()
        .ok_or_else(|| bad("no dependency edges"))?;
    let mut result = Vec::with_capacity(list.len());
    for row in list {
        let read = |k: &str| {
            row[k]
                .as_str()
                .ok_or_else(|| bad("invalid dependency endpoint"))
        };
        let producer = read("producer")?;
        let source = library["proof-products.json"]
            .get(producer)
            .or_else(|| library["logic.json"].get(producer))
            .ok_or_else(|| bad("unbound proof dependency"))?;
        require(
            row.as_object().is_some_and(|m| m.len() == 3) && source == &row["value"],
            "proof dependency value drift",
        )?;
        result.push((producer, read("consumer")?));
    }
    result.sort_unstable();
    Ok(result)
}
fn compare(library: &Value, original: &Value) -> io::Result<()> {
    shape(library, original)?;
    for role in ["proof-products.json", "theorems.json", "logic.json"] {
        shape(&library[role], &original[role])?;
    }
    require(
        library["logic-sources.json"] == original["logic-sources.json"]
            && edges(library)? == edges(original)?,
        "changed upstream dependencies",
    )?;
    for (name, value) in library["proof-products.json"]
        .as_object()
        .ok_or_else(|| bad("missing products"))?
    {
        let pin = value
            .as_str()
            .ok_or_else(|| bad("unreadable product digest"))?;
        require(
            is_digest(pin)
                && (pin == digest(&[])) == name.ends_with(".tests.theorem")
                && library["theorems.json"]
                    .get(name)
                    .is_none_or(|t| t == value),
            "different theorem or empty product",
        )?;
    }
    for (name, item) in library["logic.json"]
        .as_object()
        .ok_or_else(|| bad("missing logic"))?
    {
        shape(item, &original["logic.json"][name])?;
        require(
            item["count"].as_u64().is_some_and(|n| n > 0 && n <= 40000)
                && item["sha256"].as_str().is_some_and(is_digest),
            "invalid checked logic",
        )?;
    }
    Ok(())
}

impl Authority {
    pub fn profile_for(
        &self,
        name: &str,
        inputs: crate::engine::Inputs,
    ) -> io::Result<crate::action::LinkedProfile> {
        crate::action::LinkedProfile::companion(name, self, inputs)
    }
    pub(in crate::engine) fn lookup(session: &Session, name: &str) -> io::Result<Option<Self>> {
        let ctx = Context::open(session, false)?;
        require(
            ctx.name == name && ctx.commission.is_none(),
            "unrelated compiler authority",
        )?;
        Ok(ctx.program)
    }

    pub fn upstream(&self) -> &'static Path {
        Path::new(commission::MIRROR)
    }
    pub fn installed_cache(&self) -> &'static Path {
        Path::new("/sdk/lib/worker-cache")
    }
    pub(in crate::engine) fn original(&self) -> &'static str {
        commission::PRISTINE
    }
    fn validate(enrollment: Enrollment, bytes: Vec<u8>) -> io::Result<Self> {
        let pristine: Value = serde_json::from_slice(PRISTINE)?;
        let original = &pristine["library"];
        let grant = &enrollment;
        let lock: Record = serde_json::from_slice(&bytes)?;
        let value: Value = serde_json::from_slice(&bytes)?;
        let mut canonical = serde_json::to_vec(&value)?;
        canonical.push(b'\n');
        let pins = [
            &grant.engine_sha256,
            &grant.client_sha256,
            &grant.components_sha256,
            &grant.library_lock_sha256,
            &grant.cache_manifest_sha256,
            &grant.upstream_projection_sha256,
            &grant.cold_receipt_sha256,
            &grant.restore_receipt_sha256,
            &lock.cache_sha256,
            &lock.library_sha256,
        ];
        require(
            pins.iter()
                .all(|p| is_digest(p) && **p != "0".repeat(64) && **p != digest(&[]))
                && pins.iter().collect::<BTreeSet<_>>().len() == pins.len(),
            "absent or shared compiler authority",
        )?;
        require(
            grant.format == "proven.worker-program.v1"
                && !grant.release_credit
                && !grant.signed
                && grant.immutable_library
                && grant.client_sha256 == commission::DRIVER
                && grant.engine_sha256 == commission::ENGINE
                && grant.components_sha256 == COMPONENT_PIN
                && bytes == canonical
                && digest(&bytes) == grant.library_lock_sha256,
            "changed worker policy or library",
        )?;
        require(
            lock.format == "proven.worker-library.v1"
                && !lock.release_credit
                && lock.worker_sha256 == grant.components_sha256
                && lock.compiler_sha256 == grant.client_sha256
                && lock.engine_sha256 == grant.engine_sha256
                && lock.cache_manifest_sha256 == grant.cache_manifest_sha256
                && lock.upstream_projection_sha256 == grant.upstream_projection_sha256
                && lock.cold_receipt_sha256 == grant.cold_receipt_sha256
                && lock.restore_receipt_sha256 == grant.restore_receipt_sha256
                && lock.upstream_projection_sha256 != crate::engine::upstream::PIN
                && lock.cache_sha256 != pristine["cacheSha256"]
                && lock.library_sha256 != pristine["librarySha256"]
                && lock.library_sha256 == digest(&serde_json::to_vec(&lock.library)?),
            "different worker receipt lineage",
        )?;
        compare(&lock.library, original)?;
        Ok(Self {
            enrollment,
            bytes,
            archive: lock.cache_sha256,
        })
    }

    pub(in crate::engine) fn profile(&self) -> io::Result<Value> {
        Ok(serde_json::to_value(&self.enrollment)?)
    }
    pub(super) fn read(plan: &Value) -> io::Result<Option<Self>> {
        let Some(profile) = plan.get("workerProgram") else {
            return Ok(None);
        };
        require(
            plan["signed"] == false
                && plan["releaseCredit"] == false
                && plan["sealedSdk"]
                    == serde_json::json!({"format":"proven.sealed-sdk.v1","releaseCredit":false})
                && [
                    "rattleTicket",
                    "rattleAction",
                    "workerCommission",
                    "workerRestoration",
                ]
                .iter()
                .all(|k| plan.get(*k).is_none())
                && plan["loopbackProbe"]["tools"]["worker_observer.py"]
                    .as_str()
                    .is_some_and(is_digest),
            "incompatible worker enrollment",
        )?;
        let enrollment = serde_json::from_value(profile.clone())?;
        let result = Self::validate(enrollment, fs::read(LIBRARY)?)?;
        require(
            file_digest(Path::new(COMPONENTS))? == result.enrollment.components_sha256
                && file_digest(Path::new(CACHE_MAP))? == result.enrollment.cache_manifest_sha256,
            "different immutable worker payload",
        )?;
        Ok(Some(result))
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn archive(&self) -> &str {
        &self.archive
    }
    pub fn client(&self) -> &str {
        &self.enrollment.client_sha256
    }
    pub fn worker(&self) -> &str {
        &self.enrollment.engine_sha256
    }
    pub fn projection(&self) -> &str {
        &self.enrollment.upstream_projection_sha256
    }
}

#[cfg(test)]
mod tests;
