//! Exact comparison of independently authenticated strict runs.
use super::{Audited, Result, direct, ensure};
use proven::integrity::digest;
use serde_json::{Value, json};
use std::path::Path;

pub fn decision(a: &Audited) -> Value {
    let report = &a.report;
    // Invocation IDs, absolute log positions, ELF identity and timings are
    // recorded separately from these replayable decisions.
    json!({
        "profile": report.run.profile,
        "scope":report.run.scope,
        "status":report.run.status,
        "project": a.prior.report.live.scope.project,
        "required":report.checks.required,
        "operations":report.operations,
        "contracts":report.properties.iter().map(|p|json!({
            "operation":p.operation_id,"id":p.property_id,"symbol":p.symbol,
            "clause":p.clause,"formula":p.formula_source,"digest":p.clause_sha256,
            "required":p.required,"dependencies":p.dependencies,"scope":p.scope,
            "proof":p.proof_status,"test":p.test_status,"assumptions":p.assumptions
        })).collect::<Vec<_>>(),
        "tests":report.checks.tests.iter().map(|t|(&t.id,t.status)).collect::<Vec<_>>(),
        "mutations":report.checks.mutations.iter().map(|m|(&m.id,m.kind,m.status,&m.goal,&m.property_id,&m.witness)).collect::<Vec<_>>(),
        "type":report.build.type_status,
        "safety":report.build.safety_status,
        "requiredTests":report.checks.required_tests,
        "requiredMutations":report.checks.required_mutations,
    })
}

pub fn generated(root: &Path, a: &Audited) -> Result<Value> {
    let mut ids = serde_json::Map::new();
    for (name, expected) in &a.report.inputs.files {
        if let Some(key) = name.strip_prefix("generated/") {
            let raw = direct(&root.join(name))?;
            ensure(digest(&raw) == *expected, "stale generated artifact")?;
            if !key.contains('/') {
                ensure(direct(&root.join(key))? == raw, "changed run artifact")?;
            }
            ids.insert(key.into(), json!(expected));
        }
    }
    for key in [
        "ir.json",
        "bindings.json",
        "openapi.json",
        "app/src/openapi.json",
        "sources.json",
        "instance.json",
    ] {
        ensure(ids.contains_key(key), "missing generated input")?;
    }
    ensure(
        ids["openapi.json"] == ids["app/src/openapi.json"],
        "different embedded OpenAPI",
    )?;
    Ok(Value::Object(ids))
}

pub fn compare(first: (&Path, &Audited), second: (&Path, &Audited)) -> Result<Value> {
    let (a, b) = (first.1, second.1);
    let r = &a.report;
    let s = &b.report;
    let left = generated(first.0, a)?;
    let right = generated(second.0, b)?;
    ensure(
        r.run.run_id != s.run.run_id && r.run.commit == s.run.commit && a.receipt != b.receipt,
        "expected separate clean runs at one revision",
    )?;
    ensure(
        r.inputs.files == s.inputs.files && left == right && r.inputs.sha256 == s.inputs.sha256,
        "different canonical inputs or generated artifacts",
    )?;
    let decisions = decision(a);
    ensure(decisions == decision(b), "claim or decision drift")?;
    let x = &a.prior.report.live;
    let y = &b.prior.report.live;
    Ok(json!({"format":"proven.reproduction.v1",
        "original":x,"clean":y,"generated":left,"decision":decisions,
        "differentExecutable":x.seal.elf!=y.seal.elf}))
}
