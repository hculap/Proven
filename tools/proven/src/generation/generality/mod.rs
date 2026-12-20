//! Emit declaration, executable and proof bindings as separate artifacts.
//! The parent supplies immutable typed code and reviewed predecessor projects.
mod capture;
#[cfg(test)]
mod controls;
mod declare;
mod dispatch;
mod general;
mod historical;
#[cfg(test)]
mod hosted;
mod inputs;
mod local;
mod model;
mod receipt;
mod selector;
mod validation;
#[derive(Default)]
pub(super) struct Parts {
    pub(super) files: std::collections::BTreeMap<String, String>,
    pub(super) bindings: serde_json::Value,
    pub(super) rt: String,
    pub(super) early_spec: String,
    pub(super) pre_models: String,
    pub(super) proofs: String,
    pub(super) spec_prefix: String,
    pub(super) spec: String,
    pub(super) invariants: String,
}

use super::{Binding, Checks, Kind, Operation, Project, Shape, arguments, bad};
use crate::integrity::digest;
use crate::manifest::{Access, Fields, Profile, Segment};
use serde_json::json;
use std::fmt::Write as _;

pub(super) struct Prior<'a> {
    pub(super) project: &'a Project<'a>,
    pub(super) typed: &'a str,
}

fn definitions(project: &Project) -> Checks<Parts> {
    let mut parts = Parts {
        spec_prefix: "pub mod Generality\npub mod G7Declaration\n".into(),
        ..Parts::default()
    };
    let declaration = declare::emit(project)?;
    parts
        .files
        .insert("specs/G7Declaration.antt".into(), declaration);
    selector::emit(project, &mut parts);
    model::types(project, &mut parts);
    if project.ir().profile == Profile::GeneralV1 {
        general::emit(project, &mut parts)?;
    }
    capture::emit(project, &mut parts);
    inputs::emit(project, &mut parts);
    local::emit(project, &mut parts)?;
    Ok(parts)
}

pub(super) fn generate(
    project: &Project,
    typed: &str,
    trace: bool,
    prior: &[Prior<'_>],
) -> Checks<Parts> {
    let mut parts = definitions(project)?;
    let declaration_hash = digest(parts.files["specs/G7Declaration.antt"].as_bytes());
    let predecessors = historical::emit(project, prior, &mut parts)?;
    let changes = !predecessors.is_empty();
    initial(project, &mut parts, changes);
    dispatch::emit(project, &mut parts, trace);
    receipt::emit(project, &mut parts, changes);
    dispatch::entry(project, &mut parts, trace);
    let links=model::Row::all(project).enumerate().map(|(index,row)|{
        let id=row.id;
        let mut data=json!({
            "index":index,"operationId":id,"symbol":row.op.symbol,
            "key":format!("key_{id}"),"entry":format!("entry_{id}"),
            "resolution":format!("resolved key_{id}"), "binding":format!("bound_{id}"),
            "validator":format!("g7-correct D.key_{id}"),
            "instantiation":format!("g7-local-{id}"),
            "kind":row.binding.kind,"access":row.op.access,
            "path":row.path_order().collect::<Vec<_>>(),
            "query":row.op.query.keys().collect::<Vec<_>>(),"body":row.op.body,
            "response":row.op.ok,"errors":row.op.errors,
        });
        match row.binding.kind {
            Kind::Constant=>data["literal"]=json!(format!("proven_constant_{id}")),
            Kind::Schema=>data["schema"]=json!({"marker":format!("SchemaResult_{id}"),"document":"src/openapi.json","bytes":"TESTED"}),
            Kind::Handler=>{
                data["command"]=json!(format!("Call_{id}"));
                data["rule"]=json!(format!("Rule_{id}"));
                data["model"]=json!(format!("model_{id}"));
                data["unique"]=json!(format!("model_unique_{id}"));
            }
        }
        data
    }).collect::<Vec<_>>();
    let mut shared = vec!["U01", "U02", "U03"];
    if changes {
        shared.push("U04")
    }
    parts.bindings = json!({
        "declaration":declaration_hash, "typed":digest(typed.as_bytes()), "trace":trace,
        "predecessors":predecessors,"operations":links,
        "entry":"proven_initial","selection":"proven_select","dispatch":"proven_dispatch",
        "coverage":"g7-instantiated","shared":shared,
    });
    Ok(parts)
}

fn initial(project: &Project, parts: &mut Parts, changes: bool) {
    let extension = if changes {
        "\n    ensures extensions { specs.G7Changes result }"
    } else {
        ""
    };
    let state = project.ir().state.as_deref().unwrap_or("EmptyState");
    let inv = &project.registry.invariant;
    writeln!(parts.rt,"\n#[total]\npub fn proven_initial() -> {state}\n    ensures valid {{ specs.{inv} result }}\n    ensures instance {{ specs.G7Instance result }}{extension}\n{{\n    initial()\n}}").unwrap();
    parts.proofs.push_str(r#"
pub proven_initial-returns-clause-instance {𝓁} : needs.proven_initial-returns-clause-instance-goal {𝓁}
proven_initial-returns-clause-instance known =
    specs.g7-instantiated _ known.initial.ensures.valid
"#);
    if changes {
        parts.proofs.push_str(r#"
pub proven_initial-returns-clause-extensions {𝓁} : needs.proven_initial-returns-clause-extensions-goal {𝓁}
proven_initial-returns-clause-extensions known = specs.g7-changes _
"#);
    }
}

fn bytes(s: &str) -> String {
    list(s.bytes().map(|b| b.to_string()))
}
fn list(xs: impl IntoIterator<Item = String>) -> String {
    let items = xs.into_iter().collect::<Vec<_>>().join(", ");
    if items.is_empty() {
        "[]".into()
    } else {
        format!("[ {items} ]")
    }
}
// Every G.Each and G.Known certificate ends in Unit.
fn each(xs: impl IntoIterator<Item = String>) -> String {
    xs.into_iter()
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .fold("tt".to_string(), |tail, item| format!("({item}, {tail})"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{env, fs, path::PathBuf};
    #[test]
    #[ignore = "requires explicit reviewed project and policy paths, and an empty destination"]
    fn export() {
        let path = |key| PathBuf::from(env::var_os(key).expect(key));
        let root = path("PROVEN_G7_PROJECT");
        let project = Project::load(&root, &path("PROVEN_G7_POLICY")).unwrap();
        let base = path("PROVEN_G7_OUTPUT");
        fs::create_dir(&base).unwrap();
        if env::var_os("PROVEN_G7_NATIVE").is_some() {
            let paths = env::var_os("PROVEN_G7_PRIOR")
                .map(|v| env::split_paths(&v).collect::<Vec<_>>())
                .unwrap_or_default();
            let priors = paths
                .iter()
                .map(|p| Project::load(p, p).unwrap())
                .collect::<Vec<_>>();
            let tree = project
                .extending(super::super::Variant::Production, &priors)
                .unwrap();
            tree.write(&base).unwrap();
            return;
        }
        let typed = fs::read_to_string(path("PROVEN_G7_TYPED").join("src/main.rt")).unwrap();
        let parts = generate(&project, &typed, false, &[]).unwrap();
        fs::write(
            base.join("G7Declaration.antt"),
            &parts.files["specs/G7Declaration.antt"],
        )
        .unwrap();
        fs::write(
            base.join("binding.json"),
            serde_json::to_string_pretty(&parts.bindings).unwrap(),
        )
        .unwrap();
        for (file, data) in [
            ("spec_prefix", parts.spec_prefix),
            ("early_spec", parts.early_spec),
            ("pre_models", parts.pre_models),
            ("proofs", parts.proofs),
            ("spec", parts.spec),
            ("invariants", parts.invariants),
            ("rt", parts.rt),
        ] {
            fs::write(base.join(file), data).unwrap();
        }
    }
}
