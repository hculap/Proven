//! Independent source-to-route audit. The caller authenticates the
//! declaration, catalogue, policy, body inputs and a fresh trusted
//! regeneration before opening the candidate. Never derive authority
//! from the candidate's own metadata. No program is launched here.
mod declaration;
mod dispatch;
mod history;
mod proof;
mod server;
mod source;

use super::{Digests, LinkedProgram, component, digest, is_digest};
pub use declaration::routes;
pub use history::Predecessor;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

const MAIN: &str = "app/src/main.rt";
const INSTANCE: &str = "instance.json";
const SPEC: &str = "app/specs/Lib.antt";

/// Inputs protected by the external controller. Files are relative to the
/// generation root. Bodies are keyed by bodies/OP.rt before assembly.
pub struct Authority<'a> {
    pub declaration: &'a [u8],
    pub files: &'a Digests,
    pub bodies: &'a Digests,
    pub routes: &'a [Route],
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Variant {
    Production,
    Counts,
    Pressure,
}

impl Variant {
    fn pass(self) -> &'static str {
        if self == Self::Counts {
            ", counters"
        } else {
            ""
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Route {
    pub operation_id: String,
    pub method: String,
    pub template: String,
    pub access: String,
    pub symbol: String,
    pub claims: Vec<String>,
    /// Protected operation definition from the trusted binding policy.
    pub binding: Value,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Kind {
    Authority,
    Declaration,
    Coverage,
    Projection,
    Source,
    Guard,
    Callee,
    Arguments,
    Result,
    Commit,
    Theorem,
    Integrity,
    Evidence,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Violation {
    pub kind: Kind,
    pub operation_id: Option<String>,
    pub path: Option<String>,
    pub line: Option<usize>,
    pub message: String,
}

impl Violation {
    fn at(mut self, route: &Route) -> Self {
        self.operation_id = Some(route.operation_id.clone());
        self
    }
    fn file(mut self, path: &str) -> Self {
        self.path = Some(path.to_owned());
        self
    }
    fn line(mut self, line: usize) -> Self {
        self.path = Some(MAIN.to_owned());
        self.line = Some(line);
        self
    }
}

impl std::fmt::Display for Violation {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "{:?} {}", self.kind, self.message)
    }
}
impl std::error::Error for Violation {}

type Result<T> = std::result::Result<T, Violation>;

fn fail(kind: Kind, message: impl ToString) -> Violation {
    Violation {
        kind,
        operation_id: None,
        path: None,
        line: None,
        message: message.to_string(),
    }
}

fn guard(ok: bool, kind: Kind, message: impl ToString) -> Result<()> {
    if ok { Ok(()) } else { Err(fail(kind, message)) }
}

fn string(value: &Value) -> Result<&str> {
    value
        .as_str()
        .ok_or_else(|| fail(Kind::Projection, "expected a string"))
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Edge {
    pub operation_id: String,
    pub symbol: String,
    pub caller: String,
    pub line: usize,
    pub arguments: String,
    pub access: String,
    pub claims: Vec<String>,
    pub validator: Option<String>,
    pub body_sha256: Option<String>,
}

/// A receipt establishes the checked source projection. A full linked
/// program, proofs, test histories and final executable identity remain
/// separate evidence. Preserve the controller seal over all of them.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Receipt {
    pub variant: Variant,
    pub target: String,
    pub declaration_sha256: String,
    pub routes_sha256: String,
    pub instance_sha256: String,
    pub typed_sha256: String,
    pub predecessors: Vec<Predecessor>,
    pub projections: Digests,
    pub files: Digests,
    pub app_sources: Digests,
    pub operations: Vec<Edge>,
}

impl Receipt {
    /// Compare to the unmodified output of audit_linked. This does not
    /// replace revalidation of that receipt and its original build logs.
    pub fn check_program(&self, program: &LinkedProgram) -> Result<()> {
        let local = program
            .sources
            .iter()
            .filter(|(k, _)| k.starts_with("app/"));
        guard(
            program.target == self.target && local.eq(self.app_sources.iter()),
            Kind::Evidence,
            "program target or measured app sources differ",
        )?;
        for mnemonic in [
            "RattleBodies",
            "RattleTheorem",
            "RattleVerdict",
            "RattlePublish",
        ] {
            let mut matching = program
                .actions
                .iter()
                .filter(|a| a.target == self.target && a.mnemonic == mnemonic);
            let step = matching
                .next()
                .ok_or_else(|| fail(Kind::Evidence, format!("missing {mnemonic}")))?;
            guard(
                matching.next().is_none()
                    && step.exit_code == 0
                    && (!matches!(mnemonic, "RattleVerdict" | "RattlePublish")
                        || step.outputs.get(&step.output) == Some(&program.archived_sha256)),
                Kind::Evidence,
                format!("failed or ambiguous {mnemonic}"),
            )?;
        }
        Ok(())
    }
}

struct Tree {
    text: BTreeMap<String, String>,
    files: Digests,
}

impl Tree {
    fn load(root: &Path, reviewed: &Digests) -> Result<Self> {
        let io = |e| fail(Kind::Integrity, e);
        guard(
            root.symlink_metadata().map_err(io)?.is_dir(),
            Kind::Integrity,
            "indirect generation root",
        )?;
        let mut files = Digests::new();
        let mut text = BTreeMap::new();
        let mut pending = vec![root.to_owned()];
        while let Some(dir) = pending.pop() {
            for entry in fs::read_dir(dir).map_err(io)? {
                let entry = entry.map_err(io)?;
                let file = entry.path();
                let key = file
                    .strip_prefix(root)
                    .ok()
                    .and_then(Path::to_str)
                    .ok_or_else(|| fail(Kind::Integrity, "invalid file name"))?;
                guard(
                    key.split('/').all(component),
                    Kind::Integrity,
                    "invalid file path",
                )?;
                let ty = entry.file_type().map_err(io)?;
                if ty.is_dir() {
                    let prefix = format!("{key}/");
                    guard(
                        reviewed.keys().any(|k| k.starts_with(&prefix)),
                        Kind::Integrity,
                        "unexpected directory",
                    )
                    .map_err(|e| e.file(key))?;
                    pending.push(file);
                } else {
                    guard(
                        ty.is_file() && reviewed.get(key).is_some_and(|s| is_digest(s)),
                        Kind::Integrity,
                        "unexpected or indirect generated input",
                    )
                    .map_err(|e| e.file(key))?;
                    let bytes = fs::read_to_string(&file).map_err(io)?;
                    files.insert(key.to_owned(), digest(bytes.as_bytes()));
                    text.insert(key.to_owned(), bytes);
                }
            }
        }
        if let Some(key) = reviewed.keys().find(|k| !files.contains_key(*k)) {
            return Err(fail(Kind::Integrity, "missing generated input").file(key));
        }
        Ok(Self { files, text })
    }
    fn read(&self, file: &str) -> Result<&str> {
        self.text
            .get(file)
            .map(String::as_str)
            .ok_or_else(|| fail(Kind::Integrity, "missing required input").file(file))
    }
    fn json(&self, file: &str) -> Result<Value> {
        let text = self.read(file)?;
        let value: Value =
            serde_json::from_str(text).map_err(|e| fail(Kind::Projection, e).file(file))?;
        guard(
            text.strip_suffix('\n') == Some(value.to_string().as_str()),
            Kind::Projection,
            "noncanonical JSON or duplicate keys",
        )
        .map_err(|e| e.file(file))?;
        Ok(value)
    }
}

/// Check the actual generated tree against the authenticated declaration
/// and exact trusted regeneration. Check structural failures before the
/// closing digest comparison to attribute specific controlled mutations.
pub fn audit(generated: &Path, trusted: &Authority<'_>) -> Result<Receipt> {
    audit_variant(generated, trusted, Variant::Production)
}

/// Each variant requires a separate approved map, action set and execution.
pub fn audit_variant(
    generated: &Path,
    trusted: &Authority<'_>,
    variant: Variant,
) -> Result<Receipt> {
    let tree = Tree::load(generated, trusted.files)?;
    let api = declaration::api(trusted.declaration)?;
    let ir = tree.json("ir.json")?;
    let bindings = tree.json("bindings.json")?;
    let sources = tree.json("sources.json")?;
    let instance = tree.json(INSTANCE)?;
    let mut routes = trusted.routes.to_vec();
    routes.sort_by(|a, b| a.operation_id.cmp(&b.operation_id));
    declaration::projection(&api, &ir, &routes)?;
    let source = source::Program::parse(tree.read(MAIN)?)?;
    let mut edges = dispatch::check(
        &source,
        &ir,
        &bindings,
        &sources,
        &routes,
        trusted.bodies,
        variant,
    )?;
    let predecessors = proof::check(&tree, &instance, &ir, &routes, &source, variant)?;
    let schema = tree.read("openapi.json")?;
    guard(
        schema == tree.read("app/src/openapi.json")?,
        Kind::Projection,
        "different embedded schema",
    )?;
    server::check(&source, &ir, &routes, &mut edges, variant, schema)?;
    if let Some((file, _)) = trusted
        .files
        .iter()
        .find(|(k, v)| tree.files.get(*k) != Some(*v))
    {
        return Err(fail(Kind::Integrity, "bytes differ from trusted regeneration").file(file));
    }
    let krate = routes
        .first()
        .and_then(|op| op.symbol.split_once("::"))
        .ok_or_else(|| fail(Kind::Coverage, "missing technical route"))?
        .0;
    let app_sources = tree
        .files
        .iter()
        .filter(|(k, _)| k.starts_with("app/") && *k != "app/BUILD.bazel")
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    edges.sort_by(|a, b| a.operation_id.cmp(&b.operation_id));
    guard(
        edges
            .iter()
            .map(|e| &e.operation_id)
            .eq(routes.iter().map(|r| &r.operation_id)),
        Kind::Coverage,
        "not exactly one call per declared route",
    )?;
    let projections = routes
        .iter()
        .enumerate()
        .map(|(i, row)| {
            let hash = super::hash_json(&(&ir["operations"][i], &row.binding))
                .map_err(|e| fail(Kind::Authority, e))?;
            Ok((row.operation_id.clone(), hash))
        })
        .collect::<Result<Digests>>()?;
    Ok(Receipt {
        variant,
        target: format!("//app:{krate}"),
        declaration_sha256: digest(trusted.declaration),
        routes_sha256: super::hash_json(&routes).map_err(|e| fail(Kind::Authority, e))?,
        instance_sha256: tree.files[INSTANCE].clone(),
        typed_sha256: string(&instance["typed"])?.into(),
        predecessors,
        projections,
        files: tree.files,
        app_sources,
        operations: edges,
    })
}

#[cfg(test)]
mod tests;
