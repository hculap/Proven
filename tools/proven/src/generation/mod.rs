//! Assemble a read-only project snapshot into a standalone Bazel module.
//! Definitions, independent effects and handler bodies belong to the project.
mod generality;
mod openapi;
mod server;
mod typed;
pub use server::Variant;
mod wire;
use crate::diagnostic::{Diagnostic, Span};
use crate::integrity::digest;
use crate::manifest::{
    self, Access, Catalogue, Declaration, Fields, Ir, Operation, Shape, body, canonical, identifier,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

type Checks<T> = Result<T, Vec<Diagnostic>>;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Clause {
    pub id: String,
    pub predicate: String,
    pub args: Vec<String>,
    pub properties: Vec<String>,
    #[serde(default)]
    pub consequence: bool,
}
impl Clause {
    fn expression(&self) -> String {
        std::iter::once(self.predicate.clone())
            .chain(self.args.clone())
            .collect::<Vec<_>>()
            .join(" ")
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Constant,
    Handler,
    Schema,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Binding {
    pub kind: Kind,
    pub tests: Vec<String>,
    pub assumptions: Vec<String>,
    #[serde(default)]
    pub value: Option<Value>,
    #[serde(default)]
    pub decision: String,
    #[serde(default)]
    pub success: String,
    #[serde(default)]
    pub errors: BTreeMap<String, String>,
    #[serde(default)]
    pub outcome: Option<String>,
    #[serde(default)]
    pub clauses: Vec<Clause>,
}

impl Binding {
    fn result(&self) -> &str {
        self.outcome.as_ref().unwrap_or(&self.decision)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Registry {
    pub invariant: String,
    pub operations: BTreeMap<String, Binding>,
    pub evidence_order: Vec<Option<String>>,
}

fn bad(message: impl Into<String>) -> Vec<Diagnostic> {
    vec![Diagnostic::policy("BINDING", message)]
}
fn input_issue(message: impl ToString) -> Vec<Diagnostic> {
    vec![Diagnostic::error(
        6,
        "generation",
        "GEN_INPUT",
        message.to_string(),
        "Restore the complete project snapshot and retry in a fresh directory.",
    )]
}

pub fn text(root: &Path, path: &str) -> Checks<String> {
    let mut entry = root.to_path_buf();
    for x in Path::new(path).components() {
        let std::path::Component::Normal(name) = x else {
            return Err(bad("Nonlocal input path"));
        };
        entry.push(name);
        if entry.is_symlink() {
            return Err(bad(format!("Indirect project input {path}")));
        }
    }
    if !entry.is_file() {
        return Err(bad(format!("Required project input missing {path}")));
    }
    fs::read_to_string(entry).map_err(|error| input_issue(format!("{path} - {error}")))
}

fn json_input<T: serde::de::DeserializeOwned>(root: &Path, path: &str) -> Checks<T> {
    serde_json::from_str(&text(root, path)?).map_err(|e| bad(format!("Invalid {path} - {e}")))
}

pub struct Project<'a> {
    root: &'a Path,
    pub declaration: Declaration,
    pub catalogue: Catalogue,
    pub registry: Registry,
}

#[derive(Default)]
pub struct Tree {
    pub files: BTreeMap<PathBuf, Vec<u8>>,
}
impl Tree {
    pub fn write(&self, root: &Path) -> Checks<()> {
        if root.is_symlink()
            || !root.is_dir()
            || fs::read_dir(root).map_err(input_issue)?.next().is_some()
        {
            return Err(bad("Generation requires a fresh, empty output directory"));
        }
        for (relative, data) in &self.files {
            if !relative
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)))
            {
                return Err(bad("Unsafe output path"));
            }
            let dst = root.join(relative);
            fs::create_dir_all(dst.parent().ok_or_else(|| bad("Missing parent"))?)
                .map_err(input_issue)?;
            let mut file = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(dst)
                .map_err(input_issue)?;
            file.write_all(data).map_err(input_issue)?;
        }
        Ok(())
    }
    fn put(&mut self, path: &str, value: impl Into<Vec<u8>>) -> Checks<()> {
        if self
            .files
            .insert(PathBuf::from(path), value.into())
            .is_some()
        {
            return Err(bad("Duplicate generated artifact"));
        }
        Ok(())
    }
    fn save<T: Serialize>(&mut self, path: &str, value: &T) -> Checks<()> {
        self.put(path, canonical(value).map_err(input_issue)?)
    }
}

impl<'a> Project<'a> {
    /// Caller supplies the immutable policy root separately from editable sources.
    pub fn load(root: &'a Path, authority: &Path) -> Checks<Self> {
        let catalogue: Catalogue = json_input(authority, "policy/catalogue.json")?;
        let registry: Registry = json_input(authority, "policy/bindings.json")?;
        let declaration = manifest::parse(&text(root, "api.toml")?, &catalogue)?;
        let app = Self {
            root,
            declaration,
            catalogue,
            registry,
        };
        app.validate()?;
        Ok(app)
    }
    pub fn ir(&self) -> &Ir {
        &self.declaration.ir
    }

    fn validate(&self) -> Checks<()> {
        let mut errors = manifest::coverage(&self.declaration, &self.catalogue);
        let keys = self
            .ir()
            .operations
            .iter()
            .map(|o| o.operation_id.clone())
            .collect::<BTreeSet<_>>();
        let bound = self
            .registry
            .operations
            .keys()
            .cloned()
            .collect::<BTreeSet<_>>();
        if keys != bound || !identifier(&self.registry.invariant) {
            errors.extend(bad(
                "The protected operations or state invariant do not match the project",
            ));
        }
        for op in &self.ir().operations {
            let Some(b) = self.registry.operations.get(&op.operation_id) else {
                continue;
            };
            let ok = match b.kind {
                Kind::Constant => {
                    op.access == Access::None
                        && !op.technical
                        && b.value.is_some()
                        && op.body.is_none()
                        && op.path.is_empty()
                        && op.query.is_empty()
                        && op.errors.is_empty()
                }
                Kind::Schema => op.technical && b.value.is_none(),
                Kind::Handler => {
                    let args = arguments(op);
                    let mut seen = BTreeSet::new();
                    let params = match self.ir().profile {
                        manifest::Profile::FlatV1 => args
                            .iter()
                            .map(|x| x.name.as_str())
                            .chain(["result", "s"])
                            .collect::<BTreeSet<_>>(),
                        manifest::Profile::GeneralV1 => ["a", "result"]
                            .into_iter()
                            .chain((op.access != Access::None).then_some("s"))
                            .collect(),
                    };
                    let mut fields = BTreeSet::new();
                    !op.technical
                        && identifier(&b.decision)
                        && identifier(&b.success)
                        && b.errors.keys().eq(op.errors.keys())
                        && b.errors
                            .values()
                            .all(|id| identifier(id) && fields.insert(id) && *id != b.success)
                        && (op.access == Access::Transition) == b.outcome.is_some()
                        && b.outcome.as_deref().is_none_or(identifier)
                        && !b.clauses.is_empty()
                        && b.clauses.iter().any(|c| !c.consequence)
                        && b.clauses.iter().all(|c| {
                            identifier(&c.id)
                                && seen.insert(&c.id)
                                && identifier(&c.predicate)
                                && c.args.iter().all(|a| params.contains(a.as_str()))
                                && c.properties.iter().all(|v| op.claims.contains(v))
                        })
                }
            };
            if !ok {
                let mut d = Diagnostic::policy(
                    "BINDING_SHAPE",
                    "The handler, types, clauses, access and registered variants must match",
                );
                d.operation_id = Some(op.operation_id.clone());
                errors.push(d);
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    fn handlers(&self) -> impl Iterator<Item = (&Operation, &Binding)> {
        self.ir().operations.iter().filter_map(|op| {
            let binding = &self.registry.operations[&op.operation_id];
            matches!(binding.kind, Kind::Handler).then_some((op, binding))
        })
    }

    /// The small calling program exercises the same typed API as the HTTP loop.
    pub fn caller(&self) -> Checks<Tree> {
        let mut g = typed::Generation::new(self);
        g.typed()?;
        let caller = text(self.root, "tests/caller.rt")?;
        let entry = text(self.root, "tests/main.rt")?;
        g.rt.push_str(&caller);
        g.rt.push_str(&entry);
        g.finish(false)
    }
}

#[derive(Debug, Clone)]
struct Argument {
    name: String,
    ty: String,
    source: &'static str,
}

fn arguments(op: &Operation) -> Vec<Argument> {
    let mut result = Vec::new();
    for (source, fields) in [("path", &op.path), ("query", &op.query)] {
        for (name, t) in fields {
            if let Shape::Name(ty) = t.required() {
                result.push(Argument {
                    name: name.clone(),
                    ty: ty.clone(),
                    source,
                });
            }
        }
    }
    if let Some(ty) = &op.body {
        result.push(Argument {
            name: "r".into(),
            ty: ty.clone(),
            source: "body",
        });
    }
    result
}
