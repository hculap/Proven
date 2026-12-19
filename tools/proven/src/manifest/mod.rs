//! Public closed declaration grammar and canonical, position-free IR.
//! The caller supplies the protected application catalogue independently.
pub mod body;
mod source;
mod validation;

use crate::diagnostic::{Diagnostic, Span};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub type Fields = BTreeMap<String, Shape>;
pub type Sources = BTreeMap<String, Span>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Profile {
    FlatV1,
    GeneralV1,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Catalogue {
    pub format: u8,
    pub wire: String,
    pub profile: Profile,
    pub crate_name: String,
    pub contracts: BTreeMap<String, Access>,
    pub properties: BTreeMap<String, Vec<String>>,
    pub reserved: BTreeSet<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    None,
    Read,
    Transition,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scalar {
    pub base: String,
    pub min: u32,
    pub max: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Shape {
    Name(String),
    Optional { optional: Box<Shape> },
    List { list: Box<Shape>, max: u8 },
}

impl Shape {
    pub fn optional(&self) -> bool {
        matches!(self, Shape::Optional { .. })
    }
    pub fn required(&self) -> &Shape {
        match self {
            Self::Optional { optional } => optional,
            x => x,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Segment {
    Literal(String),
    Parameter(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Operation {
    pub operation_id: String,
    pub method: String,
    pub template: String,
    pub segments: Vec<Segment>,
    pub path: Fields,
    pub query: Fields,
    pub body: Option<String>,
    pub ok: Option<String>,
    pub errors: BTreeMap<String, u16>,
    pub responses: BTreeMap<u16, Vec<String>>,
    pub symbol: String,
    pub claims: Vec<String>,
    pub access: Access,
    pub contract: Option<String>,
    pub technical: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Ir {
    pub format: u8,
    pub wire: String,
    pub profile: Profile,
    pub title: String,
    pub version: String,
    pub state: Option<String>,
    pub scalar: BTreeMap<String, Scalar>,
    pub enums: BTreeMap<String, Vec<String>>,
    pub model: BTreeMap<String, Fields>,
    pub operations: Vec<Operation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declaration {
    pub ir: Ir,
    pub sources: Sources,
}

pub fn canonical<T: Serialize>(v: &T) -> Result<Vec<u8>, serde_json::Error> {
    // serde_json::Value uses sorted object keys without preserve_order.
    let mut json = serde_json::to_vec(&serde_json::to_value(v)?)?;
    json.push(b'\n');
    Ok(json)
}

pub fn normalized(id: &str) -> String {
    id.bytes()
        .filter(|c| *c != b'_')
        .map(|c| c.to_ascii_lowercase() as char)
        .collect()
}

pub fn identifier(id: &str) -> bool {
    id.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        && !include_str!("keywords.txt").lines().any(|k| k == id)
}

pub fn parse(input: &str, catalog: &Catalogue) -> Result<Declaration, Vec<Diagnostic>> {
    validation::parse(source::read(input)?, catalog)
}

/// Check whole operation coverage after loading the independently approved catalogue.
pub fn coverage(declaration: &Declaration, catalog: &Catalogue) -> Vec<Diagnostic> {
    let mut errors = Vec::new();
    let declared = declaration
        .ir
        .operations
        .iter()
        .map(|o| o.operation_id.clone())
        .collect::<BTreeSet<_>>();
    let registered = catalog.properties.keys().cloned().collect::<BTreeSet<_>>();
    for op in declared.symmetric_difference(&registered) {
        let mut d = Diagnostic::policy(
            "CATALOGUE_COVERAGE",
            format!("Operation {op} is not present in both the registry and the declaration"),
        );
        d.operation_id = Some(op.clone());
        d.source_span = declaration.sources.get(&format!("route.{op}")).cloned();
        errors.push(d);
    }
    for op in &declaration.ir.operations {
        if (op.access != Access::None && op.claims.is_empty())
            || op.claims.iter().any(|id| !identifier(id))
            || op.claims.windows(2).any(|p| p[0] == p[1])
        {
            let mut d = Diagnostic::policy(
                "CATALOGUE_CLAIMS",
                "Missing, repeated or invalid registered properties",
            );
            d.operation_id = Some(op.operation_id.clone());
            errors.push(d);
        }
    }
    errors
}

/// Keep the immutable registry independent of any proposed TOML. Reject IR
/// differences even when they are invisible to the examples in the test suite.
pub fn compare(declaration: &Declaration, trusted: &Declaration) -> Vec<Diagnostic> {
    if declaration.ir == trusted.ir {
        return Vec::new();
    }
    let mut differences = vec![];
    let mut changed = |path: String, old: serde_json::Value, new: serde_json::Value| {
        if old != new {
            let mut d = Diagnostic::policy(
                "DECL_DRIFT",
                format!("Protected declaration changed at {path}"),
            );
            d.facts
                .extend([format!("approved {old}"), format!("candidate {new}")]);
            d.source_span = declaration
                .sources
                .get(&path)
                .cloned()
                .or_else(|| declaration.sources.get("").cloned());
            differences.push(d)
        }
    };
    let a = &trusted.ir;
    let b = &declaration.ir;
    use serde_json::json;
    for (field, l, r) in [
        ("format", json!(a.format), json!(b.format)),
        ("wire", json!(a.wire), json!(b.wire)),
        ("title", json!(a.title), json!(b.title)),
        ("version", json!(a.version), json!(b.version)),
        ("state", json!(a.state), json!(b.state)),
    ] {
        changed(field.into(), l, r)
    }
    for (field, l, r) in [
        ("scalar", json!(a.scalar), json!(b.scalar)),
        ("enum", json!(a.enums), json!(b.enums)),
        ("model", json!(a.model), json!(b.model)),
    ] {
        let keys = l
            .as_object()
            .unwrap()
            .keys()
            .chain(r.as_object().unwrap().keys())
            .collect::<BTreeSet<_>>();
        for id in keys {
            changed(format!("{field}.{id}"), l[id].clone(), r[id].clone())
        }
    }
    let ids = a
        .operations
        .iter()
        .chain(&b.operations)
        .map(|op| &op.operation_id)
        .collect::<BTreeSet<_>>();
    for id in ids {
        let path = if id == "openapi" {
            "openapi".to_string()
        } else {
            format!("route.{id}")
        };
        changed(
            path,
            json!(a.operations.iter().find(|x| &x.operation_id == id)),
            json!(b.operations.iter().find(|x| &x.operation_id == id)),
        );
    }
    if differences.is_empty() {
        differences.push(Diagnostic::policy(
            "DECL_DRIFT",
            "Protected declaration does not match the reviewed IR",
        ))
    }
    differences
}
