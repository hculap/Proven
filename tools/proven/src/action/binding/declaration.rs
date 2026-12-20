//! Independent projection of the reviewed declaration, property catalogue
//! and binding policy. No input in this module comes from application code
//! or the production generator.
use super::{BTreeMap, BTreeSet, Kind, Result, Route, Value, fail, guard, json};
use serde::{Deserialize, Serialize};
use toml_edit::{Document, Item, TableLike, Value as Toml};

fn table(items: &dyn TableLike) -> Result<Value> {
    let mut object = serde_json::Map::new();
    for (name, value) in items.iter() {
        let v = match value {
            Item::Table(t) => table(t)?,
            Item::Value(v) => scalar(v)?,
            _ => return Err(fail(Kind::Declaration, "unsupported table member")),
        };
        object.insert(name.to_owned(), v);
    }
    Ok(Value::Object(object))
}

fn scalar(value: &Toml) -> Result<Value> {
    match value {
        Toml::Integer(v) => Ok(json!(v.value())),
        Toml::String(v) => Ok(json!(v.value())),
        Toml::Boolean(v) => Ok(json!(v.value())),
        Toml::Array(items) => Ok(Value::Array(
            items.iter().map(scalar).collect::<Result<_>>()?,
        )),
        Toml::InlineTable(t) => table(t),
        _ => Err(fail(Kind::Declaration, "unsupported declaration value")),
    }
}

pub(super) fn api(bytes: &[u8]) -> Result<Value> {
    let text = std::str::from_utf8(bytes).map_err(|e| fail(Kind::Declaration, e))?;
    let parsed = Document::parse(text).map_err(|e| fail(Kind::Declaration, e))?;
    table(parsed.as_table())
}

fn name(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_alphabetic())
        && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Clause {
    id: String,
    predicate: String,
    args: Vec<String>,
    properties: Vec<String>,
    #[serde(default)]
    consequence: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    kind: String,
    #[serde(default)]
    decision: String,
    #[serde(default)]
    success: String,
    outcome: Option<String>,
    value: Option<Value>,
    #[serde(default)]
    errors: BTreeMap<String, String>,
    #[serde(default)]
    clauses: Vec<Clause>,
    assumptions: Vec<String>,
    tests: Vec<String>,
}

pub(super) fn binding(route: &Route) -> Result<Value> {
    let policy: Policy = serde_json::from_value(route.binding.clone())
        .map_err(|e| fail(Kind::Authority, e).at(route))?;
    let claims: BTreeSet<_> = route.claims.iter().collect();
    let mut clauses = BTreeSet::new();
    guard(
        !policy.tests.is_empty()
            && !policy.assumptions.is_empty()
            && claims.len() == route.claims.len()
            && matches!(route.access.as_str(), "none" | "read" | "transition")
            && match policy.kind.as_str() {
                "handler" => {
                    name(&policy.decision)
                        && name(&policy.success)
                        && (route.access == "transition") == policy.outcome.is_some()
                        && policy.outcome.as_ref().is_none_or(|s| name(s))
                        && policy.value.is_none()
                        && !policy.clauses.is_empty()
                        && policy.clauses.iter().all(|c| {
                            name(&c.id)
                                && name(&c.predicate)
                                && clauses.insert(&c.id)
                                && c.properties.iter().all(|p| claims.contains(p))
                        })
                }
                "schema" | "constant" => {
                    route.access == "none"
                        && policy.clauses.is_empty()
                        && policy.outcome.is_none()
                        && (policy.kind == "constant") == policy.value.is_some()
                }
                _ => false,
            },
        Kind::Authority,
        "invalid reviewed binding or property set",
    )
    .map_err(|e| e.at(route))?;
    Ok(json!(policy))
}

fn declared(api: &Value, id: &str, schema: bool) -> Result<(String, String, String)> {
    let item = &api["route"][id];
    let method = match (schema, item["get"].is_string(), item["post"].is_string()) {
        (true, false, false) if item.is_null() => "GET",
        (false, true, false) => "GET",
        (false, false, true) => "POST",
        _ => {
            return Err(fail(
                Kind::Coverage,
                format!("missing or ambiguous route {id}"),
            ));
        }
    };
    let template = if schema {
        &api["openapi"]
    } else {
        &item[method.to_lowercase()]
    };
    let access = if schema {
        Some("none")
    } else {
        item["access"].as_str()
    };
    Ok((
        method.into(),
        template
            .as_str()
            .ok_or_else(|| fail(Kind::Declaration, "missing template"))?
            .into(),
        access
            .ok_or_else(|| fail(Kind::Declaration, "missing access mode"))?
            .into(),
    ))
}

/// Project the reviewed api.toml, policy/catalogue.json and
/// policy/bindings.json, in that order. Authenticate these bytes outside
/// the candidate before this call, including the specification dependencies.
pub fn routes(declaration: &[u8], catalogue: &[u8], policy: &[u8]) -> Result<Vec<Route>> {
    let api = api(declaration)?;
    let parse =
        |bytes| serde_json::from_slice::<Value>(bytes).map_err(|e| fail(Kind::Authority, e));
    let cat = parse(catalogue)?;
    let policy = parse(policy)?;
    let ops = policy["operations"]
        .as_object()
        .ok_or_else(|| fail(Kind::Authority, "missing operation policy"))?;
    let properties = cat["properties"]
        .as_object()
        .ok_or_else(|| fail(Kind::Authority, "missing property catalogue"))?;
    let krate = cat["crateName"]
        .as_str()
        .filter(|s| name(s))
        .ok_or_else(|| fail(Kind::Authority, "invalid reviewed crate"))?;
    guard(
        cat["format"] == api["format"]
            && cat["wire"] == api["wire"]
            && properties.keys().eq(ops.keys()),
        Kind::Authority,
        "catalogue differs from declaration or policy",
    )?;
    let mut rows = vec![];
    for (id, policy) in ops {
        let (method, template, access) = declared(&api, id, policy["kind"] == "schema")?;
        // The catalogue is a set. Independently derive its canonical IR order,
        // keeping duplicates so binding() can reject the invalid authority.
        let mut claims: Vec<String> = serde_json::from_value(properties[id].clone())
            .map_err(|e| fail(Kind::Authority, e))?;
        claims.sort();
        let row = Route {
            operation_id: id.clone(),
            method,
            template,
            access,
            symbol: format!("{krate}::{id}"),
            claims,
            binding: policy.clone(),
        };
        binding(&row)?;
        rows.push(row);
    }
    coverage(&api, &rows)?;
    Ok(rows)
}

pub(super) fn coverage(api: &Value, rows: &[Route]) -> Result<()> {
    let mut pending = BTreeSet::new();
    if let Some(table) = api.get("route") {
        pending.extend(
            table
                .as_object()
                .ok_or_else(|| fail(Kind::Declaration, "invalid route table"))?
                .keys(),
        );
    }
    let mut schema = api["openapi"].is_string();
    let mut krate = None;
    for row in rows {
        let id = &row.operation_id;
        let document = row.binding["kind"] == "schema";
        let target = row.symbol.split_once("::");
        let (method, template, access) = declared(api, id, document)?;
        let covered = if document {
            std::mem::take(&mut schema)
        } else {
            pending.remove(id)
        };
        guard(
            covered
                && name(id)
                && target.is_some_and(|(k, f)| name(k) && f == id && *krate.get_or_insert(k) == k)
                && row.method == method
                && row.template == template
                && row.access == access,
            Kind::Coverage,
            "route, symbol or access differs from declaration",
        )
        .map_err(|e| e.at(row))?;
    }
    guard(
        pending.is_empty() && !schema,
        Kind::Coverage,
        "incomplete route set",
    )
}

fn or_empty(value: &Value) -> Value {
    if value.is_null() {
        json!({})
    } else {
        value.clone()
    }
}

pub(super) fn projection(api: &Value, ir: &Value, routes: &[Route]) -> Result<()> {
    coverage(api, routes)?;
    guard(
        ["format", "wire", "state", "title", "version"]
            .iter()
            .all(|k| api[*k] == ir[*k])
            && ir["scalar"] == or_empty(&api["scalar"])
            && ir["model"] == or_empty(&api["model"])
            && ir["enums"] == or_empty(&api["enum"])
            && matches!(
                (ir["format"].as_u64(), ir["profile"].as_str()),
                (Some(1), Some("flat-v1")) | (Some(2), Some("general-v1"))
            ),
        Kind::Projection,
        "IR profile or models differ from declaration",
    )?;
    let list = ir["operations"]
        .as_array()
        .ok_or_else(|| fail(Kind::Projection, "missing operations"))?;
    guard(
        list.len() == routes.len(),
        Kind::Coverage,
        "missing or extra IR operation",
    )?;
    for (row, op) in routes.iter().zip(list) {
        let schema = row.binding["kind"] == "schema";
        let declared = &api["route"][&row.operation_id];
        // Only the root has no segments. Preserve interior and trailing
        // empty components when comparing any other template.
        let parts: Vec<_> = if row.template == "/" {
            Vec::new()
        } else {
            row.template
                .split('/')
                .skip(1)
                .map(|p| {
                    if let Some(key) = p.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                        json!({"parameter":key})
                    } else {
                        json!({"literal":p})
                    }
                })
                .collect()
        };
        guard(
            op["operationId"] == row.operation_id
                && op["symbol"] == row.symbol
                && op["method"] == row.method
                && op["template"] == row.template
                && op["segments"] == Value::Array(parts)
                && op["access"] == row.access
                && op["technical"] == schema
                && op["claims"] == json!(row.claims)
                && ["body", "ok", "contract"]
                    .iter()
                    .all(|k| op[*k] == declared[*k])
                && ["path", "query", "errors"]
                    .iter()
                    .all(|k| op[*k] == or_empty(&declared[*k])),
            Kind::Projection,
            "IR operation differs from approved definition",
        )
        .map_err(|e| e.at(row))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_has_no_segments_in_application_and_schema_bindings() {
        let catalogue = br#"{"crateName":"neutral","format":2,"wire":"general-v1",
            "properties":{"home":[],"openapi":[]}}"#;
        let policy = br#"{"operations":{
            "home":{"kind":"constant","value":{"ok":true},"tests":["a"],"assumptions":["env"]},
            "openapi":{"kind":"schema","tests":["b"],"assumptions":["env"]}
        }}"#;
        for root in [0, 1] {
            let mut paths = ["/home", "/schema"];
            paths[root] = "/";
            let declaration = format!(
                r#"format = 2
wire = "general-v1"
title = "Home"
version = "1"
openapi = "{}"
[model]
Response = {{ ok = "bool" }}
[route.home]
get = "{}"
ok = "Response"
access = "none""#,
                paths[1], paths[0]
            );
            let api = api(declaration.as_bytes()).unwrap();
            let routes = routes(declaration.as_bytes(), catalogue, policy).unwrap();
            let mut ir = json!({
                "format":2, "profile":"general-v1", "wire":"general-v1",
                "title":"Home", "version":"1", "model":{"Response":{"ok":"bool"}},
                "scalar":{}, "enums":{},
                "operations":[
                    {"operationId":"home", "symbol":"neutral::home", "method":"GET",
                     "template":paths[0], "segments":[{"literal":"home"}],
                     "access":"none", "technical":false, "ok":"Response",
                     "claims":[], "path":{}, "query":{}, "errors":{}},
                    {"operationId":"openapi", "symbol":"neutral::openapi", "method":"GET",
                     "template":paths[1], "segments":[{"literal":"schema"}],
                     "access":"none", "technical":true,
                     "claims":[], "path":{}, "query":{}, "errors":{}}
                ]
            });
            ir["operations"][root]["segments"] = json!([]);
            projection(&api, &ir, &routes).unwrap();
            for segments in [json!([{"literal":""}]), json!([{"parameter":"name"}])] {
                ir["operations"][root]["segments"] = segments;
                assert_eq!(
                    projection(&api, &ir, &routes).unwrap_err().kind,
                    Kind::Projection
                );
            }
            ir["operations"][root]["segments"] = json!([]);
            ir["operations"][1 - root]["segments"] = json!([]);
            assert_eq!(
                projection(&api, &ir, &routes).unwrap_err().kind,
                Kind::Projection
            );
        }
    }
}
