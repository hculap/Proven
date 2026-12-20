//! Canonical OpenAPI 3.1. Lexical constraints survive decoding only as documentation.
use super::*;

const HTTP: &str = "HTTP/1.1 ASCII origin form, CRLF and one nonempty Host. Header limit includes request line and separator. One request per connection. POST requires a single decimal Content-Length and application/json with optional charset=utf-8. Reject Transfer-Encoding, Expect, folded headers and nonempty GET bodies. Close on timeout or premature EOF.";

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Documentation {
    examples: BTreeMap<String, Value>,
    parameters: BTreeMap<String, BTreeMap<String, Value>>,
    path: Option<String>,
    query: Option<String>,
    body: Option<String>,
}

fn integer(min: impl Serialize, max: impl Serialize) -> Value {
    json!({"type":"integer","minimum":min,"maximum":max})
}

fn reference(name: &str) -> Value {
    json!({"$ref":format!("#/components/schemas/{name}")})
}

impl Ir {
    fn schema(&self, ty: &Shape) -> Checks<Value> {
        match ty.required() {
            Shape::List { list, max } => {
                Ok(json!({"type":"array","maxItems":max,"items":self.schema(list)?}))
            }
            Shape::Optional { .. } => Err(bad("Multiple optional levels")),
            Shape::Name(s) => Ok(match s.as_str() {
                "string" => json!({"type":"string","maxLength":256}),
                "bool" => json!({"type":"boolean"}),
                "i32" => integer(i32::MIN, i32::MAX),
                "i64" => integer(i64::MIN, i64::MAX),
                "u32" => integer(0, u32::MAX),
                "u64" => integer(0, u64::MAX),
                _ if self.model.contains_key(s) => reference(s),
                _ if self.enums.contains_key(s) => json!({"type":"string","enum":self.enums[s]}),
                _ => {
                    let scalar = self
                        .scalar
                        .get(s)
                        .ok_or_else(|| bad("Unresolved schema type"))?;
                    integer(scalar.min, scalar.max)
                }
            }),
        }
    }

    fn accepts(&self, shape: &Shape, value: &Value) -> bool {
        match shape.required() {
            Shape::Optional { .. } => false,
            Shape::List { list, max } => value.as_array().is_some_and(|arr| {
                arr.len() <= *max as usize && arr.iter().all(|v| self.accepts(list, v))
            }),
            Shape::Name(name) => match name.as_str() {
                "string" => value.as_str().is_some_and(|s| s.len() <= 256),
                "bool" => value.is_boolean(),
                "i32" => value.as_i64().is_some_and(|x| i32::try_from(x).is_ok()),
                "i64" => value.is_i64(),
                "u32" => value.as_u64().is_some_and(|x| u32::try_from(x).is_ok()),
                "u64" => value.is_u64(),
                _ if self.model.contains_key(name) => value.as_object().is_some_and(|obj| {
                    let fields = &self.model[name];
                    obj.keys().all(|k| fields.contains_key(k))
                        && fields
                            .iter()
                            .all(|(k, f)| obj.get(k).map_or(f.optional(), |v| self.accepts(f, v)))
                }),
                _ if self.enums.contains_key(name) => value
                    .as_str()
                    .is_some_and(|v| self.enums[name].iter().any(|e| e == v)),
                _ => self.scalar.get(name).is_some_and(|scalar| {
                    value
                        .as_u64()
                        .is_some_and(|v| v >= scalar.min as u64 && v <= scalar.max as u64)
                }),
            },
        }
    }

    fn object(&self, fields: &Fields) -> Checks<Value> {
        let mut properties = BTreeMap::new();
        let mut required = Vec::new();
        for (name, t) in fields {
            properties.insert(name, self.schema(t)?);
            if !t.optional() {
                required.push(name)
            }
        }
        Ok(
            json!({"type":"object","properties":properties,"required":required,"additionalProperties":false}),
        )
    }
}

fn describe(code: &str) -> String {
    let mut label = code.replace('_', " ");
    if let Some(first) = label.get_mut(..1) {
        first.make_ascii_uppercase()
    }
    label
}

fn errors(names: &[String]) -> Value {
    let mut media = json!({"schema":{"type":"object","properties":{"error":{"type":"string","enum":names}},
        "required":["error"],"additionalProperties":false}});
    if names.len() == 1 {
        media["example"] = json!({"error":names[0]});
    } else {
        let mut examples = BTreeMap::new();
        for code in names {
            examples.insert(code, json!({"value":{"error":code}}));
        }
        media["examples"] = json!(examples);
    }
    media
}

impl Documentation {
    fn media(&self, ir: &Ir, name: &str) -> Checks<Value> {
        let mut m = json!({"schema":reference(name)});
        if let Some(example) = self.examples.get(name) {
            if !ir.accepts(&Shape::Name(name.into()), example) {
                return Err(bad(format!("Invalid public example for {name}")));
            }
            m["example"] = example.clone();
        }
        Ok(m)
    }

    fn operation(&self, ir: &Ir, op: &Operation) -> Checks<Value> {
        let id = &op.operation_id;
        let mut out = json!({"operationId":id,"x-proven-contract-ids":op.claims,"responses":{}});
        let mut parameters = Vec::new();
        for (src, fields) in [("path", &op.path), ("query", &op.query)] {
            for (name, shape) in fields {
                let mut param = json!({"in":src,"name":name,"required":!shape.optional(),"schema":ir.schema(shape)?});
                if let Some(value) = self.parameters.get(id).and_then(|row| row.get(name)) {
                    if !ir.accepts(shape, value) {
                        return Err(bad(format!("Invalid {id} parameter example {name}")));
                    }
                    param["example"] = value.clone();
                }
                parameters.push(param)
            }
        }
        if !parameters.is_empty() {
            out["parameters"] = json!(parameters)
        }
        if let Some(model) = &op.body {
            out["requestBody"] =
                json!({"required":true,"content":{"application/json":self.media(ir,model)?}});
        } else if op.method == "POST" {
            out["requestBody"] = json!({"required":true,"content":{"application/json":{"schema":ir.object(&Fields::new())?,"example":{}}}});
        }
        for (code, variants) in &op.responses {
            let (description, media) = if *code == 200 {
                ("OK".into(), self.media(ir, &variants[0])?)
            } else {
                (describe(&variants[0]), errors(variants))
            };
            out["responses"][code.to_string()] =
                json!({"description":description,"content":{"application/json":media}});
        }
        Ok(out)
    }
}

impl Project<'_> {
    pub fn openapi(&self) -> Checks<Vec<u8>> {
        let ir = self.ir();
        let info: Documentation = json_input(self.root, "policy/documentation.json")?;
        let mut schemas = BTreeMap::new();
        let mut paths = Value::Object(Default::default());
        for (name, fields) in &ir.model {
            schemas.insert(name, ir.object(fields)?);
        }
        for op in ir.operations.iter().filter(|o| !o.technical) {
            let b = &self.registry.operations[&op.operation_id];
            if let Some(value) = &b.value {
                let model = op
                    .ok
                    .as_ref()
                    .ok_or_else(|| bad("Constant operation requires a response type"))?;
                if !ir.accepts(&Shape::Name(model.clone()), value)
                    || info.examples.get(model).is_some_and(|v| v != value)
                {
                    return Err(bad(format!(
                        "Constant value for {} contradicts declaration or example",
                        op.operation_id
                    )));
                }
            }
            paths[&op.template][op.method.to_ascii_lowercase()] = info.operation(ir, op)?;
        }
        let profile = json!({
            "name":ir.wire,
            "http":HTTP,
            "path":info.path.as_deref().unwrap_or("Case-sensitive ASCII segments. No percent escapes, normalization, trailing slash or redundant leading zeros in integer fields."),
            "query":info.query.as_deref().unwrap_or("ASCII fields. Reject unknown or repeated names, percent escapes and redundant leading zeros in integer fields."),
            "body":info.body.as_deref().unwrap_or("UTF-8 JSON object with distinct decoded property names. No null or BOM. Integers only, without fractions, exponents or redundant zeros. Up to 8 nested containers, 64 list items and 256 decoded UTF-8 bytes per string. Omit an optional field to indicate absence."),
            "limits":{"headerBytes":8192,"bodyBytes":1024,"receiveSeconds":5,"sendSeconds":5},
            "preDispatchErrors":{"400":["bad_request","invalid_json_profile"],"404":["route_not_found"],"405":["method_not_allowed"],
                "411":["length_required"],"413":["body_too_large"],"415":["unsupported_media_type"],"422":["invalid_input"],"431":["headers_too_large"]}
        });
        canonical(&json!({"openapi":"3.1.0","info":{"title":ir.title,"version":ir.version},"paths":paths,"components":{"schemas":schemas},"x-proven-wire-profile":profile})).map_err(input_issue)
    }
}
