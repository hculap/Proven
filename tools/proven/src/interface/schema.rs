//! Public JSON Schema 2020-12 contracts. References are document-local.
//! All versions are independent of MCP's transport version.
use super::{SCHEMA_VERSION, tools::TOOLS};
use serde_json::{Value, json};

pub(super) const DIALECT: &str = "https://json-schema.org/draft/2020-12/schema";

fn closed(properties: Value) -> Value {
    let required = properties
        .as_object()
        .expect("fixed schema keys")
        .keys()
        .collect::<Vec<_>>();
    json!({"type":"object","properties":properties,"required":required,"additionalProperties":false})
}

pub fn result_schema() -> Value {
    let string = json!({"type":"string"});
    let optional = json!({"type":["string","null"]});
    let strings = json!({"type":"array","items":{"type":"string"}});
    let position = json!({"type":"integer","minimum":1});
    let hash = json!({"type":"string","pattern":"^[0-9a-f]{64}$"});
    let digest = json!({"anyOf":[hash,{"type":"null"}]});
    let span = closed(json!({
        "path":string,"line":position,"column":position,"endLine":position,"endColumn":position,
    }));
    let location = json!({"anyOf":[{"$ref":"#/$defs/span"},{"type":"null"}]});
    let status = json!({"type":"integer","enum":[0,2,3,4,5,6]});
    let diagnostic = closed(json!({
        "phase":string,"code":string,"severity":string,
        "operationId":optional,"propertyId":optional,"goal":optional,
        "sourceSpan":location,"generatedSpan":location,"facts":strings,"message":string,
        "logRef":optional,"suggestedAction":string,"expectedClause":optional,
        "permittedEdits":strings,"protectedDependencies":strings,"exit":status,
    }));
    let contract = closed(json!({
        "operationId":string,"propertyId":string,"signature":string,"formula":string,
        "sha256":hash,"dependencies":strings,"assumptions":strings,"sourceSpan":location,
    }));
    let description = closed(json!({
        "paths":strings,"operations":strings,"writable":strings,"capabilities":strings,
    }));
    let artifact = closed(json!({"path":string,"sha256":hash}));
    let mut schema = closed(json!({
        "schemaVersion":{"const":SCHEMA_VERSION}, "command":string,
        "result":string,"exit":status,"elapsedMs":{"type":"integer","minimum":0},
        "projectId":optional,"snapshot":digest,"invocationId":optional,"runId":optional,
        "freshness":{"enum":["CURRENT","INCOMPLETE","STALE","UNKNOWN"]},
        "complete":{"type":["boolean","null"]},
        "proof":optional,"decision":optional,"elf":optional,"sha256":digest,"address":optional,
        "port":{"type":["integer","null"],"minimum":1,"maximum":65535},
        "description":{"anyOf":[description,{"type":"null"}]},
        "contracts":{"type":"array","items":contract},
        "artifacts":{"type":"array","items":artifact},
        "diagnostics":{"type":"array","items":diagnostic},
        "limitations":strings,
        "data":{"type":"object","description":"Supplementary data only. Use the typed fields above for status, identity, diagnostics and evidence."},
    }));
    schema["$schema"] = json!(DIALECT);
    schema["$id"] = json!("urn:proven:mcp:v1:result");
    schema["$defs"] = json!({"span":span});
    schema
}

/// Schema for the JSON-RPC error object. Tool errors use result_schema
/// with a nonzero exit and an MCP isError flag.
pub fn error_schema() -> Value {
    json!({
        "$schema":DIALECT, "$id":"urn:proven:mcp:v1:error",
        "type":"object","additionalProperties":false,
        "required":["code","message","data"],
        "properties":{
            "code":{"enum":[-32700,-32600,-32601,-32602,-32603,-32022]},
            "message":{"type":"string"},
            "data":{
                "type":"object","additionalProperties":false,
                "required":["schemaVersion","kind"],
                "properties":{
                    "schemaVersion":{"const":SCHEMA_VERSION},
                    "kind":{"enum":["ParseError","InvalidRequest","MethodNotFound","InvalidParams","InternalError","UnsupportedProtocolVersion"]},
                    "requested":{"type":"string"},
                    "supported":{"type":"array","items":{"type":"string"}}
                }
            }
        },
        "if":{"properties":{"code":{"const":-32022}}},
        "then":{"properties":{"data":{"required":["requested","supported"]}}}
    })
}

/// Discovery is deterministic. Permission is checked anew on every call.
pub fn tool_list() -> Vec<Value> {
    let output = result_schema();
    TOOLS.into_iter().map(|tool|{
        let read=tool.permission().is_none();
        json!({
            "name":tool.name(), "description":tool.description(),
            "inputSchema":tool.input_schema(), "outputSchema":output,
            "annotations":{"readOnlyHint":read, "destructiveHint":false,"idempotentHint":read,"openWorldHint":false},
        })
    }).collect()
}
