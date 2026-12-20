use crate::diagnostic::{Diagnostic, Span, exit_code};
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::fmt::Write as _;
use std::io::{self, Write};
use std::time::Duration;

pub const SCHEMA_VERSION: u8 = 1;

#[derive(Clone, Debug, Serialize)]
pub struct Artifact {
    /// A link relative to the selected run, resolved by the trusted host.
    pub path: String,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Description {
    pub paths: Vec<String>,
    pub operations: Vec<String>,
    pub writable: Vec<String>,
    pub capabilities: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Contract {
    pub operation_id: String,
    pub property_id: String,
    pub signature: String,
    pub formula: String,
    pub sha256: String,
    pub dependencies: Vec<String>,
    pub assumptions: Vec<String>,
    pub source_span: Option<Span>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Freshness {
    Current,
    Stale,
    Incomplete,
    #[default]
    Unknown,
}

/// The engine supplies measured values. The front ends only add the command,
/// elapsed time, format version and exit code computed from all diagnostics.
#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Reply {
    pub result: String,
    pub project_id: Option<String>,
    pub snapshot: Option<String>,
    pub invocation_id: Option<String>,
    pub run_id: Option<String>,
    pub freshness: Freshness,
    pub complete: Option<bool>,
    pub proof: Option<String>,
    pub decision: Option<String>,
    pub elf: Option<String>,
    pub sha256: Option<String>,
    pub address: Option<String>,
    pub port: Option<u16>,
    pub description: Option<Description>,
    pub contracts: Vec<Contract>,
    pub artifacts: Vec<Artifact>,
    pub limitations: Vec<String>,
    pub diagnostics: Vec<Diagnostic>,
    /// Goal and explanation lookups preserve the original diagnostic exit
    /// without treating a successful lookup as a failing verification.
    #[serde(skip)]
    pub recorded: Vec<Diagnostic>,
    /// Additional command data. It cannot replace typed fields.
    pub data: Map<String, Value>,
}

impl Reply {
    pub fn new(result: impl Into<String>) -> Self {
        Self {
            result: result.into(),
            ..Self::default()
        }
    }

    pub fn failure(mut diagnostics: Vec<Diagnostic>) -> Self {
        if exit_code(&diagnostics) == 0 {
            diagnostics.push(Diagnostic::error(
                6,
                "interface",
                "NO_FAILURE_CAUSE",
                "An operation failed without a classified cause.",
                "Inspect the controller log and repeat the check in isolation.",
            ));
        }
        Self {
            diagnostics,
            ..Self::new("REJECTED")
        }
    }

    pub fn exit_code(&self) -> u8 {
        exit_code(&self.diagnostics)
    }

    pub fn document(&self, command: &str, elapsed: Duration) -> Value {
        let mut value = json!(self);
        if matches!(command, "goals" | "explain")
            && self.result == "READ"
            && self.diagnostics.is_empty()
        {
            value["diagnostics"] = json!(self.recorded);
        }
        value["schemaVersion"] = json!(SCHEMA_VERSION);
        value["command"] = json!(command);
        value["exit"] = json!(self.exit_code());
        value["elapsedMs"] = json!(elapsed.as_millis().min(u128::from(u64::MAX)) as u64);
        value
    }

    pub fn write(
        &self,
        output: &mut dyn Write,
        command: &str,
        json: bool,
        elapsed: Duration,
    ) -> io::Result<()> {
        let value = self.document(command, elapsed);
        if json {
            serde_json::to_writer(&mut *output, &value)?;
            writeln!(output)?;
        } else {
            output.write_all(text(&value).as_bytes())?;
        }
        output.flush()
    }
}

// Keep diagnostics, paths and source excerpts inert on a terminal. C0/C1
// controls and directional overrides must never become display instructions.
fn visible(value: &Value) -> String {
    let literal = match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    let mut output = String::new();
    for c in literal.chars() {
        if c.is_control()
            || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        {
            output.extend(c.escape_debug());
        } else {
            output.push(c);
        }
    }
    output
}

fn text(doc: &Value) -> String {
    if doc["command"] == "help"
        && let Some(message) = doc["data"]["help"].as_str()
    {
        // This content comes exclusively from the built-in usage table.
        return format!("{message}\n");
    }
    let mut out = format!(
        "proven {}  {}  (exit {})\n",
        visible(&doc["command"]),
        visible(&doc["result"]),
        doc["exit"]
    );
    for (field, label) in [
        ("projectId", "Project"),
        ("snapshot", "Snapshot"),
        ("invocationId", "Invocation"),
        ("runId", "Run"),
        ("freshness", "Freshness"),
        ("complete", "Complete"),
        ("proof", "Proof"),
        ("decision", "Decision"),
        ("elf", "ELF"),
        ("sha256", "SHA-256"),
        ("address", "Address"),
        ("port", "Port"),
        ("elapsedMs", "Elapsed ms"),
    ] {
        if !doc[field].is_null() {
            let _ = writeln!(out, "{label}  {}", visible(&doc[field]));
        }
    }
    if let Some(description) = doc["description"].as_object() {
        for (key, value) in description {
            let _ = writeln!(out, "{key}  {}", visible(value));
        }
    }
    for (field, label) in [
        ("contracts", "Contract"),
        ("artifacts", "Evidence"),
        ("limitations", "Limit"),
    ] {
        for entry in doc[field].as_array().into_iter().flatten() {
            let _ = writeln!(out, "{label}  {}", visible(entry));
        }
    }
    for (index, d) in doc["diagnostics"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
    {
        let _ = writeln!(
            out,
            "\n[{index}] {} {} {} (exit {})\n  {}",
            visible(&d["phase"]),
            visible(&d["severity"]),
            visible(&d["code"]),
            d["exit"],
            visible(&d["message"]),
        );
        for field in [
            "operationId",
            "propertyId",
            "goal",
            "sourceSpan",
            "generatedSpan",
            "expectedClause",
            "facts",
            "permittedEdits",
            "protectedDependencies",
            "logRef",
            "suggestedAction",
        ] {
            let item = &d[field];
            if item.is_null() || item.as_array().is_some_and(Vec::is_empty) {
                continue;
            }
            let _ = writeln!(out, "  {field}  {}", visible(item));
        }
    }
    if let Some(data) = doc["data"].as_object() {
        for (key, value) in data {
            let _ = writeln!(out, "  {}  {}", visible(&json!(key)), visible(value));
        }
    }
    out
}
