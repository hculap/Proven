//! Single source for discovery, argument validation and permission checks.
//! Neither MCP metadata nor tool arguments designate a file or a credential.
use super::{
    Access, Client, Command, Control, Engine, Permission, Reply, Request, valid_id, valid_symbol,
};
use crate::diagnostic::Diagnostic;
use crate::integrity::is_digest;
use serde_json::{Value, json};
use std::io;
use std::path::Path;
use std::time::Duration;

pub(super) const MAX_TIMEOUT: Duration = Duration::from_secs(3600);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Tool {
    Describe,
    Contracts,
    Goals,
    Explain,
    ReadReport,
    Check,
    Prove,
    Test,
    Mutate,
}

pub(super) const TOOLS: [Tool; 9] = [
    Tool::Describe,
    Tool::Contracts,
    Tool::Goals,
    Tool::Explain,
    Tool::ReadReport,
    Tool::Check,
    Tool::Prove,
    Tool::Test,
    Tool::Mutate,
];

impl Tool {
    pub fn name(self) -> &'static str {
        match self {
            Self::Describe => "proven_describe",
            Self::Contracts => "proven_contracts",
            Self::Goals => "proven_goals",
            Self::Explain => "proven_explain",
            Self::ReadReport => "proven_report",
            Self::Check => "proven_check",
            Self::Prove => "proven_prove",
            Self::Test => "proven_test",
            Self::Mutate => "proven_mutate",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::Describe => {
                "Read the current project ID, snapshot digest, structure, operation IDs, writable scopes and available capabilities. Call again after edits."
            }
            Self::Contracts => {
                "Read the trusted formulas, signatures, dependencies and applicable assumptions. Optionally select one operation."
            }
            Self::Goals => {
                "Read unresolved obligations and evidence freshness for a run. Use the exact verifier goal names."
            }
            Self::Explain => {
                "Explain the diagnostic at a zero-based index in this run with source mappings, facts, evidence links and permitted next steps."
            }
            Self::ReadReport => {
                "Read the report decision, freshness, limitations and evidence links for an identified run. This grants no new acceptance."
            }
            Self::Check => {
                "Run development diagnostics on a reviewed snapshot. Optionally filter by verifier prefix. This grants no verdict."
            }
            Self::Prove => {
                "Request full strict verification of a reviewed snapshot. Keep the returned run ID for tests and reports."
            }
            Self::Test => {
                "Run tests on the bound executable of a verified run. Selecting a suite leaves the result incomplete."
            }
            Self::Mutate => {
                "Request protected, isolated mutation trials against the passing baseline in a run."
            }
        }
    }

    pub fn permission(self) -> Option<Permission> {
        match self {
            Self::Check => Some(Permission::Check),
            Self::Prove => Some(Permission::Prove),
            Self::Test => Some(Permission::Test),
            Self::Mutate => Some(Permission::Mutate),
            Self::Describe | Self::Contracts | Self::Goals | Self::Explain | Self::ReadReport => {
                None
            }
        }
    }

    fn fields(self) -> Vec<(Field, bool)> {
        let mut fields = vec![(Field::Timeout, false)];
        if self != Self::Describe {
            fields.extend([(Field::Project, true), (Field::Snapshot, true)]);
        }
        if matches!(
            self,
            Self::Goals | Self::Explain | Self::ReadReport | Self::Test | Self::Mutate
        ) {
            fields.push((Field::Run, true));
        }
        match self {
            Self::Contracts => fields.push((Field::Operation, false)),
            Self::Explain => fields.push((Field::Index, true)),
            Self::Check => fields.push((Field::Prefix, false)),
            Self::Test => fields.push((Field::Suite, false)),
            _ => {}
        }
        fields
    }

    pub fn input_schema(self) -> Value {
        let mut schema = json!({
            "$schema":super::schema::DIALECT, "$id":format!("urn:proven:mcp:v1:{}:input",self.name()),
            "type":"object", "additionalProperties": false, "properties":{}, "required":[]
        });
        let mut required = Vec::new();
        for (field, mandatory) in self.fields() {
            schema["properties"][field.name()] = field.schema();
            if mandatory {
                required.push(field.name());
            }
        }
        schema["required"] = json!(required);
        schema
    }

    pub fn parse(self, arguments: &Value) -> Result<Call, Vec<Diagnostic>> {
        let fields = self.fields();
        let mut errors = Vec::new();
        for (field, required) in &fields {
            match arguments.get(field.name()) {
                None if !required => {}
                Some(value) if field.valid(value) => {}
                _ => errors.push(Diagnostic::error(
                    2,
                    "usage",
                    "INVALID_ARGUMENT",
                    format!("Missing or invalid {} for {}.", field.name(), self.name()),
                    "Read the tool input schema and supply a value of the declared type.",
                )),
            }
        }
        if arguments.as_object().is_none_or(|args| {
            args.keys()
                .any(|key| !fields.iter().any(|(field, _)| field.name() == key))
        }) {
            errors.push(Diagnostic::policy(
                "UNSUPPORTED_ARGUMENT",
                "The tool accepts only its declared argument fields.",
            ));
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        let string = |key: &str| arguments[key].as_str().map(str::to_owned);
        let run = || string("runId").expect("validated run");
        let command = match self {
            Self::Describe => Command::Describe,
            Self::Contracts => Command::Contracts {
                operation_id: string("operationId"),
            },
            Self::Goals => Command::Goals { run_id: run() },
            Self::Explain => Command::Explain {
                run_id: run(),
                index: arguments["index"].as_u64().expect("validated index") as usize,
            },
            Self::ReadReport => Command::ReadReport { run_id: run() },
            Self::Check => Command::Check {
                only: string("only"),
            },
            Self::Prove => Command::Prove,
            Self::Test => Command::Test {
                run_id: run(),
                suite: string("suite"),
            },
            Self::Mutate => Command::Mutate { run_id: run() },
        };
        Ok(Call {
            command,
            tool: self,
            project_id: string("projectId"),
            snapshot: string("snapshot"),
            timeout: arguments["timeoutMs"]
                .as_u64()
                .map(Duration::from_millis)
                .unwrap_or(MAX_TIMEOUT),
        })
    }
}

#[derive(Clone, Copy)]
enum Field {
    Project,
    Snapshot,
    Run,
    Suite,
    Prefix,
    Operation,
    Index,
    Timeout,
}

impl Field {
    fn name(self) -> &'static str {
        match self {
            Self::Project => "projectId",
            Self::Snapshot => "snapshot",
            Self::Run => "runId",
            Self::Suite => "suite",
            Self::Prefix => "only",
            Self::Operation => "operationId",
            Self::Index => "index",
            Self::Timeout => "timeoutMs",
        }
    }
    fn valid(self, value: &Value) -> bool {
        match self {
            Self::Project | Self::Run | Self::Suite => value.as_str().is_some_and(valid_id),
            Self::Snapshot => value.as_str().is_some_and(is_digest),
            Self::Prefix => value.as_str().is_some_and(|s| valid_symbol(s, true)),
            Self::Operation => value.as_str().is_some_and(|s| valid_symbol(s, false)),
            Self::Index => value.as_u64().is_some_and(|n| u32::try_from(n).is_ok()),
            Self::Timeout => value
                .as_u64()
                .is_some_and(|n| n > 0 && Duration::from_millis(n) <= MAX_TIMEOUT),
        }
    }
    fn schema(self) -> Value {
        match self {
            Self::Project | Self::Run | Self::Suite => {
                let purpose = match self {
                    Self::Project => "Project ID returned by proven_describe.",
                    Self::Run => {
                        "Controller-issued ID for a retained run of this project. A stale or foreign run grants no authority."
                    }
                    _ => "One suite ID from the trusted project. Omit to request full testing.",
                };
                json!({"type":"string","pattern":"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$","description":purpose})
            }
            Self::Snapshot => {
                json!({"type":"string","pattern":"^[0-9a-f]{64}$","description":"Exact SHA-256 returned by proven_describe for this revision."})
            }
            Self::Prefix => {
                json!({"type":"string","pattern":"^[A-Za-z_][A-Za-z0-9_-]*$","maxLength":131071,"description":"Verifier function prefix for diagnostics only."})
            }
            Self::Operation => json!({"type":"string","pattern":"^[A-Za-z][A-Za-z0-9_]*$"}),
            Self::Index => {
                json!({"type":"integer","minimum":0,"maximum":u32::MAX,"description":"Zero-based index in the recorded diagnostic list."})
            }
            Self::Timeout => {
                json!({"type":"integer","minimum":1,"maximum":MAX_TIMEOUT.as_millis() as u64,"description":"Shorten the host deadline in milliseconds."})
            }
        }
    }
}

pub(super) struct Call {
    pub tool: Tool,
    pub command: Command,
    pub timeout: Duration,
    project_id: Option<String>,
    snapshot: Option<String>,
}

impl Call {
    fn validate(&self, access: &Access) -> Result<(), Vec<Diagnostic>> {
        let mut errors = Vec::new();
        if !valid_id(&access.project_id) || !is_digest(&access.snapshot) {
            errors.push(Diagnostic::policy(
                "INVALID_AUTHORITY",
                "The host did not supply a valid project identity.",
            ));
        }
        if self.tool != Tool::Describe {
            if self.project_id.as_ref() != Some(&access.project_id) {
                errors.push(Diagnostic::policy(
                    "FOREIGN_PROJECT",
                    "The requested project differs from the authorized project.",
                ));
            }
            if self.snapshot.as_ref() != Some(&access.snapshot) {
                errors.push(Diagnostic::error(
                    3, "policy", "STALE_SNAPSHOT", "The request identifies a different snapshot.",
                    "Read the current project with proven_describe and review the change before proceeding.",
                ));
            }
        }
        if self
            .tool
            .permission()
            .is_some_and(|action| !access.allows(action))
        {
            errors.push(Diagnostic::error(
                3,
                "policy",
                "EXECUTION_DENIED",
                "The host has not granted this action for the reviewed project.",
                "Use the read-only tools or ask the operator to review the snapshot and action.",
            ));
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    pub fn execute(
        self,
        engine: &mut impl Engine,
        app: &Path,
        mut control: Control,
        set_limit: impl FnOnce(Duration),
    ) -> Reply {
        if let Err(d) = control.check() {
            return Reply::failure(d);
        }
        let access = match engine.mcp_access(app) {
            Ok(access) => access,
            Err(errors) => return Reply::failure(errors),
        };
        if let Err(errors) = self.validate(&access) {
            return Reply::failure(errors);
        }
        if access.timeout < self.timeout {
            control.timeout = Some(access.timeout);
            set_limit(access.timeout);
        }
        if let Err(d) = control.check() {
            return Reply::failure(d);
        }
        let request = Request {
            app: app.to_owned(),
            client: Client::Mcp {
                project_id: access.project_id.clone(),
                snapshot: access.snapshot.clone(),
            },
            command: self.command,
        };
        let mut reply = engine.invoke(&request, &control, &mut |_| {
            Err(io::Error::other("MCP tools cannot emit CLI events"))
        });
        if let Err(d) = control.check() {
            return Reply::failure(d);
        }
        if reply
            .project_id
            .as_ref()
            .is_some_and(|v| v != &access.project_id)
            || reply
                .snapshot
                .as_ref()
                .is_some_and(|v| v != &access.snapshot)
            || request
                .command
                .run_id()
                .is_some_and(|id| reply.run_id.as_deref().is_some_and(|v| v != id))
        {
            return Reply::failure(vec![Diagnostic::policy(
                "FOREIGN_RESULT",
                "The result belongs to a different project, snapshot or run.",
            )]);
        }
        // The authorized view is the sole source for the discovery handle.
        // Run identity and freshness still have to come from observed evidence.
        if self.tool == Tool::Describe && reply.exit_code() == 0 {
            reply.project_id = Some(access.project_id);
            reply.snapshot = Some(access.snapshot);
        }
        reply
    }
}
