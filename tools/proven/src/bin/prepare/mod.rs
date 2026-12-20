//! Versioned, static admission for an externally controlled installed SDK.
//! The operator isolates immutable inputs and authorizes the review digest.
//! No application, interpreter, checker, build or network is launched here.
use proven::diagnostic::Diagnostic;
use proven::integrity::{self, digest, is_digest};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

mod files;
use files::*;
mod draft;
mod grant;
mod package;
mod policy;
#[cfg(test)]
#[path = "../../../../../tests/operator/unit.rs"]
mod tests;

type Map = BTreeMap<String, String>;
type Check<T> = Result<T, Vec<Diagnostic>>;

fn deny(code: &str, why: impl ToString) -> Vec<Diagnostic> {
    vec![Diagnostic::policy(code, why.to_string())]
}
fn require(valid: bool, code: &str, why: impl ToString) -> Check<()> {
    if valid { Ok(()) } else { Err(deny(code, why)) }
}
fn host(error: impl ToString) -> Vec<Diagnostic> {
    vec![Diagnostic::error(
        6,
        "operator",
        "HOST",
        error.to_string(),
        "Inspect the isolated operator environment and repeat with fresh inputs.",
    )]
}
fn file_error(path: &Path, error: std::io::Error) -> Vec<Diagnostic> {
    let message = format!("{} ({error})", path.display());
    match error.kind() {
        std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::NotFound => deny("PATH", message),
        _ => host(message),
    }
}
fn usage(reason: impl ToString) -> Vec<Diagnostic> {
    vec![Diagnostic::error(
        2,
        "arguments",
        "USAGE",
        reason.to_string(),
        "Read proven-prepare --help.",
    )]
}
const HELP: &str = r#"Usage
  proven-prepare inspect --sdk ROOT --scope DIR --app PROJECT [--json]
  proven-prepare issue --sdk ROOT --scope DIR --app PROJECT --review DIR --review-sha256 HEX --out DIR [--json]

All paths must be direct, absolute and disjoint. Inspect is inert and grants no rights.
Issue is for the isolated trusted operator only. Pin the reviewed policy independently.
An existing matching issuance is read without modification. Keep private state and
grants outside the agent workspace. Reports use a single versioned JSON object.
"#;
struct Options {
    sdk: PathBuf,
    scope: PathBuf,
    app: PathBuf,
    issue: Option<Issue>,
}
struct Issue {
    out: PathBuf,
    review: PathBuf,
    pin: String,
}
impl Options {
    fn parse(mut args: impl Iterator<Item = String>) -> Check<Self> {
        let command = args
            .next()
            .ok_or_else(|| usage("Expected inspect or issue"))?;
        let issue = match command.as_str() {
            "inspect" => false,
            "issue" => true,
            _ => return Err(usage("Expected inspect or issue")),
        };
        let mut flags = Map::new();
        while let Some(k) = args.next() {
            let val = if k == "--json" {
                String::new()
            } else {
                args.next()
                    .filter(|v| !v.starts_with("--"))
                    .ok_or_else(|| usage("Expected option value"))?
            };
            if flags.insert(k, val).is_some() {
                return Err(usage("Duplicate option"));
            }
        }
        let mut take = |k: &str| flags.remove(k).ok_or_else(|| usage(format!("Missing {k}")));
        let sdk = PathBuf::from(take("--sdk")?);
        let scope = PathBuf::from(take("--scope")?);
        let app = PathBuf::from(take("--app")?);
        let mut dirs = vec![sdk.as_path(), scope.as_path(), app.as_path()];
        let extra = if issue {
            let pin = take("--review-sha256")?;
            if !is_digest(&pin) {
                return Err(usage("Expected a lowercase SHA-256 digest"));
            }
            Some(Issue {
                out: take("--out")?.into(),
                review: take("--review")?.into(),
                pin,
            })
        } else {
            None
        };
        flags.remove("--json");
        if !flags.is_empty() {
            return Err(usage("Unknown option or authority supplied to inspect"));
        }
        if let Some(item) = &extra {
            dirs.extend([item.review.as_path(), item.out.as_path()]);
        }
        disjoint(&dirs)?;
        Ok(Self {
            sdk,
            scope,
            app,
            issue: extra,
        })
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Installed,
    New,
    Extension,
    Development,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Scope {
    format: String,
    id: String,
    project: String,
    profile: String,
    kind: Kind,
    rules: String,
    sdk_lock_sha256: String,
    cli_sha256: String,
    files: Map,
    mcp: Vec<String>,
    timeout_seconds: u64,
    editable: Vec<String>,
    intent_sha256: String,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Review {
    format: String,
    scope_sha256: String,
    project_path: PathBuf,
    reviewed_at_ns: u64,
    frozen_at_ns: u64,
    domain_owner: Decision,
    verification_reviewer: Decision,
    execution_reviewer: Decision,
    changes: Changes,
    trial_start_ns: Option<u64>,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Changes {
    Exact,
    Bounded,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Decision {
    reviewer: String,
    evidence: String,
    sha256: String,
}
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReviewRule {
    project: String,
    profile: String,
    baseline: String,
    publication: String,
    reference: String,
    writable: Vec<String>,
    required: Vec<u64>,
    b15: bool,
    operator: Option<String>,
    tests: String,
    mutations: String,
    claims: String,
    #[serde(default)]
    parents: Vec<String>,
    #[serde(default)]
    added: Vec<String>,
    #[serde(default)]
    approved_edits: Vec<Map>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Registry {
    revision: String,
    image: String,
    starter: String,
    policies: Vec<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Catalogue {
    properties: Vec<Claim>,
    assumptions: Vec<Assumption>,
    limitations: Vec<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Assumption {
    id: String,
    owner: String,
    scope: String,
    rationale: String,
    control: String,
    revision: String,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Claim {
    operation_id: String,
    property_id: String,
    symbol: String,
    clause: String,
    scope: String,
    source: String,
    anchor: String,
    explanation: String,
    proof: String,
    assumptions: Vec<String>,
    tests: Vec<String>,
}

fn no_duplicates(items: &[String]) -> bool {
    items.iter().collect::<BTreeSet<_>>().len() == items.len()
}
fn run(options: &Options) -> Check<Value> {
    let scope_file = options.scope.join("scope.json");
    let raw = bytes(&scope_file)?;
    let pin = digest(&raw);
    let scope: Scope = data(&raw)?;
    let approval = if let Some(spec) = &options.issue {
        Some(policy::review(spec, &pin, &scope, &options.app)?)
    } else {
        None
    };
    package::check_scope(&scope)?;
    package::scope_files(&options.scope, &scope, &pin)?;
    let checked = package::project(options, &scope, approval.as_ref())?;
    let status = if let Some(request) = &options.issue {
        let issued = grant::publish(options, request, &scope, &pin, &checked)?;
        json!({"decision":"ISSUED","scopeSha256":pin,"summary":checked.summary,"grant":issued})
    } else {
        json!({"decision":"INSPECTED","scopeSha256":pin,"summary":checked.summary,"grant":null})
    };
    Ok(status)
}

pub(super) fn main() -> u8 {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let usage_args: Vec<_> = args
        .iter()
        .map(String::as_str)
        .filter(|s| *s != "--json")
        .collect();
    if args.len() - usage_args.len() <= 1
        && matches!(
            usage_args.as_slice(),
            ["--help"] | ["inspect" | "issue", "--help"]
        )
    {
        if usage_args.len() == args.len() {
            print!("{HELP}");
        } else {
            println!(
                "{}",
                json!({"schemaVersion":1,"exit":0,"decision":"HELP","grant":null,"diagnostics":[],"help":HELP})
            );
        }
        return 0;
    }
    let outcome = Options::parse(args.into_iter()).and_then(|o| run(&o));
    let (mut value, errors) = match outcome {
        Ok(v) => (v, vec![]),
        Err(errors) => (json!({"decision":"REJECTED","grant":null}), errors),
    };
    let code = proven::diagnostic::exit_code(&errors);
    value["schemaVersion"] = json!(1);
    value["exit"] = json!(code);
    value["diagnostics"] = json!(errors);
    println!("{value}");
    code
}
