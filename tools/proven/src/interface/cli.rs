use super::{
    BackgroundAction, Client, Command, Control, Engine, Reply, Request, serve, valid_id,
    valid_symbol,
};
use crate::diagnostic::Diagnostic;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::io;
use std::path::PathBuf;
use std::time::Instant;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Cli {
    pub app: PathBuf,
    pub json: bool,
    pub command: Command,
}

struct Usage {
    name: &'static str,
    syntax: &'static str,
    summary: &'static str,
    options: &'static [&'static str],
}

const USAGE: &[Usage] = &[
    Usage {
        name: "new",
        syntax: "NAME",
        options: &[],
        summary: "Create the starter in a new directory. Existing files are preserved.",
    },
    Usage {
        name: "dev",
        syntax: "",
        options: &[],
        summary: "Run the matching checked ELF on loopback. The installed SDK watches for edits. It first runs the source as a preview that no proof covers, labelled PREVIEW_UNVERIFIED. The full proof follows, and only its checked ELF replaces the preview. A source without a review in the SDK runs only as a preview, labelled UNREVIEWED. Failed reloads are reported. Stop with Ctrl-C.",
    },
    Usage {
        name: "build",
        syntax: "[--strict]",
        options: &["--strict"],
        summary: "Verify the full program and publish its executable. Print the path and SHA-256.",
    },
    Usage {
        name: "check",
        syntax: "[--only PREFIX]",
        options: &["--only"],
        summary: "Generate and run development diagnostics. A prefix filters verifier goals. This gives no verdict.",
    },
    Usage {
        name: "prove",
        syntax: "[--strict] [--background | --status JOB | --cancel JOB]",
        options: &[
            "--strict",
            "--background",
            "--status",
            "--cancel",
            "--worker",
        ],
        summary: "Verify the full program and publish only a checked executable. Strict mode is always active. In the installed SDK, --background returns a job ID. Use --status JOB or --cancel JOB to manage it.",
    },
    Usage {
        name: "test",
        syntax: "--run-id ID [--suite ID]",
        options: &["--run-id", "--suite"],
        summary: "Run Rattle and HTTP tests for the verified executable. A selected suite is diagnostic and leaves full testing incomplete.",
    },
    Usage {
        name: "mutate",
        syntax: "--run-id ID",
        options: &["--run-id"],
        summary: "Run isolated mutation trials against a passing baseline and preserve the original evidence.",
    },
    Usage {
        name: "openapi",
        syntax: "[--check]",
        options: &["--check"],
        summary: "Generate canonical openapi.json. Use --check to compare against the reviewed reference.",
    },
    Usage {
        name: "report",
        syntax: "--run-id ID [--strict]",
        options: &["--run-id", "--strict"],
        summary: "Write the JSON and Markdown views. Use --strict to enforce acceptance for this profile.",
    },
    Usage {
        name: "describe",
        syntax: "",
        options: &[],
        summary: "Show project structure, operations, capabilities and writable scopes.",
    },
    Usage {
        name: "contracts",
        syntax: "[--operation ID]",
        options: &["--operation"],
        summary: "Show trusted operation formulas, types, dependencies and assumptions.",
    },
    Usage {
        name: "goals",
        syntax: "--run-id ID",
        options: &["--run-id"],
        summary: "List recorded open goals and the freshness of their evidence.",
    },
    Usage {
        name: "explain",
        syntax: "--run-id ID --index N",
        options: &["--run-id", "--index"],
        summary: "Explain one diagnostic by its zero-based index in this run.",
    },
    Usage {
        name: "read-report",
        syntax: "--run-id ID",
        options: &["--run-id"],
        summary: "Read an existing report, decision, limitations and evidence links.",
    },
    Usage {
        name: "mcp",
        syntax: "",
        options: &[],
        summary: "Serve MCP requests over standard input and output. Read access is the default. Execution requires an external grant for the reviewed snapshot.",
    },
];

fn help(topic: Option<&str>) -> Reply {
    let mut out = String::new();
    if let Some(name) = topic {
        let item = USAGE
            .iter()
            .find(|row| row.name == name)
            .expect("known help topic");
        let separator = if item.syntax.is_empty() { "" } else { " " };
        let _ = writeln!(
            out,
            "proven {}{separator}{} [--app PATH] [--json] [--help]\n\n{}",
            item.name, item.syntax, item.summary
        );
    } else {
        out.push_str("proven COMMAND [OPTIONS]\n\n");
        for item in USAGE {
            let _ = writeln!(out, "  {:12}  {}", item.name, item.summary);
        }
    }
    out.push_str(
        "\n--app PATH  Use this application directory. For new, use it as the parent directory.\n",
    );
    out.push_str(
        "--json      Emit one JSON object. Dev emits one per event. MCP always uses JSON-RPC.\n",
    );
    out.push_str("--help      Print usage without opening a project or executing tools.\n");
    out.push_str("\nFor commands with --run-id, PROVEN_RUN_ID may supply the same ID. Conflicting IDs are rejected.\n");
    out.push_str("Exit codes  0 success, 2 usage or manifest, 3 policy or freshness, 4 open proof, 5 failed test or mutation, 6 tool error.\n");
    out.push_str("Multiple errors use the first applicable code in the order 6, 3, 2, 4, 5.");
    let mut result = Reply::new("HELP");
    result.data.insert("help".into(), out.into());
    result
}

fn usage(message: impl Into<String>) -> Diagnostic {
    Diagnostic::error(
        2,
        "usage",
        "INVALID_ARGUMENT",
        message,
        "Run proven --help or proven COMMAND --help.",
    )
}

#[derive(Default)]
struct Arguments {
    operands: Vec<String>,
    flags: BTreeMap<String, String>,
    errors: Vec<Diagnostic>,
}

impl Arguments {
    fn read(args: impl IntoIterator<Item = OsString>) -> Self {
        let mut result = Self::default();
        let mut args = args
            .into_iter()
            .filter_map(|s| {
                s.into_string()
                    .map_err(|_| result.errors.push(usage("Arguments must be UTF-8.")))
                    .ok()
            })
            .collect::<Vec<_>>()
            .into_iter()
            .peekable();
        while let Some(arg) = args.next() {
            if !arg.starts_with('-') {
                result.operands.push(arg);
                continue;
            }
            let (flag, inline) = arg
                .split_once('=')
                .map_or((arg.as_str(), None), |(k, v)| (k, Some(v.to_owned())));
            let value = match flag {
                "--help" | "--json" | "--strict" | "--check" | "--background" => {
                    if inline.is_some() {
                        result.errors.push(usage(format!("{flag} takes no value.")));
                    }
                    String::new()
                }
                "--app" | "--run-id" | "--only" | "--suite" | "--operation" | "--index"
                | "--status" | "--cancel" | "--worker" => {
                    match inline.or_else(|| args.next_if(|item| !item.starts_with('-'))) {
                        Some(value)
                            if !value.is_empty() && !value.chars().any(char::is_control) =>
                        {
                            value
                        }
                        _ => {
                            result
                                .errors
                                .push(usage(format!("Missing or invalid value for {flag}.")));
                            String::new()
                        }
                    }
                }
                _ => {
                    result.errors.push(usage("Unknown command-line option."));
                    continue;
                }
            };
            if let Some(previous) = result.flags.insert(flag.into(), value.clone()) {
                result
                    .errors
                    .push(usage(format!("Repeated option {flag}.")));
                if flag == "--run-id" && previous != value {
                    result.errors.push(conflict());
                }
            }
        }
        result
    }

    fn run_id(&mut self, env: Option<OsString>) -> String {
        let cli = self.flags.get("--run-id");
        if let (Some(a), Some(b)) = (cli, &env)
            && b.to_str() != Some(a.as_str())
        {
            let mut issue = conflict();
            if valid_id(a) {
                issue.facts.push(format!("--run-id={a}"));
            }
            if let Some(value) = b.to_str().filter(|v| valid_id(v)) {
                issue.facts.push(format!("PROVEN_RUN_ID={value}"));
            }
            self.errors.push(issue);
        }
        match cli.map(String::as_str).or_else(|| env.as_deref()?.to_str()) {
            Some(value) if valid_id(value) => value.to_owned(),
            Some(_) => {
                self.errors.push(Diagnostic::policy(
                    "INVALID_RUN_ID",
                    "The run ID is not a single safe identifier.",
                ));
                String::new()
            }
            None => {
                self.errors
                    .push(usage("This command needs --run-id ID or PROVEN_RUN_ID."));
                String::new()
            }
        }
    }
}

fn conflict() -> Diagnostic {
    Diagnostic::policy(
        "RUN_CONFLICT",
        "The supplied run IDs disagree. Use one controller-issued run ID.",
    )
}

/// Parse arguments after argv[0]. The environment is an explicit input.
/// No filesystem lookup or authorization is performed here.
pub fn parse(
    args: impl IntoIterator<Item = OsString>,
    run: Option<OsString>,
) -> Result<Cli, Vec<Diagnostic>> {
    let mut args = Arguments::read(args);
    let json = args.flags.contains_key("--json");
    let app = args
        .flags
        .get("--app")
        .map_or_else(|| PathBuf::from("."), PathBuf::from);
    let help = args.flags.contains_key("--help");
    let topic = args.operands.first().cloned();
    let name = topic.as_deref().unwrap_or("");
    let usage_row = USAGE.iter().find(|item| item.name == name);
    if usage_row.is_none() && !(help && topic.is_none()) {
        args.errors.push(usage("Expected a supported command."));
    }
    if args.operands.len() > if name == "new" { 2 } else { 1 } {
        args.errors.push(usage("Unexpected positional arguments."));
    }
    for option in args.flags.keys() {
        if !matches!(option.as_str(), "--app" | "--help" | "--json")
            && !usage_row.is_some_and(|item| item.options.contains(&option.as_str()))
        {
            args.errors
                .push(usage(format!("This command does not accept {option}.")));
        }
    }
    let command = if help {
        Command::Help { topic }
    } else {
        match name {
            "new" => {
                let name = args.operands.get(1).cloned().unwrap_or_default();
                if !valid_id(&name) {
                    args.errors.push(usage("Use a single project name starting with a letter or digit and containing only ASCII letters, digits, dots, hyphens or underscores."));
                }
                Command::New { name }
            }
            "check" => {
                let only = args.flags.get("--only").cloned();
                if only.as_ref().is_some_and(|x| !valid_symbol(x, true)) {
                    args.errors
                        .push(usage("Invalid verifier prefix for --only."));
                }
                Command::Check { only }
            }
            "prove" => {
                let mut actions = Vec::new();
                if args.flags.contains_key("--background") {
                    actions.push(BackgroundAction::Start);
                }
                for (flag, make) in [
                    (
                        "--status",
                        BackgroundAction::Status as fn(String) -> BackgroundAction,
                    ),
                    ("--cancel", BackgroundAction::Cancel),
                    ("--worker", BackgroundAction::Worker),
                ] {
                    if let Some(id) = args.flags.get(flag) {
                        if !valid_id(id) {
                            args.errors.push(usage("Invalid background job ID."));
                        }
                        actions.push(make(id.clone()));
                    }
                }
                if actions.len() > 1 {
                    args.errors
                        .push(usage("Select one background proof action."));
                }
                match actions.pop() {
                    Some(action) => Command::Background { action },
                    None => Command::Prove,
                }
            }
            "build" => Command::Build,
            "dev" => Command::Dev,
            "test" => {
                let suite = args.flags.get("--suite").cloned();
                if suite.as_ref().is_some_and(|x| !valid_id(x)) {
                    args.errors.push(usage("Invalid test suite ID."));
                }
                Command::Test {
                    run_id: args.run_id(run),
                    suite,
                }
            }
            "mutate" => Command::Mutate {
                run_id: args.run_id(run),
            },
            "openapi" => Command::Openapi {
                check: args.flags.contains_key("--check"),
            },
            "report" => Command::Report {
                run_id: args.run_id(run),
                strict: args.flags.contains_key("--strict"),
            },
            "describe" => Command::Describe,
            "contracts" => {
                let operation_id = args.flags.get("--operation").cloned();
                if operation_id
                    .as_ref()
                    .is_some_and(|x| !valid_symbol(x, false))
                {
                    args.errors.push(usage("Invalid operation ID."));
                }
                Command::Contracts { operation_id }
            }
            "goals" => Command::Goals {
                run_id: args.run_id(run),
            },
            "explain" => {
                let index = args
                    .flags
                    .get("--index")
                    .and_then(|n| n.parse::<u32>().ok())
                    .unwrap_or_else(|| {
                        args.errors.push(usage(
                            "Supply a zero-based diagnostic index with --index N.",
                        ));
                        0
                    });
                Command::Explain {
                    run_id: args.run_id(run),
                    index: index as usize,
                }
            }
            "read-report" => Command::ReadReport {
                run_id: args.run_id(run),
            },
            "mcp" => Command::Mcp,
            _ => return Err(args.errors),
        }
    };
    if args.errors.is_empty() {
        Ok(Cli { app, json, command })
    } else {
        Err(args.errors)
    }
}

pub(super) fn execute(
    engine: &mut impl Engine,
    args: Vec<OsString>,
    env: Option<OsString>,
    output: &mut dyn io::Write,
) -> io::Result<u8> {
    let started = Instant::now();
    let json = args.iter().any(|arg| arg == "--json");
    let cli = match parse(args.iter().cloned(), env.clone()) {
        Ok(cli) => cli,
        Err(errors) => {
            let parsed = Arguments::read(args);
            let strict = parsed.operands.first().is_some_and(|s| s == "report")
                && parsed.flags.contains_key("--strict")
                && !parsed.flags.contains_key("--help");
            let reply = if strict {
                let app = parsed
                    .flags
                    .get("--app")
                    .map_or_else(|| PathBuf::from("."), PathBuf::from);
                let id = env
                    .as_deref()
                    .and_then(|v| v.to_str())
                    .filter(|s| valid_id(s))
                    .or_else(|| {
                        parsed
                            .flags
                            .get("--run-id")
                            .map(String::as_str)
                            .filter(|s| valid_id(s))
                    });
                let mut rejection = engine.refused_report(&app, id, errors.clone());
                if rejection.exit_code() == 0 {
                    rejection = Reply::failure(errors);
                }
                rejection
            } else {
                Reply::failure(errors)
            };
            reply.write(
                output,
                if strict { "report" } else { "usage" },
                json,
                started.elapsed(),
            )?;
            return Ok(reply.exit_code());
        }
    };
    let command = cli.command.name();
    let reply = match cli.command {
        Command::Help { topic } => help(topic.as_deref()),
        Command::Mcp => {
            serve(engine, cli.app, io::BufReader::new(io::stdin()), output)?;
            return Ok(0);
        }
        cmd => {
            let dev = matches!(cmd, Command::Dev);
            let request = Request {
                app: cli.app,
                command: cmd,
                client: Client::Cli,
            };
            let mut events = |reply: &Reply| {
                if !dev {
                    return Err(io::Error::other("Only dev can emit events"));
                }
                reply.write(output, command, json, started.elapsed())
            };
            engine.invoke(&request, &Control::new(None), &mut events)
        }
    };
    reply.write(output, command, json, started.elapsed())?;
    Ok(reply.exit_code())
}

/// Main entry point. The engine is lazy so help and malformed arguments
/// work on an empty machine, before project or SDK discovery.
pub fn run_cli(engine: &mut impl Engine) -> u8 {
    match execute(
        engine,
        std::env::args_os().skip(1).collect(),
        std::env::var_os("PROVEN_RUN_ID"),
        &mut io::stdout().lock(),
    ) {
        Ok(status) => status,
        Err(error) => {
            eprintln!(
                "Unable to complete the interface stream ({:?}).",
                error.kind()
            );
            6
        }
    }
}
