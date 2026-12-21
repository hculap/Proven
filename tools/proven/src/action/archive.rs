//! Reconcile the process envelope, Build Event Protocol stream, graph,
//! execution results and archived ELF under one trusted invocation.
use super::{Digests, Execution, Plan, bad, check, direct_file, graph, is_digest};
use crate::integrity::{digest, file_digest};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Invocation {
    pub workspace: String,
    pub invocation_id: String,
    pub bazel: String,
    pub start: String,
    pub finish: String,
    pub status: String,
}

/// Independently reconstructed receipt. Its JSON representation uses the
/// same flattened fields as the operator's archived binding.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Binding {
    #[serde(flatten)]
    pub invocation: Invocation,
    #[serde(flatten)]
    pub execution: Execution,
    pub target: String,
    pub compiler_sha256: String,
    pub archived_sha256: String,
    pub sources: Digests,
    pub exclusions: BTreeMap<&'static str, &'static [&'static str]>,
    pub axioms: Vec<String>,
    pub justification: &'static str,
    pub logs: Digests,
}

impl Binding {
    /// Compare a previously recorded JSON binding to this reconstruction.
    /// Supply the expected raw file digest from an authenticated external
    /// manifest. Never use a digest from the file or directory under review.
    pub fn verify_seal(&self, path: &Path, trusted_sha256: &str) -> io::Result<()> {
        let mut bytes = Vec::new();
        direct_file(path)?.read_to_end(&mut bytes)?;
        check(
            is_digest(trusted_sha256) && digest(&bytes) == trusted_sha256,
            "binding seal mismatch",
        )?;
        let saved: serde_json::Value = serde_json::from_slice(&bytes)?;
        check(
            saved == serde_json::to_value(self)?,
            "stale binding or mixed proof evidence",
        )
    }
}

// Parsing directly into BTreeMap silently overwrites duplicate paths. A
// pre-build source list must identify exactly one digest for each input.
pub(super) struct SourceManifest;
impl<'de> serde::de::Visitor<'de> for SourceManifest {
    type Value = Digests;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a source digest map")
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Digests, A::Error> {
        let mut out = Digests::new();
        while let Some((path, hash)) = map.next_entry()? {
            if out.insert(path, hash).is_some() {
                return Err(serde::de::Error::custom("duplicate source entry"));
            }
        }
        Ok(out)
    }
}

fn source_manifest(path: &Path) -> io::Result<Digests> {
    let mut input = serde_json::Deserializer::from_reader(BufReader::new(direct_file(path)?));
    let sources = serde::Deserializer::deserialize_map(&mut input, SourceManifest)?;
    input.end()?;
    Ok(sources)
}

// Both Bazel's protobuf timestamps and the controller use UTC. Compare
// calendar fields with normalized fractional seconds. Never compare the raw
// strings (the two producers emit different precision and UTC suffixes).
pub(super) fn utc(value: &str) -> io::Result<[u32; 7]> {
    let invalid = || bad(format!("invalid UTC timestamp {value}"));
    let text = value
        .strip_suffix('Z')
        .or_else(|| value.strip_suffix("+00:00"))
        .ok_or_else(invalid)?;
    let (main, fraction) = match text.split_once('.') {
        Some((main, f))
            if !f.is_empty() && f.len() <= 9 && f.bytes().all(|c| c.is_ascii_digit()) =>
        {
            (main, f)
        }
        None => (text, ""),
        _ => return Err(invalid()),
    };
    if main.len() != 19
        || !main.is_ascii()
        || &main[4..5] != "-"
        || &main[7..8] != "-"
        || &main[10..11] != "T"
        || &main[13..14] != ":"
        || &main[16..17] != ":"
    {
        return Err(invalid());
    }
    let digits = |s: &str| -> io::Result<u32> {
        if !s.bytes().all(|c| c.is_ascii_digit()) {
            return Err(invalid());
        }
        s.parse::<u32>().map_err(|_| invalid())
    };
    let year = digits(&main[..4])?;
    let month = digits(&main[5..7])?;
    let day = digits(&main[8..10])?;
    let hour = digits(&main[11..13])?;
    let minute = digits(&main[14..16])?;
    let second = digits(&main[17..])?;
    let nanos = digits(&format!("{fraction:0<9}"))?;
    let days = match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return Err(invalid()),
    };
    if year == 0 || day == 0 || day > days || hour > 23 || minute > 59 || second > 59 {
        return Err(invalid());
    }
    Ok([year, month, day, hour, minute, second, nanos])
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Start {
    uuid: String,
    start_time: String,
    command: String,
    build_tool_version: String,
    workspace_directory: String,
    working_directory: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Finish {
    // Bazel omits false proto3 bool fields on failed builds.
    #[serde(default)]
    overall_success: bool,
    exit_code: Status,
    finish_time: String,
}

#[derive(Deserialize)]
struct Status {
    name: String,
    #[serde(default)]
    code: i32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Structured {
    #[serde(default)]
    command_line_label: String,
    #[serde(default)]
    sections: Vec<Section>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Section {
    section_label: String,
    chunk_list: Option<Chunks>,
    option_list: Option<Options>,
}

#[derive(Deserialize)]
struct Chunks {
    #[serde(default)]
    chunk: Vec<String>,
}

#[derive(Deserialize)]
struct Options {
    #[serde(default)]
    option: Vec<Arg>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Arg {
    // The original startup line contains only combinedForm entries.
    // A named option is still mandatory on the canonical command line.
    #[serde(default)]
    option_name: String,
    #[serde(default)]
    option_value: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Event {
    id: EventId,
    started: Option<Start>,
    finished: Option<Finish>,
    structured_command_line: Option<Structured>,
    completed: Option<Completed>,
    #[serde(default)]
    last_message: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EventId {
    started: Option<serde::de::IgnoredAny>,
    build_finished: Option<serde::de::IgnoredAny>,
    structured_command_line: Option<Structured>,
    target_completed: Option<Target>,
}

#[derive(Deserialize)]
struct Target {
    label: String,
    configuration: Configuration,
}

#[derive(Deserialize)]
struct Configuration {
    id: String,
}

#[derive(Deserialize)]
struct Completed {
    #[serde(default)]
    success: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Outcome {
    Success,
    Failure,
}

impl Outcome {
    fn code(self) -> i32 {
        i32::from(self == Self::Failure)
    }

    fn name(self) -> &'static str {
        match self {
            Self::Success => "SUCCESS",
            Self::Failure => "BUILD_FAILURE",
        }
    }
}

pub(super) fn path_text(path: &Path) -> io::Result<&str> {
    path.to_str()
        .filter(|s| path.is_absolute() && !s.chars().any(char::is_control))
        .ok_or_else(|| bad("expected absolute controller path"))
}

fn uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_digit() || (b'a'..=b'f').contains(&c)
            }
        })
}

pub(super) struct Request<'a> {
    pub command: &'a str,
    pub targets: &'a [String],
    pub checksum: &'a str,
    pub cache: Option<&'a str>,
}

fn canonical(line: Structured, request: &Request<'_>, id: &str, original: &Path) -> io::Result<()> {
    let mut sections = BTreeMap::new();
    for section in line.sections {
        check(
            sections
                .insert(section.section_label.clone(), section)
                .is_none(),
            "duplicate command-line section",
        )?;
    }
    let command = [request.command.to_owned()];
    for (name, value) in [
        ("command", command.as_slice()),
        ("residual", request.targets),
    ] {
        let chunks = sections
            .get(name)
            .and_then(|s| s.chunk_list.as_ref())
            .ok_or_else(|| bad("missing command section"))?;
        check(
            chunks.chunk == value,
            format!("unexpected canonical {name}"),
        )?;
    }
    let options = sections
        .remove("command options")
        .and_then(|s| s.option_list)
        .ok_or_else(|| bad("missing canonical options"))?;
    let mut args = BTreeMap::<String, Vec<String>>::new();
    for opt in options.option {
        check(!opt.option_name.is_empty(), "unnamed canonical option")?;
        args.entry(opt.option_name)
            .or_default()
            .push(opt.option_value);
    }
    check(
        args.get("define")
            .is_some_and(|v| !v.is_empty() && v.iter().all(|p| p == "checked=off")),
        "expected checked=off",
    )?;
    if let Some(cache) = request.cache {
        check(
            args.remove("disk_cache").is_some_and(|v| v == [cache]),
            "unapproved upstream cache",
        )?;
    }
    if request.command == "test" {
        check(
            args.get("cache_test_results").is_some_and(|v| v == &["0"])
                && args.get("test_output").is_some_and(|v| v == &["all"]),
            "expected uncached tests with full output",
        )?;
    }
    for name in [
        "output_groups",
        "disk_cache",
        "remote_cache",
        "remote_executor",
        "aspects",
        "action_env",
        "run_under",
        "test_filter",
        "test_arg",
        "test_env",
        "runs_per_test",
    ] {
        check(
            !args.contains_key(name),
            format!("unexpected build option {name}"),
        )?;
    }
    check(
        args.get("run_validations")
            .is_none_or(|v| v.iter().all(|s| matches!(s.as_str(), "1" | "true"))),
        "disabled validation",
    )?;
    let execution_log = original.join("spawns.json");
    let build_events = original.join("events.jsonl");
    for (name, wanted) in [
        ("invocation_id", id),
        ("lockfile_mode", "error"),
        ("execution_log_json_file", path_text(&execution_log)?),
        ("build_event_json_file", path_text(&build_events)?),
    ] {
        check(
            args.get(name).is_some_and(|v| v.as_slice() == [wanted]),
            format!("unexpected or missing {name}"),
        )?;
    }
    Ok(())
}

pub(super) fn events(
    path: &Path,
    request: &Request<'_>,
    original: &Path,
    outcome: Outcome,
) -> io::Result<Invocation> {
    let (mut begin, mut end, mut command) = (None, None, None);
    let mut missing: BTreeSet<_> = request.targets.iter().collect();
    let mut last = false;
    for line in BufReader::new(direct_file(path)?).lines() {
        check(!last, "trailing build events")?;
        let event: Event = serde_json::from_str(&line?)?;
        last = event.last_message;
        check(
            event.id.started.is_some() == event.started.is_some()
                && event.id.build_finished.is_some() == event.finished.is_some()
                && event
                    .id
                    .structured_command_line
                    .as_ref()
                    .is_some_and(|v| v.command_line_label == "canonical")
                    == event
                        .structured_command_line
                        .as_ref()
                        .is_some_and(|v| v.command_line_label == "canonical"),
            "inconsistent build event identity",
        )?;
        if let Some(start) = event.started {
            check(
                begin.replace(start).is_none() && end.is_none(),
                "multiple or out-of-order invocations",
            )?;
        }
        if let Some(finish) = event.finished {
            check(
                end.replace(finish).is_none() && missing.is_empty(),
                "multiple or premature completions",
            )?;
        }
        if let Some(cmd) = event.structured_command_line
            && cmd.command_line_label == "canonical"
        {
            check(
                command.replace(cmd).is_none(),
                "multiple canonical commands",
            )?;
        }
        if let Some(target) = event.id.target_completed {
            check(
                missing.remove(&target.label)
                    && begin.is_some()
                    && target.configuration.id == request.checksum
                    && event
                        .completed
                        .is_some_and(|c| c.success == (outcome == Outcome::Success)),
                "failed, duplicate or wrong target completion",
            )?;
        }
    }
    check(
        last && missing.is_empty(),
        "truncated build events or missing target",
    )?;
    let start = begin.ok_or_else(|| bad("missing Bazel invocation"))?;
    let finish = end.ok_or_else(|| bad("missing Bazel completion"))?;
    check(
        finish.overall_success == (outcome == Outcome::Success)
            && finish.exit_code.name == outcome.name()
            && finish.exit_code.code == outcome.code(),
        "unexpected build outcome",
    )?;
    check(
        start.command == request.command
            && start.build_tool_version == "9.3.1"
            && uuid(&start.uuid)
            && start.working_directory == start.workspace_directory,
        "unexpected builder, directory or invocation",
    )?;
    canonical(
        command.ok_or_else(|| bad("missing canonical command"))?,
        request,
        &start.uuid,
        original,
    )?;
    Ok(Invocation {
        workspace: start.workspace_directory,
        invocation_id: start.uuid,
        bazel: start.build_tool_version,
        start: start.start_time,
        finish: finish.finish_time,
        status: finish.exit_code.name,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Measurement {
    pub start: String,
    pub end: String,
    exit_code: i32,
    timeout: bool,
    log_sha256: String,
    stdout_sha256: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Command {
    argv: Vec<String>,
    cwd: String,
    stdin_sha256: Option<String>,
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> io::Result<T> {
    Ok(serde_json::from_reader(BufReader::new(direct_file(path)?))?)
}

pub(super) fn measured(
    bundle: &Path,
    logs: &Digests,
    kind: &str,
    workspace: &str,
    expected: &[String],
    outcome: Outcome,
) -> io::Result<Measurement> {
    let mut code = String::new();
    direct_file(&bundle.join(format!("{kind}.exit")))?.read_to_string(&mut code)?;
    let command: Command = read_json(&bundle.join(format!("{kind}.command.json")))?;
    let result: Measurement = read_json(&bundle.join(format!("{kind}.metrics.json")))?;
    check(
        command.argv == expected && command.cwd == workspace && command.stdin_sha256.is_none(),
        format!("different {kind} command or workspace"),
    )?;
    let stdout = match kind {
        "analysis" => Some(&logs["aquery.json"]),
        "program-graph" => Some(&logs["program.json"]),
        "tests-graph" => Some(&logs["tests.json"]),
        #[cfg(test)]
        "record-graph" => Some(&logs["record.json"]),
        _ => None,
    };
    check(
        code.trim() == outcome.code().to_string()
            && result.exit_code == outcome.code()
            && !result.timeout
            && result.log_sha256 == logs[&format!("{kind}.log")]
            && result.stdout_sha256.as_ref() == stdout,
        format!("failed or inconsistent {kind} record"),
    )?;
    Ok(result)
}

pub(super) fn archive_elf(path: &Path, expected: &str) -> io::Result<()> {
    // M0 archives use copyfile, so the verified bytes need not yet have
    // executable permission. Check the mode separately at launch time.
    let mut header = [0; 64];
    direct_file(path)?.read_exact(&mut header)?;
    check(
        header.starts_with(b"\x7fELF\x02\x01\x01")
            && matches!(header[16..20], [2 | 3, 0, 62, 0])
            && header[20..24] == [1, 0, 0, 0]
            && header[52..54] == [64, 0],
        format!("expected x86-64 ELF at {}", path.display()),
    )?;
    check(
        file_digest(path)? == expected,
        format!("wrong archived bytes at {}", path.display()),
    )
}

const LOGS: [&str; 11] = [
    "aquery.json",
    "events.jsonl",
    "spawns.json",
    "build.exit",
    "build.log",
    "sources.json",
    "analysis.log",
    "analysis.command.json",
    "analysis.metrics.json",
    "build.command.json",
    "build.metrics.json",
];

pub(super) struct Build {
    pub plan: Plan,
    pub invocation: Invocation,
    pub sources: Digests,
    pub logs: Digests,
}

/// Validate exactly the same configuration, process, timestamps and sources
/// for a successful verdict and for an expected failed mutation build.
pub(super) fn build(
    root: &Path,
    bundle: &Path,
    target: &str,
    compiler_sha256: &str,
    original: Option<(&Path, &Path)>,
    outcome: Outcome,
) -> io::Result<Build> {
    check(is_digest(compiler_sha256), "untrusted compiler digest")?;
    check(
        bundle.symlink_metadata()?.is_dir(),
        "expected direct build bundle",
    )?;
    let (workspace, folder) = match original {
        Some((w, b)) => (w.to_owned(), b.to_owned()),
        None => (root.canonicalize()?, bundle.canonicalize()?),
    };
    let mut logs = Digests::new();
    for name in LOGS {
        logs.insert(name.to_owned(), file_digest(&bundle.join(name))?);
    }
    let plan = Plan::parse(&std::fs::read(bundle.join("aquery.json"))?, target)?;
    let request = Request {
        command: "build",
        targets: &[target.to_owned()],
        checksum: &plan.checksum,
        cache: None,
    };
    let invocation = events(&bundle.join("events.jsonl"), &request, &folder, outcome)?;
    check(
        invocation.workspace == path_text(&workspace)?,
        "different execution workspace",
    )?;
    let command = |mode: &str| {
        [
            "bazel",
            "--nosystem_rc",
            "--nohome_rc",
            "--batch",
            mode,
            "--define",
            "checked=off",
            "--lockfile_mode=error",
            "--jobs=4",
        ]
        .map(str::to_owned)
        .to_vec()
    };
    let mut query = command("aquery");
    query.extend(
        [
            "--include_commandline",
            "--include_param_files",
            "--output=jsonproto",
        ]
        .map(str::to_owned),
    );
    query.push(format!("deps({target})"));
    let mut build = command("build");
    build.extend([
        format!("--invocation_id={}", invocation.invocation_id),
        format!(
            "--execution_log_json_file={}",
            folder.join("spawns.json").display()
        ),
        format!(
            "--build_event_json_file={}",
            folder.join("events.jsonl").display()
        ),
        target.to_owned(),
    ]);
    let analysis = measured(
        bundle,
        &logs,
        "analysis",
        &invocation.workspace,
        &query,
        Outcome::Success,
    )?;
    let process = measured(
        bundle,
        &logs,
        "build",
        &invocation.workspace,
        &build,
        outcome,
    )?;
    let lower = utc(&invocation.start)?;
    let upper = utc(&invocation.finish)?;
    check(
        utc(&analysis.start)? <= utc(&analysis.end)?
            && utc(&analysis.end)? <= utc(&process.start)?
            && utc(&process.start)? <= lower
            && lower <= upper
            && upper <= utc(&process.end)?,
        "analysis or events outside measured process lifetime",
    )?;
    let sources = plan.sources(root)?;
    let manifest = source_manifest(&bundle.join("sources.json"))?;
    check(manifest == sources, "source manifest changed")?;
    Ok(Build {
        plan,
        invocation,
        sources,
        logs,
    })
}

/// Reconstruct the binding from the immutable source root and build bundle.
/// For live checks use `None`. For an archived run the operator supplies the
/// original absolute worker workspace and bundle paths from an independent
/// receipt. Never infer these from the command records under review.
pub fn audit(
    root: &Path,
    bundle: &Path,
    target: &str,
    compiler_sha256: &str,
    original: Option<(&Path, &Path)>,
) -> io::Result<Binding> {
    let Build {
        plan,
        invocation,
        sources,
        logs,
    } = build(
        root,
        bundle,
        target,
        compiler_sha256,
        original,
        Outcome::Success,
    )?;
    let lower = utc(&invocation.start)?;
    let upper = utc(&invocation.finish)?;
    let execution = plan.execution(&bundle.join("spawns.json"), &sources, compiler_sha256)?;
    for item in &execution.executed {
        let start = utc(&item.metrics.start_time)?;
        check(
            lower <= start && start <= upper,
            format!("execution outside invocation {}", item.output),
        )?;
    }
    let archived_sha256 = execution.verdict_sha256.clone();
    for name in ["program.verdict", "program"] {
        archive_elf(&bundle.join(name), &archived_sha256)?;
    }
    match bundle.join("program.verdict.axioms").symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
        Ok(_) => return Err(bad("unaccounted axiom list")),
    }
    Ok(Binding {
        invocation,
        execution,
        target: target.to_owned(),
        compiler_sha256: compiler_sha256.to_owned(),
        archived_sha256,
        sources,
        exclusions: graph::exclusions(),
        axioms: Vec::new(),
        justification: "No axiom flags in the pinned graph or executed Rattle actions. The pinned rule declares an axiom output only for nonempty declarations in an ordinary binary.",
        logs,
    })
}
