//! Validate the completed standard-library invocation. Bazel expands
//! @rattle in BEP target labels but preserves the user's residual argv.
use super::{BTreeMap, CommandResult, Deserialize, Invocation, Path, bad, fs, io, require};
use crate::action::progress::{Progress, ProgressId, Stream};
use crate::engine::{invoke::TARGETS, tools::path};
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader};

pub(super) fn stamp(value: &str) -> io::Result<(&str, u32)> {
    let text = value
        .strip_suffix('Z')
        .or_else(|| value.strip_suffix("+00:00"))
        .ok_or_else(|| bad("expected UTC timestamp"))?;
    let (main, fraction) = text.split_once('.').unwrap_or((text, "0"));
    require(
        main.len() == 19
            && main.bytes().enumerate().all(|(i, c)| match i {
                4 | 7 => c == b'-',
                10 => c == b'T',
                13 | 16 => c == b':',
                _ => c.is_ascii_digit(),
            })
            && (1..=9).contains(&fraction.len())
            && fraction.bytes().all(|c| c.is_ascii_digit()),
        "invalid event timestamp",
    )?;
    let ns = format!("{fraction:0<9}")
        .parse()
        .map_err(|_| bad("invalid timestamp precision"))?;
    Ok((main, ns))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CommandLine {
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
    option: Vec<Flag>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Flag {
    #[serde(default)]
    option_name: String,
    #[serde(default)]
    option_value: String,
}

fn canonical(line: CommandLine, command: &CommandResult) -> io::Result<()> {
    let mut sections = BTreeMap::new();
    for section in line.sections {
        require(
            sections
                .insert(section.section_label.clone(), section)
                .is_none(),
            "repeated upstream command section",
        )?;
    }
    for (name, expected) in [("command", &["build"][..]), ("residual", &TARGETS[..])] {
        require(
            sections
                .remove(name)
                .and_then(|s| s.chunk_list)
                .is_some_and(|s| s.chunk == expected),
            "unexpected upstream targets",
        )?;
    }
    let mut options = BTreeMap::<String, Vec<String>>::new();
    for flag in sections
        .remove("command options")
        .and_then(|s| s.option_list)
        .ok_or_else(|| bad("missing upstream options"))?
        .option
    {
        require(!flag.option_name.is_empty(), "unnamed upstream option")?;
        options
            .entry(flag.option_name)
            .or_default()
            .push(flag.option_value);
    }
    require(
        options.get("define").is_some_and(|items| {
            !items.is_empty() && items.iter().all(|item| item == "checked=off")
        }),
        "upstream verification mode",
    )?;
    for key in [
        "invocation_id",
        "lockfile_mode",
        "jobs",
        "execution_log_json_file",
        "build_event_json_file",
        "disk_cache",
    ] {
        let expected = command
            .argv
            .iter()
            .find_map(|s| s.strip_prefix(&format!("--{key}=")));
        let matches = match expected {
            Some(value) => options.get(key).is_some_and(|v| v == &[value]),
            None => key == "disk_cache" && !options.contains_key(key),
        };
        require(matches, format!("inconsistent upstream {key}"))?;
    }
    for key in [
        "remote_cache",
        "remote_executor",
        "run_validations",
        "output_groups",
        "override_module",
        "override_repository",
        "action_env",
        "aspects",
        "run_under",
    ] {
        require(
            !options.contains_key(key),
            format!("untrusted upstream option {key}"),
        )?;
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Start {
    uuid: String,
    command: String,
    start_time: String,
    workspace_directory: String,
    working_directory: String,
    build_tool_version: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Finish {
    overall_success: bool,
    exit_code: Code,
    finish_time: String,
}
#[derive(Deserialize)]
struct Code {
    name: String,
    #[serde(default)]
    code: i32,
}
#[derive(Deserialize)]
struct Configuration {
    id: String,
}
#[derive(Deserialize)]
struct Target {
    label: String,
    configuration: Configuration,
}
#[derive(Deserialize)]
struct Completed {
    success: bool,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Id {
    target_completed: Option<Target>,
    progress: Option<ProgressId>,
    started: Option<serde::de::IgnoredAny>,
    build_finished: Option<serde::de::IgnoredAny>,
    structured_command_line: Option<LineId>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LineId {
    #[serde(default)]
    command_line_label: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Event {
    id: Id,
    #[serde(default)]
    children: Vec<Id>,
    started: Option<Start>,
    finished: Option<Finish>,
    progress: Option<Progress>,
    completed: Option<Completed>,
    structured_command_line: Option<CommandLine>,
    action: Option<serde::de::IgnoredAny>,
    aborted: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    last_message: bool,
}

pub(super) fn read(
    dir: &Path,
    workspace: &Path,
    command: &CommandResult,
    checksum: &str,
) -> io::Result<Invocation> {
    let mut missing = BTreeSet::from([
        "@@rattle+//library/std:std",
        "@@rattle+//bazel:checked_linux_logic",
    ]);
    let (mut begin, mut end, mut last, mut canonical_seen) = (None, None, false, false);
    let mut stream = Stream::default();
    for line in BufReader::new(fs::File::open(dir.join("events.jsonl"))?).lines() {
        let e: Event = serde_json::from_str(&line?)?;
        require(
            !last
                && e.aborted.is_none()
                && e.action.is_none()
                && e.id.started.is_some() == e.started.is_some()
                && e.id.build_finished.is_some() == e.finished.is_some()
                && e.id.progress.is_some() == e.progress.is_some()
                && e.id.target_completed.is_some() == e.completed.is_some()
                && e.id
                    .structured_command_line
                    .as_ref()
                    .is_some_and(|l| l.command_line_label == "canonical")
                    == e.structured_command_line
                        .as_ref()
                        .is_some_and(|l| l.command_line_label == "canonical"),
            "unexpected upstream event",
        )?;
        last = e.last_message;
        if let Some(start) = e.started {
            require(
                begin.replace(start).is_none() && end.is_none(),
                "repeated upstream start",
            )?;
        }
        if let Some(line) = e.structured_command_line
            && line.command_line_label == "canonical"
        {
            require(!canonical_seen, "multiple upstream commands")?;
            canonical(line, command)?;
            canonical_seen = true;
        }
        stream.observe(
            e.id.started.is_some(),
            e.id.progress,
            e.progress,
            e.children.iter().filter_map(|child| child.progress),
        )?;
        if let (Some(target), Some(done)) = (e.id.target_completed, e.completed) {
            require(
                begin.is_some()
                    && done.success
                    && target.configuration.id == checksum
                    && missing.remove(target.label.as_str()),
                "failed or unrelated upstream target",
            )?;
        }
        if let Some(finish) = e.finished {
            require(
                missing.is_empty() && end.replace(finish).is_none(),
                "incomplete upstream targets",
            )?;
        }
    }
    let start = begin.ok_or_else(|| bad("missing upstream start"))?;
    let finish = end.ok_or_else(|| bad("missing upstream finish"))?;
    require(
        last && canonical_seen
            && start.command == "build"
            && start.uuid == command.invocation
            && start.working_directory == start.workspace_directory
            && start.workspace_directory == path(workspace)?
            && start.build_tool_version == "9.3.1"
            && finish.overall_success
            && finish.exit_code.code == 0
            && finish.exit_code.name == "SUCCESS"
            && stamp(&command.start)? <= stamp(&start.start_time)?
            && stamp(&start.start_time)? <= stamp(&finish.finish_time)?
            && stamp(&finish.finish_time)? <= stamp(&command.end)?,
        "different or incomplete upstream invocation",
    )?;
    let (progress, stdout) = stream.finish()?;
    require(stdout.is_empty(), "unexpected upstream stdout")?;
    let raw = fs::read_to_string(dir.join("upstream.log"))?;
    // The pinned Bazel emits its file receipt after closing the BEP
    // transports. Run 50571631514 also emitted one empty INFO line in
    // this interval. Match all actual events and the complete JVM prefix
    // byte-for-byte before considering either observed footer.
    let vm = "OpenJDK 64-Bit Server VM warning: Options -Xverify:none and -noverify were deprecated in JDK 13 and will likely be removed in a future release.\n";
    let tail = raw
        .strip_prefix(vm)
        .unwrap_or(&raw)
        .strip_prefix(&progress)
        .and_then(|s| s.strip_suffix("INFO: Build Event Protocol files produced successfully.\n"))
        .ok_or_else(|| bad("upstream process and events disagree"))?;
    require(
        (tail.is_empty() || (tail == "INFO: \n" && progress.ends_with("INFO: \n")))
            && progress.contains("INFO: Build completed successfully")
            && !progress
                .lines()
                .any(|line| line.starts_with("ERROR:") || line.starts_with("error:")),
        "unexpected upstream diagnostics",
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
