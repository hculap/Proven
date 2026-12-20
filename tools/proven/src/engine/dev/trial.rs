use super::{
    Build, DevAttempt, DevDiagnostic, DevKind, diagnostics, fs, invoke::CommandResult, io, tools,
};
use crate::engine::{bad, require};
use serde_json::Value;
use std::io::{BufRead, BufReader};
use std::path::Path;

// A completed Bazel build here creates the upstream trial *script*. Its
// success alone tells us nothing about the theorem process that follows.
fn script(directory: &Path, workspace: &Path, invocation: &str, name: &str) -> io::Result<()> {
    let events = fs::File::open(directory.join("events.jsonl"))?;
    let label = format!("//app:{name}.dev");
    let (mut started, mut target, mut finished, mut last) = (false, false, false, false);
    for line in BufReader::new(events).lines() {
        let event: Value = serde_json::from_str(&line?)?;
        require(
            !last && event["id"].is_object() && event.get("aborted").is_none(),
            "invalid or aborted development events",
        )?;
        if let Some(start) = event.get("started") {
            let path = tools::path(workspace)?;
            require(
                !started
                    && start["uuid"] == invocation
                    && start["command"] == "run"
                    && start["workspaceDirectory"] == path
                    && start["workingDirectory"] == path
                    && start["buildToolVersion"]
                        == include_str!("../../../../../.bazelversion").trim(),
                "different development invocation",
            )?;
            started = true;
        }
        if let Some(done) = event.get("completed") {
            require(
                started
                    && !target
                    && event["id"]["targetCompleted"]["label"] == label
                    && done["success"] == true,
                "unrelated or failed development target",
            )?;
            target = true;
        }
        if let Some(end) = event.get("finished") {
            require(
                target
                    && !finished
                    && end["overallSuccess"] == true
                    && end["exitCode"]["name"] == "SUCCESS"
                    && end["exitCode"].get("code").is_none_or(|value| value == 0),
                "failed development script build",
            )?;
            finished = true;
        }
        last = event["lastMessage"] == true;
    }
    require(last && finished, "incomplete development event log")
}

fn observe(build: &Build<'_>, cmd: &CommandResult, attempt: &mut DevAttempt) -> io::Result<()> {
    let folder = build
        .evidence
        .join(cmd.log.parent().ok_or_else(|| bad("missing trial log"))?);
    require(!cmd.timeout, "development trial timed out")?;
    require(
        matches!(cmd.code, 0 | 1),
        format!("abnormal development exit {}", cmd.code),
    )?;
    script(&folder, build.workspace, &cmd.invocation, build.name)?;
    let stdout = fs::read_to_string(folder.join("stdout"))?;
    let log = fs::read_to_string(build.evidence.join(&cmd.log))?;
    let args = attempt
        .only
        .as_deref()
        .map_or_else(String::new, |p| format!(" --only {p}"));
    let marker = format!(
        "INFO: Running command line: bazel-bin/app/{}.dev{args}",
        build.name
    );
    require(
        log.lines().filter(|s| *s == marker).count() == 1
            && log.contains("INFO: Build completed successfully")
            && !log
                .lines()
                .any(|s| s.starts_with("ERROR:") || s.starts_with("FAILED:")),
        "unconfirmed trial launch",
    )?;
    let (_, tail) = log
        .split_once(&format!("{marker}\n"))
        .ok_or_else(|| bad("missing trial output"))?;
    // The pinned Bazel emits its event-file announcement before exec.
    let stream = tail
        .strip_prefix("INFO: Build Event Protocol files produced successfully.\n")
        .unwrap_or(tail);
    if cmd.code == 0 {
        let given = if args.is_empty() {
            String::new()
        } else {
            format!(", given{args}")
        };
        require(
            stream.is_empty()
                && !log.lines().any(|s| s.starts_with("error:"))
                && stdout
                    == format!(
                        "{} passes its trial{given}. Only a build checks the rest, and gives a verdict.\n",
                        build.name
                    ),
            "missing or conflicting Rattle trial completion",
        )?;
        attempt.reported = Some(0);
        return Ok(());
    }
    diagnostics::parse(build, stream, attempt)?;
    require(stdout.is_empty(), "unexpected stdout on a failed trial")
}

pub(super) fn read(build: &Build<'_>, cmd: &CommandResult, only: Option<&str>) -> DevAttempt {
    let mut attempt = DevAttempt {
        invocation_id: cmd.invocation.clone(),
        only: only.map(String::from),
        log_ref: cmd.log.clone(),
        stdout_ref: cmd.log.with_file_name("stdout"),
        exit_code: cmd.code,
        timeout: cmd.timeout,
        reported: None,
        emitted: 0,
        truncated: false,
        diagnostics: vec![],
    };
    if let Err(e) = observe(build, cmd, &mut attempt) {
        attempt.diagnostics.push(DevDiagnostic::new(
            DevKind::ToolFailure,
            e.to_string(),
            Some(cmd.log.clone()),
        ));
    }
    attempt
}
