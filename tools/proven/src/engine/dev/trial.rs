use super::{
    Build, DevAttempt, DevDiagnostic, DevKind, diagnostics, fs, invoke::CommandResult, io, tools,
};
use crate::action::memory_notice;
use crate::engine::{bad, require};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader};
use std::path::Path;

// A completed Bazel build here creates the upstream trial *script*. Its
// success alone tells us nothing about the theorem process that follows.
fn script(
    directory: &Path,
    workspace: &Path,
    cmd: &CommandResult,
    name: &str,
    only: Option<&str>,
) -> io::Result<()> {
    let events = fs::File::open(directory.join("events.jsonl"))?;
    let label = format!("//app:{name}.dev");
    // Bazel redacts run arguments after the target, both on stderr and
    // in the canonical BEP residual. Check the real argv in memory too.
    let mut tail = vec![label.clone()];
    let residual = match only {
        Some(prefix) => {
            require(super::valid_prefix(prefix), "invalid trial prefix")?;
            tail.extend(["--".into(), "--only".into(), prefix.into()]);
            json!([label, "REDACTED"])
        }
        None => json!([label]),
    };
    require(
        cmd.argv.ends_with(&tail)
            && cmd.argv.iter().filter(|s| **s == label).count() == 1
            && cmd.argv.iter().filter(|s| *s == "--").count() == usize::from(only.is_some()),
        "different trial argv",
    )?;
    let mut canonical = false;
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
                    && start["uuid"] == cmd.invocation
                    && start["command"] == "run"
                    && start["workspaceDirectory"] == path
                    && start["workingDirectory"] == path
                    && start["buildToolVersion"]
                        == include_str!("../../../../../.bazelversion").trim(),
                "different development invocation",
            )?;
            started = true;
        }
        let line = &event["structuredCommandLine"];
        let id = &event["id"]["structuredCommandLine"]["commandLineLabel"];
        if id == "canonical" || line["commandLineLabel"] == "canonical" {
            require(
                !canonical && id == "canonical" && line["commandLineLabel"] == "canonical",
                "inconsistent development command",
            )?;
            let sections = line["sections"]
                .as_array()
                .ok_or_else(|| bad("missing command sections"))?;
            for (key, expected) in [("command", &json!(["run"])), ("residual", &residual)] {
                let mut entries = sections.iter().filter(|s| s["sectionLabel"] == key);
                require(
                    entries
                        .next()
                        .is_some_and(|s| s["chunkList"]["chunk"] == *expected)
                        && entries.next().is_none(),
                    "different development target or argument shape",
                )?;
            }
            canonical = true;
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
    require(
        last && finished && canonical,
        "incomplete development event log",
    )
}

fn observe(
    build: &Build<'_>,
    cmd: &CommandResult,
    attempt: &mut DevAttempt,
    measured_workspace: Option<&Path>,
    validation: bool,
) -> io::Result<()> {
    let folder = build
        .evidence
        .join(cmd.log.parent().ok_or_else(|| bad("missing trial log"))?);
    require(!cmd.timeout, "development trial timed out")?;
    require(
        matches!(cmd.code, 0 | 1),
        format!("abnormal development exit {}", cmd.code),
    )?;
    let name = if validation {
        format!("{}.tests", build.name)
    } else {
        build.name.to_owned()
    };
    if let Some(workspace) = measured_workspace {
        script(&folder, workspace, cmd, &name, attempt.only.as_deref())?;
    }
    let stdout = fs::read_to_string(folder.join("stdout"))?;
    let log = fs::read_to_string(build.evidence.join(&cmd.log))?;
    let args = attempt
        .only
        .as_deref()
        .map_or_else(String::new, |p| format!(" --only {p}"));
    let diagnostics;
    let stream = if measured_workspace.is_some() {
        let shown = if attempt.only.is_some() {
            " <args omitted>"
        } else {
            ""
        };
        let marker = format!(
            "INFO: Running command line: bazel-bin/app/{}.dev{shown}",
            name
        );
        require(
            log.lines()
                .filter(|s| s.starts_with("INFO: Running command line:"))
                .eq([&marker[..]])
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
        tail.strip_prefix("INFO: Build Event Protocol files produced successfully.\n")
            .unwrap_or(tail)
    } else {
        let (text, trace) = super::trace::split(&log);
        crate::engine::write_json(&folder.join("antt.json"), &trace)?;
        diagnostics = text;
        &diagnostics
    };
    // The launcher chose the number of jobs, so this notice has no recorded
    // argument to agree with. It says nothing about the theorem.
    let stream = match stream.split_once('\n') {
        Some((line, rest)) if memory_notice(line).is_some() => rest,
        _ => stream,
    };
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

pub(super) fn read(
    build: &Build<'_>,
    cmd: &CommandResult,
    only: Option<&str>,
    validation: bool,
) -> DevAttempt {
    read_at(build, cmd, only, build.workspace, validation)
}

fn read_at(
    build: &Build<'_>,
    cmd: &CommandResult,
    only: Option<&str>,
    measured_workspace: &Path,
    validation: bool,
) -> DevAttempt {
    observe_at(build, cmd, only, Some(measured_workspace), validation)
}

pub(super) fn incremental(
    build: &Build<'_>,
    cmd: &CommandResult,
    only: Option<&str>,
    validation: bool,
) -> DevAttempt {
    observe_at(build, cmd, only, None, validation)
}

fn observe_at(
    build: &Build<'_>,
    cmd: &CommandResult,
    only: Option<&str>,
    measured_workspace: Option<&Path>,
    validation: bool,
) -> DevAttempt {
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
    if let Err(e) = observe(build, cmd, &mut attempt, measured_workspace, validation) {
        attempt.diagnostics.push(DevDiagnostic::new(
            DevKind::ToolFailure,
            e.to_string(),
            Some(cmd.log.clone()),
        ));
    }
    attempt
}

#[test]
#[ignore = "uses the authenticated 50560709832 development captures"]
fn hosted_trial_messages() {
    use crate::engine::{Development, Tools, tests::dev_capture};
    for (name, kind) in [
        ("clean", None),
        ("filtered", None),
        ("missing", Some(DevKind::NoMatchingFunction)),
        ("term", Some(DevKind::RejectedProof)),
        ("record", Some(DevKind::RejectedProof)),
        ("open", Some(DevKind::OpenGoal)),
        ("unrecognized", Some(DevKind::Unrecognized)),
        ("truncated", Some(DevKind::OpenGoal)),
    ] {
        let (dir, request, mut command) = dev_capture(name);
        let inputs =
            serde_json::from_slice(&fs::read(dir.join("link/inputs.json")).unwrap()).unwrap();
        let build = Build {
            workspace: &dir.join("input"),
            home: &dir,
            evidence: &dir.join("link"),
            tools: Tools::Installed {
                sdk: &dir,
                manifest_sha256: "",
            },
            name: request["name"].as_str().unwrap(),
            compiler_sha256: request["compilerSha256"].as_str().unwrap(),
            library_lock: b"",
            cache_archive_sha256: None,
            inputs: &inputs,
        };
        let observed = Path::new(request["workspace"].as_str().unwrap());
        let only = request["only"].as_str();
        let entry = read_at(&build, &command, only, observed, false);
        let messages = &entry.diagnostics;
        assert_eq!(
            messages.first().map(|d| d.kind),
            kind,
            "{name} {:?}",
            messages.first()
        );
        assert!(messages.iter().all(|d| Some(d.kind) == kind));
        println!(
            "50560709832 {name} {:?} printed {} of {:?}",
            kind, entry.emitted, entry.reported
        );
        if name == "truncated" {
            assert!(entry.truncated);
            assert_eq!(entry.reported, Some(101));
            assert_eq!(entry.emitted, 100);
            let uncovered: Vec<_> = super::candidates(&build, only)
                .unwrap()
                .into_iter()
                .filter(|id| !messages.iter().any(|d| d.function.as_ref() == Some(id)))
                .collect();
            assert_eq!(uncovered, ["fragile_100"]);
        } else {
            assert!(!entry.truncated);
            let result = Development::finish(only, vec![], messages.clone(), 0);
            assert_eq!(request["expected"], result.exit_code());
        }
        let failure = |cmd: &CommandResult, prefix| {
            assert_eq!(
                read_at(&build, cmd, prefix, observed, false).diagnostics[0].kind,
                DevKind::ToolFailure
            );
        };
        failure(&command, Some("wrong_prefix"));
        command.timeout = true;
        failure(&command, only);
        command.timeout = false;
        command.invocation.push('0');
        failure(&command, only);
    }
}
