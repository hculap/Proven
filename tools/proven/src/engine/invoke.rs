//! Launch the actual pinned Bazel ELF, record its unmodified output and
//! measure the child process group without inheriting the caller environment.
use super::{
    Build, BuildError, LinkedProfile, Path, PathBuf, Poll, Stage, Tools, bad, check_control,
    create, directory, file_digest, fs, io, tools::path, write_json,
};
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub(super) const TARGETS: [&str; 2] =
    ["@rattle//library/std", "@rattle//bazel:checked_linux_logic"];
const SAMPLE: Duration = Duration::from_millis(200);
const MAXIMUM: u64 = 5400;

pub(super) struct CommandResult {
    pub stage: Stage,
    pub log: PathBuf,
    pub code: i32,
    pub timeout: bool,
    pub invocation: String,
    pub argv: Vec<String>,
    pub start: String,
    pub end: String,
}

impl CommandResult {
    /// The archive audit verifies argv independently. Bind its envelope
    /// to the current process including the launcher's exact environment.
    pub(super) fn program_envelope(&self, build: &Build<'_>) -> io::Result<Vec<u8>> {
        super::require(
            self.stage == Stage::Program && self.code == 1 && !self.timeout,
            "not a failed program command",
        )?;
        let mut bytes = serde_json::to_vec(&Envelope {
            argv: &self.argv,
            executable: &build.tools.bazel(),
            cwd: build.workspace,
            timeout_seconds: MAXIMUM,
            stdin_sha256: None,
            environment: &env_for(build)?,
        })?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    pub fn success(&self) -> Result<(), BuildError> {
        if self.code == 0 && !self.timeout {
            Ok(())
        } else {
            Err(self.error(format!("Bazel process exited with status {}", self.code)))
        }
    }

    pub fn error(&self, reason: impl ToString) -> BuildError {
        BuildError {
            stage: self.stage,
            log: Some(self.log.clone()),
            exit_code: Some(self.code),
            timeout: self.timeout,
            message: reason.to_string(),
            rejection: None,
        }
    }
}

pub(super) fn uuid() -> io::Result<String> {
    let mut random = [0_u8; 16];
    fs::File::open("/dev/urandom")?.read_exact(&mut random)?;
    random[6] = random[6] & 15 | 64;
    random[8] = random[8] & 63 | 128;
    let digits = format!("{:032x}", u128::from_be_bytes(random));
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &digits[..8],
        &digits[8..12],
        &digits[12..16],
        &digits[16..20],
        &digits[20..]
    ))
}

pub(super) fn timestamp(time: SystemTime) -> io::Result<String> {
    let elapsed = time
        .duration_since(UNIX_EPOCH)
        .map_err(|_| bad("system clock before 1970"))?;
    let seconds = elapsed.as_secs();
    let mut day = seconds / 86400;
    for year in 1970..=9999 {
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let days = if leap { 366 } else { 365 };
        if day >= days {
            day -= days;
            continue;
        }
        for (i, length) in [31, days - 337, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
            .into_iter()
            .enumerate()
        {
            if day >= length {
                day -= length;
                continue;
            }
            return Ok(format!(
                "{year:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:09}Z",
                i + 1,
                day + 1,
                seconds / 3600 % 24,
                seconds / 60 % 60,
                seconds % 60,
                elapsed.subsec_nanos()
            ));
        }
    }
    Err(bad("system clock outside supported range"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::tests::Scratch;

    #[test]
    fn timestamps_and_invocations() {
        assert_eq!(
            timestamp(UNIX_EPOCH).unwrap(),
            "1970-01-01T00:00:00.000000000Z"
        );
        assert_eq!(
            timestamp(UNIX_EPOCH + Duration::new(951782400, 421)).unwrap(),
            "2000-02-29T00:00:00.000000421Z"
        );
        assert_eq!(
            timestamp(UNIX_EPOCH + Duration::from_secs(1797723566)).unwrap(),
            "2026-12-19T23:39:26.000000000Z"
        );
        let first = uuid().unwrap();
        assert_eq!(first.len(), 36);
        assert_eq!(&first[14..15], "4");
        assert_ne!(first, uuid().unwrap());
    }

    #[test]
    fn terminate_only_the_test_child_group_on_timeout() {
        let scratch = Scratch::new();
        let mut output = create(&scratch.0.join("samples")).unwrap();
        let mut stats = Measurements::default();
        let mut child = Command::new("/usr/bin/sleep")
            .arg("4")
            .process_group(0)
            .env_clear()
            .spawn()
            .unwrap();
        let begin = Instant::now();
        let status = wait(
            &mut child,
            begin,
            Duration::from_millis(100),
            &mut output,
            &mut stats,
            &|| Ok(()),
        )
        .unwrap();
        assert_eq!(status, (124, true));
        assert!(child.try_wait().unwrap().is_some());
        assert!(stats.samples > 0);
    }

    /// Bazel gives each action a session of its own, so it never belongs to
    /// the group that the CLI signals. Only its parent can stop it.
    #[test]
    fn stopping_a_launcher_also_stops_work_outside_its_group() {
        let scratch = Scratch::new();
        let note = scratch.0.join("action");
        for (trap, limit) in [
            ("trap 'kill $work; exit 8' INT; ", GRACE),
            // Without a handler the whole group still ends at once.
            ("", Duration::from_secs(4)),
        ] {
            let _ = fs::remove_file(&note);
            let script = format!(
                "{trap}/usr/bin/setsid /usr/bin/sleep 30 & work=$!; echo $work > {}; wait",
                note.display()
            );
            let mut child = Command::new("/bin/bash")
                .args(["-c", &script])
                .process_group(0)
                .env_clear()
                .spawn()
                .unwrap();
            let begin = Instant::now();
            let work = loop {
                if let Ok(text) = fs::read_to_string(&note)
                    && let Ok(pid) = text.trim().parse::<u32>()
                {
                    break pid;
                }
                assert!(begin.elapsed() < Duration::from_secs(4));
                std::thread::sleep(Duration::from_millis(5));
            };
            let begin = Instant::now();
            terminate(&mut child).unwrap();
            assert!(begin.elapsed() < limit);
            assert!(child.try_wait().unwrap().is_some());
            if trap.is_empty() {
                // This stand-in left its work behind. Remove it here.
                let _ = Command::new("/usr/bin/kill")
                    .args(["-KILL", &work.to_string()])
                    .status();
            } else {
                assert!(ended(work), "the action outlived its launcher");
            }
        }
    }

    #[test]
    fn cancellation_and_deadline_stop_the_running_group_and_preserve_logs() {
        use std::{cell::Cell, io::ErrorKind};
        for (kind, expected, timeout) in [
            (ErrorKind::Interrupted, 125, false),
            (ErrorKind::TimedOut, 124, true),
        ] {
            let scratch = Scratch::new();
            let build = Build {
                workspace: &scratch.0,
                home: &scratch.0,
                evidence: &scratch.0,
                tools: Tools::Prepared {
                    bazel: Path::new("/usr/bin/sleep"),
                    bazel_sha256: "",
                    upstream: &scratch.0,
                    repository_cache: &scratch.0,
                },
                name: "no_build",
                compiler_sha256: "",
                library_lock: b"",
                cache_archive_sha256: None,
                inputs: &BTreeMap::new(),
            };
            let polls = Cell::new(0);
            let begin = Instant::now();
            // Exercise the real child lifecycle with a harmless system
            // command. No workspace preflight or build is attempted.
            let result = run(
                &build,
                Stage::Program,
                "child",
                vec!["sleep".into(), "10".into()],
                String::new(),
                None,
                &|| {
                    polls.set(polls.get() + 1);
                    if polls.get() == 1 {
                        Ok(())
                    } else {
                        Err(io::Error::new(kind, "operator interrupted"))
                    }
                },
            )
            .unwrap();
            assert_eq!(polls.get(), 2);
            assert!(begin.elapsed() < Duration::from_secs(8));
            let err = result.success().unwrap_err();
            assert_eq!(err.exit_code, Some(expected));
            assert_eq!(err.timeout, timeout);
            let log = scratch.0.join(result.log);
            assert!(
                fs::read_to_string(&log)
                    .unwrap()
                    .contains("operator interrupted")
            );
            let data: serde_json::Value =
                serde_json::from_slice(&fs::read(scratch.0.join("child.metrics.json")).unwrap())
                    .unwrap();
            assert_eq!(data["exitCode"], expected);
            assert_eq!(data["timeout"], timeout);
            assert_eq!(data["logSha256"], file_digest(&log).unwrap());
            assert_eq!(data["samples"], 1);
        }
    }
}

fn env_for(build: &Build<'_>) -> io::Result<BTreeMap<&'static str, String>> {
    let system = "/usr/bin:/bin";
    let search = match build.tools {
        Tools::Installed { sdk, .. } | Tools::Resident { sdk, .. } => {
            format!("{}/bin:{system}", path(sdk)?)
        }
        Tools::Prepared { .. } => system.to_owned(),
    };
    Ok(BTreeMap::from([
        ("HOME", path(build.home)?.to_owned()),
        ("PATH", search),
        ("LANG", "C.UTF-8".into()),
        ("LC_ALL", "C.UTF-8".into()),
        ("TZ", "UTC".into()),
    ]))
}

// Sample Linux process-group members only. Do not retain /proc contents
// or arguments. This upper estimate counts shared resident pages per process.
pub(super) fn sample(group: u32) -> io::Result<(u64, usize)> {
    let mut kib = 0;
    let mut members = 0;
    for entry in fs::read_dir("/proc")?.flatten() {
        if entry.file_name().to_string_lossy().parse::<u32>().is_err() {
            continue;
        }
        let Ok(line) = fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        let pgrp = line
            .rsplit_once(')')
            .and_then(|(_, row)| row.split_whitespace().nth(2))
            .and_then(|field| field.parse::<u32>().ok());
        if pgrp != Some(group) {
            continue;
        }
        let Ok(status) = fs::read_to_string(entry.path().join("status")) else {
            continue;
        };
        members += 1;
        if let Some(size) = status
            .lines()
            .find_map(|s| s.strip_prefix("VmRSS:"))
            .and_then(|s| s.split_whitespace().next())
            .and_then(|n| n.parse::<u64>().ok())
        {
            kib += size;
        }
    }
    Ok((kib, members))
}

/// How long an interrupted launcher may take to stop its own work.
const GRACE: Duration = Duration::from_secs(10);

fn signal(group: u32, name: &str) -> io::Result<bool> {
    Ok(Command::new("/usr/bin/kill")
        .env_clear()
        .args([name, "--", &format!("-{group}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?
        .success())
}

/// True once the process has ended, even if it is not reaped yet. Its
/// number and process group cannot be reused before that.
fn ended(pid: u32) -> bool {
    fs::read_to_string(format!("/proc/{pid}/stat")).map_or(true, |line| {
        line.rsplit_once(')')
            .is_none_or(|(_, row)| matches!(row.split_whitespace().next(), Some("Z" | "X")))
    })
}

/// Bazel starts every action in a process group of its own. Killing only
/// this group would leave a compiler running without a parent. Interrupt
/// first, so that Bazel stops its actions and completes its event file.
fn terminate(child: &mut Child) -> io::Result<()> {
    let group = child.id();
    let begin = Instant::now();
    if signal(group, "-INT").unwrap_or(false) {
        while !ended(group) && begin.elapsed() < GRACE {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    let killed = signal(group, "-KILL");
    if !killed.as_ref().is_ok_and(|sent| *sent) {
        let _ = child.kill();
    }
    child.wait()?;
    if killed? {
        Ok(())
    } else {
        Err(bad("could not terminate Bazel process group"))
    }
}

#[derive(Default)]
struct Measurements {
    peak: u64,
    members: usize,
    samples: usize,
}

fn wait(
    child: &mut Child,
    begin: Instant,
    limit: Duration,
    output: &mut fs::File,
    stats: &mut Measurements,
    poll: Poll<'_>,
) -> io::Result<(i32, bool)> {
    let mut next_sample = Duration::ZERO;
    loop {
        poll()?;
        let elapsed = begin.elapsed();
        if elapsed >= limit {
            terminate(child)?;
            return Ok((124, true));
        }
        if let Some(status) = child.try_wait()? {
            use std::os::unix::process::ExitStatusExt;
            return Ok((
                status
                    .code()
                    .unwrap_or_else(|| 128 + status.signal().unwrap_or_default()),
                false,
            ));
        }
        // The resource sampling interval is not a minimum command latency.
        // Notice a completed child without waiting another full period.
        if elapsed < next_sample {
            std::thread::sleep(
                (next_sample - elapsed)
                    .min(Duration::from_millis(10))
                    .min(limit.saturating_sub(elapsed)),
            );
            continue;
        }
        let (kib, members) = sample(child.id())?;
        stats.peak = stats.peak.max(kib);
        stats.members = stats.members.max(members);
        stats.samples += 1;
        writeln!(output, "{} {kib} {members}", elapsed.as_nanos())?;
        next_sample = elapsed.saturating_add(SAMPLE);
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Envelope<'a> {
    argv: &'a [String],
    executable: &'a Path,
    cwd: &'a Path,
    timeout_seconds: u64,
    stdin_sha256: Option<String>,
    environment: &'a BTreeMap<&'static str, String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Metrics<'a> {
    start: &'a str,
    end: &'a str,
    elapsed_seconds: f64,
    process_group_peak_ki_b: u64,
    max_processes: usize,
    samples: usize,
    sampling_period_seconds: f64,
    timeout: bool,
    exit_code: i32,
    log_sha256: String,
    stdout_sha256: Option<String>,
}

fn run(
    build: &Build<'_>,
    stage: Stage,
    prefix: &str,
    argv: Vec<String>,
    invocation: String,
    separate_stdout: Option<&Path>,
    poll: Poll<'_>,
) -> io::Result<CommandResult> {
    let task = Process {
        executable: build.tools.bazel(),
        cwd: build.workspace,
        env: env_for(build)?,
        argv,
        stdout: separate_stdout,
    };
    launch_process(build, stage, prefix, task, invocation, poll)
}

struct Process<'a> {
    executable: PathBuf,
    cwd: &'a Path,
    env: BTreeMap<&'static str, String>,
    argv: Vec<String>,
    stdout: Option<&'a Path>,
}

fn launch_process(
    build: &Build<'_>,
    stage: Stage,
    prefix: &str,
    task: Process<'_>,
    invocation: String,
    poll: Poll<'_>,
) -> io::Result<CommandResult> {
    let file = |suffix: &str| build.evidence.join(format!("{prefix}.{suffix}"));
    let Process {
        executable,
        cwd,
        env,
        argv,
        stdout: separate_stdout,
    } = task;
    let seconds = if matches!(stage, Stage::ProgramGraph | Stage::TestsGraph) {
        300
    } else {
        MAXIMUM
    };
    write_json(
        &file("command.json"),
        &Envelope {
            argv: &argv,
            executable: &executable,
            cwd,
            timeout_seconds: seconds,
            stdin_sha256: None,
            environment: &env,
        },
    )?;
    let mut log = create(&file("log"))?;
    let stdout = if let Some(path) = separate_stdout {
        create(path)?
    } else {
        log.try_clone()?
    };
    let mut samples = create(&file("samples"))?;
    writeln!(samples, "elapsed_ns rss_kib members")?;
    let start = timestamp(SystemTime::now())?;
    let begin = Instant::now();
    let mut child = Command::new(&executable)
        .arg0(&argv[0])
        .args(&argv[1..])
        .current_dir(cwd)
        .process_group(0)
        .env_clear()
        .envs(&env)
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(log.try_clone()?)
        .spawn();
    let mut stats = Measurements::default();
    let (code, timeout) = match &mut child {
        Ok(proc) => match wait(
            proc,
            begin,
            Duration::from_secs(seconds),
            &mut samples,
            &mut stats,
            poll,
        ) {
            Ok(status) => status,
            Err(error) => {
                if proc.try_wait()?.is_none() {
                    terminate(proc)?;
                }
                writeln!(log, "Verification interrupted ({:?}) {error}", error.kind())?;
                if error.kind() == io::ErrorKind::TimedOut {
                    (124, true)
                } else {
                    (125, false)
                }
            }
        },
        Err(error) => {
            writeln!(log, "Bazel launch error {error}")?;
            (126, false)
        }
    };
    let elapsed_seconds = begin.elapsed().as_secs_f64();
    let end = timestamp(SystemTime::now())?;
    writeln!(create(&file("exit"))?, "{code}")?;
    write_json(
        &file("metrics.json"),
        &Metrics {
            start: &start,
            end: &end,
            elapsed_seconds,
            process_group_peak_ki_b: stats.peak,
            max_processes: stats.members,
            samples: stats.samples,
            sampling_period_seconds: SAMPLE.as_secs_f64(),
            timeout,
            exit_code: code,
            log_sha256: file_digest(&file("log"))?,
            stdout_sha256: separate_stdout.map(file_digest).transpose()?,
        },
    )?;
    Ok(CommandResult {
        stage,
        log: format!("{prefix}.log").into(),
        code,
        timeout,
        invocation,
        argv,
        start,
        end,
    })
}

fn args(mode: &str) -> Vec<String> {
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
}

fn cache(build: &Build<'_>, argv: &mut Vec<String>) -> io::Result<()> {
    if let Some(cache) = build.cache()? {
        argv.push(format!("--disk_cache={}", path(&cache)?));
    }
    Ok(())
}

pub(super) fn analyze(
    build: &Build<'_>,
    profile: &LinkedProfile,
    stage: Stage,
    poll: Poll<'_>,
) -> Result<PathBuf, BuildError> {
    check_control(stage, poll)?;
    let (name, expr) = if stage == Stage::TestsGraph {
        (
            "tests",
            format!("set({})", profile.test_targets().join(" ")),
        )
    } else {
        ("program", profile.target())
    };
    let mut argv = args("aquery");
    cache(build, &mut argv).map_err(|err| stage.error(err))?;
    argv.extend(
        [
            "--include_commandline",
            "--include_param_files",
            "--output=jsonproto",
        ]
        .map(str::to_owned),
    );
    argv.push(format!("deps({expr})"));
    let dest = build.evidence.join(format!("{name}.json"));
    run(
        build,
        stage,
        &format!("{name}-graph"),
        argv,
        String::new(),
        Some(&dest),
        poll,
    )
    .map_err(|err| stage.error(err))?
    .success()?;
    Ok(dest)
}

pub(super) fn launch(
    build: &Build<'_>,
    profile: &LinkedProfile,
    stage: Stage,
    poll: Poll<'_>,
) -> Result<CommandResult, BuildError> {
    check_control(stage, poll)?;
    let launch = || -> io::Result<CommandResult> {
        let (name, mode, targets) = match stage {
            Stage::Upstream => ("upstream", "build", TARGETS.map(str::to_owned).to_vec()),
            Stage::Tests => ("tests", "test", profile.test_targets().to_vec()),
            Stage::Program => ("program", "build", vec![profile.target()]),
            _ => return Err(bad("invalid build stage")),
        };
        let folder = build.evidence.join(name);
        directory(&folder)?;
        let mut argv = args(mode);
        let id = uuid()?;
        if stage != Stage::Upstream {
            cache(build, &mut argv)?;
        }
        argv.extend([
            format!("--invocation_id={id}"),
            format!(
                "--execution_log_json_file={}",
                path(&folder.join("spawns.json"))?
            ),
            format!(
                "--build_event_json_file={}",
                path(&folder.join("events.jsonl"))?
            ),
        ]);
        if stage == Stage::Upstream {
            cache(build, &mut argv)?;
        }
        argv.extend(targets);
        let prefix = if stage == Stage::Upstream {
            "upstream/upstream".to_owned()
        } else {
            format!("{name}/launch")
        };
        run(build, stage, &prefix, argv, id, None, poll)
    };
    launch().map_err(|err| stage.error(err))
}

/// Execute the unchanged launcher produced by the measured cold Bazel
/// run. No Bazel execution, action claim or ELF is implied by this command.
pub(super) fn incremental(
    build: &Build<'_>,
    unit: &Path,
    validation: bool,
    index: usize,
    only: Option<&str>,
    poll: Poll<'_>,
) -> io::Result<CommandResult> {
    let prefix = format!("dev/{index}");
    let folder = build.evidence.join(&prefix);
    directory(&folder)?;
    let name = format!(
        "{}{}.dev",
        build.name,
        if validation { ".tests" } else { "" }
    );
    let root = unit.join(&name);
    let cwd = root.join(format!("{name}.runfiles/_main"));
    let mut argv = vec!["/bin/bash".to_owned(), path(&root.join(name))?.to_owned()];
    if let Some(prefix) = only {
        super::require(super::valid_prefix(prefix), "invalid function prefix")?;
        argv.extend(["--only".into(), prefix.into()]);
    }
    let mut env = env_for(build)?;
    env.insert("PATH", "/usr/bin:/bin".to_owned());
    env.insert("RATTLE_DEV_STATE", path(&root.join("state"))?.to_owned());
    env.insert("ANTT_CACHE_DEBUG", "1".into());
    let task = Process {
        executable: "/bin/bash".into(),
        cwd: &cwd,
        env,
        argv,
        stdout: Some(&folder.join("stdout")),
    };
    launch_process(
        build,
        Stage::Development,
        &format!("{prefix}/launch"),
        task,
        uuid()?,
        poll,
    )
}

/// Run only the trusted upstream .dev target. Retain the launcher's stdout
/// separately from the compiler diagnostics and Bazel's own stderr.
pub(super) fn trial(
    build: &Build<'_>,
    profile: &LinkedProfile,
    validation: bool,
    index: usize,
    only: Option<&str>,
    poll: Poll<'_>,
) -> io::Result<CommandResult> {
    let prefix = format!("dev/{index}");
    let folder = build.evidence.join(&prefix);
    directory(&folder)?;
    let id = uuid()?;
    let mut argv = args("run");
    cache(build, &mut argv)?;
    argv.extend([
        format!("--invocation_id={id}"),
        format!(
            "--execution_log_json_file={}",
            path(&folder.join("spawns.json"))?
        ),
        format!(
            "--build_event_json_file={}",
            path(&folder.join("events.jsonl"))?
        ),
        "--color=no".to_owned(),
        "--curses=no".to_owned(),
        "--noshow_progress".to_owned(),
        format!(
            "{}{}.dev",
            profile.target(),
            if validation { ".tests" } else { "" }
        ),
    ]);
    if let Some(name) = only {
        if !super::valid_prefix(name) {
            return Err(bad("invalid function prefix"));
        }
        argv.extend(["--".to_owned(), "--only".to_owned(), name.to_owned()]);
    }
    run(
        build,
        Stage::Development,
        &format!("{prefix}/launch"),
        argv,
        id,
        Some(&folder.join("stdout")),
        poll,
    )
}
