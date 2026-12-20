use super::{
    BTreeMap, BTreeSet, Invocation, Path, TestReceipt, bad, check,
    grammar::{TEST_CONFIGURATION, TESTLOGS},
    io,
};
use crate::action::{archive::utc, direct_file};
use serde::Deserialize;
use std::io::{BufRead, BufReader, Read};

#[derive(Deserialize, PartialEq, Eq)]
struct Configuration {
    id: String,
}

#[derive(Deserialize, PartialEq, Eq)]
struct TestId {
    label: String,
    configuration: Configuration,
    run: Option<u32>,
    shard: Option<u32>,
    attempt: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProgressId {
    #[serde(default)]
    opaque_count: usize,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Id {
    target_completed: Option<TestId>,
    test_result: Option<TestId>,
    test_summary: Option<TestId>,
    progress: Option<ProgressId>,
    action_completed: Option<serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
struct Progress {
    #[serde(default)]
    stdout: String,
    #[serde(default)]
    stderr: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Info {
    strategy: String,
    #[serde(default)]
    cached_remotely: bool,
}

#[derive(Deserialize)]
struct File {
    name: Option<String>,
    uri: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResultEvent {
    status: String,
    #[serde(default)]
    cached_locally: bool,
    #[serde(default)]
    cached_remotely: bool,
    test_attempt_start: String,
    execution_info: Info,
    test_action_output: Vec<File>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Summary {
    total_run_count: u32,
    overall_status: String,
    #[serde(default)]
    total_num_cached: u32,
    #[serde(default)]
    failed: Vec<File>,
    passed: Vec<File>,
    run_count: u32,
    attempt_count: u32,
    first_start_time: String,
    last_stop_time: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Event {
    id: Id,
    #[serde(default)]
    children: Vec<Id>,
    progress: Option<Progress>,
    aborted: Option<serde::de::IgnoredAny>,
    action: Option<serde::de::IgnoredAny>,
    test_result: Option<ResultEvent>,
    test_summary: Option<Summary>,
}

fn result(
    id: &TestId,
    event: &ResultEvent,
    suites: &BTreeMap<String, TestReceipt>,
    invocation: &Invocation,
) -> io::Result<String> {
    let suite = suites
        .get(&id.label)
        .ok_or_else(|| bad("unrecognized test result"))?;
    let time = utc(&event.test_attempt_start)?;
    check(
        id.configuration.id == TEST_CONFIGURATION
            && [id.run, id.shard, id.attempt] == [Some(1); 3]
            && !event.cached_locally
            && !event.cached_remotely
            && event.status == "PASSED"
            && event.execution_info.strategy == suite.runner
            && !event.execution_info.cached_remotely
            && utc(&invocation.start)? <= time
            && time <= utc(&suite.execution.start_time)?,
        "cached, failed, retried or mismatched test",
    )?;
    let dir = format!(
        "/{TESTLOGS}{}/",
        id.label.trim_start_matches("//").replace(':', "/")
    );
    let [log, xml] = event.test_action_output.as_slice() else {
        return Err(bad("ambiguous test output files"));
    };
    check(
        log.name.as_deref() == Some("test.log")
            && xml.name.as_deref() == Some("test.xml")
            && log.uri.starts_with("file:///")
            && log.uri.ends_with(&format!("{dir}test.log"))
            && log.uri.strip_suffix("test.log") == xml.uri.strip_suffix("test.xml"),
        "wrong test output files",
    )?;
    Ok(log.uri.clone())
}

fn output(
    stdout: &str,
    suites: &mut BTreeMap<String, TestReceipt>,
    expected: &BTreeMap<String, BTreeSet<String>>,
) -> io::Result<()> {
    check(
        expected.keys().eq(suites.keys()) && expected.values().all(|tests| !tests.is_empty()),
        "empty or different test requirements",
    )?;
    let mut lines = stdout.lines();
    let mut seen = BTreeSet::new();
    for _ in 0..suites.len() {
        let label = lines
            .next()
            .and_then(|line| line.strip_prefix("==================== Test output for "))
            .and_then(|tail| tail.strip_suffix(':'))
            .ok_or_else(|| bad("missing test output header"))?;
        let suite = suites
            .get_mut(label)
            .ok_or_else(|| bad("test output for unknown target"))?;
        check(seen.insert(label), "duplicate test target output")?;
        loop {
            let line = lines.next().ok_or_else(|| bad("incomplete test output"))?;
            if let Some(name) = line.strip_prefix("ok      ") {
                check(
                    !name.is_empty() && suite.passed.insert(name.to_owned()),
                    "empty or repeated test name",
                )?;
            } else {
                check(
                    suite.passed == expected[label]
                        && line == format!("{} passed, 0 failed", suite.passed.len())
                        && lines.next()
                            == Some(
                                "================================================================================",
                            ),
                    "missing, ignored, extra or failing Rattle tests",
                )?;
                break;
            }
        }
    }
    let mut final_labels = BTreeSet::new();
    for _ in 0..suites.len() {
        let fields = lines
            .next()
            .unwrap_or_default()
            .split_whitespace()
            .collect::<Vec<_>>();
        check(
            matches!(fields.as_slice(),[label,"PASSED","in",time] if seen.contains(label)
            && final_labels.insert(*label) && time.ends_with('s')),
            "invalid test command summary",
        )?;
    }
    check(
        lines.next() == Some("")
            && lines.next() == Some("Executed 2 out of 2 tests: 2 tests pass.")
            && lines.next().is_none(),
        "unexpected test command totals",
    )
}

/// Compare actual progress bytes against the controller's process capture
/// and reconcile each distinct uncached, unsharded result and summary.
pub(super) fn audit(
    folder: &Path,
    invocation: &Invocation,
    suites: &mut BTreeMap<String, TestReceipt>,
    expected: &BTreeMap<String, BTreeSet<String>>,
) -> io::Result<()> {
    let mut stdout = String::new();
    let mut process = String::new();
    let mut progress_count = 0;
    let mut announced = BTreeMap::new();
    let mut results = BTreeMap::new();
    let mut summaries = BTreeSet::new();
    for line in BufReader::new(direct_file(&folder.join("events.jsonl"))?).lines() {
        let event: Event = serde_json::from_str(&line?)?;
        check(
            event.id.test_result.is_some() == event.test_result.is_some()
                && event.id.test_summary.is_some() == event.test_summary.is_some()
                && event.id.progress.is_some() == event.progress.is_some()
                && [
                    event.test_result.is_some(),
                    event.test_summary.is_some(),
                    event.progress.is_some(),
                    event.id.target_completed.is_some(),
                ]
                .into_iter()
                .filter(|v| *v)
                .count()
                    <= 1
                && event.aborted.is_none()
                && event.action.is_none()
                && event.id.action_completed.is_none(),
            "inconsistent or failed linked build event",
        )?;
        if let Some(target) = event.id.target_completed
            && !suites.is_empty()
        {
            let [result, summary]: [Id; 2] = event
                .children
                .try_into()
                .map_err(|_| bad("incomplete test result announcements"))?;
            let result_id = result
                .test_result
                .ok_or_else(|| bad("missing test announcement"))?;
            check(
                suites.contains_key(&target.label)
                    && result_id.label == target.label
                    && result.test_summary.is_none()
                    && summary.test_result.is_none()
                    && summary.test_summary.as_ref() == Some(&target)
                    && [target.run, target.shard, target.attempt] == [None; 3]
                    && announced.insert(target.label.clone(), result_id).is_none(),
                "mismatched or repeated test announcement",
            )?;
        } else {
            check(
                event
                    .children
                    .iter()
                    .all(|c| c.test_result.is_none() && c.test_summary.is_none()),
                "unexpected test result announcement",
            )?;
        }
        if let (Some(id), Some(progress)) = (event.id.progress, event.progress) {
            check(
                id.opaque_count == progress_count,
                "discontinuous build output",
            )?;
            progress_count += 1;
            process.push_str(&progress.stderr);
            process.push_str(&progress.stdout);
            stdout.push_str(&progress.stdout);
        }
        if let (Some(id), Some(observed)) = (event.id.test_result, event.test_result) {
            check(
                announced.remove(&id.label).as_ref() == Some(&id),
                "test attempt differs from target announcement",
            )?;
            let uri = result(&id, &observed, suites, invocation)?;
            check(
                results
                    .insert(id.label, (uri, observed.test_attempt_start))
                    .is_none(),
                "duplicate test result",
            )?;
        }
        if let (Some(id), Some(summary)) = (event.id.test_summary, event.test_summary) {
            let (uri, start) = results
                .get(&id.label)
                .ok_or_else(|| bad("summary without test result"))?;
            check(
                id.configuration.id == TEST_CONFIGURATION
                    && [id.run, id.shard, id.attempt] == [None; 3]
                    && summaries.insert(id.label.clone())
                    && summary.total_run_count == 1
                    && summary.overall_status == "PASSED"
                    && summary.total_num_cached == 0
                    && summary.failed.is_empty()
                    && matches!(summary.passed.as_slice(),[f] if &f.uri==uri)
                    && summary.run_count == 1
                    && summary.attempt_count == 1
                    && summary.first_start_time == *start
                    && utc(&suites[&id.label].execution.start_time)?
                        <= utc(&summary.last_stop_time)?
                    && utc(&summary.last_stop_time)? <= utc(&suites[&id.label].xml.start_time)?
                    && utc(&summary.last_stop_time)? <= utc(&invocation.finish)?,
                "incomplete, duplicated or inconsistent test summary",
            )?;
        }
    }
    check(
        announced.is_empty() && results.len() == suites.len() && summaries.len() == suites.len(),
        "incomplete test event coverage",
    )?;
    let mut log = String::new();
    direct_file(&folder.join("launch.log"))?.read_to_string(&mut log)?;
    let prefix = log
        .strip_suffix("INFO: Build Event Protocol files produced successfully.\n")
        .and_then(|text| text.strip_suffix(&process))
        .ok_or_else(|| bad("build output differs from progress records"))?;
    check(
        (prefix.is_empty()
            || (prefix.lines().count() == 1
                && prefix.starts_with("OpenJDK 64-Bit Server VM warning: ")))
            && !process
                .lines()
                .any(|line| line.starts_with("ERROR:") || line.starts_with("error:"))
            && process.contains("INFO: Build completed successfully"),
        "unaccounted build diagnostics",
    )?;
    if !suites.is_empty() {
        output(&stdout, suites, expected)?;
    } else {
        check(
            stdout.is_empty() && expected.is_empty(),
            "unexpected test output during program build",
        )?;
    }
    Ok(())
}
