//! Attribute each real test shell and subsequent XML action to the published
//! harness pair, generated test list and pinned Bazel/Rattle runner code.
use super::grammar::{SETUP, TESTLOGS, XML};
use super::{BTreeMap, BTreeSet, Digests, LinkedProfile, bad, check, io};
use crate::action::{
    BIN, Invocation, Metrics,
    archive::utc,
    digest,
    execution::{Spawn, checked_files},
    hash_json,
};
use serde::Serialize;

const RUN_TESTS_SHA: &str = "cc9234934ca299099b11badacbebc1a77a7721613fcb1aeb4ab3246d301c4ec2";
const SETUP_SHA: &str = "49ba08927c3c556c52c6f771eaca362a0dbd1b6e19fd2667c61d92c33a32278a";
const XML_SHA: &str = "7bb14e89332d75a08c166a749e24e23c0e9a95ff4b56f6dd6fc272562f159b13";
const REPOSITORY_MAP_SHA: &str = "e35c6d2b9644ba461fcbcead5a066fcebf20c98528954dd1cd81b0900e8621a7";

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TestReceipt {
    pub label: String,
    pub passed: BTreeSet<String>,
    pub harness_sha256: String,
    pub io_harness_sha256: String,
    pub test_list_sha256: String,
    pub script_sha256: String,
    pub runfiles_sha256: String,
    pub log_sha256: String,
    pub xml_sha256: String,
    pub runner: String,
    pub execution: Metrics,
    pub xml: Metrics,
}

struct Suite {
    label: String,
    binary: String,
    logs: String,
    runfiles: String,
    subject: String,
}

impl Suite {
    fn new(package: &str, name: &str) -> Self {
        let subject = format!("{package}/{name}");
        let binary = format!("{subject}_test");
        Self {
            label: format!("//{package}:{name}_test"),
            logs: format!("{TESTLOGS}{binary}/test."),
            runfiles: format!("{BIN}{binary}.sh.runfiles"),
            binary,
            subject,
        }
    }

    fn authenticate_environment(&self, spawn: &Spawn, xml: bool) -> io::Result<()> {
        let mut env = BTreeMap::new();
        for row in &spawn.environment_variables {
            check(
                env.insert(row.key.as_str(), row.value.clone()).is_none(),
                "repeated test environment key",
            )?;
        }
        let temporary = env
            .remove("TEST_TMPDIR")
            .ok_or_else(|| bad("missing test temporary directory"))?;
        check(
            temporary
                .strip_prefix("_tmp/")
                .is_some_and(|p| p.len() == 32 && p.bytes().all(|c| c.is_ascii_hexdigit())),
            "unexpected test temporary directory",
        )?;
        let mut expected = BTreeMap::from([
            ("PATH", "/bin:/usr/bin:/usr/local/bin".to_owned()),
            ("RUN_UNDER_RUNFILES", "1".to_owned()),
            ("TEST_BINARY", format!("{}.sh", self.binary)),
            ("TEST_SIZE", "small".to_owned()),
            ("TEST_TARGET", self.label.clone()),
            ("TEST_TIMEOUT", "60".to_owned()),
            ("TEST_WORKSPACE", "_main".to_owned()),
            ("TZ", "UTC".to_owned()),
        ]);
        for key in [
            "JAVA_RUNFILES",
            "PYTHON_RUNFILES",
            "RUNFILES_DIR",
            "TEST_SRCDIR",
        ] {
            expected.insert(key, self.runfiles.clone());
        }
        for (key, suffix) in [
            ("TEST_INFRASTRUCTURE_FAILURE_FILE", "infrastructure_failure"),
            (
                "TEST_LOGSPLITTER_OUTPUT_FILE",
                "raw_splitlogs/test.splitlogs",
            ),
            ("TEST_PREMATURE_EXIT_FILE", "exited_prematurely"),
            (
                "TEST_UNDECLARED_OUTPUTS_ANNOTATIONS",
                "outputs_manifest/ANNOTATIONS",
            ),
            (
                "TEST_UNDECLARED_OUTPUTS_ANNOTATIONS_DIR",
                "outputs_manifest",
            ),
            ("TEST_UNDECLARED_OUTPUTS_DIR", "outputs"),
            (
                "TEST_UNDECLARED_OUTPUTS_MANIFEST",
                "outputs_manifest/MANIFEST",
            ),
            ("TEST_UNUSED_RUNFILES_LOG_FILE", "unused_runfiles_log"),
            ("TEST_WARNINGS_OUTPUT_FILE", "warnings"),
            ("XML_OUTPUT_FILE", "xml"),
        ] {
            expected.insert(key, format!("{}{suffix}", self.logs));
        }
        if xml {
            expected.insert("TEST_NAME", self.label.clone());
            expected.insert("TEST_TOTAL_SHARDS", "0".to_owned());
            expected.insert("TEST_SHARD_INDEX", "0".to_owned());
        }
        check(env == expected, "unexpected test environment or filtering")
    }

    fn runner(
        &self,
        rows: &mut Vec<Spawn>,
        invocation: &Invocation,
        xml: bool,
    ) -> io::Result<Spawn> {
        let command = if xml { XML } else { SETUP };
        let index = rows
            .iter()
            .position(|row| {
                row.target_label == self.label
                    && row.command_args.first().is_some_and(|arg| arg == command)
            })
            .ok_or_else(|| bad(format!("missing runner for {} {command}", self.label)))?;
        let spawn = rows.remove(index);
        let start = utc(&spawn
            .metrics
            .as_ref()
            .ok_or_else(|| bad("missing test runner time"))?
            .start_time)?;
        check(
            spawn.exit_code == 0
                && spawn.status.is_empty()
                && !spawn.cache_hit
                && matches!(
                    spawn.runner.as_str(),
                    "processwrapper-sandbox" | "linux-sandbox"
                )
                && utc(&invocation.start)? <= start
                && start <= utc(&invocation.finish)?,
            "cached, failed, or unrelated test runner",
        )?;
        self.authenticate_environment(&spawn, xml)?;
        Ok(spawn)
    }

    fn audit(
        &self,
        rows: &mut Vec<Spawn>,
        invocation: &Invocation,
        products: &Digests,
    ) -> io::Result<TestReceipt> {
        let setup = self.runner(rows, invocation, false)?;
        let xml = self.runner(rows, invocation, true)?;
        let execution = setup
            .metrics
            .ok_or_else(|| bad("missing test execution metrics"))?;
        let generated = xml
            .metrics
            .ok_or_else(|| bad("missing XML execution metrics"))?;
        let listed = [
            "exited_prematurely",
            "infrastructure_failure",
            "outputs",
            "outputs_manifest/ANNOTATIONS",
            "outputs_manifest/ANNOTATIONS.pb",
            "outputs_manifest/MANIFEST",
            "raw_splitlogs/test.splitlogs",
            "unused_runfiles_log",
            "warnings",
            "xml",
        ]
        .map(|name| format!("{}{name}", self.logs));
        let log = format!("{}log", self.logs);
        let report = format!("{}xml", self.logs);
        check(
            setup.command_args == [SETUP, &format!("{}.sh", self.binary)]
                && setup.actual_outputs.is_empty()
                && setup.listed_outputs == listed
                && xml.listed_outputs == [report.as_str()]
                && xml.runner == setup.runner
                && utc(&execution.start_time)? <= utc(&generated.start_time)?
                && matches!(xml.command_args.as_slice(),[cmd,input,output,seconds,code]
                    if cmd==XML && *input==log && *output==report && code=="0" && seconds.parse::<u32>().is_ok()),
            "unexpected test command or output",
        )?;
        let harness = format!("{}_harness", self.binary);
        let io_harness = format!("{}_io_harness", self.binary);
        let list = format!("{}.tests.test-list", self.subject);
        // rules.bzl::_test_impl. Bind the actual short paths and arguments
        // in the executable script, not only its name in the graph.
        let script = format!(
            "#!/bin/sh\nexec ../rattle+/bazel/run_tests.sh {harness} {io_harness} {list} \"$@\"\n"
        );
        let script_sha256 = digest(script.as_bytes());
        let published = |name: &str| {
            products
                .get(&format!("{BIN}{name}"))
                .cloned()
                .ok_or_else(|| bad(format!("unpublished test file {name}")))
        };
        let harness_sha256 = published(&harness)?;
        let io_harness_sha256 = published(&io_harness)?;
        let test_list_sha256 = published(&list)?;
        check(test_list_sha256 != digest(&[]), "empty test list")?;
        let run = &self.runfiles;
        let expected = Digests::from([
            (format!("{run}/_main/{list}"), test_list_sha256.clone()),
            (
                format!("{run}/_main/{}.sh", self.binary),
                script_sha256.clone(),
            ),
            (format!("{run}/_main/{harness}"), harness_sha256.clone()),
            (
                format!("{run}/_main/{io_harness}"),
                io_harness_sha256.clone(),
            ),
            (
                format!("{run}/_repo_mapping"),
                REPOSITORY_MAP_SHA.to_owned(),
            ),
            (
                format!("{run}/rattle+/bazel/run_tests.sh"),
                RUN_TESTS_SHA.to_owned(),
            ),
            (XML.to_owned(), XML_SHA.to_owned()),
            (SETUP.to_owned(), SETUP_SHA.to_owned()),
        ]);
        let declared = expected.keys().map(|k| (k.clone(), false)).collect();
        let actual = checked_files(setup.inputs, &declared)?;
        check(
            actual == expected,
            "test runner consumed substituted runfiles",
        )?;
        let xml_inputs = checked_files(
            xml.inputs,
            &BTreeMap::from([(XML.to_owned(), false), (log.clone(), false)]),
        )?;
        let xml_outputs = checked_files(
            xml.actual_outputs,
            &BTreeMap::from([(report.clone(), false)]),
        )?;
        check(
            xml_inputs[XML] == XML_SHA
                && xml_inputs[&log] != digest(&[])
                && xml_outputs[&report] != digest(&[]),
            "missing or substituted test log or XML generator",
        )?;
        Ok(TestReceipt {
            label: self.label.clone(),
            passed: BTreeSet::new(),
            harness_sha256,
            io_harness_sha256,
            script_sha256,
            test_list_sha256,
            runfiles_sha256: hash_json(&actual)?,
            log_sha256: xml_inputs[&log].clone(),
            xml_sha256: xml_outputs[&report].clone(),
            runner: setup.runner,
            execution,
            xml: generated,
        })
    }
}

pub(super) fn audit(
    mut rows: Vec<Spawn>,
    invocation: &Invocation,
    products: &Digests,
    profile: &LinkedProfile,
) -> io::Result<BTreeMap<String, TestReceipt>> {
    let mut suites = BTreeMap::new();
    for suite in [
        Suite::new("runtime", "runtime"),
        Suite::new("app", &profile.name),
    ] {
        let receipt = suite.audit(&mut rows, invocation, products)?;
        suites.insert(suite.label, receipt);
    }
    check(rows.is_empty(), "duplicate or unknown test runners")?;
    Ok(suites)
}
