//! Reconstruct the local rules in rattle/bazel/{rules,proofs}.bzl. The runtime
//! passes contracts and a typing theorem. A crate with tests instead supplies
//! a linked theorem and its bodies to each checked harness verdict.
use super::{BTreeMap, BTreeSet, LinkedProfile, bad, check, io};
use crate::action::{Action, BIN, COMPILER, TOOLS, external, flags, graph, hash_json};

const LIBS: [&str; 7] = ["core", "os", "access", "global", "alloc", "heap", "std"];
pub(super) const HARNESS: &str = "external/rattle+/bazel/harness/";
const RUNTIME: &str = "bazel-out/k8-fastbuild/bin/runtime/runtime";
const LINUX: &str = "RattleLinuxHost=external/rattle+/logic/linux/host/src";
pub(super) const TESTLOGS: &str = "bazel-out/k8-fastbuild/testlogs/";
pub(super) const SETUP: &str = "external/bazel_tools/tools/test/test-setup.sh";
pub(super) const XML: &str = "external/bazel_tools/tools/test/generate-xml.sh";
// With test_output=all and cache_test_results=0 the pinned test command
// has a different configuration from aquery and its Rattle build actions.
pub(super) const TEST_CONFIGURATION: &str =
    "1b529cbe04289179756c6c8346a0e93a1cfaf2079f98a00243f3023770cc96d2";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Step {
    Body,
    Interface,
    List,
    Contract,
    Theorem,
    Validation,
    Linked,
    Typing,
    Verdict,
    Publish,
}

use Step::*;

impl Step {
    fn rule(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Body => ("RattleBodies", "bodies", ".rtb"),
            Interface => ("RattleInterface", "interface", ".rti"),
            List => ("RattleTestList", "test-list", ".test-list"),
            Contract => ("RattleContracts", "contracts", ".contracts"),
            Theorem => ("RattleTheorem", "theorem", ".theorem"),
            Validation => ("RattleTheorem", "theorem", ".tests.theorem"),
            Linked => ("RattleTheorem", "theorem", ".linked-theorem"),
            Typing => ("RattleTyping", "typing", ".typing"),
            Verdict => ("RattleVerdict", "verdict", ".verdict"),
            Publish => ("RattlePublish", "", ""),
        }
    }

    fn compiled(self) -> bool {
        matches!(self, Body | Interface | List)
    }
}

/// A pre-build projection. Only the Rattle output paths in `required`
/// need fresh spawns in this invocation. Test runs also require both
/// TestRunner processes per suite and the earlier verified runtime.
#[derive(Debug, serde::Serialize)]
pub struct Graph {
    pub actions: BTreeMap<String, Action>,
    pub required: BTreeSet<String>,
    pub checksum: String,
    /// Path of the application in the program build, even for test plans.
    pub binary: String,
}

struct Unit<'a> {
    package: &'a str,
    name: String,
    crate_name: &'a str,
    tests: bool,
    harness: Option<bool>,
}

impl<'a> Unit<'a> {
    fn new(package: &'a str, crate_name: &'a str, tests: bool, harness: Option<bool>) -> Self {
        let name = match harness {
            None => crate_name.to_owned(),
            Some(false) => format!("{crate_name}_test_harness"),
            Some(true) => format!("{crate_name}_test_io_harness"),
        };
        Self {
            package,
            name,
            crate_name,
            tests,
            harness,
        }
    }

    fn base(&self) -> String {
        format!(
            "{BIN}{}/{}{}",
            self.package,
            self.name,
            if self.tests { ".tests" } else { "" }
        )
    }

    fn label(&self) -> String {
        format!(
            "//{}:{}{}",
            self.package,
            self.name,
            if self.tests { ".tests" } else { "" }
        )
    }

    fn tested(&self) -> String {
        format!("{BIN}{}/{}.tests", self.package, self.crate_name)
    }

    fn root(&self) -> String {
        match self.harness {
            Some(true) => format!("{HARNESS}with_io.rt"),
            Some(false) => format!("{HARNESS}plain.rt"),
            None if self.package != "runtime" => format!("{}/src/main.rt", self.package),
            None => "runtime/src/lib.rt".to_owned(),
        }
    }

    fn modules(&self, inputs: &BTreeMap<String, super::Digests>) -> Modules {
        let mut modules = Modules::default();
        if let Some(io) = self.harness {
            modules
                .source
                .extend([self.root(), format!("{HARNESS}protocol.rt")]);
            if io {
                modules
                    .proofs
                    .push(format!("Lib.antt={HARNESS}proofs/Lib.antt"));
            }
            return modules;
        }
        let package = if self.package == "runtime" {
            "runtime"
        } else {
            "app"
        };
        for file in inputs[package].keys() {
            let path = format!("{}/{file}", self.package);
            if let Some(spec) = file.strip_prefix("specs/") {
                modules.specs.push(format!("{spec}={path}"));
            } else if let Some(lemma) = file.strip_prefix("lemmas/") {
                modules.specs.push(format!("Lemmas/{lemma}={path}"));
            } else if let Some(proof) = file.strip_prefix("proofs/") {
                modules.proofs.push(format!("{proof}={path}"));
                if proof == "Impls.antt" || proof.starts_with("Impls/") {
                    modules.specs.push(format!("../proofs/{proof}={path}"));
                }
            } else if file.starts_with("src/") {
                // rules.bzl::_attributes uses native.glob(["src/**"]).
                modules.source.insert(path);
            }
        }
        modules
    }
}

#[derive(Default)]
struct Modules {
    source: BTreeSet<String>,
    proofs: Vec<String>,
    specs: Vec<String>,
}

/// Preserve the actual Bazel argument order only after set equality and
/// uniqueness have been checked. File order can vary with source layout.
fn modules(
    args: &mut Vec<String>,
    inputs: &mut BTreeSet<String>,
    node: &Action,
    flag: &str,
    expected: &[String],
) -> io::Result<()> {
    let mut actual = Vec::new();
    let mut names = BTreeSet::new();
    for value in flags(&node.arguments, flag) {
        let (name, path) = value
            .split_once('=')
            .ok_or_else(|| bad("invalid module path"))?;
        check(names.insert(name), "duplicate module name")?;
        args.extend([flag.to_owned(), value.to_owned()]);
        actual.push(value.to_owned());
        inputs.insert(path.to_owned());
    }
    let mut wanted = expected.to_vec();
    actual.sort();
    wanted.sort();
    check(
        actual == wanted,
        format!("incomplete {flag} closure for {}", node.primary),
    )
}

fn files(
    args: &mut Vec<String>,
    inputs: &mut BTreeSet<String>,
    flag: &str,
    bases: &[String],
    suffix: &str,
) {
    for base in bases {
        let path = format!("{base}{suffix}");
        if !external(&path) {
            inputs.insert(path.clone());
            if suffix == ".contracts" {
                inputs.insert(format!("{path}.below"));
            }
        }
        if !flag.is_empty() {
            args.push(flag.to_owned());
        }
        args.push(path);
    }
}

// These are hashes of the sorted (external path, tree bit) lists, excluding
// the pinned harness sources handled independently below. The three standard
// sets match edges.json. Typing has no direct analogue on a binary. The I/O
// verdict additionally reads two standard library interfaces. Both were
// measured on the pinned rules in the archived link experiment.
fn edges(node: &Action, step: Step, io: bool, inputs: BTreeSet<String>) -> io::Result<()> {
    let (others, local): (Vec<_>, Vec<_>) = node
        .inputs
        .iter()
        .partition(|(path, _)| external(path) && !path.starts_with(HARNESS));
    check(
        local.len() == inputs.len() && local.iter().all(|(p, tree)| !**tree && inputs.contains(*p)),
        format!("different source or local dependency for {}", node.primary),
    )?;
    let pin = match step {
        Body | Interface | List => {
            "81150c49579b73e98a9bd4d0ec0de78a6e8925c6752fb3d790dd22678b9631fc"
        }
        Contract | Theorem | Validation | Linked => {
            "45f50a63d6f18ba408c8bff3189b83be56b3f5d9276c371ae411c6cea02e07a2"
        }
        Typing => "fc1327844d39b9c96c7b0896db0db556bd1a2b4054f2304acf5f7247875006f2",
        Verdict if io => "861b27df99294aabe80a3eb85c327b7964e38855f4019e6d8f4e5d58a8f8f8d3",
        Verdict => "dc721a8bb85aaee59c29712728d651ebf1cea73ac096b5631ab47e60df8f46fb",
        Publish => return check(others.is_empty(), "external publication input"),
    };
    check(
        hash_json(&others)? == pin,
        format!("different external dependencies for {}", node.primary),
    )
}

impl Unit<'_> {
    fn validate(
        &self,
        node: &Action,
        step: Step,
        logic: &[String],
        modules_for_unit: &Modules,
    ) -> io::Result<()> {
        let base = self.base();
        let (mnemonic, subcommand, extension) = step.rule();
        let output = format!("{base}{extension}");
        let mut owner = self.label();
        if step == Validation {
            owner.push_str(".tests");
        }
        check(
            node.primary == output && node.mnemonic == mnemonic && node.owner == owner,
            format!("unexpected producer for {output}"),
        )?;
        let mut outputs = BTreeMap::from([(output.clone(), false)]);
        let mut inputs = BTreeSet::new();
        if step == Publish {
            let verdict = format!("{base}.verdict");
            return check(
                node.arguments == ["/bin/bash", "-c", "cp \"$1\" \"$2\"", "", &verdict, &base]
                    && node.inputs == BTreeMap::from([(verdict, false)])
                    && node.outputs == outputs,
                "unexpected harness or application publication",
            );
        }
        let mut args = [COMPILER, subcommand, "--crate-name", &self.name]
            .map(str::to_owned)
            .to_vec();
        if step == Contract {
            args.extend(["--library-crates".to_owned(), LIBS.join(",")]);
        }
        if self.tests || step == Validation {
            args.push("--tests".to_owned());
        }
        if step.compiled() {
            args.extend(["--threads", "1", "--output", &output].map(str::to_owned));
        } else {
            let stem = if step == Verdict {
                "linux_logic"
            } else {
                "logic"
            };
            args.extend(
                ["--output", &output, "--threads", "12", "--logic-hashes"].map(str::to_owned),
            );
            args.push(format!("{TOOLS}bazel/{stem}.hashes"));
            for declaration in logic
                .iter()
                .map(String::as_str)
                .chain((step == Verdict).then_some(LINUX))
            {
                args.extend(["--logic".to_owned(), declaration.to_owned()]);
            }
            args.extend([
                "--checked-logic".to_owned(),
                format!("{TOOLS}bazel/checked_{stem}"),
            ]);
            outputs.insert(format!("{output}.cache"), true);
        }

        let library = LIBS.map(|name| format!("{TOOLS}library/{name}/{name}"));
        let mut interfaces = vec![library[0].clone(), library[6].clone()];
        let mut contracts = library.to_vec();
        if self.harness.is_some() {
            interfaces.insert(1, self.tested());
            contracts.push(self.tested());
        } else if self.package != "runtime" {
            interfaces.push(RUNTIME.to_owned());
            contracts.push(RUNTIME.to_owned());
        }
        if step == Verdict {
            if self.harness == Some(true) {
                files(&mut args, &mut inputs, "--if-io-tests", &interfaces, ".rti");
            }
            let mut bodies = library.to_vec();
            let mut proofs: Vec<_> = library
                .iter()
                .map(|name| format!("{name}.theorem"))
                .collect();
            if self.package != "runtime" {
                bodies.push(RUNTIME.to_owned());
                proofs.push(format!("{RUNTIME}.typing"));
            }
            if self.harness.is_some() {
                bodies.push(self.tested());
                proofs.push(format!("{}.linked-theorem", self.tested()));
            }
            bodies.push(base.clone());
            proofs.push(format!("{base}.theorem"));
            files(&mut args, &mut inputs, "--bodies", &bodies, ".rtb");
            files(&mut args, &mut inputs, "", &proofs, "");
        } else if step == Typing {
            files(
                &mut args,
                &mut inputs,
                "--contracts",
                &library,
                ".contracts",
            );
            files(
                &mut args,
                &mut inputs,
                "",
                std::slice::from_ref(&base),
                ".theorem",
            );
        } else {
            inputs.extend(modules_for_unit.source.iter().cloned());
            files(&mut args, &mut inputs, "--interface", &interfaces, ".rti");
            if step.compiled() {
                files(
                    &mut args,
                    &mut inputs,
                    "--codegen-interface",
                    &interfaces,
                    ".rtc",
                );
                let extra = match step {
                    Body => Some(("--export-output", ".rtg")),
                    Interface => Some(("--codegen-output", ".rtc")),
                    _ => None,
                };
                if let Some((flag, suffix)) = extra {
                    let path = format!("{base}{suffix}");
                    args.extend([flag.to_owned(), path.clone()]);
                    outputs.insert(path, false);
                }
            } else {
                let read_own = step == Linked
                    || (step == Theorem && self.package == "runtime" && self.harness.is_none());
                if read_own {
                    contracts.push(base.clone());
                    inputs.insert(format!("{base}.contracts.records"));
                }
                files(
                    &mut args,
                    &mut inputs,
                    "--contracts",
                    &contracts,
                    ".contracts",
                );
                if step == Contract {
                    for suffix in [".below", ".layouts", ".records"] {
                        outputs.insert(format!("{output}{suffix}"), false);
                    }
                    modules(
                        &mut args,
                        &mut inputs,
                        node,
                        "--antt",
                        &modules_for_unit.specs,
                    )?;
                } else {
                    modules(
                        &mut args,
                        &mut inputs,
                        node,
                        "--antt",
                        &modules_for_unit.proofs,
                    )?;
                    if self.harness == Some(true) {
                        files(&mut args, &mut inputs, "--if-io-tests", &interfaces, ".rti");
                    }
                    if !read_own {
                        modules(
                            &mut args,
                            &mut inputs,
                            node,
                            "--spec",
                            &modules_for_unit.specs,
                        )?;
                    }
                }
                args.push("--untracked".to_owned());
            }
            args.push(self.root());
        }
        check(
            node.arguments == args,
            format!("unexpected arguments for {output}"),
        )?;
        check(
            node.outputs == outputs,
            format!("unexpected declared outputs for {output}"),
        )?;
        edges(node, step, self.harness == Some(true), inputs)
    }
}

fn test_runner(actions: &BTreeMap<String, Action>, unit: &Unit<'_>) -> io::Result<()> {
    let binary = format!("{}/{}_test", unit.package, unit.crate_name);
    let primary = format!("{TESTLOGS}{binary}/test.log");
    let runner = actions
        .get(&primary)
        .ok_or_else(|| bad("missing TestRunner plan"))?;
    let outputs = [
        ("test.log", false),
        ("test.xml", false),
        ("test.cache_status", false),
        ("test.outputs", true),
    ]
    .map(|(file, tree)| (format!("{TESTLOGS}{binary}/{file}"), tree));
    let inputs = [
        format!("{BIN}{binary}.sh.runfiles"),
        SETUP.to_owned(),
        XML.to_owned(),
    ]
    .map(|p| (p, false));
    check(
        runner.owner == format!("//{}:{}_test", unit.package, unit.crate_name)
            && runner.mnemonic == "TestRunner"
            && runner.arguments == [SETUP, &format!("{binary}.sh")]
            && runner.inputs == BTreeMap::from(inputs)
            && runner.outputs == BTreeMap::from(outputs),
        "unexpected test runner rule",
    )
}

// aquery also lists unrequested object, MIR, contract and test products.
// Check the complete local producer set but never credit optional actions
// as evidence of actual execution.
fn local_producers(
    actions: &BTreeMap<String, Action>,
    owners: &BTreeSet<String>,
    runners: &[String],
) -> io::Result<()> {
    let mut count = 0;
    for owner in owners {
        let subject = owner.trim_start_matches("//").replace(':', "/");
        let mut require = |output: String, kind: &str| {
            count += 1;
            check(
                actions
                    .get(&output)
                    .is_some_and(|node| node.owner == *owner && node.mnemonic == kind),
                format!("missing or changed {kind} rule for {output}"),
            )
        };
        if runners.contains(owner) {
            require(format!("{TESTLOGS}{subject}/test.log"), "TestRunner")?;
            continue;
        }
        let base = format!("{BIN}{subject}");
        for suffix in [".rto", ".crates.rts", ".rts", ".program.rts"] {
            require(format!("{base}{suffix}"), "RattleObject")?;
        }
        require(format!("{base}.rtm"), "RattleMir")?;
        let mut steps = vec![Body, Interface, List, Contract, Theorem];
        if subject.ends_with(".tests") {
            steps.push(Linked);
        } else if owner == "//runtime:runtime" {
            steps.push(Typing);
        } else {
            steps.extend([Verdict, Publish]);
        }
        for step in steps {
            let (kind, _, suffix) = step.rule();
            require(format!("{base}{suffix}"), kind)?;
        }
    }
    check(
        count
            == actions
                .values()
                .filter(|a| owners.contains(&a.owner))
                .count(),
        "unrecognized local rule",
    )
}

impl Graph {
    pub(super) fn parse(
        bytes: &[u8],
        profile: &LinkedProfile,
        tests: bool,
        app: &str,
    ) -> io::Result<Self> {
        let runners = profile.test_targets();
        Self::configured(
            bytes,
            &profile.name,
            &profile.inputs,
            app,
            if tests { &runners } else { &[] },
        )
    }

    /// Validate the complete action grammar before a cold library receipt
    /// exists. This has no compiler, library, execution or cache authority.
    pub(crate) fn program_query(
        bytes: &[u8],
        name: &str,
        inputs: &BTreeMap<String, super::Digests>,
    ) -> io::Result<Self> {
        check(
            inputs.len() == 2
                && inputs.contains_key("runtime")
                && inputs.contains_key("app")
                && crate::manifest::identifier(name)
                && name != "runtime",
            "invalid query authority",
        )?;
        Self::configured(bytes, name, inputs, "app", &[])
    }

    fn configured(
        bytes: &[u8],
        name: &str,
        inputs: &BTreeMap<String, super::Digests>,
        app: &str,
        runners: &[String],
    ) -> io::Result<Self> {
        let tests = !runners.is_empty();
        let packages = [("runtime", "runtime"), (app, name)];
        let mut owners = BTreeSet::new();
        let mut units = Vec::new();
        for (package, name) in packages {
            let ordinary = Unit::new(package, name, false, None);
            if !tests || package == "runtime" {
                owners.extend([ordinary.label(), format!("{}.tests", ordinary.label())]);
                let steps = if package == "runtime" {
                    vec![Body, Interface, Contract, Theorem, Typing, Validation]
                } else {
                    vec![Body, Theorem, Verdict, Publish, Validation]
                };
                units.push((ordinary, steps, !tests));
            }
            if tests {
                let subject = Unit::new(package, name, true, None);
                owners.extend([subject.label(), format!("//{package}:{name}_test")]);
                units.push((subject, vec![Body, Interface, List, Contract, Linked], true));
                for io in [false, true] {
                    let harness = Unit::new(package, name, false, Some(io));
                    owners.extend([harness.label(), format!("{}.tests", harness.label())]);
                    units.push((
                        harness,
                        vec![Body, Theorem, Verdict, Publish, Validation],
                        true,
                    ));
                }
            }
        }
        let graph::Configured {
            actions,
            checksum,
            logic,
        } = graph::linked(bytes, &owners)?;
        check(
            checksum == "060db1ce816a256d28a878df4c169a62aeaa4d8240ab5c5cf71e6a2c349378f2",
            "unexpected linked Rattle configuration",
        )?;
        local_producers(&actions, &owners, runners)?;
        let mut required = BTreeSet::new();
        for (unit, steps, fresh) in units {
            let modules = unit.modules(inputs);
            if unit.tests {
                test_runner(&actions, &unit)?;
            }
            for step in steps {
                let path = format!("{}{}", unit.base(), step.rule().2);
                let node = actions
                    .get(&path)
                    .ok_or_else(|| bad(format!("missing linked producer {path}")))?;
                unit.validate(node, step, &logic, &modules)?;
                if fresh {
                    check(required.insert(path), "duplicate linked producer")?;
                }
            }
        }
        Ok(Self {
            actions,
            checksum,
            required,
            binary: format!("{BIN}{app}/{name}"),
        })
    }
}
