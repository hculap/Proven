use super::{Action, BIN, COMPILER, Digests, TOOLS, bad, check, component, external, flags, graph};
use crate::integrity::file_digest;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::Path;

const LIBRARIES: [&str; 7] = ["core", "os", "access", "global", "alloc", "heap", "std"];

/// A validated configuration for one ordinary binary and its validation tests.
/// This object deliberately has no public constructor from a list of actions.
#[derive(Debug)]
pub struct Plan {
    label: String,
    package: String,
    name: String,
    binary: String,
    pub(super) actions: BTreeMap<String, Action>,
    pub(super) linked: Vec<String>,
    pub(super) checksum: String,
    pub(super) source_paths: BTreeSet<String>,
    mandatory: [String; 5],
}

fn pairs(args: &mut Vec<String>, option: &str, values: impl IntoIterator<Item = String>) {
    for value in values {
        args.push(option.to_owned());
        args.push(value);
    }
}

fn label_parts(label: &str) -> io::Result<(&str, &str)> {
    let (package, name) = label
        .strip_prefix("//")
        .and_then(|v| v.split_once(':'))
        .ok_or_else(|| bad("expected //package:crate"))?;
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    check(
        !name.is_empty() && name.bytes().all(word),
        "invalid crate target",
    )?;
    check(
        package.is_empty()
            || package
                .split('/')
                .all(|part| component(part) && part.bytes().all(|c| word(c) || c == b'-')),
        "invalid package",
    )?;
    Ok((package, name))
}

fn local_inputs(node: &Action) -> io::Result<BTreeSet<String>> {
    let mut inputs = BTreeSet::new();
    for (name, tree) in &node.inputs {
        if !external(name) {
            check(!tree, format!("unexpected source tree {name}"))?;
            inputs.insert(name.clone());
        }
    }
    Ok(inputs)
}

impl Plan {
    /// Check the full configured action graph, including dormant library proof
    /// actions, the compiler input, declared output trees, every app proof
    /// option and all direct dependencies of publication.
    pub fn parse(aquery: &[u8], target: &str) -> io::Result<Self> {
        let (package, name) = label_parts(target)?;
        let graph::Configured {
            actions,
            checksum,
            logic,
        } = graph::configure(aquery, target)?;
        let prefix = if package.is_empty() {
            String::new()
        } else {
            format!("{package}/")
        };
        let binary = format!("{BIN}{prefix}{name}");
        let mandatory =
            [".theorem", ".verdict", "", ".tests.theorem", ".rtb"].map(|s| format!("{binary}{s}"));
        let test_label = format!("{target}.tests");
        for (i, phase) in [
            "RattleTheorem",
            "RattleVerdict",
            "RattlePublish",
            "RattleTheorem",
            "RattleBodies",
        ]
        .iter()
        .enumerate()
        {
            let path = &mandatory[i];
            let owner = if i == 3 { &test_label } else { target };
            let node = actions
                .get(path)
                .ok_or_else(|| bad(format!("missing {owner} {phase} at {path}")))?;
            check(
                node.owner == owner && node.mnemonic == *phase,
                format!("wrong producer for {path}"),
            )?;
            let count = actions
                .values()
                .filter(|n| {
                    n.owner == owner
                        && n.mnemonic == *phase
                        && (i != 3 || n.primary.ends_with(".tests.theorem"))
                })
                .count();
            check(count == 1, format!("ambiguous {owner} {phase}"))?;
        }
        let libs = LIBRARIES.map(|lib| format!("{TOOLS}library/{lib}/{lib}"));
        let mut linked: Vec<_> = libs.iter().map(|lib| format!("{lib}.theorem")).collect();
        for (lib, filename) in LIBRARIES.iter().zip(&linked) {
            check(
                actions.get(filename).is_some_and(|n| {
                    n.owner == format!("@@rattle+//library/{lib}:{lib}")
                        && n.mnemonic == "RattleTheorem"
                }),
                format!("disconnected library theorem {lib}"),
            )?;
        }
        linked.push(mandatory[0].clone());
        let source_paths = local_inputs(&actions[&mandatory[0]])?;
        let plan = Self {
            label: target.to_owned(),
            package: package.to_owned(),
            name: name.to_owned(),
            binary,
            actions,
            linked,
            checksum,
            source_paths,
            mandatory,
        };
        plan.grammar(&prefix, &libs, logic)?;
        Ok(plan)
    }

    pub fn target(&self) -> &str {
        &self.label
    }
    pub fn package(&self) -> &str {
        &self.package
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    /// Relative to the Bazel execution root.
    pub fn binary(&self) -> &str {
        &self.binary
    }
    pub fn configuration_sha256(&self) -> &str {
        &self.checksum
    }
    /// Every configured Rattle action keyed by its primary output.
    pub fn actions(&self) -> &BTreeMap<String, Action> {
        &self.actions
    }
    /// Program theorem, verdict, publication, validation theorem and bodies.
    pub fn program(&self) -> [&Action; 5] {
        self.mandatory.each_ref().map(|p| &self.actions[p])
    }

    fn grammar(&self, prefix: &str, libs: &[String; 7], logic: Vec<String>) -> io::Result<()> {
        let [theorem, verdict, publish, validation, bodies] = self.program();
        let entry = format!("{prefix}src/main.rt");
        let binary = self.binary.as_str();
        let name = self.name.as_str();
        let direct = [&libs[0], &libs[6]];

        check(
            self.source_paths.contains(&entry) && local_inputs(validation)? == self.source_paths,
            "incomplete theorem source closure",
        )?;
        let mut runtime = BTreeSet::new();
        let mut specs = Vec::new();
        let mut proofs = Vec::new();
        for path in &self.source_paths {
            let (kind, relative) = path
                .strip_prefix(prefix)
                .and_then(|p| p.split_once('/'))
                .ok_or_else(|| bad(format!("source outside package {path}")))?;
            match kind {
                "src" => {
                    runtime.insert(path.clone());
                }
                "specs" => specs.push(format!("{relative}={path}")),
                "lemmas" => specs.push(format!("Lemmas/{relative}={path}")),
                "proofs" => {
                    proofs.push(format!("{relative}={path}"));
                    if relative == "Impls.antt" || relative.starts_with("Impls/") {
                        specs.push(format!("../proofs/{relative}={path}"));
                    }
                }
                _ => return Err(bad(format!("unexpected source {path}"))),
            }
        }
        proofs.sort();
        specs.sort();
        for modules in [&proofs, &specs] {
            let mut seen = BTreeSet::new();
            for entry in modules {
                let (name, path) = entry
                    .split_once('=')
                    .ok_or_else(|| bad("missing module mapping"))?;
                check(
                    !path.contains('=') && seen.insert(name),
                    format!("ambiguous module mapping {entry}"),
                )?;
            }
        }

        let export = format!("{binary}.rtg");
        let mut argv = [
            COMPILER,
            "bodies",
            "--crate-name",
            name,
            "--threads",
            "1",
            "--output",
            &bodies.primary,
        ]
        .map(str::to_owned)
        .to_vec();
        pairs(
            &mut argv,
            "--interface",
            direct.map(|lib| format!("{lib}.rti")),
        );
        pairs(
            &mut argv,
            "--codegen-interface",
            direct.map(|lib| format!("{lib}.rtc")),
        );
        argv.extend(["--export-output".to_owned(), export.clone(), entry.clone()]);
        check(
            bodies.arguments == argv
                && local_inputs(bodies)? == runtime
                && bodies.outputs
                    == BTreeMap::from([(bodies.primary.clone(), false), (export, false)]),
            "unexpected body producer",
        )?;

        check(
            publish.arguments
                == [
                    "/bin/bash",
                    "-c",
                    "cp \"$1\" \"$2\"",
                    "",
                    &verdict.primary,
                    binary,
                ]
                && publish.inputs == BTreeMap::from([(verdict.primary.clone(), false)])
                && publish.outputs == BTreeMap::from([(binary.to_owned(), false)]),
            "unexpected publish action or missing verdict edge",
        )?;
        check(
            local_inputs(verdict)?
                == BTreeSet::from([theorem.primary.clone(), bodies.primary.clone()])
                && self
                    .linked
                    .iter()
                    .all(|file| verdict.inputs.get(file) == Some(&false)),
            "wrong verdict inputs",
        )?;

        for (node, test, final_step) in [
            (theorem, false, false),
            (validation, true, false),
            (verdict, false, true),
        ] {
            let (step, stem) = if final_step {
                ("verdict", "linux_logic")
            } else {
                ("theorem", "logic")
            };
            let tree = format!("{TOOLS}bazel/checked_{stem}");
            let output = &node.primary;
            check(
                node.outputs
                    == BTreeMap::from([(output.clone(), false), (format!("{output}.cache"), true)]),
                format!("wrong proof outputs for {output}"),
            )?;
            check(
                node.inputs.get(&tree) == Some(&true),
                "missing checked logic tree",
            )?;
            let mut args = [COMPILER, step, "--crate-name", name]
                .map(str::to_owned)
                .to_vec();
            if test {
                args.push("--tests".to_owned());
            }
            args.extend(
                ["--output", output, "--threads", "12", "--logic-hashes"].map(str::to_owned),
            );
            args.push(format!("{TOOLS}bazel/{stem}.hashes"));
            pairs(&mut args, "--logic", logic.iter().cloned());
            if final_step {
                pairs(
                    &mut args,
                    "--logic",
                    ["RattleLinuxHost=external/rattle+/logic/linux/host/src".to_owned()],
                );
            }
            args.extend(["--checked-logic".to_owned(), tree]);
            if final_step {
                pairs(
                    &mut args,
                    "--bodies",
                    libs.iter()
                        .chain([&self.binary])
                        .map(|lib| format!("{lib}.rtb")),
                );
                args.extend(self.linked.iter().cloned());
            } else {
                pairs(
                    &mut args,
                    "--interface",
                    direct.map(|lib| format!("{lib}.rti")),
                );
                pairs(
                    &mut args,
                    "--contracts",
                    libs.iter().map(|lib| format!("{lib}.contracts")),
                );
                for (option, wanted) in [("--antt", &proofs), ("--spec", &specs)] {
                    let mut actual: Vec<_> =
                        flags(&node.arguments, option).map(str::to_owned).collect();
                    pairs(&mut args, option, actual.iter().cloned());
                    actual.sort();
                    check(
                        &actual == wanted,
                        format!("{option} closure mismatch on {output}"),
                    )?;
                }
                args.extend(["--untracked".to_owned(), entry.clone()]);
            }
            check(
                node.arguments == args,
                format!("unexpected {step} arguments on {output}"),
            )?;
        }
        Ok(())
    }

    /// Hash every file under the conventional crate roots, including lemmas
    /// and Impls. Reject hidden additions, missing members and symlink hops.
    /// The caller keeps the source root immutable throughout the build.
    pub fn sources(&self, root: &Path) -> io::Result<Digests> {
        let mut package = root.to_path_buf();
        check(
            package.symlink_metadata()?.is_dir(),
            "expected direct source directory",
        )?;
        for component in self.package.split('/').filter(|s| !s.is_empty()) {
            package.push(component);
            check(
                package.symlink_metadata()?.is_dir(),
                "indirect crate directory",
            )?;
        }
        let mut pending = Vec::new();
        for folder in ["src", "specs", "lemmas", "proofs"] {
            let dir = package.join(folder);
            match dir.symlink_metadata() {
                Ok(m) if m.is_dir() => pending.push(dir),
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e),
                _ => return Err(bad(format!("indirect source root {folder}"))),
            }
        }
        let mut result = Digests::new();
        while let Some(dir) = pending.pop() {
            for entry in fs::read_dir(dir)? {
                let item = entry?;
                let path = item.path();
                let kind = item.file_type()?;
                if kind.is_dir() {
                    pending.push(path);
                } else {
                    let name = path
                        .strip_prefix(root)
                        .ok()
                        .and_then(Path::to_str)
                        .ok_or_else(|| bad("invalid crate path"))?;
                    check(
                        kind.is_file() && self.source_paths.contains(name),
                        format!("unexpected crate input {name}"),
                    )?;
                    result.insert(name.to_owned(), file_digest(&path)?);
                }
            }
        }
        check(
            result.keys().eq(self.source_paths.iter()),
            "incomplete crate source closure",
        )?;
        Ok(result)
    }
}
