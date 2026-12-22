//! Derive a one-build compiler roster from the linked program selected by
//! the authorized CLI. A test plan or a different graph cannot supply it.
use super::*;
use crate::action::{Action, LinkedPlan};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const BIN: &str = "bazel-out/k8-fastbuild/bin/";
pub(super) const OUT: &str = "bazel-out/k8-fastbuild/bin/app/";
pub(super) const RUNTIME: &str = "bazel-out/k8-fastbuild/bin/runtime/runtime";
const MAX_PATHS: usize = 32768;

type Paths = BTreeMap<String, bool>;

record!(Rule {
    owner: String,
    spawn_sha256: String,
    primary: String,
    mnemonic: String,
    argv: Vec<String>,
    inputs: Paths,
    outputs: Paths,
    action_sha256: String,
});

record!(Approval {
    invocation: String,
    project: String,
    graph_sha256: String,
    query_sha256: String,
    inputs_sha256: String,
    cold: bool,
    publication_sha256: Option<String>,
    rules: BTreeMap<String,Rule>,
});

pub(super) fn legal(file: &str) -> bool {
    !file.is_empty()
        && file.len() <= 1024
        && file.is_ascii()
        && !file
            .bytes()
            .any(|b| b.is_ascii_control() || matches!(b, b'\\' | b' '))
        && file.split('/').count() <= 48
        && file
            .split('/')
            .all(|c| !matches!(c, "" | "." | "..") && c.len() <= 255)
}

fn expected(name: &str, cold: bool) -> BTreeMap<String, &'static str> {
    let mut keys = BTreeMap::new();
    if cold {
        for (suffix, kind) in [
            (".rti", "RattleInterface"),
            (".rtb", "RattleBodies"),
            (".contracts", "RattleContracts"),
            (".typing", "RattleTyping"),
            (".theorem", "RattleTheorem"),
            (".tests.theorem", "RattleTheorem"),
        ] {
            keys.insert(format!("{RUNTIME}{suffix}"), kind);
        }
    }
    for (suffix, kind) in [
        (".rtb", "RattleBodies"),
        (".theorem", "RattleTheorem"),
        (".tests.theorem", "RattleTheorem"),
        (".verdict", "RattleVerdict"),
    ] {
        keys.insert(format!("{OUT}{name}{suffix}"), kind);
    }
    keys
}

impl Rule {
    fn new(node: &Action) -> io::Result<Self> {
        Ok(Self {
            owner: node.owner.clone(),
            spawn_sha256: hash(&node.arguments)?,
            primary: node.primary.clone(),
            mnemonic: node.mnemonic.clone(),
            argv: node.arguments.clone(),
            inputs: node.inputs.clone(),
            outputs: node.outputs.clone(),
            action_sha256: hash(node)?,
        })
    }

    fn check(&self, name: &str, role: &str, key: &str) -> io::Result<()> {
        let session = lane(name, &self.argv)?;
        let command = match role {
            "RattleBodies" => "bodies",
            "RattleTheorem" => "theorem",
            "RattleVerdict" => "verdict",
            "RattleInterface" => "interface",
            "RattleTyping" => "typing",
            "RattleContracts" => "contracts",
            _ => return Err(bad("unrecognized program command")),
        };
        let permitted =
            matches!(role, "RattleTheorem" | "RattleVerdict") && self.primary.starts_with(OUT);
        require(
            self.mnemonic == role
                && self.argv[1] == command
                && self.primary == key
                && self.outputs.get(key) == Some(&false)
                && value(&self.argv, "--output")? == key
                && !self
                    .argv
                    .iter()
                    .any(|v| matches!(v.as_str(), "--unproved" | "--proven-session-v2"))
                && session.is_some() == permitted
                && is_digest(&self.action_sha256)
                && (1..=MAX_PATHS).contains(&self.inputs.len())
                && (1..=8).contains(&self.outputs.len())
                && self.inputs.get(DRIVER) == Some(&false)
                && self.inputs.keys().all(|n| {
                    legal(n)
                        && ["runtime/", "app/", BIN, "external/"]
                            .iter()
                            .any(|p| n.starts_with(p))
                        && !self.outputs.contains_key(n)
                })
                && self
                    .outputs
                    .keys()
                    .all(|n| legal(n) && (n.starts_with(RUNTIME) || n.starts_with(OUT))),
            "invalid compiler rule",
        )
    }
}

impl Approval {
    pub(in crate::engine) fn from_graph(
        graph: &LinkedPlan,
        project: &str,
        invocation: &str,
        query_sha256: &str,
        inputs_sha256: &str,
        cold: bool,
    ) -> io::Result<Self> {
        let binary = format!("{OUT}{project}");
        let mut complete: BTreeSet<_> = expected(project, true).into_keys().collect();
        complete.insert(binary.clone());
        require(
            graph.binary == binary && graph.required == complete,
            "incomplete program action graph",
        )?;
        let publication = graph
            .actions
            .get(&binary)
            .ok_or_else(|| bad("missing publication"))?;
        require(publication.mnemonic == "RattlePublish", "wrong publication")?;
        let mut rules = BTreeMap::new();
        for primary in expected(project, cold).into_keys() {
            let node = graph
                .actions
                .get(&primary)
                .ok_or_else(|| bad("missing command in graph"))?;
            rules.insert(primary, Rule::new(node)?);
        }
        let approval = Self {
            invocation: invocation.into(),
            project: project.into(),
            graph_sha256: graph.checksum.clone(),
            query_sha256: query_sha256.into(),
            inputs_sha256: inputs_sha256.into(),
            cold,
            publication_sha256: Some(hash(publication)?),
            rules,
        };
        approval.check(project, invocation, query_sha256, inputs_sha256, cold)?;
        Ok(approval)
    }

    pub(in crate::engine) fn check(
        &self,
        name: &str,
        id: &str,
        query: &str,
        inputs: &str,
        cold: bool,
    ) -> io::Result<()> {
        Frame::new(Role::Program, id)?;
        let required = expected(name, cold);
        require(
            self.invocation == id
                && self.cold == cold
                && self.project == name
                && self.query_sha256 == query
                && self.inputs_sha256 == inputs
                && self.publication_sha256.as_deref().is_some_and(is_digest)
                && [query, inputs, &self.graph_sha256]
                    .into_iter()
                    .all(is_digest)
                && self.rules.len() == required.len(),
            "unbound program authorization",
        )?;
        let mut identities = BTreeSet::new();
        let mut outputs = BTreeSet::new();
        let mut arguments = BTreeSet::new();
        for (file, kind) in required {
            let rule = self
                .rules
                .get(&file)
                .ok_or_else(|| bad("missing required rule"))?;
            rule.check(name, kind, &file)?;
            require(
                identities.insert(&rule.action_sha256)
                    && arguments.insert(&rule.argv)
                    && rule.outputs.keys().all(|f| outputs.insert(f)),
                "duplicated compiler role",
            )?;
        }
        Ok(())
    }

    pub(super) fn select(&self, argv: &[String]) -> io::Result<&Rule> {
        self.rules
            .values()
            .find(|r| r.argv == argv)
            .ok_or_else(|| bad("command outside approved program"))
    }
}

/// A projected library must be commissioned in an empty cache. This is
/// independent from (and never confers) authority to build an application.
impl Approval {
    pub(in crate::engine) fn library(
        graph: &LinkedPlan,
        id: &str,
        query: &str,
        inputs: &str,
    ) -> io::Result<Self> {
        Frame::new(Role::Upstream, id)?;
        let mut rules = BTreeMap::new();
        let mut counts = BTreeMap::new();
        let mut outputs = BTreeSet::new();
        let mut commands = BTreeSet::new();
        require(
            graph.binary == format!("{OUT}hello")
                && is_digest(query)
                && is_digest(inputs)
                && is_digest(&graph.checksum),
            "wrong commissioning graph",
        )?;
        // The query also contains unused MIR, test and source-assembly
        // producers. Commission only the default library products and
        // their transitive checked logic, never all configured actions.
        let prefix = "bazel-out/k8-fastbuild/bin/external/rattle+/";
        let mut wanted = ["checked_logic", "checked_linux_logic"]
            .into_iter()
            .map(|name| format!("{prefix}bazel/{name}"))
            .collect::<Vec<_>>();
        for name in ["core", "os", "access", "global", "heap", "alloc", "std"] {
            for suffix in [
                "rti",
                "rtb",
                "rto",
                "contracts",
                "theorem",
                "tests.theorem",
                "typing",
            ] {
                wanted.push(format!("{prefix}library/{name}/{name}.{suffix}"));
            }
        }
        for path in wanted {
            let node = graph
                .actions
                .get(&path)
                .ok_or_else(|| bad(format!("missing library producer {path}")))?;
            require(
                node.primary == path && node.owner.starts_with("@@rattle+//"),
                "nonlibrary owner",
            )?;
            let rule = Rule::upstream(node)?;
            *counts.entry(rule.mnemonic.clone()).or_insert(0usize) += 1;
            require(
                commands.insert(hash(&rule.argv)?)
                    && rule.outputs.keys().all(|f| outputs.insert(f.clone()))
                    && rules.insert(rule.primary.clone(), rule).is_none(),
                "repeated upstream action",
            )?;
        }
        let expected: BTreeMap<_, _> = [
            ("RattleLogic", 2),
            ("RattleTheorem", 14),
            ("RattleInterface", 7),
            ("RattleBodies", 7),
            ("RattleObject", 7),
            ("RattleContracts", 7),
            ("RattleTyping", 7),
        ]
        .into_iter()
        .map(|(k, n)| (k.to_owned(), n))
        .collect();
        require(
            counts == expected,
            format!("incomplete upstream commissioning vector {counts:?}"),
        )?;
        Ok(Self {
            invocation: id.to_owned(),
            project: "hello".into(),
            graph_sha256: graph.checksum.clone(),
            query_sha256: query.into(),
            inputs_sha256: inputs.into(),
            cold: true,
            publication_sha256: None,
            rules,
        })
    }
}

impl Rule {
    /// The two native checked-logic actions exec the compiler through a
    /// fixed shell prelude. Authenticate the full shell via the graph and
    /// additionally bind the effective post-exec vector.
    pub(super) fn upstream(node: &Action) -> io::Result<Self> {
        let mut rule = Self::new(node)?;
        let prefix = "bazel-out/k8-fastbuild/bin/external/rattle+/";
        if node.mnemonic == "RattleLogic" {
            let basic = format!("{prefix}bazel/checked_logic");
            let linux = format!("{prefix}bazel/checked_linux_logic");
            let extra = if node.primary == linux {
                format!("cp -RL {basic}/. {linux}\nchmod -R u+w {linux}\n")
            } else {
                require(node.primary == basic, "unknown checked logic destination")?;
                String::new()
            };
            let shell = format!("set -e\n{extra}exec {DRIVER} \"$@\"");
            require(
                rule.argv.len() >= 6
                    && rule.argv[..4] == ["/bin/bash", "-c", &shell, ""]
                    && rule.argv[4] == "logic",
                "unrecognized checked logic prelude",
            )?;
            rule.argv.drain(..3);
            rule.argv[0] = DRIVER.into();
        }
        require(
            lane("hello", &rule.argv)?.is_none()
                && rule.inputs.get(DRIVER) == Some(&false)
                && rule.primary.starts_with(prefix)
                && rule.outputs.contains_key(&rule.primary)
                && rule
                    .inputs
                    .keys()
                    .all(|k| legal(k) && (k.starts_with("external/") || k.starts_with(prefix)))
                && rule
                    .outputs
                    .keys()
                    .all(|k| legal(k) && k.starts_with(prefix) && !rule.inputs.contains_key(k)),
            format!("nonlibrary input or output for {}", node.primary),
        )?;
        Ok(rule)
    }
}

impl Approval {
    pub(super) fn commitment(&self) -> io::Result<String> {
        // Only constructed from the independently parsed full library
        // graph or a bounded and authenticated program request.
        let bytes = serde_json::to_vec(self)?;
        require(bytes.len() <= 16 << 20, "excessive command roster")?;
        Ok(digest(&bytes))
    }
}
