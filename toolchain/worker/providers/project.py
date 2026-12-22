"""One disposable projection on top of phase-25 sources, never on a checkout.

Add isolated provider verification, measurements and normal AnTT cache
admission to the active final-program worker. Keep every other action fresh.
"""

import stat
import sys
from hashlib import sha256
from pathlib import Path

HERE = Path(__file__).resolve().parent
PINS = "84e7bf63246f0dc925190cf69c833111a08b71e04b792e0789e29dabd08c631c"
FAC = "rattle/compiler/antt-facade/src/"
PARTS = {
    "files.rs": "497ee29fa62c3d3d100ec0ecd98003c73fe0f5c8ac52a154cbd851b1d5fcdf30",
    "handles.rs": "3e3b91a2922b36db8fd60309ab4585a576c2d7471af38d2f214f1855c573172f",
    "module.rs": "75a994d3ff5cb3cf644264ca5424d12f4d692a7ae982dd2fb4f6a95950fdfcdc",
    "owner.rs": "a4ad5be61cbdbfd481869b318ae17ec2a50514369f4ea0f801ac912f428e5981",
    "packed.rs": "9cc4348fd448809d6965d6711f43836022f486e8d7f807452e63a321bd4cf827",
    "policy.rs": "e516b571feaf9748338c8b334e388bb593bc5b0ad00ee20a3c488da7f920426e",
    "providers.rs": "a61dfc07fe06c3093bd7d13157994dc02db2a57f664a030e0f246a18ea12b0b3",
}


def required(path, digest):
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or path.resolve(strict=True) != path
    ):
        raise ValueError(f"{path}: alias")
    data = path.read_bytes()
    if sha256(data).hexdigest() != digest:
        raise ValueError(f"{path}: different source")
    return data.decode()


def adjusted(data, before, after):
    if data.count(before) != 1:
        raise ValueError(f"unreviewed anchor {before!r}")
    return data.replace(before, after)


def project():
    if len(sys.argv) != 1:
        raise ValueError("unexpected option")
    root = Path.cwd()
    copy = root.parent
    if (
        root.name != "rattle"
        or copy.name != "copy"
        or any((p / ".git").exists() for p in (copy, root, copy / "antt"))
    ):
        raise ValueError("not a disposable copy")
    required(copy / ".disposable-observer", sha256(b"").hexdigest())
    inputs = {}
    for line in required(HERE / "before.sha256", PINS).splitlines():
        digest, name = line.split()
        if name in inputs:
            raise ValueError("duplicate")
        inputs[name] = required(copy / name, digest)
    parts = {name: required(HERE / name, digest) for name, digest in PARTS.items()}

    interface = adjusted(
        inputs[FAC + "interface.rs"],
        "pub(crate) struct Stored {",
        """pub(crate) struct Stored {
    path: String,
    sdk_record: Option<(Arc<[u8]>, [u8; 16])>,""",
    )
    interface = adjusted(
        interface,
        "is_within.then_some(Stored {",
        """is_within.then_some(Stored {
            path: path.into(),
            sdk_record: None,""",
    )
    interface += "\n" + parts["owner.rs"]
    project = adjusted(
        inputs[FAC + "project.rs"],
        "let Some(stored) = Stored::open(path, start, length)",
        "let Some(mut stored) = Stored::open(path, start, length)",
    )
    marker = "        let interface = Arc::new(head.over(stored));"
    project = adjusted(
        project,
        marker,
        "        stored.sent_by_sdk(records, checksum, is_shared, is_passed_on);\n"
        + marker,
    )
    project += """
impl Project {
    pub(crate) fn normal_final_context(&self) -> bool {
        self.passed_on.is_empty()
            && self.redirects.is_empty()
            && self.typed_by.is_empty()
            && self.greater_number.as_ref().is_some_and(|(path,item)| {
                path.names() == ["RattleDescriptions","DataType"] && item == "level_number_max"
            })
    }
}
"""

    hashed = (
        inputs[FAC + "check/hashed.rs"]
        + """
impl Texts {
    pub(crate) fn for_sdk(&self) -> (String,String) {
        use std::hash::Hash;
        let mut key=crate::module::Bytes::default();
        self.modules.hash(&mut key);
        (key.sha256(),antt_text::hash::Sha256::digest(self.all.as_bytes()).to_hex())
    }
}
"""
    )
    hook = "    report_of(move |stack| run(project, cache, threads, stack))"
    check = adjusted(
        inputs[FAC + "check.rs"],
        hook,
        """    if providers::active(&cache) {
        return providers::check(project, cache, threads);
    }
"""
        + hook,
    )
    check = adjusted(
        check,
        "fn run(\n    mut project: Project,",
        """fn run(project: Project, cache: PathBuf, threads: usize, stack: StackBudget)
    -> Result<Accepted, Vec<Error>> {
    run_at(project,cache,threads,stack,None)
}

fn run_at(
    mut project: Project,""",
    )
    marker = """    stack: StackBudget,
) -> Result<Accepted, Vec<Error>> {
    observe_proven_phase("run");"""
    check = adjusted(
        check,
        marker,
        marker.replace(
            "stack: StackBudget,",
            "stack: StackBudget,\n    extra: Option<&providers::Bound>,",
        ),
    )
    marker = "        let attempt = Attempt::new(project, options).map_err(fail)?;"
    check = adjusted(
        check,
        marker,
        """        let mut options = options;
        if let Some(step) = extra && attempts.get() == 1 {
            options.cache_below.push(step.lower());
        }
"""
        + marker,
    )
    marker = '    observe_proven_phase("computed");'
    check = adjusted(
        check,
        marker,
        """    if let Some(step) = extra {
        if attempts.get()!=1 {
            return Err(fail("provider experiment required retry".to_string()));
        }
        step.observed(&checked.modules)?;
    }
"""
        + marker,
    )
    check += (
        "\nmod providers {\nmod policy {\n"
        + parts["policy.rs"]
        + "\n}\nmod files {\n"
        + parts["files.rs"]
        + "\n}\n"
        + parts["providers.rs"]
        + "\n}\n"
    )
    projection = {
        FAC + "check.rs": check,
        FAC + "interface.rs": interface,
        FAC + "project.rs": project,
        FAC + "check/hashed.rs": hashed,
    }
    for name in ("handles.rs", "module.rs", "packed.rs"):
        projection[FAC + name] = inputs[FAC + name] + "\n" + parts[name]
    if set(inputs) != set(projection):
        raise ValueError("unapproved scope")
    for path, value in sorted(projection.items()):
        data = value.encode()
        (copy / path).write_bytes(data)
        print(sha256(data).hexdigest(), path)


if __name__ == "__main__":
    project()
