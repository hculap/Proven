"""Private, engineering-only projected verdict worker after wire/project.py.

An unmodified direct action is the independent product control. Never run this
tool in the pinned checkout or on a candidate's files.
"""

import stat
import sys
from hashlib import sha256
from pathlib import Path

HERE = Path(__file__).resolve().parent
PINS = "38533a24cc565894b19f0362b1038dd742449863353e3d16780fde57b6472859"
FAC = "rattle/compiler/antt-facade/src/"
PARTS = {
    "manifest.rs": "a7a0dc0dc9370a3b6824af7c5505b828c6981f000b0176763ebcfd0a3de2ad5b",
    "owner.rs": "1d0edf6699cb329246bef280251a218dd5231bf3bd318256b5e32f4f4bfc4863",
    "split.rs": "d244a5b75d3c7d0b3e5d9232ef4321e63699e43b6aa371eb3956a11502a6ff84",
}


def required(path, digest):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or path.resolve(strict=True) != path:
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
        "pub(crate) struct Stored {\n    sdk_record: Option<(Arc<[u8]>, [u8; 16])>,",
    )
    interface = adjusted(
        interface,
        "is_within.then_some(Stored {",
        "is_within.then_some(Stored {\n            sdk_record: None,",
    )
    marker = "    enum Life {\n"
    interface = adjusted(interface, marker, parts["owner.rs"] + "\n" + marker)
    enabled = '&& matches!(mode, "count" | "use")'
    interface = adjusted(
        interface,
        enabled,
        enabled + '\n                    && (role != "verdict" || mode == "use")',
    )

    project = adjusted(
        inputs[FAC + "project.rs"],
        "let Some(stored) = Stored::open(path, start, length)",
        "let Some(mut stored) = Stored::open(path, start, length)",
    )
    marker = "        let interface = Arc::new(head.over(stored));"
    project = adjusted(
        project,
        marker,
        "        stored.sent_by_sdk(records, checksum, is_shared, is_passed_on);\n" + marker,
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
    hook = "    let report = report_of(move |stack| run(project, cache, threads, stack));"
    check = adjusted(
        inputs[FAC + "check.rs"],
        hook,
        """    if scope.as_ref().is_some_and(|probe| probe.is_final_role()) {
        return match scope {
            Some(probe) => sdk_link::check(probe,project,cache,threads),
            None => refusal(),
        };
    }
"""
        + hook,
    )
    check += (
        "\nmod sdk_link {\nmod manifest {\n"
        + parts["manifest.rs"]
        + "\n}\n"
        + parts["split.rs"]
        + "\n}\n"
    )

    projection = {
        FAC + "check.rs": check,
        FAC + "project.rs": project,
        FAC + "interface.rs": interface,
        FAC + "check/hashed.rs": hashed,
    }
    for path, value in sorted(projection.items()):
        data = value.encode()
        (copy / path).write_bytes(data)
        print(sha256(data).hexdigest(), path)


if __name__ == "__main__":
    project()
