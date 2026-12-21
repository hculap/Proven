"""Private study after worker/meter/project.py. Never process an upstream worktree."""

from __future__ import annotations

import sys
import hashlib
import re
import stat
from pathlib import Path

HERE = Path(__file__).resolve().parent
PINS = "63f58981885976160d8e425f2998f31f981562d270b4bdb718664bab5080dd78"
START = 69

# Existing meter probe has thread-local nesting. Cost in a helper contributes
# to that helper; it is not subtracted from the waiting caller's wall time.
FUNCTIONS = {
    "session/walks": "make what_it_read",
    "session/files": "pack_for",
    "session/entry": "fill bring submit_so admit_checked check_group",
    "session/admit": "load admit admit_once admit_recording",
    "session/groups": "admit_group admit_group_here close_unit",
    "session/recorded": "judge_the_record admit_recorded save_pack",
    "session/ahead": "settle take_in promise",
    "by_need": "walk_on shares which the_kernel_takes next may_share_a_name",
    "carried": "the_kernel_takes hold",
    "artifact": "note_what_came",
    "elab/parts": "off_the_shelf shelves",
}


def checked(path, expected):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError(f"{path}: alias")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f"{path}: unreviewed content")
    return data.decode()


def replace(value, old, new):
    if not old or value.count(old) != 1:
        raise ValueError(f"unreviewed or ambiguous anchor {old!r}")
    return value.replace(old, new)


def burden(files):
    locations = []

    def begin(label):
        if label in locations:
            raise ValueError("ambiguous counter")
        index = START + len(locations)
        locations.append(label)
        return f"crate::session::proven_sample::begin({index})"

    for stem, names in FUNCTIONS.items():
        name = f"{stem}.rs"
        data = files[name]
        for function in names.split():
            label = stem.split("/")[-1] + "." + function
            found = list(
                re.finditer(r"(?m)^[ \t]*(?:pub(?:\([^\n)]*\))? +)?fn " + function + r"\b", data)
            )
            if len(found) != 1:
                raise ValueError(label)
            opening = data.index("(", found[0].start())
            at = opening + 1
            depth = 1
            while depth:
                depth += (data[at] == "(") - (data[at] == ")")
                at += 1
            body = data.index("{", at) + 1
            if data[body] != "\n" or ";\n" in data[at:body]:
                raise ValueError(f"invalid marker at {label}")
            data = data[:body] + f"\n    let _detail_timer = {begin(label)};" + data[body:]
        files[name] = data

    def mark(stem, label, start, end):
        file = stem + ".rs"
        data = files[file]
        var = "_detail_" + label.split(".")[1]
        data = replace(data, start, f"let {var} = {begin(label)};\n        " + start)
        data = replace(data, end, f"drop({var});\n        " + end)
        if data.index(start) > data.index(end):
            raise ValueError("reversed span " + label)
        files[file] = data

    mark(
        "by_need",
        "hands.tasks",
        "let mut files: Map<_, _> = (self.files.iter_mut().enumerate())",
        "// (of each: those that need it",
    )
    mark(
        "by_need",
        "hands.order",
        "// (of each: those that need it",
        "let (digests, known) = (table.digests(), table.rests());",
    )
    mark(
        "by_need",
        "hands.join",
        "// (This thread takes another hand too:",
        "globals.set_unfold_rank(after);\n        let mut taken",
    )
    mark(
        "by_need",
        "bring.enter",
        "let entered = (|| {\n            for (k, items) in shares",
        "let held = is_large.then(|| {",
    )
    mark(
        "by_need",
        "bring.hold",
        "let held = is_large.then(|| {",
        "entered?;\n        for (k, c) in off_shelves",
    )
    mark(
        "by_need",
        "bring.settle",
        "for &(k, n, d) in &waiting {",
        "self.nodes += globals.terms().nodes_written() - nodes_before;\n        if let Some((scope, index, tables)) = rows {",
    )
    mark(
        "carried",
        "carried.unnoted",
        "let (outcome, mut came) =\n            crate::artifact::take_on_trust_unnoted",
        "// (a fault for a test to plant: a refusal that leaves items)",
    )
    mark(
        "session/checking",
        "walks.setup",
        "let available = std::sync::Arc::new(graph.available(k, &self.done, self.builtins));",
        "let (its_scope, mut kept_back);",
    )
    mark(
        "session/entry",
        "entry.plugin",
        "let filled = plugin.fill(&text.name, filling, names);",
        'let toks = back.lock().expect("no panic under this lock");',
    )
    probe = files["session.rs"]
    probe = replace(
        probe,
        f"const NAMES: [&str; {START}] = [",
        f"const NAMES: [&str; {START + len(locations)}] = [",
    )
    probe = replace(
        probe,
        '"judged.read_of"\n];',
        '"judged.read_of",\n' + ",\n".join(f'"{label}"' for label in locations) + "\n];",
    )
    files["session.rs"] = probe


def main():
    if len(sys.argv) != 1:
        raise ValueError("unexpected option")
    root = Path.cwd()
    copy = root.parent
    marker = copy / ".disposable-observer"
    if (
        root.name != "rattle"
        or copy.name != "copy"
        or any((p / ".git").exists() for p in (copy, root, copy / "antt"))
    ):
        raise ValueError("expected detached disposable projection")
    checked(marker, hashlib.sha256(b"").hexdigest())
    src = copy / "antt" / "crates" / "antt-elab" / "src"
    pins = checked(HERE / "before.sha256", PINS)
    files = {}
    for pair in pins.splitlines():
        digest, name = pair.split("  ")
        if name in files or (src / name).resolve(strict=True) != src / name:
            raise ValueError("unexpected path")
        files[name] = checked(src / name, digest)
    burden(files)
    for name in sorted(files):
        data = files[name].encode()
        (src / name).write_bytes(data)
        print(hashlib.sha256(data).hexdigest(), " " + name)


if __name__ == "__main__":
    main()
