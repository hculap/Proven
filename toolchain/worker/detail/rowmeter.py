"""For a disposable projection immediately after project.py, timing only."""

import stat
from hashlib import sha256
from pathlib import Path


def add():
    root = Path.cwd()
    copy = root.parent
    if (
        root.name != "rattle"
        or copy.name != "copy"
        or any((p / ".git").exists() for p in (copy, root, copy / "antt"))
    ):
        raise ValueError("expected detached disposable projection")

    def checked(p, expected):
        path = copy / p
        info = path.lstat()
        if (
            path.resolve(strict=True) != path
            or not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
        ):
            raise ValueError("unexpected path")
        data = path.read_bytes()
        if sha256(data).hexdigest() != expected:
            raise ValueError("unreviewed content")
        return data.decode()

    def change(data, before, after):
        if data.count(before) != 1:
            raise ValueError("ambiguous section")
        return data.replace(before, after)

    checked(".disposable-observer", sha256(b"").hexdigest())
    src = Path("antt/crates/antt-elab/src")
    probes = src / "session.rs"
    shelf = src / "carried/shelf.rs"
    data = checked(probes, "17e32e86d68c4a65fb5d2b380e0d212f4f9d55195494388f545b520e1e026b8f")
    rows = checked(shelf, "edb2d11522b4c0249c770b6324b466549a6d24e726247a113bee70845bc7f009")
    data = change(data, "const NAMES: [&str; 110]", "const NAMES: [&str; 112]")
    data = change(data, '"entry.plugin"\n];', '"entry.plugin",\n"shelf.rows_in",\n"shelf.json"\n];')
    line = "        let (c, its) = (index.cluster(k)?, index.rows_of(k));"
    rows = change(
        rows, line, "        let _rows_timer = crate::session::proven_sample::begin(110);\n" + line
    )
    line = "        let rows = c.rows(false)?.unwrap_or_default();"
    rows = change(
        rows,
        line,
        "        let _json_timer = crate::session::proven_sample::begin(111);\n"
        + line
        + "\n        drop(_json_timer);",
    )
    for path, text in [(shelf, rows), (probes, data)]:
        raw = text.encode()
        (copy / path).write_bytes(raw)
        print(sha256(raw).hexdigest(), " " + str(path))


if __name__ == "__main__":
    add()
