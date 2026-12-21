"""Instrument a disposable worker with a bounded pure lower decoder experiment."""

import hashlib
import sys
from pathlib import Path

FACADE = Path("rattle/compiler/antt-facade/src")
ELAB = Path("antt/crates/antt-elab/src")
BINARY = Path("antt/crates/antt-text/src/binary.rs")
ROWS = Path("antt/crates/antt-formats/src/rows.rs")
GRAPH = ELAB / "session/graph.rs"
FILES = ELAB / "session/files.rs"
ARTIFACT = ELAB / "artifact.rs"
BASE = {
    GRAPH: "ac88a6634eb8a7f951de20d986dd5d1070dccbd62bbf2ef9c91f3def0ee4e6d0",
    FILES: "96a6b700a493b225bb1e092f594a3ed1af7e8065127802a96c0fbf953ede7995",
    BINARY: "3f03fe7d3f8afc407b1077b000ced4aa2d2e2c02d954263078ce84a61043639f",
    ROWS: "96a610c711d79f23640d23f7e5b780c3278632ef34a1db7c6a20c07e28d34c0c",
    ARTIFACT: "a31ac0fba6c8091656a25a01d60b4215f373d90287ba3640a3e61d50a4742c19",
    FACADE / "check.rs": "391d6fdb2278aa61a78bc31cfc082c213b328bf4eac5d7e697f7d7220322ed10",
    ELAB / "session.rs": "631390851dbbe8491c54099713182d44252ecc794b9ffdad7fcfdaacbe7100e0",
    ELAB / "session/below.rs": "453b5f8da135acea307e7da57439330c74a41a0537323f2d3286344eacf811c8",
    ELAB / "by_need.rs": "31ac6d1be274b3f7d8c19315a6ac00d00611ab75a7873230f216ba0606eda5dd",
}

HOOK = """    let refusal = || Report(Err(vec![Error::without_location(
        "invalid provenance in lower directory study".to_string()
    )]));
    let Ok(scope) = antt_elab::session::lower_ram::Probe::begin(&project.caches) else {
        return refusal();
    };
    let report = report_of(move |stack| run(project, cache, threads, stack));
    if let Some(probe) = scope && probe.finish(report.is_accepted()).is_err() {
        return refusal();
    }
    report"""


def project():
    here = Path.cwd()
    root = here.parent
    marker = root / ".disposable-observer"

    def regular(path):
        return path.resolve(strict=True) == path and path.is_file() and path.stat().st_nlink == 1

    if (
        here.name != "rattle"
        or root.name != "copy"
        or any((site / ".git").exists() for site in [here, root, root / "antt"])
        or not regular(marker)
        or marker.stat().st_size
    ):
        raise ValueError("use only isolated disposable observer")
    files = {}
    for location, digest in BASE.items():
        path = root / location
        if not regular(path):
            raise ValueError("indirect source")
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"unreviewed or previously projected {location}")
        files[location] = data.decode()

    def patch(file, original, new):
        if files[file].count(original) != 1:
            raise ValueError(f"unexpected anchor in {file}")
        files[file] = files[file].replace(original, new)

    patch(
        FACADE / "check.rs", "    report_of(move |stack| run(project, cache, threads, stack))", HOOK
    )

    def fragment(name):
        return "\n" + Path(__file__).with_name(name + ".rs").read_text()

    patch(
        ELAB / "session.rs",
        "pub use below::{Archive,",
        "pub use below::lower_ram;\npub use below::{Archive,",
    )
    below = ELAB / "session/below.rs"
    anchor = "    archived: Option<(Arc<dyn Archive>, Box<str>)>,"
    patch(below, anchor, anchor + "\n    ram: Option<lower_ram::Place>,")
    anchor = "            archived: (self.archive.clone()).map(|archive| (archive, name.into())),"
    patch(
        below,
        anchor,
        anchor
        + """
            ram: self.archive.is_none().then(|| lower_ram::place(&self.dir, name)).flatten(),""",
    )
    patch(
        below, "            archived: None,", "            archived: None,\n            ram: None,"
    )
    files[below] += fragment("ram")
    # Keep every ReadFrom::head/bytes, allow_holes, head equality, intact, and sites_fit call.
    patch(
        GRAPH,
        "true => crate::artifact::HeadAlone::parse(&bytes)",
        "true => place.lower_head(&bytes)",
    )
    patch(
        GRAPH,
        "false => crate::artifact::Header::parse(&bytes)",
        "false => place.lower_full(&bytes)",
    )
    old = "Header::parse(&bytes).map(|header| (bytes, header))"
    patch(
        GRAPH, "crate::artifact::" + old, "place.lower_full(&bytes).map(|header| (bytes, header))"
    )
    patch(ARTIFACT, old, "self.at.lower_full(&bytes).map(|header| (bytes, header))")
    patch(
        ARTIFACT,
        "let rest = TakenApart::of(&bytes, &header, None);",
        "let rest = self.at.lower_apart(&bytes, &header, None);",
    )
    patch(
        FILES,
        """            (None, Some(bytes), _) => {
                crate::artifact::Header::parse(&bytes).map(|header| Some((bytes, header)))
            }""",
        """            (None, Some(bytes), place) => {
                match place {
                    Some(place) => place.lower_full(&bytes),
                    None => crate::artifact::Header::parse(&bytes),
                }.map(|header| Some((bytes, header)))
            }""",
    )
    old = "                None => crate::artifact::TakenApart::of(text, header, shows),"
    patch(
        FILES,
        old,
        """                None if let Some(place) = &m.cached_at && read.as_ref().is_ok_and(Option::is_some) =>
                    place.lower_apart(text, header, shows),
"""
        + old,
    )
    # Copy only unbound TablesRead. Opened holds session-specific names and is never Clone.
    files[BINARY] += fragment("tables")
    anchor = "#[derive(Debug)]\n#[allow(clippy::type_complexity)]\npub struct Rows {"
    patch(ROWS, anchor, anchor.replace("derive(Debug)", "derive(Clone, Debug)"))
    patch(
        ELAB / "by_need.rs",
        "pub(crate) struct Apart {",
        "#[derive(Clone)]\npub(crate) struct Apart {",
    )
    patch(
        ELAB / "by_need.rs",
        "impl Apart {",
        "impl Apart {\n    pub(crate) fn lower_ready(&self) -> bool { self.body.is_ok() }\n",
    )
    files[ARTIFACT] += fragment("apart")
    for location, text in files.items():
        (root / location).write_text(text)
        print(hashlib.sha256(text.encode()).hexdigest(), location)


if __name__ == "__main__":
    if len(sys.argv) != 1:
        raise ValueError("no arguments expected")
    project()
