"""Insert the engineering reader in a disposable, independently built Rust facade."""

import hashlib
import sys
from pathlib import Path

TARGET = Path("compiler/antt-facade/src/interface.rs")
ORIGINAL = "cfcab120f8438580aa2496268f2c51057c75bbbf35a7659432356ed421a919c9"


def project():
    here = Path.cwd()
    marker = here.parent / ".disposable-observer"
    if (
        here.name != "rattle"
        or here.parent.name != "copy"
        or (here / ".git").exists()
        or (here.parent / ".git").exists()
        or not marker.is_file()
        or marker.is_symlink()
        or marker.stat().st_nlink != 1
        or marker.stat().st_size
        or TARGET.resolve(strict=True) != here / TARGET
        or not TARGET.is_file()
        or TARGET.stat().st_nlink != 1
    ):
        raise ValueError("use only the fresh isolated observer projection")
    raw = TARGET.read_bytes()
    if hashlib.sha256(raw).hexdigest() != ORIGINAL:
        raise ValueError("unreviewed or already instrumented facade")
    text = raw.decode()

    def change(original, update):
        nonlocal text
        if text.count(original) != 1:
            raise ValueError("unexpected facade layout")
        text = text.replace(original, update)

    # Head::read, Stored::read, Head::read_blocks, all checksums, and the
    # damage thread stay intact. The tagged view is only used for body reads.
    change(
        "pub(crate) struct Stored {\n",
        "pub(crate) struct Stored {\n    hot: Option<proven_hot::Reader>,\n",
    )
    change(
        "is_within.then_some(Stored {\n",
        "is_within.then_some(Stored {\n"
        "            hot: proven_hot::open(&file, path, start, length).ok()?,\n",
    )
    change(
        "it.reader(0..it.head.body.len())", "it.reader_for(0..it.head.body.len(), true)"
    )
    change(
        "        matches!(&self.body, Body::ByNeed(_, has_failed) if has_failed.load(Ordering::Relaxed))",
        "        matches!(&self.body, Body::ByNeed(_, has_failed) if has_failed.load(Ordering::Relaxed))\n"
        "            || matches!(&self.body, Body::ByNeed(stored, _) if\n"
        "                stored.hot.as_ref().is_some_and(|reader| !reader.intact(stored, &self.head)))",
    )
    anchor = "    fn reader(&self, left: Range<usize>) -> Box<dyn Read + '_> {\n"
    change(
        anchor,
        anchor + "        self.reader_for(left, false)\n    }\n\n"
        "    fn reader_for(&self, left: Range<usize>, scanning: bool) -> Box<dyn Read + '_> {\n",
    )
    change("Box::new(Blocks {\n", "Box::new(Blocks {\n                scanning,\n")
    change("struct Blocks<'a> {\n", "struct Blocks<'a> {\n    scanning: bool,\n")
    change(
        "self.head.read_blocks(self.stored, to, first)",
        "self.head.read_blocks(&proven_hot::View(self.stored, self.scanning), to, first)",
    )
    addition = Path(__file__).with_name("reader.rs").read_text()
    TARGET.write_text(text + "\n" + addition)


if __name__ == "__main__":
    if len(sys.argv) != 1:
        raise ValueError("no arguments expected")
    project()
