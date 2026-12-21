"""Measure by-need waves in an isolated throwaway phase-11 wire checkout."""

import stat
import sys
from hashlib import sha256
from pathlib import Path

HERE = Path(__file__).resolve().parent
PINS = "21c4989d5601f3a02abe7171ce3d619756601d77c6a0f943e17921f14ee5defb"
SCAN = "662687b082f650d61b23532cd6904dec99bb42baf2c9f2b7c9a71adfea97932c"
ORIGIN = "antt/crates/antt-elab/src/session/below.rs"
NEED = "antt/crates/antt-elab/src/by_need.rs"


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


def main():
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
    source = required(HERE / "scout.rs", SCAN)
    marker = "    impl Origin {\n        pub fn tag("
    projection = {
        ORIGIN: adjusted(
            inputs[ORIGIN],
            marker,
            """    impl Origin {
        pub(crate) fn provenance_for_measurement(&self, module: &str) -> (u8,usize,usize) {
            assert!(self.slot < 7 && self.span.0 < self.span.1 && module == &*self.module);
            (self.slot,self.span.0,self.span.1)
        }
        pub fn tag(""",
        )
    }
    anchor = "        if all >= FOR_HANDS && self.has_hands && globals.publishes_at_once() {"
    wave = adjusted(
        inputs[NEED], anchor, "        let wave_started = std::time::Instant::now();\n" + anchor
    )
    point = "        sample.mark(2);\n        let entered = (|| {"
    projection[NEED] = (
        adjusted(
            wave,
            point,
            """        let hands_ns = wave_started.elapsed().as_nanos();
        sample.mark(2);
        if !taken.is_empty() {
            sdk_waves::Snapshot {
                number:load, shares:&shares, needs:&needs, incoming:&parts,
                taken:&taken, loader:self, table:&table.by_need(),
                by_statement, after, hands_ns,
            }.observe();
        }
        let entered = (|| {""",
        )
        + "\n"
        + source
    )
    for name, value in sorted(projection.items()):
        data = value.encode()
        (copy / name).write_bytes(data)
        print(sha256(data).hexdigest(), name)


if __name__ == "__main__":
    main()
