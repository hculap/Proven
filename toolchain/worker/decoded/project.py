"""Instrument a disposable worker with a bounded pure SDK decoder experiment."""

import hashlib
import sys
from pathlib import Path

FACADE = Path("rattle/compiler/antt-facade/src")
ELAB = Path("antt/crates/antt-elab/src")
BASE = {
    FACADE / "interface.rs": "cfcab120f8438580aa2496268f2c51057c75bbbf35a7659432356ed421a919c9",
    FACADE / "check.rs": "391d6fdb2278aa61a78bc31cfc082c213b328bf4eac5d7e697f7d7220322ed10",
    ELAB / "carried.rs": "0b4b7a666386f039d27ead4b7624a392fd0c588cbb0feb7a32b6a690d643f261",
    ELAB / "session.rs": "631390851dbbe8491c54099713182d44252ecc794b9ffdad7fcfdaacbe7100e0",
    ELAB / "session/below.rs": "453b5f8da135acea307e7da57439330c74a41a0537323f2d3286344eacf811c8",
    ELAB / "by_need.rs": "31ac6d1be274b3f7d8c19315a6ac00d00611ab75a7873230f216ba0606eda5dd",
}

HOOK = """    let refusal = || Report(Err(vec![Error::without_location(
        "invalid provenance in SDK decode study".to_string()
    )]));
    let Ok(scope) = crate::interface::provenance::Probe::begin(&project.interfaces) else {
        return refusal();
    };
    let report = report_of(move |stack| run(project, cache, threads, stack));
    if let Some(probe) = scope && probe.finish(report.is_accepted()).is_err() {
        return refusal();
    }
    report"""

LEND = """            Body::ByNeed(stored, _) if place.len() <= SMALL => {
                let from = place.start;
                let mut part = vec![0; place.len()];
                self.reader(place).read_exact(&mut part).ok()?;
                let part = Lent::from(part);
                Some(match stored.measured.get() {
                    Some((round, slot)) => part.measured(round, *slot, module, from),
                    None => part,
                })
            }"""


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
    interface = FACADE / "interface.rs"
    patch(
        interface,
        "pub(crate) struct Stored {\n",
        "pub(crate) struct Stored {\n"
        "    path: String,\n"
        "    measured: std::sync::OnceLock<(Arc<antt_elab::session::measured_parts::Round>, u8)>,\n",
    )
    patch(
        interface,
        "        is_within.then_some(Stored {\n",
        "        is_within.then_some(Stored {\n"
        "            path: path.into(),\n"
        "            measured: std::sync::OnceLock::new(),\n",
    )
    patch(
        interface,
        """            Body::ByNeed(..) if place.len() <= SMALL => {
                let mut part = vec![0; place.len()];
                self.reader(place).read_exact(&mut part).ok()?;
                Some(part.into())
            }""",
        LEND,
    )
    files[interface] += "\n" + Path(__file__).with_name("scope.rs").read_text()
    patch(
        ELAB / "session.rs",
        "pub use below::{Archive,",
        "pub use below::measured_parts;\npub use below::{Archive,",
    )
    below = ELAB / "session/below.rs"
    origin = "    pub(crate) Option<Arc<crate::carried::shelf::Afar>>,\n"
    patch(below, origin, origin + "    Option<Arc<measured_parts::Origin>>,\n")
    for args in [
        "all, at",
        "Arc::clone(&self.0), from + at.start..from + at.end",
        "Arc::new(bytes), all",
    ]:
        patch(below, f"Lent({args}, None)", f"Lent({args}, None, None)")
    files[below] += "\n" + Path(__file__).with_name("parts.rs").read_text()

    # Every old check remains on the current bytes. In particular Held carries
    # the current Afar if any, never a descriptor from the previous request.
    carried = ELAB / "carried.rs"
    patch(
        carried,
        """    let part = part.into();
    let bytes = part.bytes();
    let mut header = Header::but_the_interface(bytes)?;
    header.head_intact(bytes)?;""",
        """    let part = part.into();
    check_held(part, Header::but_the_interface(part.bytes())?)
}

fn check_held(part: shelf::Held<'_>, mut header: Header) -> Result<Header, String> {
    let bytes = part.bytes();
    header.head_intact(bytes)?;""",
    )
    patch(
        carried,
        "parts.iter().map(|(bytes, _)| held(bytes)).collect()",
        "parts.iter().map(|(bytes, _)| bytes.measured_parse(|h| check_held(bytes.into(), h))).collect()",
    )
    patch(
        ELAB / "by_need.rs",
        "                        file.1.interface_once(),",
        "                        file.0.measured_interface(&file.1),",
    )
    for location, text in files.items():
        (root / location).write_text(text)
        print(hashlib.sha256(text.encode()).hexdigest(), location)


if __name__ == "__main__":
    if len(sys.argv) != 1:
        raise ValueError("no arguments expected")
    project()
