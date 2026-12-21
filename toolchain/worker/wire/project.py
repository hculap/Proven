"""Instrument a disposable worker with a bounded pure SDK decoder experiment."""

import hashlib
import sys
from pathlib import Path

FACADE = Path("rattle/compiler/antt-facade/src")
ELAB = Path("antt/crates/antt-elab/src")
TEXT = Path("antt/crates/antt-text/src")
BASE = {
    FACADE / "interface.rs": "cfcab120f8438580aa2496268f2c51057c75bbbf35a7659432356ed421a919c9",
    FACADE / "check.rs": "391d6fdb2278aa61a78bc31cfc082c213b328bf4eac5d7e697f7d7220322ed10",
    ELAB / "carried.rs": "0b4b7a666386f039d27ead4b7624a392fd0c588cbb0feb7a32b6a690d643f261",
    ELAB / "session.rs": "631390851dbbe8491c54099713182d44252ecc794b9ffdad7fcfdaacbe7100e0",
    ELAB / "session/below.rs": "453b5f8da135acea307e7da57439330c74a41a0537323f2d3286344eacf811c8",
    TEXT / "session.rs": "10cf5f0123fb90b60e669a93840787d17abe944703c34daf31ed33462d52a32d",
    TEXT / "binary.rs": "3f03fe7d3f8afc407b1077b000ced4aa2d2e2c02d954263078ce84a61043639f",
    ELAB / "by_need.rs": "31ac6d1be274b3f7d8c19315a6ac00d00611ab75a7873230f216ba0606eda5dd",
}

HOOK = """    let refusal = || Report(Err(vec![Error::without_location(
        "invalid provenance in SDK packet study".to_string()
    )]));
    let Ok(scope) = crate::interface::provenance::Probe::begin(&project.interfaces) else {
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
            raise ValueError(f"unexpected anchor in {file} {original!r}")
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
        "impl Archive for Interface {",
        """impl Archive for Interface {
    fn sdk_provider(&self,module:&str) -> Option<Arc<antt_elab::session::measured_parts::Origin>> {
        let Body::ByNeed(stored,_) = &self.body else { return None };
        let (round, slot)=stored.measured.get()?;
        Some(antt_elab::session::measured_parts::Origin::tag(round,*slot,module,self.place_of(module).ok()?))
    }
""",
    )
    files[interface] += "\n" + Path(__file__).with_name("scope.rs").read_text()
    patch(
        ELAB / "session.rs",
        "pub use below::{Archive,",
        "pub use below::measured_parts;\npub use below::{Archive,",
    )
    below = ELAB / "session/below.rs"
    origin = "    pub(crate) Option<Arc<crate::carried::shelf::Afar>>,\n"
    patch(below, origin, origin + "    pub(crate) Option<Arc<measured_parts::Origin>>,\n")
    for args in [
        "all, at",
        "Arc::clone(&self.0), from + at.start..from + at.end",
        "Arc::new(bytes), all",
    ]:
        patch(below, f"Lent({args}, None)", f"Lent({args}, None, None)")
    files[below] += "\n" + Path(__file__).with_name("parts.rs").read_text()

    # Never infer an owner by name. Archive::sdk_provider is absent for
    # local roots/archives, sections made by a join, and synthetic products.
    patch(
        below,
        "pub trait Archive: std::fmt::Debug + Send + Sync {",
        """pub trait Archive: std::fmt::Debug + Send + Sync {
    fn sdk_provider(&self, _name:&str) -> Option<Arc<measured_parts::Origin>> { None }""",
    )
    anchor = "                note_a_loan(&mut met, (lent, place));"
    patch(
        below,
        anchor,
        """                let mut lent=lent;
                lent.3=archive.and_then(|a| a.sdk_provider(name));
"""
        + anchor,
    )
    carried = ELAB / "carried.rs"
    patch(
        carried,
        "pub(crate) struct Opened {\n",
        """pub(crate) struct Opened {
    pub(crate) measured: Option<std::sync::Arc<crate::session::measured_parts::Origin>>,
""",
    )
    patch(carried, "Opened { axioms, entered: 0 }", "Opened { axioms, entered: 0, measured:None }")
    anchor = """        let (outcome, mut came) =
            crate::artifact::take_on_trust_unnoted(&mut session, c.items, module);
"""
    patch(
        carried,
        anchor,
        """        let clock=crate::session::measured_parts::Clock::new();
        let measured=self.measured.as_ref().filter(|_| {
            self.axioms.is_empty() && part.1.refused.is_empty()
        });
        if let Some(origin)=measured {
            session.arm_table_reader(origin.start(module,k)?);
        }
        let started=measured.map(|_|std::time::Instant::now());
"""
        + anchor
        + """        let prepared=session.stats().preparing;
        clock.part(c.items.len(),prepared);
        if let (Some(origin),Some(started))=(measured,started) {
            origin.end(k,c.items,outcome.is_ok(),session.take_table_reader(),prepared,started.elapsed())?;
        }
""",
    )
    need = ELAB / "by_need.rs"
    patch(
        need,
        "let (opened, tables) = crate::carried::Opened::of(",
        "let (mut opened, tables) = crate::carried::Opened::of(",
    )
    anchor = "                    self.held += file.0.len();"
    patch(need, anchor, "                    opened.measured=file.0.3.clone();\n" + anchor)

    # Disjoint sections of Loader::bring. Accumulated call clocks across a
    # session include nested operations. File and part times overlap.
    anchor = "        let (back_to, after) = self.in_hand;"
    patch(
        need,
        anchor,
        "        let mut sample=crate::session::measured_parts::Clock::new();\n        sample.count(7);\n"
        + anchor,
    )
    anchor = "            let late = (table.by_need().walk_on(&mut walk, by_statement))"
    patch(need, anchor, "            sample.mark(0);\n" + anchor)
    anchor = "            match late {\n                Some(k) => {\n                    modules.append(&mut walk.late);"
    patch(need, anchor, "            sample.mark(1);\n" + anchor)
    for clock, anchor in [
        (2, "        let entered = (|| {\n            for (k, items) in shares {"),
        (3, "        let held = is_large.then(|| {"),
        (4, "        entered?;\n        for (k, c) in off_shelves {"),
        (
            5,
            "        self.nodes += globals.terms().nodes_written() - nodes_before;\n        if let Some((scope, index, tables)) = rows {",
        ),
        (6, "        Ok(())\n    }\n\n    fn name_of(&self, k: usize)"),
    ]:
        patch(need, anchor, f"        sample.mark({clock});\n" + anchor)
    anchor = "        let came = crate::artifact::take_some_on_trust(&mut session, body, which, &self.name);"
    patch(
        need,
        anchor,
        "        let clock=crate::session::measured_parts::Clock::new();\n"
        + anchor
        + "\n        clock.partial();",
    )

    # Thread one fresh explicit Window through the existing call chain.
    # No thread local, global policy or change to trusted admission.
    sess = TEXT / "session.rs"
    anchor = "    numbering: Option<crate::binary::Numbering>,"
    patch(sess, anchor, anchor + "\n    measured: Option<crate::binary::measured_wire::Window>,")
    if files[sess].count("            numbering: None,") != 2:
        raise ValueError("unexpected session constructors")
    files[sess] = files[sess].replace(
        "            numbering: None,", "            numbering: None,\n            measured: None,"
    )
    anchor = "    /// This session with \x60words\x60"
    patch(
        sess,
        anchor,
        """    pub fn arm_table_reader(&mut self,reader:crate::binary::measured_wire::Window) {
        assert!(self.measured.replace(reader).is_none());
    }
    pub fn take_table_reader(&mut self)->Option<crate::binary::measured_wire::Window> {
        self.measured.take()
    }

"""
        + anchor,
    )
    patch(
        sess,
        "        let decoded = crate::binary::decode(bytes, globals, under, &bodyless, numbering);",
        """        let decoded = match &mut self.measured {
            Some(m) => crate::binary::decode_for(bytes, globals, under, &bodyless, numbering,Some(m)),
            None => crate::binary::decode(bytes, globals, under, &bodyless, numbering),
        };""",
    )
    binary = TEXT / "binary.rs"
    anchor = """pub fn decode(
    bytes: &[u8],
    g: &mut Globals,
    under: &str,
    bodyless: &Bodyless,
    numbering: Option<Numbering>,
) -> Result<Decoded, DecodeError> {"""
    patch(
        binary,
        anchor,
        anchor
        + """
    decode_for(bytes,g,under,bodyless,numbering,None)
}

pub(crate) fn decode_for(
    bytes: &[u8],
    g: &mut Globals,
    under: &str,
    bodyless: &Bodyless,
    numbering: Option<Numbering>,
    measured:Option<&mut measured_wire::Window>,
) -> Result<Decoded, DecodeError> {""",
    )
    patch(
        binary,
        "read_items(bytes, &mut rx, under, bodyless, Some(Runs::default()));",
        "read_items(bytes, &mut rx, under, bodyless, Some(Runs::default()), measured);",
    )
    patch(
        binary,
        "read_items(bytes, &mut rx, under, &Bodyless::Any, None)",
        "read_items(bytes, &mut rx, under, &Bodyless::Any, None, None)",
    )
    anchor = """    runs: Option<Runs>,
) -> Result<Vec<usize>, DecodeError> {
    let mut r = Reader { bytes, pos: 0 };
    let tables = read_tables(&mut r)?;"""
    patch(
        binary,
        anchor,
        """    runs: Option<Runs>,
    mut measured:Option<&mut measured_wire::Window>,
) -> Result<Vec<usize>, DecodeError> {
    let mut r = Reader { bytes, pos: 0 };
    let started=measured.as_ref().map(|_|std::time::Instant::now());
    let (tables, prior)=measured_wire::visit(&mut r,measured.as_deref_mut())?;
    let refs=prior.unwrap_or(&tables.refs);""",
    )
    patch(
        binary,
        "    let mut targets = Vec::with_capacity(tables.refs.len());\n    for (i, rf) in tables.refs.iter().enumerate() {",
        "    let mut targets = Vec::with_capacity(refs.len());\n    for (i, rf) in refs.iter().enumerate() {",
    )
    anchor = "        targets.push(Some(t));\n    }\n    let mut d = Decoder {"
    patch(
        binary,
        anchor,
        """        targets.push(Some(t));
    }
    if let (Some(m),Some(started))=(measured,started) { m.linked(started); }
    let mut d = Decoder {""",
    )
    files[binary] += "\n" + Path(__file__).with_name("wire.rs").read_text()
    for location, text in files.items():
        (root / location).write_text(text)
        print(hashlib.sha256(text.encode()).hexdigest(), location)


if __name__ == "__main__":
    if len(sys.argv) != 1:
        raise ValueError("no arguments expected")
    project()
