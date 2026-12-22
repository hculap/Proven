"""Experimental isolated SDK pre-assembly in a disposable phase-11 wire checkout."""

import stat
import sys
from hashlib import sha256
from pathlib import Path

HERE = Path(__file__).resolve().parent
PINS = "58c3c6093a81068f1fbcf6021ee404ae3aeedaeec4853845db4e17bf64b948ae"
ORIGIN = "antt/crates/antt-elab/src/session/below.rs"
CHECK = "antt/crates/antt-elab/src/session/checks.rs"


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


NEED = "antt/crates/antt-elab/src/by_need.rs"
BODY = "antt/crates/antt-elab/src/carried.rs"
BIN = "antt/crates/antt-text/src/binary.rs"


def fragment(name):
    reviewed = {
        "overlap.rs": "610b10f2ac4597fce9fddcc2bda52076c7da4b4063905a341d0cb1c2693f5f32",
        "fresh.rs": "f07879ee6f0d5ca7afab202ad80f81ff219be9c7b0e0cb4ab9294a868827a9a2",
    }
    return required(HERE / name, reviewed[name])


def text(src):
    src = adjusted(
        src,
        "#[derive(Clone, Copy, Debug)]\nenum Target {",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]\nenum Target {",
    )
    before = """    measured:Option<&mut measured_wire::Window>,
) -> Result<Decoded, DecodeError> {
    let mut rx = Preparing {"""
    src = adjusted(
        src,
        before,
        """    measured:Option<&mut measured_wire::Window>,
) -> Result<Decoded, DecodeError> {
    read_sdk_input(bytes,g,under,bodyless,numbering,measured,None)
}

fn read_sdk_input(
    bytes: &[u8],
    g: &mut Globals,
    under: &str,
    bodyless: &Bodyless,
    numbering: Option<Numbering>,
    mut measured:Option<&mut measured_wire::Window>,
    predictions:Option<&std::collections::BTreeMap<String,DefId>>,
) -> Result<Decoded, DecodeError> {
    let mut rx = Preparing {""",
    )
    before = "    let read = read_items(bytes, &mut rx, under, bodyless, Some(Runs::default()), measured);"
    src = adjusted(
        src,
        before,
        """    if let Some(window)=measured.as_mut()
       && let Some(pending)=window.pending.take(){
        assert!(predictions.is_none());
        let installed=pending.finish(bytes,under,&mut rx,bodyless,window);
        rx.g.set_home(home);
        if let Some(n)=numbering {rx.g.set_unfold_rank(n.after);}
        return installed;
    }
    let read = read_items(bytes, &mut rx, under, bodyless, Some(Runs::default()), measured, predictions);""",
    )
    before = "    mut measured:Option<&mut measured_wire::Window>,\n) -> Result<Vec<usize>, DecodeError> {"
    src = adjusted(
        src,
        before,
        """    mut measured:Option<&mut measured_wire::Window>,
    predictions:Option<&std::collections::BTreeMap<String,DefId>>,
) -> Result<Vec<usize>, DecodeError> {""",
    )
    src = adjusted(
        src,
        "        let t = resolve(rx.source(), rf)\n            .and_then",
        """        let t = match predictions{
             Some(hints)=>sdk_partial::select(rx.source(),hints,rf),
             None=>resolve(rx.source(),rf),
        }
            .and_then""",
    )
    src = adjusted(
        src,
        "read_items(bytes, &mut rx, under, &Bodyless::Any, None, None)",
        "read_items(bytes, &mut rx, under, &Bodyless::Any, None, None, None)",
    )
    src = adjusted(
        src,
        "    pub struct Window {\n",
        "    pub struct Window {\n        pub(super) pending: Option<Box<super::sdk_partial::Pending>>,\n",
    )
    src = adjusted(
        src,
        "    impl Window {\n",
        """    impl Window {
        pub(super) fn prepare(&mut self, pending:Box<super::sdk_partial::Pending>)->bool {
            if self.save || self.previous.is_none() || self.read || self.mismatch
               || self.pending.is_some() {
                return false;
            }
            self.pending=Some(pending);
            true
        }
""",
    )
    src = adjusted(
        src,
        "                save,\n                previous,",
        "                pending:None,\n                save,\n                previous,",
    )
    src = adjusted(
        src,
        "(self.read && !self.mismatch && self.hit == self.previous.is_some())",
        "(self.pending.is_none() && self.read && !self.mismatch && self.hit == self.previous.is_some())",
    )
    return src + "\n" + fragment("fresh.rs")


def scheduling(src):
    src = adjusted(
        src, "    struct Slot {\n", "    struct Slot {\n        supplied:Option<Supplied>,\n"
    )
    src = adjusted(
        src,
        "                        Slot {\n",
        "                        Slot {\n                            supplied:None,\n",
    )
    src = adjusted(
        src,
        "    pub struct Frozen {\n",
        "    pub struct Frozen {\n        stored:usize,\n        templates:usize,\n",
    )
    src = adjusted(
        src,
        "    pub struct Round {\n",
        """    pub struct Round {
        begun:AtomicBool,
        prepared:Mutex<Current>,
""",
    )
    src = adjusted(
        src,
        """            Arc::new(Self {
                seed:""",
        """            let this=Arc::new(Self {
                begun:AtomicBool::new(false),
                prepared:Mutex::new(Current::default()),
                seed:""",
    )
    src = adjusted(
        src,
        """                sums,
            })
        }
        pub fn finish""",
        """                sums,
            });
            assert!(ACTIVE.lock().unwrap().replace(Arc::downgrade(&this)).is_none());
            this
        }
        pub fn finish""",
    )
    src = adjusted(
        src,
        "            let totals = SURVEY.write()",
        """            let active=ACTIVE.lock().unwrap().take().and_then(|it| it.upgrade())
               .expect("lost SDK session identity");
            assert!(std::ptr::eq(self, &*active));
            let totals = SURVEY.write()""",
    )
    before = """            (
                frozen,
                valid,
                format!("retained={n} charged={charge} {}", totals.totals()),
            )"""
    src = adjusted(
        src,
        before,
        """            let current=std::mem::take(&mut *self.prepared.lock().unwrap());
            current.emit(frozen.as_deref().or(self.previous.as_deref()));
            assert!(current.consumed<=current.staged &&
                current.consumed_bytes<=current.staged_bytes);
            if current.retries==0{
                assert_eq!(current.staged,current.consumed+current.fresh.len());
            }
            drop(current);
"""
        + before,
    )
    if not src.endswith("}\n"):
        raise ValueError("unclosed measured module")
    return src[:-2] + fragment("overlap.rs") + "}\n"


def timing(src):
    before = "    let (mut graph, mut loaded, mut asked) = load(true);"
    return adjusted(
        src,
        before,
        """    let mut globals=globals;
    let (mut graph, mut loaded, mut asked) =
        super::measured_parts::load_with_prefix(&mut globals, ||load(true));""",
    )


def carrying(src):
    src = adjusted(
        src,
        "pub(crate) struct Opened {\n",
        """pub(crate) struct Opened {
    pub(crate) on_other_hand:std::sync::atomic::AtomicUsize,
""",
    )
    src = adjusted(
        src,
        "Opened { axioms, entered: 0, measured:None }",
        "Opened { axioms, entered: 0, measured:None, on_other_hand:0.into() }",
    )
    start = src.index(
        "        let session = antt_text::Session::on_globals(&mut *globals);",
        src.index("    pub(crate) fn the_kernel_takes("),
    )
    end = src.index("        let started=measured.map", start)
    src = adjusted(
        src,
        src[start:end],
        """        let clock=crate::session::measured_parts::Clock::new();
        let measured=self.measured.as_ref().filter(|_| {
            self.axioms.is_empty() && part.1.refused.is_empty()
        });
        let eligible=measured.is_some() && index.holds(k as usize)==shelf::Holds::Definition
            && !c.left_out && !c.record && rests.len()==1;
        let mut staged=None;
        let mut reader=None;
        if let Some(origin)=measured {
            let mut active=origin.start(module,k)?;
            staged=origin.transfer(module,k,c.items,c.all,numbering,globals,&mut active,eligible)?;
            reader=Some(active);
        }
        let current=staged.is_some();
        if current {globals.set_unfold_rank(numbering.after);}
        let live=staged.as_deref_mut().unwrap_or(&mut *globals);
        let session = antt_text::Session::on_globals(live);
        let mut session = session.taking_bodyless(bodyless).numbering(numbering);
        if let Some(active)=reader {session.arm_table_reader(active);}
""",
    )
    before = "            origin.end(k,c.items,outcome.is_ok(),session.take_table_reader(),prepared,started.elapsed())?;"
    more = (
        before
        + """
            if outcome.is_ok() && eligible {
                let whole=match came.as_slice() {
                    [ItemRef::Def(id)]=>session.globals().def(*id).is_some_and(|d|
                        matches!(d.body, antt_terms::globals::DefBody::Checked(_)) &&
                        d.home as usize==module.len()+1 && d.unfold_rank==numbering.first),
                    _=>false,
                };
                if whole {origin.capture(k,c.items,c.all,numbering)?;}
                else if current {return Err(origin.invalid_transfer())}
            }
            if current {
                self.on_other_hand.fetch_add(session.globals().terms().nodes_written(),
                    std::sync::atomic::Ordering::Relaxed);
            }"""
    )
    return adjusted(src, before, more)


def accounting(src):
    before = """                            came.extend(its.iter().map(|it| it.0));
                            let its = its.into_iter().filter(|it| !it.2);"""
    return adjusted(
        src,
        before,
        """                            self.nodes += opened.on_other_hand.swap(0,
                                 std::sync::atomic::Ordering::Relaxed);
"""
        + before,
    )


def changes(inputs):
    return {
        BIN: text(inputs[BIN]),
        ORIGIN: scheduling(inputs[ORIGIN]),
        CHECK: timing(inputs[CHECK]),
        BODY: carrying(inputs[BODY]),
        NEED: accounting(inputs[NEED]),
    }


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
    projection = changes(inputs)
    for name, value in sorted(projection.items()):
        data = value.encode()
        (copy / name).write_bytes(data)
        print(sha256(data).hexdigest(), name)


if __name__ == "__main__":
    main()
