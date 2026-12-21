"""Digest-only overflow for a throwaway grouped SDK load experiment."""

import stat
import sys
from hashlib import sha256
from pathlib import Path

HERE = Path(__file__).resolve().parent
PINS = "3dab8981ec162509ceb1075c41cf4ec0cb253d6216f010e2468aa7c9d381c207"
ORIGIN = "antt/crates/antt-elab/src/session/below.rs"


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


CARRIED = "antt/crates/antt-elab/src/carried.rs"
BINARY = "antt/crates/antt-text/src/binary.rs"


def shape(data):
    code = required(
        HERE / "shape.rs", "418f98ae3bb1e000f18e6103d2a3686b1c5ad0385522dd1d3b6eff03767b17a1"
    )
    anchor = "    #[derive(Default)]\n    pub struct Frozen {"
    data = adjusted(data, anchor, code + "\n" + anchor + "\n        shapes:Shapes,")
    data = adjusted(
        data,
        "    pub struct Round {",
        """    pub struct Round {
        extra_calls:AtomicU64,
        extra_grouped:AtomicU64,
        extra_bytes:AtomicU64,
        extra_ns:AtomicU64,""",
    )
    data = adjusted(
        data,
        "                previous: source,",
        """                previous: source,
                extra_calls:0.into(),extra_grouped:0.into(),extra_bytes:0.into(),extra_ns:0.into(),""",
    )
    data = adjusted(
        data,
        "            let pending = self\n                .seed",
        "            let mut pending = self\n                .seed",
    )
    anchor = "            let valid = done == 0 && !self.poison.load(Relaxed);"
    data = adjusted(
        data,
        anchor,
        """            let mut valid = done == 0 && !self.poison.load(Relaxed);
            let mut metrics=(0,0,0);
            if accepted && valid && let Some(s)=&mut pending && !s.shapes.seal(&s.items){
                let _ = self.rejected("ambiguous SDK overflow ownership");
                valid=false;
            }""",
    )
    anchor = "                    n = f.items.len();"
    data = adjusted(
        data,
        anchor,
        anchor
        + """
                    metrics = (f.shapes.sorted.len(),f.shapes.charged(),f.shapes.skipped);""",
    )
    anchor = "            (\n                frozen,\n                valid,"
    data = adjusted(
        data,
        anchor,
        """            eprintln!("sdk-shapes-v1 retained={} charged={} skipped={} checked={} grouped={} bytes={} full_hash_ns={}",
                metrics.0,metrics.1,metrics.2,self.extra_calls.load(Relaxed),self.extra_grouped.load(Relaxed),
                self.extra_bytes.load(Relaxed),self.extra_ns.load(Relaxed));
"""
        + anchor,
    )
    data = adjusted(
        data,
        "    pub struct Origin {\n        round: Arc<Round>,",
        """    pub struct Origin {
        hints:std::ops::Range<usize>,
        round: Arc<Round>,""",
    )
    data = adjusted(
        data,
        """              && self.round.previous.as_ref()
                .and_then(|f| f.items.get(&Key(self.slot,self.module.clone(),k)))
                .is_some_and(|s|s.single && s.span==self.span)""",
        """              && (self.supplemental(k).is_some_and(|s|s.span==self.span) ||
                  self.round.previous.as_ref()
                    .and_then(|f| f.items.get(&Key(self.slot,self.module.clone(),k)))
                    .is_some_and(|s|s.single && s.span==self.span))""",
    )
    data = adjusted(
        data,
        "                round: round.clone(),\n                slot,",
        """                round: round.clone(),
                hints:round.previous.as_ref().map_or(0..0,|f|f.shapes.of_module(slot,module)),
                slot,""",
    )
    i = data.index("        pub(crate) fn start(&self, module: &str, k: u32)")
    j = data.index("            if module.is_empty()", i)
    data = (
        data[:i]
        + """        pub(crate) fn start(&self,module:&str,k:u32,all:&[u8])->Result<Window,String>{
            self.start_reader(module,k,false,all)
        }
        pub(crate) fn start_peer(&self,module:&str,k:u32,all:&[u8])->Result<Window,String>{
            self.start_reader(module,k,true,all)
        }
        fn start_reader(&self,module:&str,k:u32,peer:bool,all:&[u8])->Result<Window,String>{
            let extra=self.supplemental(k);
            let previous=match extra{
                Some(_)=>None, // seal rejects any overlap with the original retained images
                None=>self.round.previous.as_ref().and_then(|f|f.items.get(&Key(self.slot,self.module.clone(),k))),
            };
"""
        + data[j:]
    )
    data = adjusted(
        data,
        "                || peer && previous.is_none_or(|s| !s.single)",
        """                || extra.is_some_and(|s|s.span!=self.span)
                || peer && extra.is_none() && previous.is_none_or(|s| !s.single)""",
    )
    anchor = "            let _ = self\n                .round\n                .in_flight"
    data = adjusted(
        data,
        anchor,
        """            if let Some(hint)=extra{
                let begin=Instant::now();
                if hint.all!=antt_text::hash::Sha256::digest(all).0{
                    return Err(self.round.rejected("immutable SDK cluster changed"));
                }
                self.round.extra_ns.fetch_add(begin.elapsed().as_nanos() as u64,Relaxed);
                if peer {self.round.extra_grouped.fetch_add(1,Relaxed);}
            }
"""
        + anchor,
    )
    anchor = """            Ok(Window::new(
                self.round.seed.is_some(),
                previous.map(|s| s.image.clone()),
            ))"""
    data = adjusted(
        data,
        anchor,
        """            let mut window=Window::new(self.round.seed.is_some(),previous.map(|s|s.image.clone()));
            if let Some(h)=extra {window.require_current_digest(h.items);}
            Ok(window)""",
    )
    data = adjusted(
        data,
        "            single: bool,\n        ) -> Result<(), String>",
        "            single: bool,\n            packet: Option<&[u8]>,\n        ) -> Result<(), String>",
    )
    anchor = "            let (read, links, capture, hit, next) = result"
    data = adjusted(
        data,
        anchor,
        """            let supplemental=result.as_ref().is_some_and(|w|w.used_digest());
"""
        + anchor,
    )
    anchor = "            s.add(18, read);"
    data = adjusted(
        data,
        anchor,
        """            if supplemental {
                if hit || !single || next.is_some() {
                    return Err(round.rejected("unexpected supplemental SDK shape"));
                }
                round.extra_calls.fetch_add(1,Relaxed);
                round.extra_bytes.fetch_add(bytes.len() as u64,Relaxed);
            }
"""
        + anchor,
    )
    anchor = """                } else {
                    s.add(24, 1);
                }"""
    data = adjusted(
        data,
        anchor,
        """                } else {
                    s.add(24, 1);
                    if single {
                        let all=packet.ok_or_else(||round.rejected("missing immutable seed packet"))?;
                        draft.shapes.retain(key,self.span,all,image.payload_digest());
                    }
                }""",
    )
    return data


def packet(data):
    data = adjusted(data, "origin.start(module,k)?", "origin.start(module,k,c.all)?")
    data = adjusted(
        data,
        "prepared,started.elapsed(),single)?;",
        "prepared,started.elapsed(),single,Some(c.all))?;",
    )
    data = adjusted(
        data,
        "reader: source.start_peer(module, self.c)?,",
        "reader: source.start_peer(module,self.c,c.all)?,",
    )
    data = adjusted(
        data,
        "                duration,\n                true,\n            )",
        "                duration,\n                true,\n                None,\n            )",
    )
    return data


def reader(data):
    data = adjusted(
        data,
        "// allowed to cross requests is Image. It contains no admitted item, binder,",
        "// decoded structure crossing requests is Image. A digest-only hint contains no admitted item, binder,",
    )
    data = adjusted(
        data,
        "    impl Image {\n        pub fn charge",
        """    impl Image {
        pub fn payload_digest(&self)->[u8;32] {self.input.0}
        pub fn charge""",
    )
    data = adjusted(
        data,
        "    pub struct Window {\n        save: bool,",
        """    pub struct Window {
        supplemental:Option<[u8;32]>,
        save: bool,""",
    )
    data = adjusted(
        data,
        "                previous,\n                next: None,",
        """                previous,
                supplemental:None,
                next: None,""",
    )
    data = adjusted(
        data,
        """        pub(crate) fn preceded(&self)->bool{
            !self.save && self.previous.is_some() && !self.read && !self.mismatch
        }""",
        """        pub fn require_current_digest(&mut self, digest:[u8;32]){
            assert!(!self.save && !self.read && self.previous.is_none() && self.supplemental.is_none());
            self.supplemental=Some(digest);
        }
        pub fn used_digest(&self)->bool{self.supplemental.is_some()}
        pub(crate) fn preceded(&self)->bool{
            !self.save && (self.previous.is_some() ^ self.supplemental.is_some()) && !self.read && !self.mismatch
        }""",
    )
    anchor = "            let Some(old) = self.previous.as_deref() else {"
    data = adjusted(
        data,
        anchor,
        """            if let Some(must)=self.supplemental {
                if self.save || self.previous.is_some() || Sha256::digest(r.bytes).0!=must {
                    self.mismatch=true;
                    return Err(r.err("different supplemental immutable item input"));
                }
                // A digest-only comparison does not populate any parsed table.
                // The ordinary current decoder below is mandatory.
            }
"""
        + anchor,
    )
    return data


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
    projection = {
        ORIGIN: shape(inputs[ORIGIN]),
        BINARY: reader(inputs[BINARY]),
        CARRIED: packet(inputs[CARRIED]),
    }
    for name, value in sorted(projection.items()):
        data = value.encode()
        (copy / name).write_bytes(data)
        print(sha256(data).hexdigest(), name)


if __name__ == "__main__":
    main()
