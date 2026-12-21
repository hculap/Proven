"""Private second pass over the already pinned SDK prefix projection."""

import hashlib
import os
import sys
from pathlib import Path

PREFIX_MANIFEST = "7f0d580eb88d04e734f3edff936c3d4fd1cec52a6edb654bbf99702db5f93321"
LAYOUT = "d7dd68f14a4ddc226313ba633928a38be2eac9993d8edfc0a7b9fd323b4ef4b9"
BINARY = "antt/crates/antt-text/src/binary.rs"
FACADE = "rattle/compiler/antt-facade/src/interface.rs"


def read(path, sha):
    if path.resolve(strict=True) != path or not path.is_file() or path.stat().st_nlink != 1:
        raise ValueError(f"unsealed path {path.name}")
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != sha:
        raise ValueError(f"unmeasured {path.name}")
    return raw.decode()


def project():
    here = Path.cwd()
    root = here.parent
    if (
        here.name != "rattle"
        or root.name != "copy"
        or any((p / ".git").exists() for p in (here, root, root / "antt"))
    ):
        raise ValueError("use only isolated disposable observer")
    read(root / ".disposable-observer", hashlib.sha256(b"").hexdigest())
    manifest = read(Path(os.path.abspath(__file__)).with_name("base.sha256"), PREFIX_MANIFEST)
    layout = read(Path(os.path.abspath(__file__)).with_name("layout.rs"), LAYOUT)
    files = {}
    for line in manifest.splitlines():
        sha, name = line.split()
        files[name] = read(root / name, sha)

    b = files[BINARY]

    def swap(old, new, count=1):
        nonlocal b
        if b.count(old) != count:
            raise ValueError(f"anchor drift {old!r}")
        b = b.replace(old, new)

    # Restrict the new lane to definitions. Direct cuts already use the
    # native isolated draft. A packet may use it only as a true singleton.
    swap(
        "        let n = (self.r.uint()? as usize).min(most);",
        """        self.first_in_layout(rx,k,most,held,false)
    }

    fn first_in_layout(
        &mut self,rx:&mut dyn Receiver,k:usize,most:usize,held:&[TmId],definition:bool
    )->Result<Vec<TmId>,DecodeError>{
        let n = (self.r.uint()? as usize).min(most);""",
    )
    swap(
        "let ids = d.first_nodes(rx, k, of_the_type, &[])?;",
        "let ids = d.first_in_layout(rx, k, of_the_type, &[], true)?;",
    )
    swap(
        "let ids = d.nodes(rx, k)?;\n                    let ty = d.node_ix(&ids)?;",
        """let ids = d.first_in_layout(rx,k,usize::MAX,&[],kind==itag::DEF)?;
                    let ty = d.node_ix(&ids)?;""",
    )
    swap(
        "trait Receiver {",
        """trait Receiver {
    fn fresh_table(&self)->bool {false}""",
    )
    swap(
        "impl Receiver for Preparing<'_> {",
        """impl Receiver for Preparing<'_> {
    fn fresh_table(&self)->bool {
        self.rows==0 && self.again.is_empty() && self.out.items.is_empty()
            && self.rests_on.is_empty()
    }""",
    )
    swap(
        "scope.enter(&self.r,self.under,k,n)?",
        """scope.enter(&self.r,self.under,k,n,
                    definition && k==0 && self.local.len()==1 && most==usize::MAX)?""",
    )
    swap(
        "        let (mut ids, mut new): (Vec<TmId>, _) = (Vec::with_capacity(n), Vec::new());",
        """        if let Some(seq)=&active
            && let Some(ids)=seq.materialize(self,rx,definition)?
        {
            active.take().unwrap().finish(&self.r)?;
            return Ok(ids);
        }
        let (mut ids, mut new): (Vec<TmId>, _) = (Vec::with_capacity(n), Vec::new());""",
    )
    # Keep whole bytes even for table-budget misses. The only other path
    # is direct with a full independently pinned and compared file, or
    # a native multi-item cluster outside this isolated-definition lane.
    swap(
        "    struct Block {\n        raw: Box<[u8]>,",
        "    struct Block {\n        isolated: bool,\n        raw: Box<[u8]>,",
    )
    swap(
        "        direct: bool,\n        at: Instant,",
        "        direct: bool,\n        isolated: bool,\n        at: Instant,",
    )
    swap(
        "            nodes: usize,\n        ) -> Result<Option<Sequence>",
        "            nodes: usize,\n            sole: bool,\n        ) -> Result<Option<Sequence>",
    )
    swap(
        "            let mut s = Sequence {",
        "            let isolated=sole && !direct;\n            let mut s = Sequence {\n                isolated,",
    )
    swap(
        "                    || r.bytes.get(r.pos..r.pos + old.raw.len()) != Some(old.raw.as_ref())",
        """                    || old.isolated!=isolated
                    || (if isolated {Some(r.bytes)} else {r.bytes.get(r.pos..r.pos + old.raw.len())}) != Some(old.raw.as_ref())""",
    )
    swap(
        "if r.pos != key.begin + old.raw.len() {",
        "if !matches!(old.code.last(),Some(op) if r.pos==op.end as usize) {",
    )
    swap(
        "let raw = &r.bytes[key.begin..r.pos];",
        "let raw = if self.isolated {r.bytes} else {&r.bytes[key.begin..r.pos]};",
    )
    swap(
        "                    if other.raw.as_ref() != raw",
        "                    if other.isolated!=self.isolated || other.raw.as_ref() != raw",
    )
    swap(
        "                            raw: raw.into(),",
        "                            isolated:self.isolated,\n                            raw: raw.into(),",
    )

    swap(
        "        built: AtomicU64,",
        """        built: AtomicU64,
        layout: AtomicU64,
        assigned: AtomicU64,
        placed: AtomicU64,""",
    )
    swap("{name}_built={}", "{name}_built={} {name}_layout={} {name}_assigned={} {name}_placed={}")
    swap(
        "                self.built.load(Relaxed)",
        """                self.built.load(Relaxed),
                self.layout.load(Relaxed),
                self.assigned.load(Relaxed),
                self.placed.load(Relaxed)""",
    )
    swap("    pub struct Bank {", "    pub struct Bank {\n        frames: SingletonMap,")
    swap(
        "    let prefix=measured.as_mut().and_then(|m|m.prefix.take())",
        """    if let Some(ticket) = measured.as_ref().and_then(|m|m.prefix.as_ref()) {
        ticket.guard(&r)?;
    }
    let prefix=measured.as_mut().and_then(|m|m.prefix.take())""",
    )
    swap(
        "768 + overhead + key.under.len()",
        "768 + 256*usize::from(self.isolated) + overhead + key.under.len()",
    )
    swap(
        """                    b.entries.insert(
                        key,
                        Arc::new(Block {
                            isolated:self.isolated,
                            raw: raw.into(),
                            code: code.into(),
                            active: self.active,
                        }),
                    );""",
        """                    let block=Arc::new(Block {
                        isolated:self.isolated,raw:raw.into(),code:code.into(),active:self.active
                    });
                    if self.isolated {
                        let Owner::Part(slot,module,span,cluster)=&*key.owner else{
                            return Err(r.err("isolated cluster lacks its SDK owner"));
                        };
                        if let Some((before,other))=b.frames.0.insert(
                            (*slot,module.clone(),*cluster),(*span,block.clone()))
                            && (before!=*span || other.raw!=block.raw) {
                            return Err(r.err("different SDK cluster within seed"));
                        }
                    }
                    b.entries.insert(key,block);""",
    )
    swap("    impl Op {", layout + "\n    impl Op {")
    files[BINARY] = b
    if files[FACADE].count("sdk-prefix-v1") != 3:
        raise ValueError("context tag drift")
    files[FACADE] = files[FACADE].replace("sdk-prefix-v1", "sdk-layout-v1")
    for path, text in files.items():
        data = text.encode()
        if path in {BINARY, FACADE}:
            (root / path).write_bytes(data)
        print(hashlib.sha256(data).hexdigest(), path)


if __name__ == "__main__":
    if len(sys.argv) != 1:
        raise ValueError("no arguments expected")
    project()
