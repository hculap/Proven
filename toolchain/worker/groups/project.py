"""Experimental grouping on immutable declarations in a disposable phase-11 wire checkout."""

import stat
import sys
from hashlib import sha256
from pathlib import Path

HERE = Path(__file__).resolve().parent
PINS = "21c4989d5601f3a02abe7171ce3d619756601d77c6a0f943e17921f14ee5defb"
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


ART = "antt/crates/antt-elab/src/artifact.rs"
BODY = "antt/crates/antt-elab/src/carried.rs"
TEXT = "antt/crates/antt-text/src/session.rs"
BIN = "antt/crates/antt-text/src/binary.rs"


def fragment(name):
    reviewed = {
        "carrying.rs": "8a1067810bc0abb67bf005c7fe74eb6f3c52952e91d2b4f5a8397606c7ffa1bd",
        "handling.rs": "e78a16e19c88412526b002f1b4fdf17061efeabf0d89d36c3fa54616cb50fe5d",
        "loading.rs": "29fa0be694fc5b2063d713e1766550bbf3b0a4c4cf403d67adc9be17cd355ebe",
        "taking.rs": "7594a9597b7951d0f5b5b198753f8902d1d3fa7b63fef7785fe6f632e682aa2d",
    }
    return required(HERE / name, reviewed[name])


def index(data):
    anchor = "        pub(crate) fn part(mut self, bytes: usize, prepare: Duration) {"
    data = adjusted(
        data,
        anchor,
        """        pub(crate) fn peers(mut self, peers: usize, bytes: usize, prepare: Duration) {
            if let Some((s, _)) = &self.0 {
                s.add(10, peers as u64);
                s.add(11, bytes as u64);
                s.add(12, prepare.as_nanos() as u64);
            }
            self.mark(13);
        }
"""
        + anchor,
    )
    data = adjusted(data, "    struct Slot {", "    struct Slot {\n        single:bool,")
    marker = "    impl Origin {\n        pub fn tag("
    data = adjusted(
        data,
        marker,
        """    impl Origin {
        pub(crate) fn suggests_one(&self, module: &str, k:u32) -> bool {
            module == &*self.module && self.slot < 7 && !self.round.poison.load(Relaxed)
              && self.round.previous.as_ref()
                .and_then(|f| f.items.get(&Key(self.slot,self.module.clone(),k)))
                .is_some_and(|s|s.single && s.span==self.span)
        }
        pub(crate) fn same_round(&self, other:&Self) -> bool {
            Arc::ptr_eq(&self.round,&other.round)
        }
        pub(crate) fn cancel_ready(&self){
            let _=self.round.rejected("SDK cohort refused");
        }
        pub fn tag(""",
    )
    data = adjusted(
        data,
        "            total: Duration,\n        ) -> Result<(), String>",
        "            total: Duration,\n            single: bool,\n        ) -> Result<(), String>",
    )
    data = adjusted(
        data,
        "                    if existing.span != self.span || !existing.image.matches(bytes) {",
        "                    if existing.span != self.span || !existing.image.matches(bytes) || existing.single != single {",
    )
    data = adjusted(
        data,
        """        pub(crate) fn start(&self, module: &str, k: u32) -> Result<Window, String> {
            let previous = self""",
        """        pub(crate) fn start(&self, module: &str, k: u32) -> Result<Window, String> {
            self.start_reader(module,k,false)
        }
        pub(crate) fn start_peer(&self, module: &str, k:u32) -> Result<Window,String>{
            self.start_reader(module,k,true)
        }
        fn start_reader(&self, module:&str,k:u32, peer:bool)->Result<Window,String>{
            let previous = self""",
    )
    marker = "                || previous.is_some_and(|s| s.span != self.span)"
    data = adjusted(
        data,
        marker,
        marker
        + """
                || peer && previous.is_none_or(|s| !s.single)""",
    )
    return adjusted(
        data,
        "                            span: self.span,\n                            image,",
        "                            span: self.span,\n                            image,\n                            single,",
    )


def carrier(data):
    marker = "            origin.end(k,c.items,outcome.is_ok(),session.take_table_reader(),prepared,started.elapsed())?;"
    data = adjusted(
        data,
        marker,
        """            let single=outcome.is_ok() && !c.left_out && !c.record
                && c.items.len()<=antt_text::session::SDK_PACKET
                && index.holds(k as usize)==shelf::Holds::Definition
                && rests.len()==1 && full_definition(session.globals(),&came,numbering,module)
                && crate::artifact::item_name(session.globals(),came[0]).get(module.len()+1..)==Some(rests[0].0);
            origin.end(k,c.items,outcome.is_ok(),session.take_table_reader(),prepared,started.elapsed(),single)?;""",
    )
    return data + "\n" + fragment("carrying.rs")


def algorithm(data):
    data = adjusted(
        data,
        "    fn next(&self, more: &mut Vec<(u32, usize)>, waits: bool) -> Option<Option<usize>> {",
        """    fn next(&self, more: &mut Vec<(u32, usize)>, waits: bool,
      hints:&[bool],hands:usize,group:&mut Vec<usize>) -> Option<Option<usize>> {""",
    )
    anchor = "        ready.left -= usize::from(next.is_some());"
    data = adjusted(
        data,
        anchor,
        anchor
        + """
        if let Some((_,first))=next {
            let Ready{all,left,..}=&mut *ready;
            same_front(all,left,first,hints,hands,group);
        }""",
    )
    data = adjusted(
        data,
        "            taken = self.by_hands(what, after, globals, table).into();",
        "            taken = self.by_hands(what, after, globals, table)?.into();",
    )
    data = adjusted(
        data,
        "    ) -> Vec<(usize, ByHand)> {",
        "    ) -> Result<Vec<(usize, ByHand)>, NotEntered> {",
    )
    i = data.index("    fn by_hands(")
    j = data.index("        let mut files:", i)
    if data[i:j].count("return Vec::new();") != 2:
        raise ValueError("unreviewed exits")
    data = data[:i] + data[i:j].replace("return Vec::new();", "return Ok(Vec::new());") + data[j:]
    anchor = "        let (digests, known) = (table.digests(), table.rests());"
    data = adjusted(
        data,
        anchor,
        """        let began = std::time::Instant::now();
        let hints=Vec::from_iter(tasks.iter().map(|t|member(t).is_some_and(|d|d.may_group())));
        let rejected=std::sync::Mutex::new(None);
        let trace=GroupTrace::default();
"""
        + anchor,
    )
    anchor = "            while let Some(next) = to_take.next(&mut ready, held == came.len()) {"
    data = adjusted(
        data,
        anchor,
        """            let mut selected=Vec::new();
            while let Some(next) = to_take.next(&mut ready, held == came.len(), &hints, hands,&mut selected) {""",
    )
    anchor = "                hand.discard_open_terms();\n                let take = || match &tasks[at].0 {"
    data = adjusted(
        data,
        anchor,
        """                if !selected.is_empty(){
                    let since=std::time::Instant::now();
                    let peers=Vec::from_iter(selected.iter().map(|i|{
                        assert_eq!(waits[*i].load(std::sync::atomic::Ordering::Acquire),0);
                        member(&tasks[*i]).expect("ready SDK task")
                    }));
                    let result=crate::carried::give_ready_sdk(&peers,after,hand);
                    match result{
                        Ok((group,bytes))=>{
                            assert_eq!(group.len(),selected.len());
                            trace.accepted(group.len(),bytes,since.elapsed());
                            for (at,it) in selected.drain(..).zip(group){
                                assert!(it.is_whole());
                                it.keep(known);
                                came.push((at,it));
                                let now=above[at].0.iter();
                                let now=now.filter(|it|waits[**it].fetch_sub(1,AcqRel)==1);
                                ready.extend(now.map(|it|(above[*it].1,*it)));
                            }
                            continue;
                        }
                        Err(why)=>{
                            let mut refusal=rejected.lock().unwrap();
                            if refusal.is_none(){*refusal=Some(why);}
                            to_take.stop();
                            break;
                        }
                    }
                }
"""
        + anchor,
    )
    anchor = "        taken\n    }\n\n    /// Whether two clusters"
    data = adjusted(
        data,
        anchor,
        """        let why=rejected.into_inner().unwrap();
        trace.show(taken.len(),hints.iter().filter(|v|**v).count(),began.elapsed(),why.is_some());
        if let Some(why)=why{return Err(why)}
        Ok(taken)
    }

    /// Whether two clusters""",
    )
    return data + "\n" + fragment("handling.rs")


def grant(data):
    body = fragment("taking.rs").split("\n", 1)[1]
    anchor = """    let before = session.items().len();
    let outcome = session.load_items_trusted(items, &format!("{module}."), cache_grant());
    (outcome, loaded_since(session, before))
}
"""
    result = adjusted(data, anchor, body)
    if data.count("cache_grant()") != result.count("cache_grant()") or data.count(
        "granted_by_the_user()"
    ) != result.count("granted_by_the_user()"):
        raise ValueError("admission authority changed")
    return result


def window(data):
    marker = "    impl Window {\n        pub fn new("
    return adjusted(
        data,
        marker,
        """    impl Window {
        pub(crate) fn preceded(&self)->bool{
            !self.save && self.previous.is_some() && !self.read && !self.mismatch
        }
        pub fn new(""",
    )


def changes(inputs):
    return {
        ORIGIN: index(inputs[ORIGIN]),
        BODY: carrier(inputs[BODY]),
        NEED: algorithm(inputs[NEED]),
        ART: grant(inputs[ART]),
        TEXT: inputs[TEXT] + "\n" + fragment("loading.rs"),
        BIN: window(inputs[BIN]),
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
