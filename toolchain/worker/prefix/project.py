"""One disposable projection over the exact phase 11 sources."""

import hashlib
import sys
from pathlib import Path

FACADE = Path("rattle/compiler/antt-facade/src")
ELAB = Path("antt/crates/antt-elab/src")
TEXT = Path("antt/crates/antt-text/src")
BASE = {
    Path(
        "antt/crates/antt-elab/src/artifact.rs"
    ): "a31ac0fba6c8091656a25a01d60b4215f373d90287ba3640a3e61d50a4742c19",
    Path(
        "antt/crates/antt-elab/src/by_need.rs"
    ): "471c0b503fc197f32bcb04e75ace26b7878bdeedfd4af8492fd7a8d2de76bcef",
    Path(
        "antt/crates/antt-elab/src/carried.rs"
    ): "89c2a686838bfb321e96c018764fabbc0f63059631c72c4af4871f570444633f",
    Path(
        "antt/crates/antt-elab/src/session.rs"
    ): "ca3622a06f1291586f6961ce8caf2fdb6b3b14081291f7f5b5c104508c140320",
    Path(
        "antt/crates/antt-elab/src/session/below.rs"
    ): "44f50028b272717375407e8d9987dbf8bb25ba570f4b330eb7d5df611cdba6ed",
    Path(
        "antt/crates/antt-elab/src/session/files.rs"
    ): "96a6b700a493b225bb1e092f594a3ed1af7e8065127802a96c0fbf953ede7995",
    Path(
        "antt/crates/antt-text/src/binary.rs"
    ): "e75fd24792c76ca26c3c7119bbd64a93cf9b773920de31e69f5c39a521cc9393",
    Path(
        "antt/crates/antt-text/src/session.rs"
    ): "3e81b215648bce74f52f2c6394ab45dc9528a17c6ae77b20806668666e4a736d",
    Path(
        "rattle/compiler/antt-facade/src/check.rs"
    ): "84cb95f765ebe7e5aedc47b849970ffeb4beaabebe615cb2cd75fb29ea88be8b",
    Path(
        "rattle/compiler/antt-facade/src/interface.rs"
    ): "2a163b843eaee3cfb151fe42471c99b64cfc73bdca23730db836dbf6620e9b51",
}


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

    # Keep the entire phase 11 authentication, binding and check pipeline.
    # Require the separately measured role's direct checked files too.
    facade = FACADE / "interface.rs"
    patch(
        FACADE / "check.rs",
        "Probe::begin(&project.interfaces)",
        "Probe::begin(&project.interfaces, &project.caches)",
    )
    patch(
        facade,
        "pub(crate) fn begin(interfaces: &[(Arc<Interface>, bool)])",
        "pub(crate) fn begin(interfaces: &[(Arc<Interface>, bool)], caches:&[std::path::PathBuf])",
    )
    patch(facade, 'version == "sdk-tables-v1"', 'version == "sdk-prefix-v1"')
    patch(
        facade,
        'let unit = Round::begin(source, mode == "use");',
        """let [root,count,roster]=pieces(lines.next())?;
            let dir = if role=="verdict"{"linux_logic"}else{"logic"};
            let mut candidates=args.windows(2).filter(|a| a[0]==b"--checked-logic");
            require(caches.len()==1 && caches[0]==std::path::Path::new(root)
                && root==format!("bazel-out/k8-fastbuild/bin/external/rattle+/bazel/checked_{dir}")
                && candidates.next().is_some_and(|a|a[1]==root.as_bytes()) && candidates.next().is_none()
                && digest(roster))?;
            let unit = Round::begin(source, mode == "use",root,count,roster)?;""",
    )
    for s in ["start", "end"]:
        patch(facade, f"sdk-tables-v1 {s}", f"sdk-prefix-v1 {s}")

    below = ELAB / "session/below.rs"
    patch(
        below,
        "    archived: Option<(Arc<dyn Archive>, Box<str>)>,",
        """    archived: Option<(Arc<dyn Archive>, Box<str>)>,
    prefix: Option<direct::Mark>,""",
    )
    old = "            archived: (self.archive.clone()).map(|archive| (archive, name.into())),"
    patch(
        below,
        old,
        old
        + "\n            prefix:self.archive.is_none().then(||direct::find(&self.dir,name)).flatten(),",
    )
    patch(
        below,
        "            archived: None,",
        "            archived: None,\n            prefix:None,",
    )
    patch(
        below,
        "    pub struct Frozen {",
        """    pub struct Frozen {
        dag: Option<Arc<antt_text::binary::prefix::Bank>>,
        direct: Option<Arc<super::direct::Catalog>>,""",
    )
    patch(
        below,
        "    pub struct Round {",
        """    pub struct Round {
        dag: Arc<antt_text::binary::prefix::Run>,
        direct: Arc<super::direct::Catalog>,""",
    )
    patch(
        below,
        "        pub fn begin(source: Option<Arc<Frozen>>, reuse: bool) -> Arc<Self> {",
        """        pub fn begin(source: Option<Arc<Frozen>>, reuse: bool,root:&str,count:&str,
          roster:&str) -> std::io::Result<Arc<Self>> {
            let direct=match &source{
                None=>super::direct::Catalog::bind(root,count,roster)?,
                Some(saved)=>saved.direct.as_ref().expect("bound direct files").clone(),
            };
            let dag=antt_text::binary::prefix::Run::start(
                source.as_ref().map(|s|s.dag.as_ref().expect("bound SDK DAG").clone()),reuse);
            super::direct::activate(&direct,&dag);""",
    )
    patch(
        below,
        "            Arc::new(Self {\n                seed: (reuse",
        "            Ok(Arc::new(Self {\n                dag,direct,\n                seed: (reuse",
    )
    patch(
        below,
        "                sums,\n            })\n        }\n        pub fn finish",
        "                sums,\n            }))\n        }\n        pub fn finish",
    )
    patch(
        below,
        """            let pending = self
                .seed""",
        """            super::direct::retire(&self.dag);
            let mut pending = self
                .seed""",
    )
    patch(
        below,
        """            let valid = done == 0 && !self.poison.load(Relaxed);""",
        """            let valid = done == 0 && !self.poison.load(Relaxed);
            let (dag,ok,note)=self.dag.close(accepted && valid);
            let valid=valid && ok;
            if let Some(bank)=&mut pending {
                bank.dag=dag;
                bank.direct=Some(self.direct.clone());
            }""",
    )
    patch(
        below,
        'format!("retained={n} charged={charge} {}", totals.totals())',
        'format!("retained={n} charged={charge} {} {note}", totals.totals())',
    )
    patch(
        below,
        "            Ok(Window::new(",
        "            Ok(Window::new("
        + """
                antt_text::binary::prefix::Ticket::packet(&self.round.dag,self.slot,self.module.clone(),self.span,k),""",
    )
    files[below] += "\n" + Path(__file__).with_name("direct.rs").read_text()

    # Supply a fresh direct ticket only on the already validated path. A
    # prefetched read still goes through LateFile::under before use.
    artifact = ELAB / "artifact.rs"
    patch(
        artifact,
        "impl TakenApart {",
        """impl TakenApart {
    pub(crate) fn pin_direct(mut self,place:&crate::session::ReadFrom,bytes:&[u8])->Self{
        if let Ok(items)=&mut self.items && let Some(key)=place.prefix_ticket(bytes){
            items.pin_direct(key);
        }
        self
    }
""",
    )
    patch(
        artifact,
        "let rest = TakenApart::of(&bytes, &header, None);",
        "let rest = TakenApart::of(&bytes, &header, None).pin_direct(&self.at,&bytes);",
    )
    patch(
        ELAB / "session/files.rs",
        "                None => crate::artifact::TakenApart::of(text, header, shows),",
        """                None => {
                    let parsed=crate::artifact::TakenApart::of(text, header, shows);
                    if let Some(place)=&m.cached_at && read.as_ref().is_ok_and(Option::is_some){
                        parsed.pin_direct(place,text)
                    } else {parsed}
                },""",
    )
    need = ELAB / "by_need.rs"
    patch(
        need,
        "impl Apart {",
        """impl Apart {
    pub(crate) fn pin_direct(&mut self,key:antt_text::binary::prefix::Ticket){
        if let Ok(body)=&mut self.body{body.pin_direct(key);}
    }
""",
    )
    old = "        let came = crate::artifact::take_some_on_trust(&mut session, body, which, &self.name);"
    patch(need, old, old + "\n        if came.0.is_some(){body.retire_direct();}")

    binary = TEXT / "binary.rs"
    patch(
        binary,
        "    pub struct Window {",
        "    pub struct Window {\n        pub(super) prefix: Option<super::prefix::Ticket>,",
    )
    patch(
        binary,
        "pub fn new(save: bool, previous: Option<Arc<Image>>) -> Self {",
        "pub fn new(bound:super::prefix::Ticket, save: bool, previous: Option<Arc<Image>>) -> Self {",
    )
    patch(
        binary,
        "            Self {\n                save,",
        "            Self {\n                prefix:Some(bound),\n                save,",
    )
    patch(binary, "pub struct Opened {", "pub struct Opened {\n    prefix: Option<prefix::Ticket>,")
    patch(binary, "Ok(TablesRead(Opened {", "Ok(TablesRead(Opened {\n            prefix:None,")
    patch(
        binary,
        "impl TablesRead {",
        """impl TablesRead {
    pub fn pin_direct(&mut self,key:prefix::Ticket){assert!(self.0.prefix.replace(key).is_none());}""",
    )
    patch(
        binary,
        "impl Opened {",
        """impl Opened {
    pub fn retire_direct(&self) {
        if let Some(ticket)=&self.prefix{ticket.retire();}
    }""",
    )
    patch(
        binary,
        """struct Decoder<'a> {""",
        """struct Decoder<'a> {
    prefix: Option<prefix::Ticket>,
    empty_levels: Option<antt_terms::syntax::LevelArgs>,""",
    )
    patch(
        binary,
        "    let (tables, prior)=measured_wire::visit(&mut r,measured.as_deref_mut())?;",
        """    let prefix=measured.as_mut().and_then(|m|m.prefix.take())
        .filter(|_|prefix::Ticket::allowed(bodyless));
    let (tables, prior)=measured_wire::visit(&mut r,measured.as_deref_mut())?;""",
    )
    patch(
        binary,
        "    let mut d = Decoder {\n        r,",
        "    let mut d = Decoder {\n        prefix,empty_levels:None,\n        r,",
    )
    patch(
        binary,
        """        let mut d = Decoder {
            r: Reader {""",
        """        let mut d = Decoder {
            prefix:self.prefix.clone(),
            empty_levels:None,
            r: Reader {""",
    )
    patch(
        binary,
        "            d.runs = Some(Runs {",
        """            if !prefix::Ticket::allowed(bodyless){d.prefix=None;}
            d.runs = Some(Runs {""",
    )
    old = "        let (mut ids, mut new): (Vec<TmId>, _) = (Vec::with_capacity(n), Vec::new());"
    patch(
        binary,
        old,
        """        let mut active=match &self.prefix{
            Some(scope) if self.runs.is_some() && self.current_data.is_none() && held.is_empty()=>{
                scope.enter(&self.r,self.under,k,n)?
            },
            _=>None,
        };
"""
        + old,
    )
    patch(
        binary,
        "            let tm = self.decode_node(rx, i, &ids)?;",
        """            let tm=match active.as_mut(){
                Some(seq)=>seq.decode(self,rx,i,&ids)?,
                None=>self.decode_node(rx,i,&ids)?,
            };""",
    )
    patch(
        binary,
        "        Ok(ids)\n    }\n\n    fn child(",
        "        if let Some(seq)=active{seq.finish(&self.r)?;}\n        Ok(ids)\n    }\n\n    fn child(",
    )
    files[binary] += "\n" + Path(__file__).with_name("dag.rs").read_text()
    for location, text in files.items():
        (root / location).write_text(text)
        print(hashlib.sha256(text.encode()).hexdigest(), location)


if __name__ == "__main__":
    if len(sys.argv) != 1:
        raise ValueError("no arguments expected")
    project()
