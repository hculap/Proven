// Experimental relay of unresolved SDK DAGs. Keep every item, permission,
// bodyless check and external reference resolution session-local. The only
// saved terms are relocatable *wire instructions* over the original bytes.
// A fresh node enters the normal sharing, reservation, arena, scope,
// accounting and admission machinery on every turn.
pub mod prefix {
    use super::{Bodyless, DecodeError, Decoder, Ix, Reader, Receiver, Tm, TmId, tag};
    use std::collections::BTreeMap;
    use std::sync::atomic::{
        AtomicBool, AtomicU64,
        Ordering::{AcqRel, Relaxed},
    };
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    // Limits are on the input to retain. The enclosing process still needs
    // memory, thread and request limits for the whole workload.
    const MAX_ENTRIES: usize = 96 << 10;
    const MAX_CHARGE: usize = 160 << 20;
    const MAX_SEQUENCE: usize = 1 << 19;
    const MAX_PACKET: usize = 32 << 20;
    const MAX_NAME: usize = 1024;

    // Source identities do not persist outside a single sealed role. The
    // direct-file ordinal is in the independently authenticated sorted roster.
    // The part slot, module, range and cluster are from this read descriptor.
    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    enum Owner {
        Direct(u32),
        Part(u8, Arc<str>, (usize, usize), u32),
    }

    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    struct Key {
        owner: Arc<Owner>,
        under: Arc<str>,
        item: usize,
        begin: usize,
        nodes: usize,
        whole: usize,
    }

    // Fields are indices in the current item, or literal input operands.
    // No target, resolved name, level, metavariable or session ID here.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Form {
        Read,
        Var(u32),
        App(u32, u32),
        Name1(u32),
        Name2(u32, u32),
        One(u32),
        Pair(u32, u32),
        Type(u32),
        Empty,
        ZeroDef,
        ZeroData,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Op {
        form: Form,
        end: u32,
    }

    #[derive(PartialEq, Eq)]
    struct Block {
        raw: Box<[u8]>,
        code: Box<[Op]>,
        active: usize,
    }

    #[derive(Default)]
    pub struct Bank {
        entries: BTreeMap<Key, Arc<Block>>,
        nodes: usize,
        charge: usize,
    }

    #[derive(Default)]
    struct Counters {
        groups: AtomicU64,
        nodes: AtomicU64,
        matches: AtomicU64,
        active: AtomicU64,
        elapsed: AtomicU64,
        too_big: AtomicU64,
        built: AtomicU64,
    }

    impl Counters {
        fn fields(&self, name: &str) -> String {
            format!(
                "{name}_groups={} {name}_nodes={} {name}_hits={} {name}_active={} {name}_ns={} {name}_limit={} {name}_built={}",
                self.groups.load(Relaxed),
                self.nodes.load(Relaxed),
                self.matches.load(Relaxed),
                self.active.load(Relaxed),
                self.elapsed.load(Relaxed),
                self.too_big.load(Relaxed),
                self.built.load(Relaxed)
            )
        }
    }

    pub struct Run {
        pending: Option<Mutex<Option<Bank>>>,
        prior: Option<Arc<Bank>>,
        refused: AtomicBool,
        readers: AtomicU64,
        files: Counters,
        packets: Counters,
    }

    impl Run {
        pub fn start(prior: Option<Arc<Bank>>, enabled: bool) -> Arc<Self> {
            assert!(enabled || prior.is_none());
            Arc::new(Self {
                pending: (enabled && prior.is_none()).then(|| Mutex::new(Some(Bank::default()))),
                prior,
                refused: false.into(),
                readers: 0.into(),
                files: Counters::default(),
                packets: Counters::default(),
            })
        }
        pub fn poison(&self) {
            self.refused.store(true, Relaxed);
        }
        pub fn close(&self, ok: bool) -> (Option<Arc<Bank>>, bool, String) {
            let finished = self.readers.swap(u64::MAX, AcqRel) == 0;
            let stored = self
                .pending
                .as_ref()
                .map(|p| p.lock().unwrap().take().expect("sealed twice"));
            let valid = finished && !self.refused.load(Relaxed);
            let held = if valid && ok {
                self.prior.clone().or_else(|| stored.map(Arc::new))
            } else {
                None
            };
            let counts = held
                .as_deref()
                .map_or((0, 0, 0), |b| (b.entries.len(), b.nodes, b.charge));
            let report = format!(
                "dag_count={} dag_nodes={} dag_charge={} dag_refused={} {} {}",
                counts.0,
                counts.1,
                counts.2,
                !valid as u8,
                self.files.fields("file"),
                self.packets.fields("packet")
            );
            (held, valid, report)
        }
    }

    #[derive(Clone)]
    pub struct Ticket {
        run: Arc<Run>,
        owner: Arc<Owner>,
    }

    impl Ticket {
        pub fn retire(&self) {
            self.run.poison()
        }
        pub fn file(run: &Arc<Run>, id: u32) -> Self {
            Self {
                run: run.clone(),
                owner: Arc::new(Owner::Direct(id)),
            }
        }
        pub fn packet(
            run: &Arc<Run>,
            slot: u8,
            module: Arc<str>,
            span: (usize, usize),
            cluster: u32,
        ) -> Self {
            assert!(slot < 7 && !module.is_empty() && module.len() <= MAX_NAME && span.0 < span.1);
            Self {
                run: run.clone(),
                owner: Arc::new(Owner::Part(slot, module, span, cluster)),
            }
        }
        // An actual role, an immutable direct SDK file, or an owner's exact
        // read-only range must have supplied this ticket. Even then never
        // use it for an item set that allows ordinary proof holes or axioms.
        pub(super) fn allowed(bodyless: &Bodyless) -> bool {
            match bodyless {
                Bodyless::Refused => true,
                Bodyless::OfAPart(v) | Bodyless::Exactly(v) => v.is_empty(),
                _ => false,
            }
        }
        pub(super) fn enter(
            &self,
            r: &Reader<'_>,
            under: &str,
            item: usize,
            nodes: usize,
        ) -> Result<Option<Sequence>, DecodeError> {
            let at = Instant::now();
            let direct = matches!(*self.owner, Owner::Direct(_));
            let stats = if direct {
                &self.run.files
            } else {
                &self.run.packets
            };
            if nodes == 0
                || nodes > MAX_SEQUENCE
                || r.bytes.len() > MAX_PACKET
                || under.len() > MAX_NAME
                || under.is_empty()
            {
                stats.too_big.fetch_add(1, Relaxed);
                return Ok(None);
            }
            self.run
                .readers
                .try_update(AcqRel, Relaxed, |n| n.checked_add(1))
                .map_err(|_| r.err("closed SDK prefix"))?;
            let key = Key {
                owner: self.owner.clone(),
                under: under.into(),
                item,
                begin: r.pos,
                nodes,
                whole: r.bytes.len(),
            };
            let mut s = Sequence {
                run: self.run.clone(),
                direct,
                at,
                old: self
                    .run
                    .prior
                    .as_ref()
                    .and_then(|b| b.entries.get(&key))
                    .cloned(),
                staged: self.run.pending.as_ref().map(|_| Vec::with_capacity(nodes)),
                key: Some(key),
                active: 0,
                closed: false,
            };
            if let Some(old) = s.old.as_ref() {
                if old.code.len() != nodes
                    || r.bytes.get(r.pos..r.pos + old.raw.len()) != Some(old.raw.as_ref())
                {
                    return Err(r.err("different immutable DAG bytes"));
                }
                s.active = old.active;
            }
            Ok(Some(s))
        }
    }

    pub(super) struct Sequence {
        run: Arc<Run>,
        direct: bool,
        at: Instant,
        old: Option<Arc<Block>>,
        staged: Option<Vec<Op>>,
        key: Option<Key>,
        active: usize,
        closed: bool,
    }
    impl Drop for Sequence {
        fn drop(&mut self) {
            if !self.closed {
                self.run.poison();
            }
            if self
                .run
                .readers
                .try_update(AcqRel, Relaxed, |n| {
                    if n == u64::MAX {
                        None
                    } else {
                        n.checked_sub(1)
                    }
                })
                .is_err()
            {
                self.run.poison();
            }
        }
    }

    impl Sequence {
        #[inline]
        pub(super) fn decode(
            &mut self,
            d: &mut Decoder<'_>,
            rx: &dyn Receiver,
            i: usize,
            ids: &[TmId],
        ) -> Result<Tm, DecodeError> {
            if let Some(old) = &self.old {
                return old.code[i].apply(d, rx, i, ids);
            }
            let start = d.r.pos;
            let tm = d.decode_node(rx, i, ids)?;
            if let Some(code) = &mut self.staged {
                let end = d.r.pos;
                let op = Op::read(&d.r.bytes[start..end], i, end)?;
                if op.form != Form::Read {
                    // Independent check in this same fresh arena. The reference
                    // decoder has already interned any names and level runs.
                    // Neither of these two handles is kept.
                    let has_new = d.above_new;
                    d.r.pos = start;
                    d.above_new = false;
                    let check = op.apply(d, rx, i, ids)?;
                    if check != tm || d.above_new != has_new || d.r.pos != end {
                        return Err(d.r.err("relocated term disagrees with native reader"));
                    }
                    self.active += 1;
                }
                code.push(op);
            }
            Ok(tm)
        }

        pub(super) fn finish(mut self, r: &Reader<'_>) -> Result<(), DecodeError> {
            let key = self.key.take().expect("one SDK prefix reader");
            let stats = if self.direct {
                &self.run.files
            } else {
                &self.run.packets
            };
            stats.groups.fetch_add(1, Relaxed);
            stats.nodes.fetch_add(key.nodes as u64, Relaxed);
            if let Some(old) = &self.old {
                if r.pos != key.begin + old.raw.len() {
                    return Err(r.err("truncated SDK DAG"));
                }
                stats.matches.fetch_add(1, Relaxed);
                stats.active.fetch_add(old.active as u64, Relaxed);
            }
            if let Some(code) = self.staged.take() {
                if code.len() != key.nodes || r.pos <= key.begin || r.pos > key.whole {
                    return Err(r.err("incomplete SDK prefix"));
                }
                stats.built.fetch_add(self.active as u64, Relaxed);
                let mut held = self.run.pending.as_ref().unwrap().lock().unwrap();
                let b = held
                    .as_mut()
                    .ok_or_else(|| r.err("closed pending SDK prefix"))?;
                let raw = &r.bytes[key.begin..r.pos];
                let overhead = match key.owner.as_ref() {
                    Owner::Part(_, name, _, _) => name.len(),
                    Owner::Direct(_) => 0,
                };
                let cost =
                    768 + overhead + key.under.len() + raw.len() + size_of::<Op>() * code.len();
                if let Some(other) = b.entries.get(&key) {
                    if other.raw.as_ref() != raw
                        || other.code.as_ref() != code
                        || other.active != self.active
                    {
                        return Err(r.err("changed SDK import within a seed"));
                    }
                } else if b.entries.len() < MAX_ENTRIES
                    && cost <= MAX_CHARGE - b.charge
                    && self.active > 0
                {
                    b.nodes += key.nodes;
                    b.charge += cost;
                    b.entries.insert(
                        key,
                        Arc::new(Block {
                            raw: raw.into(),
                            code: code.into(),
                            active: self.active,
                        }),
                    );
                } else {
                    stats.too_big.fetch_add(1, Relaxed);
                }
            }
            stats
                .elapsed
                .fetch_add(self.at.elapsed().as_nanos() as u64, Relaxed);
            self.closed = true;
            Ok(())
        }
    }
    impl Op {
        // Called only *after* this exact code was read by Decoder::decode_node.
        fn read(bytes: &[u8], i: usize, end: usize) -> Result<Self, DecodeError> {
            let mut r = Reader { bytes, pos: 0 };
            let t = r.u8()? & !tag::OWN;
            let older = |r: &mut Reader<'_>| {
                let d = r.u32()? as usize;
                if d == 0 || d > i {
                    return Err(r.err("bad prefix edge"));
                }
                Ok((i - d) as u32)
            };
            let form = match t {
                tag::VAR => Form::Var(r.u32()?),
                tag::APP => Form::App(older(&mut r)?, older(&mut r)?),
                tag::PI => {
                    r.uint()?;
                    Form::Name2(older(&mut r)?, older(&mut r)?)
                }
                tag::LAM | tag::BIND | tag::ILAM | tag::CLAM | tag::EXT | tag::EXTLAM => {
                    r.uint()?;
                    Form::Name1(older(&mut r)?)
                }
                tag::TYPE => Form::Type(r.u32()?),
                tag::DEF | tag::DATATY => {
                    r.uint()?;
                    match (t, r.uint()?) {
                        (tag::DEF, 0) => Form::ZeroDef,
                        (tag::DATATY, 0) => Form::ZeroData,
                        _ => Form::Read,
                    }
                }
                tag::THE | tag::COFEQ | tag::COFAND | tag::COFOR | tag::LAMP | tag::EXTBODY => {
                    Form::Pair(older(&mut r)?, older(&mut r)?)
                }
                tag::PRFTYPE | tag::INS | tag::OUTS => Form::One(older(&mut r)?),
                tag::ITYPE
                | tag::I0
                | tag::I1
                | tag::COFTYPE
                | tag::COFTOP
                | tag::COFBOT
                | tag::PRF => Form::Empty,
                _ => Form::Read,
            };
            if form != Form::Read && r.pos != bytes.len() {
                return Err(r.err("bad SDK node span"));
            }
            Ok(Self {
                form,
                end: end as u32,
            })
        }
        #[inline]
        fn apply(
            &self,
            d: &mut Decoder<'_>,
            rx: &dyn Receiver,
            i: usize,
            ids: &[TmId],
        ) -> Result<Tm, DecodeError> {
            let end = self.end as usize;
            if end <= d.r.pos || end > d.r.bytes.len() || ids.len() != i {
                return Err(d.r.err("inconsistent SDK term boundary"));
            }
            // Original path for terms not represented here, including arity
            // checks on constructors, extensions, field lists and long runs.
            if let Form::Read = self.form {
                let tm = d.decode_node(rx, i, ids)?;
                return if end == d.r.pos {
                    Ok(tm)
                } else {
                    Err(d.r.err("different native term length"))
                };
            }
            let t = d.r.bytes[d.r.pos] & !tag::OWN;
            d.r.pos += 1;
            // Each index was originally checked to be < i, and the byte slice
            // has been compared before reaching here. Bounds remain checked.
            let mut edge = |j: u32| {
                let id = ids[j as usize];
                d.above_new |= id.is_scratch();
                id
            };
            let tm = match self.form {
                Form::Read => unreachable!(),
                Form::App(f, x) => Tm::App(edge(f), edge(x)),
                Form::Var(v) => Tm::Var(Ix(v)),
                Form::Type(j) => Tm::Type(d.level_ids[j as usize]),
                Form::Name2(a, b) => {
                    let l = edge(a);
                    let r = edge(b);
                    Tm::Pi(d.name(rx.terms())?, l, r)
                }
                Form::Name1(k) => {
                    let a = edge(k);
                    let name = d.name(rx.terms())?;
                    match t {
                        tag::LAM => Tm::Lam(name, a),
                        tag::BIND => Tm::Bind(name, a),
                        tag::ILAM => Tm::ILam(name, a),
                        tag::CLAM => Tm::CLam(name, a),
                        tag::EXT => Tm::Ext(name, a),
                        tag::EXTLAM => Tm::ExtLam(name, a),
                        _ => return Err(d.r.err("unrecognized binder in SDK DAG")),
                    }
                }
                Form::One(k) => match t {
                    tag::PRFTYPE => Tm::PrfType(edge(k)),
                    tag::INS => Tm::InS(edge(k)),
                    tag::OUTS => Tm::OutS(edge(k)),
                    _ => return Err(d.r.err("unrecognized unary SDK term")),
                },
                Form::Pair(a, b) => {
                    let x = edge(a);
                    let y = edge(b);
                    match t {
                        tag::THE => Tm::The(x, y),
                        tag::COFEQ => Tm::CofEq(x, y),
                        tag::COFAND => Tm::CofAnd(x, y),
                        tag::COFOR => Tm::CofOr(x, y),
                        tag::LAMP => Tm::LamP(x, y),
                        tag::EXTBODY => Tm::ExtBody(x, y),
                        _ => return Err(d.r.err("unrecognized binary SDK term")),
                    }
                }
                Form::ZeroDef => {
                    // d.def_id and d.sort_ref always see this session's local
                    // items, names and external imports. A missing input still fails.
                    let id = d.def_id(rx)?;
                    Tm::Def(id, empty(d, rx)?)
                }
                Form::ZeroData => {
                    let s = d.sort_ref(rx)?;
                    Tm::DataTy(s, empty(d, rx)?)
                }
                Form::Empty => match t {
                    tag::ITYPE => Tm::IType,
                    tag::I0 => Tm::I0,
                    tag::I1 => Tm::I1,
                    tag::COFTYPE => Tm::CofType,
                    tag::COFTOP => Tm::CofTop,
                    tag::COFBOT => Tm::CofBot,
                    tag::PRF => Tm::Prf,
                    _ => return Err(d.r.err("unrecognized nullary SDK term")),
                },
            };
            if d.r.pos > end {
                return Err(d.r.err("exceeded SDK term boundary"));
            }
            d.r.pos = end;
            Ok(tm)
        }
    }

    // Same receiver, same level table, same empty argument list. In
    // particular, no arena handle from an earlier request is ever read.
    fn empty(
        d: &mut Decoder<'_>,
        rx: &dyn Receiver,
    ) -> Result<antt_terms::syntax::LevelArgs, DecodeError> {
        if let Some(known) = d.empty_levels {
            return Ok(known);
        }
        let v = d.level_args(rx.terms())?;
        if !v.is_empty() {
            return Err(d.r.err("expected no level arguments"));
        }
        d.empty_levels = Some(v);
        Ok(v)
    }
}
