// Only this ticket's actual prepared definitions enter this layer.
// A template has bytes and a module rank, never a kernel ID or a term.
// Preparation performs no admission. The current item still takes the
// normal decoding validation, dependency resolution and native check path.
pub mod sdk_partial {
    use super::*;
    use std::{collections::BTreeMap, sync::Arc, time::Instant};

    pub struct Template {
        bytes: Arc<[u8]>,
        under: String,
        first: u128,
        last: u128,
    }

    impl Template {
        pub fn new(bytes: &[u8], module: &str, numbering: Numbering) -> Result<Self, String> {
            if bytes.is_empty() || module.is_empty() || numbering.first > numbering.last {
                return Err("unavailable SDK template".into());
            }
            Ok(Self {
                bytes: Arc::from(bytes),
                under: format!("{module}."),
                first: numbering.first,
                last: numbering.last,
            })
        }

        pub fn bytes(&self) -> &[u8] {
            &self.bytes
        }

        pub fn agrees(&self, bytes: &[u8], module: &str, n: Numbering) -> bool {
            self.first == n.first
                && self.last == n.last
                && self.under.strip_suffix('.') == Some(module)
                && self.bytes() == bytes
        }
    }

    pub struct Prim {
        hand: Globals,
        waiting: BTreeMap<String, DefId>,
    }

    pub struct Fresh {
        hand: Box<Globals>,
        pending: Box<Pending>,
        nodes: usize,
    }

    pub(super) struct Pending {
        source: Arc<Template>,
        decoded: Decoded,
        bound: Vec<Target>,
    }

    pub(super) fn select(
        g: Source<'_>,
        names: &BTreeMap<String, DefId>,
        rf: &Ref,
    ) -> Result<Target, String> {
        // This is a prediction about one not-yet-installed name. The
        // earlier definition is itself still pending on another hand.
        // These IDs have been issued by the current arena in order.
        // A prediction can never enter a load until plain resolve()
        // returns that exact target again, with no pending names.
        match (resolve(g, rf), rf) {
            (Err(err), Ref::Def(n)) => names.get(n.as_str()).copied().map(Target::Def).ok_or(err),
            (value, _) => value,
        }
    }

    impl Prim {
        pub fn new(hand: Globals) -> Self {
            assert!(hand.publishes_at_once() && hand.tail().is_empty() && !hand.load_in_flight());
            Self {
                hand,
                waiting: BTreeMap::new(),
            }
        }

        // A separate prepared item per hand. No reservation, identity
        // replacement, kernel call, or publication. No mutable prior world.
        pub fn prepare(&mut self, source: Arc<Template>) -> Result<Option<Fresh>, String> {
            let bytes = source.bytes();
            let mut r = Reader { bytes, pos: 0 };
            let t = read_tables(&mut r).map_err(|e| format!("SDK table read {e:?}"))?;
            let mut bound = Vec::with_capacity(t.refs.len());
            for rf in &t.refs {
                match select(Source::of(&self.hand), &self.waiting, rf) {
                    Ok(
                        t
                        @ (Target::Def(_) | Target::Sort(_) | Target::Con(..) | Target::Record(_)),
                    ) => bound.push(t),
                    // This declaration is outside the independently known
                    // closure. Its original path remains mandatory.
                    _ => return Ok(None),
                }
            }
            let mut hand = Box::new(self.hand.hand());
            let n = Numbering {
                first: source.first,
                last: source.last,
                after: 0,
            };
            let decoded = super::read_sdk_input(
                bytes,
                &mut hand,
                &source.under,
                &Bodyless::Refused,
                Some(n),
                None,
                Some(&self.waiting),
            )
            .map_err(|e| format!("SDK input no longer readable {e:?}"))?;
            let [PreparedItem::Def(d)] = &decoded.items[..] else {
                return Err("SDK definition changed kind".into());
            };
            let [name] = &decoded.names[..] else {
                return Err("SDK definition changed arity".into());
            };
            if !name.starts_with(&source.under)
                || name.len() == source.under.len()
                || self.hand.name_taken(name)
                || decoded.items[0].names().as_slice() != [name.as_str()]
                || self.waiting.insert(name.clone(), d.id()).is_some()
                || !decoded.data_sigs.is_empty()
                || hand.def(d.id()).is_some()
                || self.hand.def(d.id()).is_some()
            {
                return Err("ambiguous pending SDK name".into());
            }
            let nodes = hand.terms().nodes_written();
            Ok(Some(Fresh {
                hand,
                pending: Box::new(Pending {
                    source,
                    decoded,
                    bound,
                }),
                nodes,
            }))
        }
    }

    impl Fresh {
        pub fn nodes(&self) -> usize {
            self.nodes
        }

        // Check the arena, limits and ownership again, before a grant is
        // obtained. Moving the original hand also moves its session token.
        pub fn enter(
            self,
            live: &Globals,
            bytes: &[u8],
            module: &str,
            n: Numbering,
            window: &mut measured_wire::Window,
        ) -> Result<Box<Globals>, String> {
            let Fresh {
                mut hand, pending, ..
            } = self;
            if !pending.source.agrees(bytes, module, n)
                || !live.publishes_at_once()
                || !live.tail().is_empty()
                || !hand.publishes_at_once()
                || !hand.tail().is_empty()
                || hand.load_in_flight()
                || live.load_in_flight()
                || !Arc::ptr_eq(hand.terms().shared(), live.terms().shared())
                || hand.limits().max_steps != live.limits().max_steps
                || hand.limits().max_bytes != live.limits().max_bytes
                || live.name_taken(&pending.decoded.names[0])
                || !window.prepare(pending)
            {
                return Err("SDK handoff identity changed".into());
            }
            hand.set_limits(live.limits());
            Ok(hand)
        }
    }

    impl Pending {
        pub(super) fn finish(
            self,
            bytes: &[u8],
            under: &str,
            rx: &mut Preparing<'_>,
            bodyless: &Bodyless,
            window: &mut measured_wire::Window,
        ) -> Result<Decoded, DecodeError> {
            let started = Instant::now();
            let mut r = Reader { bytes, pos: 0 };
            if self.source.bytes() != bytes
                || self.source.under != under
                || !rx
                    .numbering
                    .is_some_and(|n| n.first == self.source.first && n.last == self.source.last)
                || !matches!(bodyless,Bodyless::OfAPart(v) if v.is_empty())
            {
                return Err(r.err("different immutable SDK body, rank or owner"));
            }
            let (tables, prior) = measured_wire::visit(&mut r, Some(window))?;
            let refs = prior.unwrap_or(&tables.refs);
            if refs.len() != self.bound.len() || prior.is_none() {
                return Err(r.err("different immutable SDK binding table"));
            }
            for (i, (rf, expected)) in refs.iter().zip(&self.bound).enumerate() {
                let t = resolve(rx.source(), rf)
                    .and_then(|t| rx.external(t).map(|()| t))
                    .map_err(|m| r.err(format!("reference {i} of the file's table: {m}")))?;
                if t != *expected {
                    return Err(r.err("different immutable SDK prerequisite"));
                }
            }
            // A legal current definition has every prior mention installed.
            if !self.decoded.items[0].mentions().iter().all(|m| match m {
                ItemRef::Def(id) => rx.g.def(*id).is_some(),
                ItemRef::Record(id) => rx.g.record(*id).is_some(),
                ItemRef::Data(id) => rx.g.data(*id).is_some(),
            }) {
                return Err(r.err("missing immutable SDK mention"));
            }
            window.linked(started);
            Ok(self.decoded)
        }
    }
}
