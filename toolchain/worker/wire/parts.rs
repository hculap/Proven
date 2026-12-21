// Engineering observation only. The caller must stage this together with
// the pinned façade and command monitor, and retire on any operation failure.
pub mod measured_parts {
    use antt_text::binary::measured_wire::{Image, Window};
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
    use std::sync::{Arc, Mutex, RwLock};
    use std::time::{Duration, Instant};

    const MAX_COUNT: usize = 65536;
    const MAX_BYTES: usize = 128 << 20;
    // The survey counter does not own any decode data and is never consulted
    // for a load, a parse, validation or selection of a previous image.
    const FIELDS: [&str; 26] = [
        "open_ns",
        "walk_ns",
        "hands_ns",
        "install_ns",
        "hold_ns",
        "settle_ns",
        "rows_ns",
        "bring_calls",
        "partial_calls",
        "partial_ns",
        "part_calls",
        "part_bytes",
        "part_prepare_ns",
        "part_ns",
        "owned_calls",
        "owned_bytes",
        "owned_prepare_ns",
        "owned_ns",
        "table_ns",
        "links_ns",
        "hit_calls",
        "hit_bytes",
        "hit_ns",
        "refused",
        "over_budget",
        "capture_ns",
    ];
    #[derive(Default)]
    struct Sums([AtomicU64; FIELDS.len()]);
    impl Sums {
        fn add(&self, field: usize, n: u64) {
            self.0[field].fetch_add(n, Relaxed);
        }
        fn totals(&self) -> String {
            FIELDS
                .iter()
                .zip(&self.0)
                .map(|(n, c)| format!("{n}={}", c.load(Relaxed)))
                .collect::<Vec<_>>()
                .join(" ")
        }
    }
    static SURVEY: RwLock<Option<Arc<Sums>>> = RwLock::new(None);
    pub(crate) struct Clock(Option<(Arc<Sums>, Instant)>);
    impl Clock {
        pub(crate) fn new() -> Self {
            let at = SURVEY.read().unwrap().clone().map(|s| (s, Instant::now()));
            Self(at)
        }
        pub(crate) fn mark(&mut self, field: usize) {
            if let Some((s, t)) = &mut self.0 {
                let now = Instant::now();
                s.add(field, now.duration_since(*t).as_nanos() as u64);
                *t = now;
            }
        }
        pub(crate) fn count(&self, field: usize) {
            if let Some((s, _)) = &self.0 {
                s.add(field, 1);
            }
        }
        pub(crate) fn partial(mut self) {
            self.count(8);
            self.mark(9);
        }
        pub(crate) fn part(mut self, bytes: usize, prepare: Duration) {
            if let Some((s, _)) = &self.0 {
                s.add(10, 1);
                s.add(11, bytes as u64);
                s.add(12, prepare.as_nanos() as u64);
            }
            self.mark(13);
        }
    }

    // Only the canonical SDK provider can attach this per-round, per-lending
    // tag. It is not propagated through a join, a copy, or a stretch.
    #[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
    struct Key(u8, Arc<str>, u32);
    struct Slot {
        span: (usize, usize),
        image: Arc<Image>,
    }
    #[derive(Default)]
    pub struct Frozen {
        items: BTreeMap<Key, Slot>,
        charged: usize,
    }
    pub struct Round {
        previous: Option<Arc<Frozen>>,
        seed: Option<Mutex<Option<Frozen>>>,
        poison: AtomicBool,
        in_flight: AtomicU64,
        sums: Arc<Sums>,
    }
    impl Round {
        pub fn begin(source: Option<Arc<Frozen>>, reuse: bool) -> Arc<Self> {
            assert!(source.is_none() || reuse);
            let sums = Arc::new(Sums::default());
            assert!(SURVEY.write().unwrap().replace(sums.clone()).is_none());
            Arc::new(Self {
                seed: (reuse && source.is_none()).then(|| Mutex::new(Some(Frozen::default()))),
                previous: source,
                poison: false.into(),
                in_flight: 0.into(),
                sums,
            })
        }
        pub fn finish(&self, accepted: bool) -> (Option<Arc<Frozen>>, bool, String) {
            let totals = SURVEY.write().unwrap().take().expect("unarmed counters");
            assert!(Arc::ptr_eq(&totals, &self.sums));
            let (mut frozen, mut n, mut charge) = (None, 0, 0);
            let pending = self
                .seed
                .as_ref()
                .map(|s| s.lock().unwrap().take().expect("finished twice"));
            let done = self
                .in_flight
                .swap(u64::MAX, std::sync::atomic::Ordering::AcqRel);
            let valid = done == 0 && !self.poison.load(Relaxed);
            if accepted && valid {
                frozen = self.previous.clone().or_else(|| pending.map(Arc::new));
                if let Some(f) = &frozen {
                    n = f.items.len();
                    charge = f.charged;
                }
            }
            (
                frozen,
                valid,
                format!("retained={n} charged={charge} {}", totals.totals()),
            )
        }
        fn rejected(&self, reason: &str) -> String {
            self.poison.store(true, Relaxed);
            self.sums.add(23, 1);
            reason.to_string()
        }
    }
    pub struct Origin {
        round: Arc<Round>,
        slot: u8,
        module: Arc<str>,
        span: (usize, usize),
    }
    impl Origin {
        pub fn tag(
            round: &Arc<Round>,
            slot: u8,
            module: &str,
            span: std::ops::Range<usize>,
        ) -> Arc<Self> {
            Arc::new(Self {
                round: round.clone(),
                slot,
                module: module.into(),
                span: (span.start, span.end),
            })
        }

        // Even a hit only supplies possible input to the table reader.
        // That reader independently checks prefix bytes and full digest
        // before exposing raw strings, levels and unresolved reference names.
        pub(crate) fn start(&self, module: &str, k: u32) -> Result<Window, String> {
            let previous = self
                .round
                .previous
                .as_ref()
                .and_then(|f| f.items.get(&Key(self.slot, self.module.clone(), k)));
            if module.is_empty()
                || module.len() > 1024
                || self.slot >= 7
                || self.span.0 >= self.span.1
                || module != &*self.module
                || previous.is_some_and(|s| s.span != self.span)
            {
                return Err(self
                    .round
                    .rejected("wrong SDK provider or immutable module range"));
            }
            let _ = self
                .round
                .in_flight
                .try_update(std::sync::atomic::Ordering::AcqRel, Relaxed, |n| {
                    n.checked_add(1)
                })
                .map_err(|_| self.round.rejected("request after closure"))?;
            Ok(Window::new(
                self.round.seed.is_some(),
                previous.map(|s| s.image.clone()),
            ))
        }
        pub(crate) fn end(
            &self,
            k: u32,
            bytes: &[u8],
            success: bool,
            result: Option<Window>,
            prepare: Duration,
            total: Duration,
        ) -> Result<(), String> {
            let round = &self.round;
            struct InFlight<'a>(&'a Round);
            impl Drop for InFlight<'_> {
                fn drop(&mut self) {
                    use std::sync::atomic::Ordering::AcqRel;
                    if self
                        .0
                        .in_flight
                        .try_update(AcqRel, Relaxed, |n| {
                            if n == u64::MAX {
                                None
                            } else {
                                n.checked_sub(1)
                            }
                        })
                        .is_err()
                    {
                        let _ = self.0.rejected("unbalanced SDK reader handoff");
                    }
                }
            }
            let _flight = InFlight(round);
            let s = &round.sums;
            s.add(14, 1);
            s.add(15, bytes.len() as u64);
            s.add(16, prepare.as_nanos() as u64);
            s.add(17, total.as_nanos() as u64);
            // There is no later reuse after a failed load, even if a fallback
            // attempt in a new folder would otherwise succeed. Do not mask
            // the original load diagnostic in the failing case.
            if !success {
                let _ = round.rejected("lower cluster load refused");
                return Ok(());
            }
            let (read, links, capture, hit, next) = result
                .and_then(Window::finish)
                .ok_or_else(|| round.rejected("unvisited or inconsistent wire input"))?;
            s.add(18, read);
            s.add(19, links);
            s.add(25, capture);
            if hit {
                s.add(20, 1);
                s.add(21, bytes.len() as u64);
                s.add(22, read);
            }
            if let Some(seed) = &round.seed {
                let Some(image) = next else {
                    s.add(24, 1);
                    return Ok(());
                };
                let mut entries = seed.lock().unwrap();
                let Some(draft) = &mut *entries else {
                    return Err(round.rejected("late seed"));
                };
                let key = Key(self.slot, self.module.clone(), k);
                if let Some(existing) = draft.items.get(&key) {
                    if existing.span != self.span || !existing.image.matches(bytes) {
                        return Err(round.rejected("immutable input changed in seed"));
                    }
                } else if draft.items.len() < MAX_COUNT
                    && image.charge() <= MAX_BYTES - draft.charged
                {
                    draft.charged += image.charge();
                    draft.items.insert(
                        key,
                        Slot {
                            span: self.span,
                            image,
                        },
                    );
                } else {
                    s.add(24, 1);
                }
            }
            Ok(())
        }
    }
}
