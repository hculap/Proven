// Isolated experiment. No parsed state is exposed to the caller, no current
// globals or loader objects enter this map, and it has no persistence.
pub mod measured_parts {
    use super::Lent;
    use crate::artifact::Header;
    use serde_json::Value;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::Instant;

    // Limits on inputs, not an estimate of resident memory. Separate process
    // and cgroup bounds are still required for the native parser and clones.
    const MAX_COUNT: usize = 3072;
    const MAX_BYTES: usize = 32 << 20;
    const MAX_JSON: usize = 4 << 20;
    type Key = (u8, usize, usize, Box<str>);
    pub(super) struct Origin {
        round: Arc<Round>,
        key: Key,
    }
    struct Parsed {
        // Full contents, not a hash, then the untouched result of the parser.
        bytes: Box<[u8]>,
        head: Header,
        // Set only during seeding, from the current validated interface line.
        line: OnceLock<(Box<[u8]>, Value)>,
    }
    #[derive(Default)]
    struct Entries {
        rows: BTreeMap<Key, Arc<Parsed>>,
        bytes: usize,
        lines: usize,
    }
    pub struct Frozen(Entries);

    #[derive(Default)]
    struct Profile {
        seen: AtomicU64,
        bytes: AtomicU64,
        hits: AtomicU64,
        parse_ns: AtomicU64,
        copy_ns: AtomicU64,
        full_ns: AtomicU64,
    }
    impl Profile {
        fn start(&self, n: usize) -> Instant {
            self.seen.fetch_add(1, Relaxed);
            self.bytes.fetch_add(n as u64, Relaxed);
            Instant::now()
        }
        fn timed<T>(timer: &AtomicU64, work: impl FnOnce() -> T) -> T {
            let at = Instant::now();
            let result = work();
            timer.fetch_add(at.elapsed().as_nanos() as u64, Relaxed);
            result
        }
        fn done(&self, at: Instant) {
            self.full_ns
                .fetch_add(at.elapsed().as_nanos() as u64, Relaxed);
        }
        fn report(&self, name: &str) -> String {
            format!(
                "{name}_calls={} {name}_bytes={} {name}_hits={} {name}_parse_ns={} {name}_copy_ns={} {name}_total_ns={}",
                self.seen.load(Relaxed),
                self.bytes.load(Relaxed),
                self.hits.load(Relaxed),
                self.parse_ns.load(Relaxed),
                self.copy_ns.load(Relaxed),
                self.full_ns.load(Relaxed)
            )
        }
    }

    pub struct Round {
        source: Option<Arc<Frozen>>,
        // Only the first successful call can establish the set. A cold probe
        // or a subsequent request never populates or updates a shared cache.
        seed: Option<Mutex<Option<Entries>>>,
        heads: Profile,
        json: Profile,
    }

    impl Round {
        pub fn begin(source: Option<Arc<Frozen>>, reuse: bool) -> Arc<Self> {
            Arc::new(Self {
                seed: (reuse && source.is_none()).then(|| Mutex::new(Some(Entries::default()))),
                source,
                heads: Profile::default(),
                json: Profile::default(),
            })
        }

        // Taking the seed seals it, even on refusal. Readers can hold the
        // previous immutable source during asynchronous deallocation. No
        // later call can observe any staging map.
        pub fn finish(&self, accepted: bool) -> (Option<Arc<Frozen>>, String) {
            let mut retained = self.source.clone();
            if let Some(lock) = &self.seed {
                let staged = lock.lock().unwrap().take().expect("round sealed twice");
                if accepted {
                    retained = Some(Arc::new(Frozen(staged)));
                }
            }
            if !accepted {
                retained = None;
            }
            let (n, bytes, lines) = retained.as_ref().map_or((0, 0, 0), |data| {
                (data.0.rows.len(), data.0.bytes, data.0.lines)
            });
            let receipt = format!(
                "retained={n} retained_bytes={bytes} retained_lines={lines} {} {}",
                self.heads.report("head"),
                self.json.report("json")
            );
            (retained, receipt)
        }
    }

    impl Lent {
        // With the ordinary facade only a freshly read Vec is tagged.
        // Partial, lazy, stretched, joined and local parts have no origin.
        pub fn measured(mut self, round: &Arc<Round>, slot: u8, module: &str, from: usize) -> Self {
            if self.2.is_none() && !self.is_empty() && self.len() <= 1 << 17 {
                self.3 = Some(Arc::new(Origin {
                    round: Arc::clone(round),
                    key: (slot, from, self.len(), module.into()),
                }));
            }
            self
        }

        pub(crate) fn measured_parse(
            &self,
            verify: impl FnOnce(Header) -> Result<Header, String>,
        ) -> Result<Header, String> {
            let parse = || Header::but_the_interface(self);
            let Some(origin) = self.3.as_ref().filter(|_| self.2.is_none()) else {
                return verify(parse()?);
            };
            let (round, key) = (&origin.round, &origin.key);
            let log = &round.heads;
            let at = log.start(self.len());
            let hit = round.source.as_ref().and_then(|s| s.0.rows.get(key));
            let out = if let Some(cached) = hit {
                if cached.bytes.as_ref() != &self[..] {
                    return Err("immutable part changed during decoding study".into());
                }
                log.hits.fetch_add(1, Relaxed);
                Profile::timed(&log.copy_ns, || cached.head.clone())
            } else {
                Profile::timed(&log.parse_ns, parse)?
            };
            log.done(at);
            // Keep only the pristine parser result and only after checking
            // this new part. Never keep successful validation or a live view.
            let Some(lock) = &round.seed else {
                return verify(out);
            };
            let pristine = out.clone();
            let checked = verify(out)?;
            let mut guard = lock.lock().unwrap();
            if let Some(ref mut draft) = *guard {
                if let Some(old) = draft.rows.get(key) {
                    if old.bytes.as_ref() != &self[..] {
                        return Err("immutable part changed while seeding".into());
                    }
                } else if draft.rows.len() < MAX_COUNT && self.len() <= MAX_BYTES - draft.bytes {
                    draft.bytes += self.len();
                    draft.rows.insert(
                        key.clone(),
                        Arc::new(Parsed {
                            bytes: (&self[..]).into(),
                            head: pristine,
                            line: OnceLock::new(),
                        }),
                    );
                }
            }
            Ok(checked)
        }

        pub(crate) fn measured_interface(&self, header: &Header) -> Option<Value> {
            let Some(origin) = self.3.as_ref().filter(|_| self.2.is_none()) else {
                return header.interface_once();
            };
            let line = header.interface_line.as_deref()?;
            let (round, key) = (&origin.round, &origin.key);
            let log = &round.json;
            let at = log.start(line.len());
            let hit = round
                .source
                .as_ref()
                .and_then(|s| s.0.rows.get(key))
                .filter(|e| e.bytes.as_ref() == &self[..])
                .and_then(|e| e.line.get())
                .filter(|(prior, _)| prior.as_ref() == line);
            let out = if let Some((_, value)) = hit {
                log.hits.fetch_add(1, Relaxed);
                Profile::timed(&log.copy_ns, || value.clone())
            } else {
                let value = Profile::timed(&log.parse_ns, || header.interface_once())?;
                if let Some(lock) = &round.seed {
                    let mut guard = lock.lock().unwrap();
                    if let Some(ref mut draft) = *guard
                        && line.len() <= MAX_JSON - draft.lines
                        && let Some(e) = draft.rows.get(key)
                        && e.bytes.as_ref() == &self[..]
                        && e.line.get().is_none()
                        && e.line.set((line.into(), value.clone())).is_ok()
                    {
                        draft.lines += line.len();
                    }
                }
                value
            };
            log.done(at);
            Some(out)
        }
    }
}
