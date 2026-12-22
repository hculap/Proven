// Request-local preassembly, in parallel only with the current dependency
// graph read. The sole previous material is the authorized SDK wire data.
// No grant, verdict, decoded object or session is part of Frozen.
use antt_terms::Globals;
use antt_text::binary::{
    Numbering,
    sdk_partial::{Fresh, Prim, Template},
};

const MAX_SCHEDULE: usize = 64 << 20;
const MAX_HANDS: usize = 2048;
const MAX_PENDING: usize = 8 << 20;
const PER_ITEM: usize = 1 << 20;

struct Supplied {
    source: Arc<Template>,
    first: u128,
    packet: Arc<[u8]>,
}

impl Frozen {
    fn retain(&mut self, key: &Key, raw: &[u8], packet: &[u8], n: Numbering) -> Result<(), String> {
        let Some(slot) = self.items.get_mut(key) else {
            // The wire window reached its ordinary cap. The native path
            // remains unchanged for any such packet.
            return Ok(());
        };
        if !slot.image.matches(raw) {
            return Err("unbound immutable packet".into());
        }
        if let Some(old) = &slot.supplied {
            return if old.packet.as_ref() == packet && old.source.agrees(raw, &key.1, n) {
                Ok(())
            } else {
                Err("duplicate SDK slot changed content or rank".into())
            };
        }
        if raw.is_empty() || packet.len() < raw.len() {
            return Err("invalid SDK packet length".into());
        }
        let cost = packet
            .len()
            .saturating_add(raw.len())
            .saturating_add(key.1.len())
            .saturating_add(384);
        if packet.len() > PER_ITEM || cost > MAX_SCHEDULE - self.stored {
            return Ok(());
        }
        let source = Arc::new(Template::new(raw, &key.1, n)?);
        self.stored += cost;
        slot.supplied = Some(Supplied {
            source,
            first: n.first,
            packet: Arc::from(packet),
        });
        self.templates += 1;
        Ok(())
    }
}

#[derive(Default)]
struct Current {
    fresh: BTreeMap<Key, Fresh>,
    eligible: usize,
    misses: usize,
    staged: usize,
    staged_bytes: usize,
    consumed: usize,
    consumed_bytes: usize,
    thread_ns: u128,
    wait_ns: u128,
    retries: usize,
}

impl Current {
    fn try_from_prim(mut hand: Globals, frozen: &Frozen) -> Result<Self, String> {
        let started = Instant::now();
        let mut current = Self::default();
        let mut listed = Vec::new();
        for (key, slot) in &frozen.items {
            if let Some(material) = &slot.supplied {
                listed.push((material.first, key, &material.source));
            }
        }
        listed.sort_unstable_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
        assert_eq!(frozen.templates, listed.len());
        let mut prim = Prim::new(hand.hand());
        drop(hand);
        for (_, key, source) in listed {
            if current.staged >= MAX_HANDS {
                break;
            }
            if source.bytes().len() > MAX_PENDING - current.staged_bytes {
                continue;
            }
            current.eligible += 1;
            let Some(fresh) = prim.prepare(source.clone())? else {
                current.misses += 1;
                continue;
            };
            current.staged += 1;
            current.staged_bytes += source.bytes().len();
            assert!(current.fresh.insert(key.clone(), fresh).is_none());
        }
        current.thread_ns = started.elapsed().as_nanos();
        Ok(current)
    }

    fn emit(&self, frozen: Option<&Frozen>) {
        let (templates, charged) = frozen.map_or((0, 0), |s| (s.templates, s.stored));
        eprintln!(
            "sdk-draft-v1 templates={templates} charged={charged} considered={} outside={} staged={} bytes={} used={} used_bytes={} remaining={} thread_ns={} wait_ns={} retries={}",
            self.eligible,
            self.misses,
            self.staged,
            self.staged_bytes,
            self.consumed,
            self.consumed_bytes,
            self.fresh.len(),
            self.thread_ns,
            self.wait_ns,
            self.retries
        );
    }
}

// One probe at a time, under the facade's process-local session guard.
// The weak reference has no independent authority or persistent ownership.
static ACTIVE: Mutex<Option<std::sync::Weak<Round>>> = Mutex::new(None);

pub(crate) fn load_with_prefix<T>(g: &mut Globals, load: impl FnOnce() -> T) -> T {
    let Some(round) = ACTIVE
        .lock()
        .unwrap()
        .as_ref()
        .and_then(std::sync::Weak::upgrade)
    else {
        return load();
    };
    let Some(frozen) = round.previous.as_ref() else {
        return load();
    };
    if frozen.templates == 0 {
        return load();
    }
    // A native retry owns a fresh kernel. It gets no draft from an
    // earlier attempt of this request, and the original retry runs.
    if round.begun.swap(true, Relaxed) {
        let mut held = round.prepared.lock().unwrap();
        held.fresh.clear();
        held.retries += 1;
        drop(held);
        return load();
    }
    assert!(g.publishes_at_once() && g.tail().is_empty() && !g.load_in_flight());
    let mut hand = g.hand();
    let like = hand.limits().stack;
    let bytes = like.is_limited().then(|| like.bytes());
    let (answer, current) = std::thread::scope(|scope| {
        let worker =
            std::thread::Builder::new().stack_size(bytes.unwrap_or(antt_terms::STACK_BYTES));
        let join = worker
            .spawn_scoped(scope, move || {
                let stack = bytes.map_or(like, antt_terms::StackBudget::at_thread_entry);
                hand.set_limits(hand.limits().with_stack(stack));
                Current::try_from_prim(hand, frozen)
            })
            .expect("SDK draft worker unavailable");
        let answer = load();
        let waiting = Instant::now();
        let mut current = join
            .join()
            .unwrap_or_else(|e| std::panic::resume_unwind(e))
            .unwrap_or_else(|e| panic!("SDK draft failed closed: {e}"));
        current.wait_ns = waiting.elapsed().as_nanos();
        (answer, current)
    });
    let mut held = round.prepared.lock().unwrap();
    assert!(held.fresh.is_empty());
    *held = current;
    answer
}

impl Origin {
    pub(crate) fn transfer(
        &self,
        module: &str,
        k: u32,
        bytes: &[u8],
        packet: &[u8],
        n: Numbering,
        live: &Globals,
        window: &mut Window,
        eligible: bool,
    ) -> Result<Option<Box<Globals>>, String> {
        let round = &self.round;
        let Some(prev) = round.previous.as_ref() else {
            return Ok(None);
        };
        let key = Key(self.slot, self.module.clone(), k);
        let Some(slot) = prev.items.get(&key) else {
            return Ok(None);
        };
        let Some(source) = &slot.supplied else {
            return Ok(None);
        };
        if !eligible
            || source.packet.as_ref() != packet
            || self.span != slot.span
            || !source.source.agrees(bytes, module, n)
        {
            return Err(round.rejected("SDK declaration changed shape, rank, owner or content"));
        }
        let active = {
            let mut held = round.prepared.lock().unwrap();
            let Some(item) = held.fresh.remove(&key) else {
                return Ok(None);
            };
            held.consumed += 1;
            held.consumed_bytes += bytes.len();
            item
        };
        let hand = active
            .enter(live, bytes, module, n, window)
            .map_err(|why| round.rejected(&why))?;
        Ok(Some(hand))
    }

    pub(crate) fn capture(
        &self,
        k: u32,
        bytes: &[u8],
        packet: &[u8],
        n: Numbering,
    ) -> Result<(), String> {
        let round = &self.round;
        if let Some(seed) = &round.seed {
            let mut entries = seed.lock().unwrap();
            let pending = entries
                .as_mut()
                .ok_or_else(|| round.rejected("SDK draft after closure"))?;
            pending
                .retain(&Key(self.slot, self.module.clone(), k), bytes, packet, n)
                .map_err(|why| round.rejected(&why))?;
        }
        Ok(())
    }
}
impl Origin {
    pub(crate) fn invalid_transfer(&self) -> String {
        self.round
            .rejected("SDK entry differs from its predicted shape")
    }
}
