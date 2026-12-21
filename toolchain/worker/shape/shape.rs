// The original wire budget and UI counters stay unchanged. These extra
// entries carry only exact input identities and are never table hits.
const SHAPE_MAX: usize = 40_960;
const SHAPE_BYTES: usize = 8 << 20;
#[derive(PartialEq, Eq)]
struct Shape {
    key: Key,
    span: (usize, usize),
    all: [u8; 32],
    items: [u8; 32],
}
#[derive(Default)]
struct Shapes {
    sorted: Vec<Shape>,
    labels: usize,
    skipped: usize,
}
impl Shapes {
    fn charged(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.sorted.capacity() * std::mem::size_of::<Shape>()
            + self.labels
    }

    fn retain(&mut self, key: Key, span: (usize, usize), all: &[u8], items: [u8; 32]) {
        if self.sorted.capacity() == 0 {
            self.sorted.reserve_exact(SHAPE_MAX);
            assert!(self.charged() <= SHAPE_BYTES);
        }
        let label = 32 + key.1.len();
        if self.sorted.len() == SHAPE_MAX || label > SHAPE_BYTES - self.charged() {
            self.skipped += 1;
            return;
        }
        self.labels += label;
        self.sorted.push(Shape {
            key,
            span,
            all: antt_text::hash::Sha256::digest(all).0,
            items,
        });
    }

    fn seal(&mut self, native: &BTreeMap<Key, Slot>) -> bool {
        self.sorted.sort_unstable_by(|a, b| a.key.cmp(&b.key));
        if self
            .sorted
            .windows(2)
            .any(|p| p[0].key == p[1].key && p[0] != p[1])
            || self
                .sorted
                .iter()
                .any(|entry| native.contains_key(&entry.key))
        {
            return false;
        }
        self.sorted.dedup();
        let limit = MAX_COUNT
            .checked_sub(native.len())
            .expect("original wire cap");
        if limit < self.sorted.len() {
            self.skipped += self.sorted.len() - limit;
            self.sorted.truncate(limit);
        }
        self.sorted.len() <= SHAPE_MAX && self.charged() <= SHAPE_BYTES
    }

    fn of_module(&self, slot: u8, name: &str) -> std::ops::Range<usize> {
        let start = self
            .sorted
            .partition_point(|h| (h.key.0, &*h.key.1) < (slot, name));
        let end = self
            .sorted
            .partition_point(|h| (h.key.0, &*h.key.1) <= (slot, name));
        start..end
    }
}
impl Origin {
    fn supplemental(&self, k: u32) -> Option<&Shape> {
        if self.hints.is_empty() {
            return None;
        }
        let sorted = &self.round.previous.as_ref()?.shapes.sorted[self.hints.clone()];
        let at = sorted.binary_search_by_key(&k, |h| h.key.2).ok()?;
        let hit = &sorted[at];
        assert!((hit.key.0, &*hit.key.1, hit.key.2) == (self.slot, &*self.module, k));
        Some(hit)
    }
}
