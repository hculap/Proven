// A request-local handoff for a single call to read_items. The only value
// allowed to cross requests is Image. It contains no admitted item, binder,
// resolved target, level ID, arena node, global, checker or admission grant.
pub mod measured_wire {
    use super::{DecodeError, Level, Reader, Ref, Tables, read_tables};
    use crate::hash::{Digest, Sha256};
    use std::ops::Range;
    use std::sync::Arc;
    use std::time::Instant;

    pub struct Image {
        input: Digest,
        length: usize,
        prefix: Box<[u8]>,
        ranges: Box<[Range<usize>]>,
        levels: Vec<Level>,
        names: Vec<Ref>,
        charge: usize,
    }

    impl Image {
        pub fn charge(&self) -> usize {
            self.charge
        }
        pub fn matches(&self, bytes: &[u8]) -> bool {
            bytes.len() == self.length
                && bytes.starts_with(&self.prefix)
                && Sha256::digest(bytes) == self.input
        }
        // Capture the pure reader's outputs only. The table owns no borrowed
        // text. Strings below are recovered out of the *current* input.
        fn from(r: &Reader<'_>, t: &Tables<'_>) -> Option<Arc<Self>> {
            if r.pos > 4 << 20
                || r.bytes.len() > 32 << 20
                || t.refs.len().max(t.levels.len()).max(t.strings.len()) > 1 << 18
            {
                return None;
            }
            // Conservative accounting for a bounded experiment. These
            // trusted inputs additionally run under the outer memory limit.
            let mut charge = r
                .pos
                .checked_mul(32)?
                .checked_add(t.strings.len() * 32)?
                .checked_add(t.levels.len() * 96)?
                .checked_add(t.refs.len() * 96)?;
            for item in &t.refs {
                let extra = match item {
                    Ref::Def(n) | Ref::Sort(n) | Ref::Record(n) => n.len(),
                    Ref::Con(n, m) => n.len().checked_add(m.len())?,
                    Ref::LocalDef(_)
                    | Ref::LocalSort(..)
                    | Ref::LocalCon(..)
                    | Ref::LocalRecord(_) => 0,
                };
                charge = charge.checked_add(extra)?;
            }
            if charge > 32 << 20 {
                return None;
            }
            let prefix = r.bytes.get(..r.pos)?;
            let ranges = t
                .strings
                .iter()
                .map(|s| {
                    let from = (s.as_ptr() as usize).checked_sub(r.bytes.as_ptr() as usize)?;
                    let at = from..from.checked_add(s.len())?;
                    (prefix.get(at.clone())? == s.as_bytes()).then_some(at)
                })
                .collect::<Option<Box<[_]>>>()?;
            Some(Arc::new(Self {
                input: Sha256::digest(r.bytes),
                length: r.bytes.len(),
                prefix: prefix.into(),
                ranges,
                levels: t.levels.clone(),
                names: t.refs.clone(),
                charge,
            }))
        }
    }

    // One session owns this for the duration of a cluster load. There is no
    // mutable thread-local, process-global or driver-owned decode table.
    pub struct Window {
        save: bool,
        previous: Option<Arc<Image>>,
        next: Option<Arc<Image>>,
        read: bool,
        hit: bool,
        mismatch: bool,
        spent: u64,
        capture: u64,
        links: Option<u64>,
    }
    impl Window {
        pub fn new(save: bool, previous: Option<Arc<Image>>) -> Self {
            Self {
                save,
                previous,
                next: None,
                read: false,
                hit: false,
                mismatch: false,
                spent: 0,
                capture: 0,
                links: None,
            }
        }

        // A previous image is usable for exactly the originally decoded
        // prefix, at the beginning of exactly the same item input. All
        // following operations (including resolve and rx.external) stay live.
        fn apply<'a, 'p>(
            &'p mut self,
            r: &mut Reader<'a>,
        ) -> Result<(Tables<'a>, Option<&'p [Ref]>), DecodeError> {
            if self.read || r.pos != 0 || (self.save && self.previous.is_some()) {
                self.mismatch = true;
                return Err(r.err("invalid table request scope"));
            }
            self.read = true;
            let at = Instant::now();
            let Some(old) = self.previous.as_deref() else {
                let tables = read_tables(r)?;
                if self.save {
                    let began = Instant::now();
                    self.next = Image::from(r, &tables);
                    self.capture = began.elapsed().as_nanos() as u64;
                }
                self.spent = at.elapsed().as_nanos() as u64;
                return Ok((tables, None));
            };
            if !old.matches(r.bytes) {
                self.mismatch = true;
                return Err(r.err("different immutable item input"));
            }
            let strings = old
                .ranges
                .iter()
                .map(|range| {
                    r.bytes
                        .get(range.clone())
                        .and_then(|b| std::str::from_utf8(b).ok())
                        .ok_or_else(|| r.err("invalid current table"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let tables = Tables {
                strings,
                levels: old.levels.clone(),
                refs: Vec::new(),
            };
            r.pos = old.prefix.len();
            self.hit = true;
            self.spent = at.elapsed().as_nanos() as u64;
            Ok((tables, Some(&old.names)))
        }

        pub(super) fn linked(&mut self, start: Instant) {
            self.links = Some((start.elapsed().as_nanos() as u64).saturating_sub(self.spent));
        }
        pub fn finish(self) -> Option<(u64, u64, u64, bool, Option<Arc<Image>>)> {
            (self.read && !self.mismatch && self.hit == self.previous.is_some()).then_some((
                self.spent,
                self.links?,
                self.capture,
                self.hit,
                self.next,
            ))
        }
    }
    pub(super) fn visit<'a, 'p>(
        r: &mut Reader<'a>,
        captured: Option<&'p mut Window>,
    ) -> Result<(Tables<'a>, Option<&'p [Ref]>), DecodeError> {
        match captured {
            None => Ok((read_tables(r)?, None)),
            Some(window) => window.apply(r),
        }
    }
}
