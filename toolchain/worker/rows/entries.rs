// Parsed syntax only. A successful prior round can supply two typed
// JSON records, never a Global, item, id, proof, or kernel object.
// Exact row bytes are compared independently of the cluster's checksum.
use antt_formats::rows as syntax;

const MAX_ROW: usize = 2048;
const TABLE_BUDGET: usize = 128 << 20;
const MAX_ROWS: usize = 65536;

pub(crate) struct Parsed {
    span: (usize, usize),
    bytes: Box<[u8]>,
    pub(crate) declared: syntax::Declared,
    pub(crate) row: syntax::Global,
    pub(crate) marks: u32,
}

#[derive(Default)]
struct RowTable {
    entries: BTreeMap<Key, Parsed>,
    charge: usize,
}

impl Parsed {
    fn check(&self, owner: &Origin, bytes: &[u8]) -> Result<(), String> {
        if self.span == owner.span && self.bytes.as_ref() == bytes {
            Ok(())
        } else {
            Err(owner.round.rejected("changed immutable SDK row"))
        }
    }
}

impl Origin {
    fn row_key(&self, module: &str, k: usize) -> Result<Key, String> {
        if self.slot >= 7
            || self.span.0 >= self.span.1
            || module.is_empty()
            || module != self.module.as_ref()
            || self.round.poison.load(Relaxed)
            || self.round.in_flight.load(std::sync::atomic::Ordering::Acquire) == u64::MAX
        {
            return Err(self.round.rejected("invalid SDK row provider"));
        }
        let k = u32::try_from(k).map_err(|_| self.round.rejected("invalid SDK cluster"))?;
        Ok(Key(self.slot, self.module.clone(), k))
    }

    pub(crate) fn find_row(
        &self,
        module: &str,
        k: usize,
        bytes: &[u8],
    ) -> Result<Option<&Parsed>, String> {
        let key = self.row_key(module, k)?;
        let round = &self.round;
        round.rows[0].fetch_add(1, Relaxed);
        let saved = round.previous.as_ref().and_then(|f| f.rows.entries.get(&key));
        if let Some(item) = saved {
            item.check(self, bytes)?;
            round.rows[1].fetch_add(1, Relaxed);
            round.rows[2].fetch_add(bytes.len() as u64, Relaxed);
        }
        Ok(saved)
    }

    pub(crate) fn remember_row(
        &self,
        module: &str,
        k: usize,
        bytes: &[u8],
        value: &serde_json::Value,
        marks: u32,
    ) -> Result<(), String> {
        let Some(seed) = &self.round.seed else { return Ok(()) };
        let key = self.row_key(module, k)?;
        if !(1..=MAX_ROW).contains(&bytes.len()) {
            return Ok(());
        }
        // This path is called only after the actual row was successfully
        // installed as a waiting row by the ordinary reader.
        let mut guard = seed.lock().unwrap();
        let table = &mut guard.as_mut()
            .ok_or_else(|| self.round.rejected("closed SDK row table"))?.rows;
        if let Some(same) = table.entries.get(&key) {
            return same.check(self, bytes);
        }
        let charge = 2048 + 32 * bytes.len();
        if table.entries.len() >= MAX_ROWS || charge > TABLE_BUDGET - table.charge {
            return Ok(());
        }
        let parsed = || -> Result<Parsed, String> {
            Ok(Parsed {
                span: self.span,
                bytes: bytes.into(),
                declared: syntax::Declared::of_json(value)?,
                row: syntax::Global::of_json(value)?,
                marks,
            })
        };
        let item = parsed().map_err(|why| self.round.rejected(&why))?;
        table.entries.insert(key, item);
        table.charge += charge;
        Ok(())
    }
}
