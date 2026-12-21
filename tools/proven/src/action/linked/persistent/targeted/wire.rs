//! Strict non-streamed ActionGraphContainer on the pinned Bazel producer.
//! There is no unknown-field, mixed-wire-type or alternate-dialect fallback.
use super::{Result, bad, require, schema::Graph};
use serde::{Deserialize, Deserializer, de::Error};

const BYTES: usize = 8 * 1024 * 1024;
const ITEMS: usize = 500_000;

pub(super) fn defaulted<T: PartialEq + Default>(item: &T) -> bool {
    *item == T::default()
}

pub(super) fn nondefault<'de, T, D>(de: D) -> std::result::Result<T, D::Error>
where
    T: Default + PartialEq + Deserialize<'de>,
    D: Deserializer<'de>,
{
    let value = T::deserialize(de)?;
    if defaulted(&value) {
        return Err(D::Error::custom("explicit default graph field"));
    }
    Ok(value)
}

pub(super) trait Message: Default {
    fn merge(&mut self, tag: u32, form: u32, reader: &mut Reader<'_>) -> Result<()>;
}

pub(super) struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
    end: usize,
    remaining: usize,
}

impl<'a> Reader<'a> {
    fn charge(&mut self) -> Result<()> {
        self.remaining = self
            .remaining
            .checked_sub(1)
            .ok_or_else(|| bad("too many wire items"))?;
        Ok(())
    }
    fn integer(&mut self) -> Result<u32> {
        let mut value = 0u32;
        for shift in (0..35).step_by(7) {
            require(self.pos < self.end, "truncated wire integer")?;
            let byte = self.bytes[self.pos];
            self.pos += 1;
            require(shift != 28 || byte <= 15, "wire integer overflow")?;
            value |= u32::from(byte & 127) << shift;
            if byte < 128 {
                require(shift == 0 || byte != 0, "nonminimal wire integer")?;
                return Ok(value);
            }
        }
        Err(bad("overlong wire integer"))
    }
    fn stop(&mut self, form: u32) -> Result<usize> {
        require(form == 2, "wrong wire type")?;
        let width = self.integer()? as usize;
        let stop = self
            .pos
            .checked_add(width)
            .ok_or_else(|| bad("wire length overflow"))?;
        require(stop <= self.end, "truncated wire field")?;
        Ok(stop)
    }
    fn message<T: Message>(&mut self, stop: usize, root: bool) -> Result<T> {
        let outer = self.end;
        self.end = stop;
        let mut result = T::default();
        let mut last = 0;
        // Exact top-level counts of the pinned Hello graph. Bound allocation
        // before deserializing even empty action or artifact records.
        let mut counts = [0usize, 7615, 749, 140, 1197, 2, 0, 18, 8885];
        while self.pos < stop {
            self.charge()?;
            let token = self.integer()?;
            let tag = token >> 3;
            if root {
                let left = counts
                    .get_mut(tag as usize)
                    .ok_or_else(|| bad("unknown graph field"))?;
                *left = left.checked_sub(1).ok_or_else(|| bad("extra graph row"))?;
            }
            require(root || tag >= last, "noncanonical nested order")?;
            last = tag;
            result.merge(tag, token & 7, self)?;
        }
        require(!root || counts == [0; 9], "missing graph rows")?;
        self.end = outer;
        Ok(result)
    }
    pub(super) fn number(&mut self, dest: &mut u32, form: u32) -> Result<()> {
        require(form == 0 && *dest == 0, "wrong or duplicated numeric field")?;
        *dest = self.integer()?;
        require(*dest != 0, "explicit zero ID")
    }
    pub(super) fn boolean(&mut self, dest: &mut bool, form: u32) -> Result<()> {
        require(
            form == 0 && !*dest && self.integer()? == 1,
            "invalid boolean",
        )?;
        *dest = true;
        Ok(())
    }
    pub(super) fn numbers(&mut self, dest: &mut Vec<u32>, form: u32) -> Result<()> {
        let end = self.stop(form)?;
        require(
            self.pos < end && dest.is_empty(),
            "empty or duplicate packed references",
        )?;
        let outer = self.end;
        self.end = end;
        while self.pos < end {
            self.charge()?;
            let id = self.integer()?;
            require(id != 0, "zero graph reference")?;
            dest.push(id);
        }
        self.end = outer;
        Ok(())
    }
    fn text(&mut self, form: u32) -> Result<String> {
        let stop = self.stop(form)?;
        let raw = &self.bytes[self.pos..stop];
        self.pos = stop;
        std::str::from_utf8(raw)
            .map(str::to_owned)
            .map_err(|_| bad("invalid graph UTF-8"))
    }
    pub(super) fn string(&mut self, dest: &mut String, form: u32) -> Result<()> {
        require(dest.is_empty(), "duplicate string")?;
        *dest = self.text(form)?;
        require(!dest.is_empty(), "explicit empty default")
    }
    pub(super) fn optional(&mut self, dest: &mut Option<String>, form: u32) -> Result<()> {
        require(dest.is_none(), "duplicate optional string")?;
        *dest = Some(self.text(form)?);
        Ok(())
    }
    pub(super) fn strings(&mut self, dest: &mut Vec<String>, form: u32) -> Result<()> {
        dest.push(self.text(form)?);
        Ok(())
    }
    pub(super) fn records<T: Message>(&mut self, dest: &mut Vec<T>, form: u32) -> Result<()> {
        let stop = self.stop(form)?;
        dest.push(self.message(stop, false)?);
        Ok(())
    }
}

pub(super) fn binary(data: &[u8]) -> Result<Graph> {
    require(!data.is_empty() && data.len() <= BYTES, "bad graph size")?;
    Reader {
        bytes: data,
        pos: 0,
        end: data.len(),
        remaining: ITEMS,
    }
    .message(data.len(), true)
}

pub(super) fn json(data: &[u8]) -> Result<Graph> {
    require(!data.is_empty() && data.len() <= BYTES, "bad graph size")?;
    serde_json::from_slice(data).map_err(io_error)
}

fn io_error(error: serde_json::Error) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, error)
}
