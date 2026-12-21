"""Replay only the parse of a single immutable SDK syntax row in a disposable build."""

import stat
import sys
from hashlib import sha256
from pathlib import Path

HERE = Path(__file__).resolve().parent
PINS = "21c4989d5601f3a02abe7171ce3d619756601d77c6a0f943e17921f14ee5defb"
FRAGMENT = "e31777b3263863894296e3074f2355aefc7af23ec7af46b56c9a5434535021e5"
BASE = "antt/crates/antt-elab/src/"
ORIGIN, SHELF, ARTIFACT = (BASE + n for n in ("session/below.rs", "carried/shelf.rs", "artifact.rs"))


def required(path, pin):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or path.resolve(strict=True) != path:
        raise ValueError(f"{path}: indirect or linked")
    data = path.read_bytes()
    if sha256(data).hexdigest() != pin:
        raise ValueError(f"{path}: stale source")
    return data.decode()


def change(text, before, after):
    if text.count(before) != 1:
        raise ValueError("unreviewed insertion " + before[:90])
    return text.replace(before, after)


def holder(text):
    item = required(HERE / "entries.rs", FRAGMENT)
    text = change(text, "    pub struct Frozen {", "    pub struct Frozen {\n        rows: RowTable,")
    text = change(text, "    pub struct Round {", "    pub struct Round {\n        rows: [AtomicU64;3],")
    text = change(text, "                poison: false.into(),",
                  "                rows: Default::default(),\n                poison: false.into(),")
    key = "            (\n                frozen,\n                valid,"
    text = change(text, key, """
            let [lookups,hits,bytes] = self.rows.each_ref().map(|n| n.load(Relaxed));
            let (count, charge_rows) = frozen.as_ref()
                .map_or((0,0), |f|(f.rows.entries.len(),f.rows.charge));
            eprintln!("sdk-rows-v1 calls={lookups} hits={hits} bytes={bytes} rows={count} charged={charge_rows}");
""" + key)
    return change(text, "    pub struct Origin {", item + "\n    pub struct Origin {")


def artifact(text):
    # Both inputs still run through entry_of and the same scope, kind,
    # prefix, level, slot and binding checks. Global ids are always fresh.
    start = text.index("pub(crate) fn row_that_waits(")
    end = text.index("/// A data declaration is named", start)
    old = text[start:end]
    verify = '    let prefix = format!("{module}.");'
    return change(text, old, change(old, verify, """
    build_waiting_row(entry, row, id, module)
}

pub(crate) fn row_from_syntax(
    saved: &crate::session::measured_parts::Parsed,
    (id, first, count): (usize,usize,usize),
    (file,module): (FileId,&str)
) -> Result<(GlobalEntry, Global),String> {
    let gid = |at| row_id(at, count, &[], first);
    let entry = entry_of(saved.declared.clone(), file, Default::default(), &gid)?;
    build_waiting_row(entry, saved.row.clone(), id, module)
}

fn build_waiting_row(
    entry: GlobalEntry, row: rows::Global, id: usize, module: &str
) -> Result<(GlobalEntry, Global), String> {
""" + verify))


def shelf(text):
    start = text.index("    fn rows_in(")
    end = text.index("    /// The names of the rows", start)
    old = text[start:end]
    parse = "        let rows = c.rows(false)?.unwrap_or_default();"
    insert = """
        // Every lookup follows a successful current index.cluster(k).
        // Only c.rows(false), Declared::of_json, Global::of_json and
        // marks_of depend exclusively on the exact immutable JSON slice.
        let origin = self.part.0.3.as_ref().filter(|_| its.len() == 1);
        if let Some(owner) = origin {
            if let Some(saved) = owner.find_row(index.module,k,c.rows)? {
                let unlike = || format!("it says two things of the names that go with {}", c.key);
                let (first, hashes) = (self.first as usize + its.start, c.row_hashes()?);
                let (entry, it) = crate::artifact::row_from_syntax(
                    saved, (first,first,its.len()), (self.file(),index.module)
                )?;
                let hash = *hashes.first().ok_or_else(unlike)?;
                let told = index.marks(its.start) & !(SHOWN | UNFOLDS);
                let name = index.text(Of::Names, index.name_of(its.start), 0);
                if (saved.marks, &*it.name) != (told,name) {
                    return Err(unlike());
                }
                return Ok(vec![(entry,it,hash)]);
            }
        }
"""
    data = change(old, parse, insert + parse)
    data = change(data, "                true => Ok((entry, it, hash)),", """
                true => {
                    if let Some(owner) = origin {
                        owner.remember_row(index.module,k,c.rows,row,marks_of(row))?;
                    }
                    Ok((entry,it,hash))
                },""")
    return change(text, old, data)


def main():
    root = Path.cwd()
    copy = root.parent
    if (len(sys.argv) != 1 or root.name != "rattle" or copy.name != "copy"
            or any((p / ".git").exists() for p in (copy, root, copy / "antt"))):
        raise ValueError("not a disposable observer")
    required(copy / ".disposable-observer", sha256(b"").hexdigest())
    inputs = {}
    for line in required(HERE / "before.sha256", PINS).splitlines():
        pin, name = line.split()
        if name in inputs:
            raise ValueError("duplicate source")
        inputs[name] = required(copy / name, pin)
    delta = {ORIGIN: holder(inputs[ORIGIN]), SHELF: shelf(inputs[SHELF]),
             ARTIFACT: artifact(inputs[ARTIFACT])}
    for path, output in sorted(delta.items()):
        data = output.encode()
        (copy / path).write_bytes(data)
        print(sha256(data).hexdigest(), path)


if __name__ == "__main__":
    main()
