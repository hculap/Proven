//! Data paths are mounted by the operator. Require direct names and single-link
//! files even on read-only snapshots, and remeasure before publication.
use super::*;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use std::fmt;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

struct Strict(Value);
struct Json;
impl<'de> Visitor<'de> for Json {
    type Value = Strict;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON without duplicate keys")
    }
    fn visit_bool<E: de::Error>(self, x: bool) -> Result<Strict, E> {
        Ok(Strict(x.into()))
    }
    fn visit_u64<E: de::Error>(self, x: u64) -> Result<Strict, E> {
        Ok(Strict(x.into()))
    }
    fn visit_i64<E: de::Error>(self, x: i64) -> Result<Strict, E> {
        Ok(Strict(x.into()))
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Strict, E> {
        Err(E::custom(
            "expected a bounded integer, not a floating-point JSON number",
        ))
    }
    fn visit_str<E: de::Error>(self, x: &str) -> Result<Strict, E> {
        Ok(Strict(x.into()))
    }
    fn visit_unit<E: de::Error>(self) -> Result<Strict, E> {
        Ok(Strict(Value::Null))
    }
    fn visit_seq<S: SeqAccess<'de>>(self, mut rows: S) -> Result<Strict, S::Error> {
        let mut items = Vec::new();
        while let Some(Strict(value)) = rows.next_element()? {
            items.push(value)
        }
        Ok(Strict(Value::Array(items)))
    }
    fn visit_map<M: MapAccess<'de>>(self, mut rows: M) -> Result<Strict, M::Error> {
        let mut items = serde_json::Map::new();
        while let Some((name, Strict(value))) = rows.next_entry::<String, Strict>()? {
            if items.insert(name, value).is_some() {
                return Err(de::Error::custom("duplicate JSON key"));
            }
        }
        Ok(Strict(Value::Object(items)))
    }
}
impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(Json)
    }
}
pub(super) fn data<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Check<T> {
    let Strict(value) = serde_json::from_slice(bytes).map_err(|e| deny("INVALID_JSON", e))?;
    serde_json::from_value(value).map_err(|e| deny("INVALID_RECORD", e))
}
pub(super) fn encode<T: Serialize>(v: &T) -> Check<Vec<u8>> {
    proven::manifest::canonical(v).map_err(|e| deny("ENCODING", e))
}
pub(super) fn stamp<T: Serialize>(v: &T) -> Check<String> {
    Ok(digest(
        &serde_json::to_vec(v).map_err(|e| deny("ENCODING", e))?,
    ))
}

pub(super) fn component(s: &str) -> bool {
    s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
}
pub(super) fn relative(s: &str) -> Check<()> {
    require(
        !s.is_empty()
            && !s.contains('\\')
            && !s.chars().any(char::is_control)
            && s.split('/').all(|c| !matches!(c, "" | "." | "..")),
        "UNSAFE_PATH",
        s,
    )
}
pub(super) fn shown(p: &Path) -> Check<&str> {
    p.to_str()
        .filter(|s| !s.chars().any(char::is_control))
        .ok_or_else(|| deny("PATH_ENCODING", "Invalid path"))
}
pub(super) fn absolute(path: &Path) -> Check<()> {
    let p = shown(path)?;
    relative(
        p.strip_prefix('/')
            .ok_or_else(|| deny("ABSOLUTE_PATH", p))?,
    )
}
pub(super) fn disjoint(paths: &[&Path]) -> Check<()> {
    for (i, p) in paths.iter().enumerate() {
        absolute(p)?;
        for q in &paths[i + 1..] {
            require(
                !p.starts_with(q) && !q.starts_with(p),
                "OVERLAP",
                "Separate the SDK, source, authority and operator state",
            )?;
        }
    }
    Ok(())
}
pub(super) fn direct(p: &Path, dir: bool) -> Check<fs::Metadata> {
    absolute(p)?;
    let m = p.symlink_metadata().map_err(|e| file_error(p, e))?;
    require(
        (if dir {
            m.is_dir()
        } else {
            m.is_file() && m.nlink() == 1 && m.mode() & 0o6000 == 0
        }) && p.canonicalize().map_err(|e| file_error(p, e))? == p,
        "INDIRECT_INPUT",
        shown(p)?,
    )?;
    Ok(m)
}
pub(super) fn private(p: &Path) -> Check<()> {
    let meta = direct(p, true)?;
    require(
        meta.mode() & 0o077 == 0 && meta.uid() == fs::metadata("/proc/self").map_err(host)?.uid(),
        "PRIVATE_ROOT",
        "Operator state requires a private direct directory",
    )
}
fn same(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
        && a.len() == b.len()
        && a.mode() == b.mode()
        && b.nlink() == 1
}
pub(super) fn bytes(p: &Path) -> Check<Vec<u8>> {
    let m = direct(p, false)?;
    let mut f = fs::File::open(p).map_err(|e| file_error(p, e))?;
    require(same(&m, &f.metadata().map_err(host)?), "RACE", shown(p)?)?;
    let mut out = Vec::new();
    f.read_to_end(&mut out).map_err(host)?;
    require(
        m.len() == out.len() as u64 && same(&m, &direct(p, false)?),
        "RACE",
        shown(p)?,
    )?;
    Ok(out)
}

pub(super) fn snapshot(root: &Path, app: bool) -> Check<Map> {
    let mut pending = vec![root.to_owned()];
    let mut out = Map::new();
    while let Some(dir) = pending.pop() {
        direct(&dir, true)?;
        for item in fs::read_dir(&dir).map_err(host)? {
            let path = item.map_err(host)?.path();
            let name = shown(path.strip_prefix(root).map_err(|e| deny("OUTSIDE", e))?)?;
            relative(name)?;
            if app && matches!(name, "out" | ".git") {
                direct(&path, true)?;
                continue;
            }
            let m = path.symlink_metadata().map_err(host)?;
            if m.is_dir() {
                pending.push(path);
                continue;
            }
            require(!app || m.mode() & 0o111 == 0, "EXECUTABLE_SOURCE", name)?;
            let raw = bytes(&path)?;
            require(
                out.insert(name.to_owned(), digest(&raw)).is_none(),
                "DUPLICATE",
                name,
            )?;
        }
    }
    Ok(out)
}
pub(super) fn get(root: &Path, files: &Map, name: &str) -> Check<Vec<u8>> {
    relative(name)?;
    let expected = files.get(name).ok_or_else(|| deny("MISSING_INPUT", name))?;
    let raw = bytes(&root.join(name))?;
    require(digest(&raw) == *expected, "INPUT_DRIFT", name)?;
    Ok(raw)
}
pub(super) fn subset(files: &Map, prefix: &str) -> Map {
    let prefix = format!("{prefix}/");
    files
        .iter()
        .filter_map(|(name, pin)| {
            name.strip_prefix(&prefix)
                .map(|p| (p.to_owned(), pin.clone()))
        })
        .collect()
}
pub(super) fn create(dir: &Path) -> Check<()> {
    direct(
        dir.parent().ok_or_else(|| deny("PATH", "Missing parent"))?,
        true,
    )?;
    let mut build = fs::DirBuilder::new();
    build
        .mode(0o700)
        .create(dir)
        .map_err(|e| file_error(dir, e))?;
    private(dir)
}
pub(super) fn put(root: &Path, name: &str, raw: &[u8], mode: u32) -> Check<()> {
    relative(name)?;
    let dst = root.join(name);
    let mut dir = root.to_owned();
    for part in name.split('/').take(name.matches('/').count()) {
        dir.push(part);
        if !dir.try_exists().map_err(host)? {
            create(&dir)?;
        }
        private(&dir)?;
    }
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&dst)
        .map_err(|e| file_error(&dst, e))?;
    f.write_all(raw).map_err(host)?;
    f.set_permissions(fs::Permissions::from_mode(mode))
        .map_err(host)?;
    f.sync_all().map_err(host)?;
    require(bytes(&dst)? == raw, "OUTPUT_DRIFT", name)
}
