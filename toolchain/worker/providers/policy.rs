// Structural checks only. The native checker determines acceptance.
use std::collections::{BTreeMap, BTreeSet};

pub(super) const NAMES: [&str; 7] = ["core", "os", "access", "global", "alloc", "heap", "std"];
pub(super) const CALL: &str = "182b1692d1ae2f9dc0ff4fc147c8aad11f0fb60160c1834104c5a019ea281778";
pub(super) const ACTIVE: &str = "/work/roles/active/hello.verdict.cache";
pub(super) const MAX_BYTES: usize = 32 << 20;
pub(super) const MAX_FILE: usize = 4 << 20;
pub(super) type Hash = [u8; 32];

pub(super) fn declarations() -> BTreeSet<String> {
    NAMES
        .into_iter()
        .flat_map(|name| {
            [
                format!("Rattle-{name}-crate-slice"),
                format!("Rattle-{name}-crate-link"),
                format!("Rattle-{name}-crate-typing"),
                format!("Quoted-{name}"),
            ]
        })
        .collect()
}

pub(super) fn modules() -> BTreeSet<String> {
    let mut names = declarations();
    for name in ["core", "heap", "std"] {
        for piece in 32..=64 {
            names.insert(format!("Quoted-{name}.piece'{piece}"));
        }
    }
    names.insert("Rattle-std-crate-typing.piece'122452".to_string());
    names
}

pub(super) fn auxiliary(name: &str) -> bool {
    matches!(
        name,
        "Rattle-alloc-crate-headers-'-'"
            | "Rattle-core-crate-headers-'-'"
            | "Rattle-core-crate-link-claims-'-'"
            | "Rattle-std-crate-headers-'-'"
    )
}

#[derive(Hash, Clone, PartialEq, Eq)]
pub(super) struct Generated {
    pub name: String,
    pub fingerprint: [u64; 4],
    pub definitions: usize,
    pub imports: BTreeSet<String>,
}

#[derive(Hash, Clone, PartialEq, Eq)]
pub(super) struct Owner {
    pub workers: usize,
    pub in_order: Vec<Hash>,
    pub folders: Hash,
    pub records: Hash,
    pub declarations: Vec<Generated>,
}

pub(super) fn narrow(owner: &Owner, mut roots: BTreeSet<String>) -> Result<(), &'static str> {
    let mut expected = declarations();
    if owner.in_order.len() != NAMES.len()
        || owner.workers == 0
        || owner.declarations.len() != expected.len()
        || !expected.is_disjoint(&roots)
    {
        return Err("unbound source set");
    }
    let mut prefix = NAMES.into_iter().flat_map(|name| {
        ["slice", "link"]
            .into_iter()
            .map(move |part| format!("Rattle-{name}-crate-{part}"))
    });
    for item in &owner.declarations {
        if prefix.next().is_some_and(|s| s != item.name)
            || !expected.remove(&item.name)
            || item.definitions == 0
            || item.imports.is_empty()
        {
            return Err("wrong SDK declaration roster");
        }
        if !item.imports.is_subset(&roots) {
            return Err("foreign or forward SDK import");
        }
        roots.insert(item.name.clone());
    }
    if !expected.is_empty() {
        return Err("incomplete SDK roster");
    }
    Ok(())
}

pub(super) fn same(
    turn: u8,
    first: &Owner,
    current: &Owner,
    seals: &BTreeMap<String, Hash>,
) -> Result<(), &'static str> {
    if !matches!(turn, 2 | 3) || first != current || !seals.keys().eq(modules().iter()) {
        return Err("wrong turn, changed input or incomplete cache");
    }
    Ok(())
}

pub(super) fn bind_command(
    cmd: &[u8],
    registered: &[std::ffi::OsString],
    contracts: &[String],
    cache: &std::path::Path,
    checked: &str,
) -> Result<(), &'static str> {
    let line = cmd.strip_suffix(&[0]).ok_or("command terminator")?;
    let args: Vec<_> = std::str::from_utf8(line)
        .map_err(|_| "command encoding")?
        .split('\0')
        .collect();
    if args.iter().any(|a| a.is_empty())
        || args.get(1..3) != Some(&["--proven-session-v1", "verdict"][..])
    {
        return Err("verdict command");
    }
    if !registered.is_empty()
        && !registered
            .iter()
            .map(|i| i.to_str())
            .eq(args.iter().copied().map(Some))
    {
        return Err("different runtime command");
    }
    for key in ["--logic", "--output", "--checked-logic"] {
        if args.last() == Some(&key) {
            return Err("truncated command");
        }
    }
    let folders = args.windows(2).filter(|x| x[0] == "--logic").map(|x| x[1]);
    if !folders.eq(contracts.iter().map(String::as_str)) {
        return Err("logic folder mappings");
    }
    if !args
        .windows(2)
        .filter(|x| x[0] == "--checked-logic")
        .map(|x| x[1])
        .eq([checked])
    {
        return Err("checked logic mapping");
    }
    let mut output = args.windows(2).filter(|x| x[0] == "--output");
    let pair = output.next().ok_or("missing output mapping")?;
    if output.next().is_some() {
        return Err("duplicate output mapping");
    }
    if cache.to_str() != Some(format!("{}.cache", pair[1]).as_str()) {
        return Err("cache path mapping");
    }
    Ok(())
}
