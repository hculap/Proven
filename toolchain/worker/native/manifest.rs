// Structural, non-authoritative comparisons. Never reconstruct any proof,
// term, record, interface, declaration, checksum or release decision here.
use std::collections::BTreeSet;

pub(super) const NAMES: [&str; 7] = ["core", "os", "access", "global", "alloc", "heap", "std"];
pub(super) const LIMIT: usize = 128 << 20;
pub(super) type Hash = [u8; 32];

pub(super) fn roster() -> Vec<String> {
    NAMES
        .into_iter()
        .flat_map(|name| {
            ["slice", "link"]
                .into_iter()
                .map(move |part| format!("Rattle-{name}-crate-{part}"))
        })
        .collect()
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
    pub authority: String,
    pub workers: usize,
    pub in_order: Vec<Hash>,
    pub folders: Hash,
    pub records: Hash,
    pub declarations: Vec<Generated>,
}

pub(super) fn narrow(owner: &Owner, mut roots: BTreeSet<String>) -> Result<(), &'static str> {
    let labels = roster();
    if owner.in_order.len() != NAMES.len()
        || owner.authority.len() != 64
        || owner.workers == 0
        || owner.declarations.len() != labels.len()
    {
        return Err("unbound source set");
    }
    for (n, item) in labels.into_iter().zip(&owner.declarations) {
        if n != item.name || item.definitions == 0 || item.imports.is_empty() || roots.contains(&n)
        {
            return Err("wrong SDK declaration roster");
        }
        if !item.imports.is_subset(&roots) {
            return Err("foreign or forward SDK import");
        }
        roots.insert(n);
    }
    Ok(())
}

pub(super) fn output_order(mut actual: BTreeSet<String>) -> Result<Vec<String>, &'static str> {
    let mut order = Vec::new();
    for root in roster() {
        let private = format!("{root}-'");
        if actual.remove(&private) {
            order.push(private);
        }
        if !actual.remove(&root) {
            return Err("native export lost a root");
        }
        order.push(root);
    }
    if !actual.is_empty() {
        return Err("unexpected native export");
    }
    Ok(order)
}

// Pure eligibility checks on the two consecutive authenticated calls.
// The payload is supplied only by the actual previous SDK step, never by
// this comparison or by any host request, file, cache, or receipt.
pub(super) fn eligible(
    turn: u8,
    fresh: &Owner,
    prior: Option<(&Owner, u8)>,
) -> Result<(), &'static str> {
    match (turn, prior) {
        (1, None) => Ok(()),
        (2..=8, Some((old, i))) if i == turn - 1 && old == fresh => Ok(()),
        _ => Err("stale or different SDK inputs"),
    }
}

pub(super) fn packet_len(len: usize, records: usize) -> Result<(), &'static str> {
    if len > LIMIT || records == 0 || len < 65 || records >= len - 64 {
        return Err("native export envelope");
    }
    Ok(())
}

// Exact kernel-provided argv already authenticated by Probe::begin. The
// non-Rust musl launcher need not have registered argv with Rust's runtime.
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
