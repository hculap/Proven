use super::*;
use files::{Stamp, direct, measured};
use guest::Guest;

const LIMIT: u64 = 32 << 20;
const TOTAL: u64 = 64 << 20;
const MAX: usize = 512;

fn member(name: &str) -> bool {
    let (leaf, suffix) = match name.strip_prefix("records/") {
        Some(v) => (v, ".decls.oantt"),
        None => (name, ".oantt"),
    };
    leaf.len() <= 192
        && (leaf.starts_with("Rattle-")
            || leaf.starts_with("Quoted-")
            || matches!(leaf, "Program.oantt" | "Program.decls.oantt"))
        && leaf.ends_with(suffix)
        && !leaf.contains("..")
        && leaf
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'\'' | b'.' | b'_'))
}

pub fn partition(role: &str, outputs: &Files) -> Result<(Files, Files)> {
    let mut included = Files::new();
    let mut excluded = Files::new();
    if role.is_empty() {
        return Ok((included, excluded));
    }
    require(
        matches!(
            role,
            "hello.theorem" | "hello.tests.theorem" | "hello.verdict"
        ),
        "invalid role",
    )?;
    let prefix = format!("{APP}{role}.cache/");
    let mut bytes = 0u64;
    for (path, (hash, size)) in outputs {
        let Some(rest) = path.strip_prefix(&prefix) else {
            continue;
        };
        require(
            *size > 0 && *size <= LIMIT && hex(hash, 64),
            "cache member size or digest",
        )?;
        bytes += size;
        require(
            bytes <= TOTAL && included.len() + excluded.len() < MAX,
            "cache bounds",
        )?;
        let bucket = if rest == "judged" && role == "hello.verdict" {
            &mut excluded
        } else {
            require(member(rest), "unrecognized cache member")?;
            &mut included
        };
        bucket.insert(rest.to_string(), (hash.clone(), *size));
    }
    require(!included.is_empty(), "missing declaration tree")?;
    Ok((included, excluded))
}

pub fn roster(s: &Seed) -> Result<Files> {
    let mut contents = Files::new();
    for (name, f) in &s.files {
        require(
            member(name) && f.links == 1 && f.mode == 0o100400,
            "bad seed file",
        )?;
        contents.insert(name.clone(), (f.sha256.clone(), f.size));
    }
    for (name, value) in &s.excluded {
        require(
            name == "judged" && s.role == "hello.verdict",
            "wrong excluded member",
        )?;
        contents.insert(name.clone(), value.clone());
    }
    let full = contents
        .iter()
        .map(|(k, v)| (format!("{APP}{}.cache/{k}", s.role), v.clone()))
        .collect();
    partition(&s.role, &full)?;
    Ok(contents)
}

pub fn private(dir: &Path, user: (u32, u32)) -> Result<Stamp> {
    let m = direct(dir)?;
    require(
        m.is_dir() && (m.uid(), m.gid()) == user && m.mode() & 0o7777 == 0o700,
        "private directory",
    )?;
    Ok(Stamp::from(&m))
}

fn mkdir(dir: &Path, user: (u32, u32)) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(dir)?;
    private(dir, user).map(drop)
}

fn exact_names(dir: &Path, mut list: Vec<String>) -> Result<()> {
    let mut names = Vec::new();
    for child in fs::read_dir(dir)? {
        require(names.len() < MAX + 1, "extra seed file")?;
        names.push(
            child?
                .file_name()
                .into_string()
                .map_err(|_| bad("seed filename"))?,
        );
    }
    names.sort();
    list.sort();
    require(names == list, "seed roster changed")
}

fn observe(root: &Path, seed: &Seed, user: (u32, u32)) -> Result<()> {
    require(seed.root == private(root, user)?, "seed directory changed")?;
    let mut files = Vec::new();
    let mut records = Vec::new();
    for name in seed.files.keys() {
        if let Some(sub) = name.strip_prefix("records/") {
            records.push(sub.to_owned())
        } else {
            files.push(name.to_owned())
        }
    }
    require(
        seed.records.is_some() == !records.is_empty(),
        "unexpected records directory",
    )?;
    if let Some(expected) = &seed.records {
        let dir = root.join("records");
        require(
            private(&dir, user)? == *expected,
            "records directory changed",
        )?;
        exact_names(&dir, records)?;
        files.push("records".to_owned());
    }
    exact_names(root, files)
}

pub fn copy(root: &Path, target: &Path, user: (u32, u32), seed: &Seed, write: bool) -> Result<()> {
    roster(seed)?;
    observe(root, seed, user)?;
    if write {
        if !target.try_exists()? {
            mkdir(target, user)?;
        }
        let m = direct(target)?;
        require(
            m.is_dir() && (m.uid(), m.gid()) == user && fs::read_dir(target)?.next().is_none(),
            "nonempty destination",
        )?;
        if seed.records.is_some() {
            mkdir(&target.join("records"), user)?;
        }
    }
    for (name, expected) in &seed.files {
        let path = root.join(name);
        let actual = measured(&path, LIMIT, true)?;
        require(actual == *expected && actual.owner(user), "seed changed")?;
        if write {
            let dest = target.join(name);
            let mut out = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&dest)?;
            let n = io::copy(&mut File::open(&path)?.take(LIMIT + 1), &mut out)?;
            drop(out);
            let copied = measured(&dest, LIMIT, true)?;
            require(
                n == actual.size
                    && copied.owner(user)
                    && copied.sha256 == actual.sha256
                    && copied.size == n
                    && copied.mode == 0o100600
                    && copied.inode != actual.inode
                    && measured(&path, LIMIT, true)? == actual,
                "transfer changed",
            )?;
        }
    }
    observe(root, seed, user)
}

pub fn transfer(g: &Guest, scope: &Scope, s: &Seed, write: bool) -> Result<()> {
    let base = Path::new(ROOT).join("seeds");
    private(&base, g.user)?;
    let prior = base.join(&s.build);
    private(&prior, g.user)?;
    let source = prior.join(format!("{}.cache", scope.role));
    let target = g.cwd.join(format!("{}.cache", scope.primary));
    copy(&source, &target, g.user, s, write)
}
