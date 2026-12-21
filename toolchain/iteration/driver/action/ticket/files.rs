use super::*;
use guest::Guest;
use std::collections::BTreeSet;

const LOGIC: &str = "bazel-out/k8-fastbuild/bin/external/rattle+/bazel/checked_logic";
const LINUX: &str = "bazel-out/k8-fastbuild/bin/external/rattle+/bazel/checked_linux_logic";

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Stamp {
    pub device: u64,
    pub inode: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub links: u64,
    pub size: u64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub sha256: String,
}
impl Stamp {
    pub fn from(m: &fs::Metadata) -> Self {
        Self {
            device: m.dev(),
            inode: m.ino(),
            mode: m.mode(),
            uid: m.uid(),
            gid: m.gid(),
            links: m.nlink(),
            size: m.size(),
            mtime_ns: m.mtime() * 1_000_000_000 + m.mtime_nsec(),
            ctime_ns: m.ctime() * 1_000_000_000 + m.ctime_nsec(),
            sha256: String::new(),
        }
    }
    pub fn owner(&self, id: (u32, u32)) -> bool {
        (self.uid, self.gid) == id
    }
}
pub fn direct(path: &Path) -> Result<fs::Metadata> {
    let m = path.symlink_metadata()?;
    require(
        !m.is_symlink() && path.canonicalize()? == path,
        "indirect file",
    )?;
    Ok(m)
}

pub fn measured(path: &Path, limit: u64, hash: bool) -> Result<Stamp> {
    let meta = direct(path)?;
    require(
        meta.is_file() && meta.nlink() == 1 && meta.size() <= limit,
        "unexpected file type, links or size",
    )?;
    let mut stamp = Stamp::from(&meta);
    if hash {
        let mut f = File::open(path)?;
        require(Stamp::from(&f.metadata()?) == stamp, "changed file handle")?;
        let mut digest = Sha256::new();
        let size = io::copy(&mut Read::by_ref(&mut f).take(limit + 1), &mut digest)?;
        require(
            size == stamp.size
                && Stamp::from(&f.metadata()?) == stamp
                && Stamp::from(&direct(path)?) == stamp,
            "file changed during hashing",
        )?;
        stamp.sha256 = format!("{:x}", digest.finalize());
    }
    Ok(stamp)
}
pub fn text(path: &Path) -> Result<&str> {
    path.to_str().ok_or_else(|| bad("non UTF-8 path"))
}
fn canonical_input(g: &Guest, path: &str) -> Result<PathBuf> {
    let file = g.cwd.join(path).canonicalize()?;
    let ancestor = if path.starts_with("runtime/") || path.starts_with("app/") {
        Path::new("/work/module").join(path)
    } else if path.starts_with(BIN) {
        g.exec.join(path)
    } else if let Some(sub) = path.strip_prefix("external/") {
        let external = g.base.join("external").join(sub);
        let source = external.canonicalize()?;
        require(
            source.starts_with("/sdk/lib/upstream")
                || source.starts_with(g.base.join("external"))
                || source.starts_with("/work/guest/home/repos"),
            "unrecognized repository",
        )?;
        source
    } else {
        return Err(bad("unrecognized input"));
    };
    require(file == ancestor, "wrong input destination")?;
    Ok(file)
}

// Every ordinary file visible below the action root has to occur in the
// approved input list or the current, phase-specific output tree.
fn visit_inputs(
    g: &Guest,
    scope: &Scope,
    dir: &Path,
    files: &mut BTreeSet<String>,
    count: &mut usize,
) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        *count += 1;
        let rel = text(
            path.strip_prefix(&g.cwd)
                .map_err(|_| bad("outside sandbox"))?,
        )?;
        require(
            *count < 40000 && rel.len() <= 256 && rel.split('/').count() <= 40,
            "large sandbox",
        )?;
        if scope.listed.iter().any(|name| name == rel) {
            continue;
        }
        if scope.inputs.contains_key(rel) {
            require(files.insert(rel.to_owned()), "duplicate input")?;
            continue;
        }
        let prefix = format!("{rel}/");
        let known = scope
            .inputs
            .range(prefix.clone()..)
            .next()
            .is_some_and(|(k, _)| k.starts_with(&prefix))
            || scope.listed.iter().any(|k| k.starts_with(&prefix));
        require(known && path.is_dir(), "unexpected sandbox member")?;
        if path.is_symlink() {
            canonical_input(g, rel)?;
        }
        visit_inputs(g, scope, &path, files, count)?;
    }
    Ok(())
}

pub fn snapshot(g: &Guest, scope: &Scope, hash: bool) -> Result<Map<Stamp>> {
    let mut result = Map::new();
    let mut inputs = BTreeSet::new();
    visit_inputs(g, scope, &g.cwd, &mut inputs, &mut 0)?;
    require(inputs.len() == scope.inputs.len(), "missing input")?;
    for (name, (pin, len)) in &scope.inputs {
        let source = canonical_input(g, name)?;
        let (pin, len) = if name == DRIVER {
            (&g.driver, g.size)
        } else {
            (pin, *len)
        };
        let mut m = measured(&source, len, hash)?;
        require(m.size == len && (!hash || m.sha256 == *pin), "input digest")?;
        m.sha256.clear();
        result.insert(name.clone(), m);
    }
    Ok(result)
}

fn tree(
    g: &Guest,
    dir: &Path,
    listed: &Files,
    observed: &mut Files,
    count: &mut usize,
) -> Result<()> {
    let own = direct(dir)?;
    require((own.uid(), own.gid()) == g.user, "foreign output")?;
    *count += 1;
    let relative = text(dir.strip_prefix(&g.cwd).map_err(|_| bad("output root"))?)?;
    require(
        *count < 40000 && relative.len() <= 256 && relative.split('/').count() <= 40,
        "large output",
    )?;
    if own.is_dir() {
        if relative.starts_with(APP)
            && let Some((_, suffix)) = relative.split_once(".cache/")
        {
            require(suffix == "records", "unknown application cache directory")?;
        }
        for sub in fs::read_dir(dir)? {
            tree(g, &sub?.path(), listed, observed, count)?;
        }
    } else {
        let (sha, len) = listed
            .get(relative)
            .ok_or_else(|| bad("unexpected compiler output"))?;
        let m = measured(dir, *len, true)?;
        require(
            m.sha256 == *sha
                && m.size == *len
                && observed
                    .insert(relative.to_owned(), (m.sha256, m.size))
                    .is_none(),
            "changed output",
        )?;
    }
    Ok(())
}

fn absent(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(true),
        Ok(_) => Ok(false),
        Err(e) => Err(e),
    }
}

pub fn empty(g: &Guest, s: &Scope) -> Result<()> {
    for name in &s.listed {
        let dir = g.cwd.join(name);
        let parent = dir.parent().ok_or_else(|| bad("output path"))?;
        require(direct(parent)?.is_dir(), "indirect output directory")?;
        if name == LINUX {
            // The one checked_linux_logic preamble copies checked_logic
            // before exec. Reconstruct the entire expected initial tree.
            let expected: Files = s
                .inputs
                .iter()
                .filter_map(|(n, v)| {
                    n.strip_prefix(&format!("{LOGIC}/"))
                        .map(|suffix| (format!("{LINUX}/{suffix}"), v.clone()))
                })
                .collect();
            let mut observed = Files::new();
            tree(g, &dir, &expected, &mut observed, &mut 0)?;
            require(
                !observed.is_empty() && observed == expected,
                "incorrect initial checked logic",
            )?;
        } else if !absent(&dir)? {
            require(
                (name.ends_with(".cache") || name == LOGIC)
                    && direct(&dir)?.is_dir()
                    && fs::read_dir(&dir)?.next().is_none(),
                "pre-existing compiler output",
            )?;
        }
    }
    Ok(())
}

pub fn outputs(g: &Guest, s: &Scope) -> Result<Files> {
    let mut observed = Files::new();
    let mut count = 0;
    for name in &s.listed {
        let path = g.cwd.join(name);
        if s.exit != 0 && name == &s.primary {
            require(absent(&path)?, "failed proof emitted primary output")?;
        } else {
            tree(g, &path, &s.outputs, &mut observed, &mut count)?;
        }
    }
    require(observed == s.outputs, "incomplete compiler output")?;
    Ok(observed)
}

// Recheck the live sandbox just before releasing a joined worker.
pub fn activation(g: &Guest, s: &Scope, seed: Option<&Seed>) -> Result<()> {
    let primary = g.cwd.join(&s.primary);
    require(
        !s.role.is_empty() && absent(&primary)?,
        "pre-existing proof output",
    )?;
    let prefix = format!("{}.cache", s.primary);
    let path = g.cwd.join(&prefix);
    let mut listed = Files::new();
    if let Some(source) = seed {
        for (name, file) in &source.files {
            listed.insert(format!("{prefix}/{name}"), (file.sha256.clone(), file.size));
        }
    }
    let mut observed = Files::new();
    if !absent(&path)? {
        tree(g, &path, &listed, &mut observed, &mut 0)?;
    }
    require(observed == listed, "altered activated cache")
}
