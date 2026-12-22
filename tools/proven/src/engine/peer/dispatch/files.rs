//! The graph supplies files and tree roots. The broker measures the actual
//! contents in the live sandbox. A second reader joins the commitments to
//! Bazel's execution log before any publication is eligible.
use super::{
    scope::{BIN, Rule, legal},
    *,
};
use crate::action::Digests;
use crate::integrity::file_digest;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::MetadataExt;

mod leaf;

const LOGIC: &str = "bazel-out/k8-fastbuild/bin/external/rattle+/bazel/checked_logic";
const LINUX: &str = "bazel-out/k8-fastbuild/bin/external/rattle+/bazel/checked_linux_logic";
const MAX_FILES: usize = 40_000;

#[derive(Clone, Debug, Eq, PartialEq)]
struct Stamp {
    key: (u64, u64),
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
    mode: u32,
    owner: (u32, u32),
}
impl From<&fs::Metadata> for Stamp {
    fn from(m: &fs::Metadata) -> Self {
        Self {
            key: (m.dev(), m.ino()),
            size: m.len(),
            modified: (m.mtime(), m.mtime_nsec()),
            changed: (m.ctime(), m.ctime_nsec()),
            mode: m.mode(),
            owner: (m.uid(), m.gid()),
        }
    }
}

fn absent(path: &Path) -> io::Result<bool> {
    match path.symlink_metadata() {
        Ok(_) => Ok(false),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e),
    }
}

fn direct(path: &Path) -> io::Result<fs::Metadata> {
    let m = path.symlink_metadata()?;
    require(
        !m.is_symlink() && path.canonicalize()? == path,
        "indirect compiler artifact",
    )?;
    Ok(m)
}

fn component(path: &Path, root: &Path) -> io::Result<String> {
    path.strip_prefix(root)
        .ok()
        .and_then(Path::to_str)
        .filter(|s| legal(s))
        .map(str::to_string)
        .ok_or_else(|| bad("invalid sandbox member"))
}

fn producer(relative: &str) -> io::Result<PathBuf> {
    let approved = if relative.starts_with("runtime/") || relative.starts_with("app/") {
        Path::new(super::super::WORKSPACE).join(relative)
    } else if relative.starts_with(BIN) {
        custody::exec()?.join(relative)
    } else if relative.starts_with("external/") {
        let local = custody::base()?.join(relative).canonicalize()?;
        require(
            local.starts_with("/sdk/lib/worker/upstream")
                || local.starts_with(custody::base()?.join("external"))
                || local.starts_with("/work/guest/home/repos"),
            "unregistered library root",
        )?;
        local
    } else {
        return Err(bad("unrecognized sandbox destination"));
    };
    Ok(approved)
}

fn members(dir: &Path) -> io::Result<BTreeSet<std::ffi::OsString>> {
    let mut names = BTreeSet::new();
    for member in fs::read_dir(dir)? {
        require(
            names.len() < MAX_FILES && names.insert(member?.file_name()),
            "oversized tree",
        )?;
    }
    Ok(names)
}

// Bazel may expand a TreeArtifact into real sandbox directories full of
// symlinked leaves. The local directory is only a container. Enumerate the
// authoritative producer and require a bijection before reading any leaf.
fn input(
    path: &Path,
    approved: &Path,
    expanded: bool,
    relative: &str,
) -> io::Result<Option<Stamp>> {
    let actual = path.canonicalize()?;
    if actual == approved {
        return Ok(None);
    }
    require(
        expanded && actual == path && direct(approved)?.is_dir(),
        format!("wrong sandbox link at {relative}"),
    )?;
    let container = direct(path)?;
    require(
        container.is_dir() && members(path)? == members(approved)?,
        format!("different expanded input tree at {relative}"),
    )?;
    Ok(Some(Stamp::from(&container)))
}

#[derive(Eq, PartialEq, Default)]
pub(super) struct Snapshot {
    files: Digests,
    stamps: BTreeMap<String, Stamp>,
    containers: BTreeMap<String, Stamp>,
    nodes: usize,
}
impl Snapshot {
    fn count(&mut self) -> io::Result<()> {
        self.nodes += 1;
        require(self.nodes <= MAX_FILES, "oversized compiler action")
    }

    fn measure(
        &mut self,
        root: &Path,
        relative: &str,
        is_input: bool,
        tree: bool,
    ) -> io::Result<()> {
        let path = if is_input {
            producer(relative)?
        } else {
            root.join(relative)
        };
        self.walk(root, relative, &path, is_input, tree)
    }

    fn walk(
        &mut self,
        root: &Path,
        relative: &str,
        path: &Path,
        is_input: bool,
        tree: bool,
    ) -> io::Result<()> {
        self.count()?;
        let visible = root.join(relative);
        if is_input && !tree && leaf::eligible(relative) {
            let (stamp, pin) = leaf::measure(path, &visible)?;
            return require(
                self.files.insert(relative.to_owned(), pin).is_none()
                    && self.stamps.insert(relative.to_owned(), stamp).is_none(),
                "repeated compiler input",
            );
        }
        let expanded = is_input && tree && relative.starts_with(BIN);
        let local = if is_input {
            input(&visible, path, expanded, relative)?
        } else {
            None
        };
        let before = direct(path)?;
        let stamp = Stamp::from(&before);
        if tree {
            require(before.is_dir(), "compiler tree changed kind")?;
            for entry in fs::read_dir(path)? {
                let item = entry?;
                let sub = Path::new(relative).join(item.file_name());
                let name = sub
                    .to_str()
                    .filter(|s| legal(s))
                    .ok_or_else(|| bad("bad subtree path"))?;
                self.walk(
                    root,
                    name,
                    &item.path(),
                    is_input,
                    item.file_type()?.is_dir(),
                )?;
            }
        } else {
            require(
                before.is_file() && before.nlink() == 1 && before.len() <= 1 << 30,
                "invalid compiler file",
            )?;
            let pin = file_digest(path)?;
            require(
                self.files.insert(relative.to_string(), pin).is_none(),
                "repeated action file",
            )?;
        }
        if let Some(record) = local {
            require(
                record == Stamp::from(&direct(&visible)?)
                    && self
                        .containers
                        .insert(relative.to_owned(), record)
                        .is_none(),
                "changed expanded tree container",
            )?;
        }
        require(
            stamp == Stamp::from(&direct(path)?)
                && self.stamps.insert(relative.to_owned(), stamp).is_none(),
            "changed action artifact",
        )
    }

    pub fn commitment(&self) -> io::Result<String> {
        hash(&self.files)
    }
    pub fn empty_tests(&self, rule: &Rule) -> bool {
        rule.primary.ends_with(".tests.theorem")
            && self.stamps.get(&rule.primary).is_some_and(|s| s.size == 0)
    }
}

fn authorized(contents: &BTreeMap<String, bool>, prefix: &str) -> bool {
    contents
        .range(prefix.to_string()..)
        .next()
        .is_some_and(|(key, _)| key.starts_with(prefix))
}

fn visit(
    root: &Path,
    path: &Path,
    rule: &Rule,
    found: &mut BTreeSet<String>,
    n: &mut usize,
) -> io::Result<()> {
    for item in fs::read_dir(path)? {
        let child = item?.path();
        *n += 1;
        require(*n <= MAX_FILES, "oversized action root")?;
        let name = component(&child, root)?;
        if rule.outputs.contains_key(&name) {
            continue;
        }
        if rule.inputs.contains_key(&name) {
            require(found.insert(name), "duplicate action input")?;
            continue;
        }
        let prefix = format!("{name}/");
        require(
            child.is_dir()
                && (authorized(&rule.inputs, &prefix) || authorized(&rule.outputs, &prefix)),
            format!("unexpected sandbox member {name}"),
        )?;
        if child.is_symlink() {
            input(&child, &producer(&name)?, false, &name)?;
        }
        visit(root, &child, rule, found, n)?;
    }
    Ok(())
}

pub(super) fn inputs(root: &Path, rule: &Rule, driver: &str) -> io::Result<Snapshot> {
    inputs_with(root, rule, driver, None)
}

pub(super) fn inputs_with(
    root: &Path,
    rule: &Rule,
    driver: &str,
    call: Option<&super::frozen::Call>,
) -> io::Result<Snapshot> {
    if let Some(call) = call {
        call.check(root, rule, driver)?;
    }
    let mut found = BTreeSet::new();
    visit(root, root, rule, &mut found, &mut 0)?;
    require(found.len() == rule.inputs.len(), "incomplete sandbox")?;
    let mut snapshot = Snapshot::default();
    for (name, tree) in &rule.inputs {
        if let Some(call) = call
            && let Some((pin, meta)) = call.input(name)?
        {
            snapshot.count()?;
            require(
                !tree
                    && snapshot
                        .files
                        .insert(name.clone(), pin.to_owned())
                        .is_none()
                    && snapshot
                        .stamps
                        .insert(name.clone(), Stamp::from(&meta))
                        .is_none(),
                "invalid immutable action file",
            )?;
        } else {
            snapshot.measure(root, name, true, *tree)?;
        }
    }
    require(
        snapshot.files.get(DRIVER).is_some_and(|sha| sha == driver),
        "unbound compiler input",
    )?;
    if let Some(call) = call {
        call.walked();
    }
    Ok(snapshot)
}

pub(super) fn initial(root: &Path, rule: &Rule, before: &Snapshot) -> io::Result<()> {
    for (name, tree) in &rule.outputs {
        let path = root.join(name);
        let parent = path.parent().ok_or_else(|| bad("missing output parent"))?;
        require(direct(parent)?.is_dir(), "indirect output directory")?;
        if name == LINUX {
            let prefix = format!("{LOGIC}/");
            let expected: Digests = before
                .files
                .iter()
                .filter_map(|(k, v)| {
                    k.strip_prefix(&prefix)
                        .map(|p| (format!("{LINUX}/{p}"), v.clone()))
                })
                .collect();
            let mut observed = Snapshot::default();
            observed.measure(root, name, false, true)?;
            require(
                *tree && !expected.is_empty() && observed.files == expected,
                "unbound logic bootstrap copy",
            )?;
        } else if !absent(&path)? {
            require(
                *tree
                    && (name == LOGIC || name.ends_with(".cache"))
                    && direct(&path)?.is_dir()
                    && fs::read_dir(&path)?.next().is_none(),
                "pre-existing compiler product",
            )?;
        }
    }
    Ok(())
}

pub(super) fn outputs(root: &Path, rule: &Rule, exit: u8) -> io::Result<Snapshot> {
    require(exit <= 1, "invalid child outcome")?;
    let mut result = Snapshot::default();
    for (name, tree) in &rule.outputs {
        if exit == 1 && name == &rule.primary {
            require(
                absent(&root.join(name))?,
                "failed proof emitted primary output",
            )?;
        } else {
            result.measure(root, name, false, *tree)?;
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    struct Temporary(PathBuf);
    impl Drop for Temporary {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn tree_inputs_are_exact_producer_views() -> io::Result<()> {
        let home = std::env::temp_dir().join(super::super::broker::nonce()?);
        fs::create_dir(&home)?;
        let _owned = Temporary(home.clone());
        let approved = home.join("execroot").join(LOGIC);
        let sandbox = home.join("action");
        let view = sandbox.join(LOGIC);
        let file = "module/logic.oantt";
        let target = approved.join(file);
        let leaf = view.join(file);
        fs::create_dir_all(approved.join("module"))?;
        fs::create_dir_all(view.join("module"))?;
        fs::write(&target, b"current input")?;
        symlink(&target, &leaf)?;
        let capture = || -> io::Result<Snapshot> {
            let mut s = Snapshot::default();
            s.walk(&sandbox, LOGIC, &approved, true, true)?;
            Ok(s)
        };
        let expanded = capture()?;
        assert_eq!(
            expanded.files,
            BTreeMap::from([(format!("{LOGIC}/{file}"), digest(b"current input"))])
        );
        assert_eq!(expanded.containers.len(), 2);
        assert!(expanded == capture()?);
        let extra = view.join("unlisted");
        fs::create_dir(&extra)?;
        assert!(capture().is_err());
        fs::remove_dir(&extra)?;
        fs::remove_file(&leaf)?;
        assert!(capture().is_err());
        fs::write(&leaf, b"current input")?;
        assert!(capture().is_err());
        fs::remove_file(&leaf)?;
        let foreign = home.join("foreign");
        fs::create_dir(&foreign)?;
        fs::write(foreign.join("logic.oantt"), b"current input")?;
        symlink(foreign.join("logic.oantt"), &leaf)?;
        assert!(capture().is_err());
        fs::remove_file(&leaf)?;
        fs::remove_dir(view.join("module"))?;
        symlink(&foreign, view.join("module"))?;
        assert!(capture().is_err());
        fs::remove_file(view.join("module"))?;
        fs::remove_dir(&view)?;
        symlink(&approved, &view)?;
        let linked = capture()?;
        assert_eq!(linked.files, expanded.files);
        assert!(linked.containers.is_empty());
        assert!(linked != expanded);
        fs::write(&target, b"changed")?;
        assert!(capture()? != linked);
        Ok(())
    }
}
