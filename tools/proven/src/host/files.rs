//! Paths below an application, a run or an external authority are never
//! resolved through candidate links. Evidence is created with exclusive
//! names and its digest is anchored outside the submitted tree.
use super::*;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

pub fn safe_name(name: &str) -> bool {
    name.len() <= 255
        && !matches!(name, "" | "." | "..")
        && !name.contains(['\\', '/'])
        && !name.chars().any(|c| c.is_control())
}

pub fn relative(s: &str) -> Checks<()> {
    require(
        s.split('/').all(safe_name),
        "UNSAFE_PATH",
        format!("Expected a local direct path, observed {s:?}"),
    )
}

pub fn direct(path: &Path) -> Checks<()> {
    let full = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir().map_err(tool)?.join(path)
    };
    require(
        !path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
            && full.canonicalize().is_ok_and(|p| p == full),
        "INDIRECT_PATH",
        format!(
            "Path leaves the authorized directory or has an indirect component: {}",
            path.display()
        ),
    )
}

pub fn checked_file(root: &Path, rel: &str) -> Checks<PathBuf> {
    relative(rel)?;
    let path = root.join(rel);
    direct(&path)?;
    let m = path.symlink_metadata().map_err(tool)?;
    require(
        m.is_file() && m.nlink() == 1,
        "INDIRECT_FILE",
        format!("Expected a private regular file at {rel}"),
    )?;
    Ok(path)
}

pub fn read(root: &Path, rel: &str) -> Checks<Vec<u8>> {
    fs::read(checked_file(root, rel)?).map_err(tool)
}

pub fn data<T: serde::de::DeserializeOwned>(root: &Path, rel: &str) -> Checks<T> {
    serde_json::from_slice(&read(root, rel)?)
        .map_err(|e| deny("BAD_RECORD", format!("Invalid {rel}: {e}")))
}

pub fn one(root: &Path, rel: &str) -> Checks<String> {
    file_digest(&checked_file(root, rel)?).map_err(tool)
}

pub fn fresh(path: &Path) -> Checks<()> {
    let parent = path
        .parent()
        .ok_or_else(|| deny("ROOT_PATH", "Target needs a parent"))?;
    direct(parent)?;
    if path.try_exists().map_err(tool)? || path.is_symlink() {
        return Err(deny(
            "COLLISION",
            format!("Destination already exists: {}", path.display()),
        ));
    }
    fs::DirBuilder::new().mode(0o700).create(path).map_err(tool)
}

pub fn private(path: &Path) -> Checks<()> {
    if !path.try_exists().map_err(tool)? {
        return fresh(path);
    }
    direct(path)?;
    let m = path.symlink_metadata().map_err(tool)?;
    require(
        m.is_dir()
            && m.mode() & 0o077 == 0
            && m.uid() == fs::metadata("/proc/self").map_err(tool)?.uid(),
        "STATE_DIRECTORY",
        "Expected a private operator directory with mode 0700",
    )
}

pub fn mkdirs(root: &Path, rel: &str) -> Checks<PathBuf> {
    relative(rel)?;
    direct(root)?;
    let mut next = root.to_owned();
    for item in rel.split('/') {
        next.push(item);
        if !next.try_exists().map_err(tool)? {
            fresh(&next)?
        }
        require(
            next.symlink_metadata().map_err(tool)?.is_dir(),
            "INDIRECT_PATH",
            format!("Unsafe parent at {}", next.display()),
        )?;
    }
    Ok(next)
}

pub fn write(root: &Path, rel: &str, bytes: &[u8]) -> Checks<()> {
    let f = exclusive(root, rel, bytes)?;
    f.sync_all().map_err(tool)
}

fn exclusive(root: &Path, rel: &str, bytes: &[u8]) -> Checks<fs::File> {
    relative(rel)?;
    if let Some((parent, _)) = rel.rsplit_once('/') {
        mkdirs(root, parent)?;
    } else {
        direct(root)?;
    }
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join(rel))
        .map_err(tool)?;
    f.write_all(bytes).map_err(tool)?;
    Ok(f)
}

pub fn put(root: &Path, rel: &str, bytes: &[u8]) -> Checks<()> {
    stage(root, rel, bytes, true)
}

/// As [put] without waiting for the disk. Only for scratch data that a
/// crash invalidates anyway.
pub fn replace(root: &Path, rel: &str, bytes: &[u8]) -> Checks<()> {
    stage(root, rel, bytes, false)
}

fn stage(root: &Path, rel: &str, bytes: &[u8], durable: bool) -> Checks<()> {
    let path = root.join(rel);
    if path.try_exists().map_err(tool)? {
        checked_file(root, rel)?;
    }
    let scratch = format!(".stage-{}", unique()?);
    let file = exclusive(root, &scratch, bytes)?;
    if durable {
        file.sync_all().map_err(tool)?;
    }
    relative(rel)?;
    if let Some((parent, _)) = rel.rsplit_once('/') {
        mkdirs(root, parent)?;
    }
    fs::rename(root.join(scratch), path).map_err(tool)
}

pub fn json<T: Serialize + ?Sized>(root: &Path, rel: &str, value: &T) -> Checks<()> {
    let mut bytes = serde_json::to_vec(value).map_err(tool)?;
    bytes.push(b'\n');
    put(root, rel, &bytes)
}

pub fn sha<T: Serialize + ?Sized>(value: &T) -> Checks<String> {
    Ok(digest(&serde_json::to_vec(value).map_err(tool)?))
}

pub fn unique() -> Checks<String> {
    let mut bytes = [0u8; 16];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(tool)?;
    Ok(format!("p-{:032x}", u128::from_be_bytes(bytes)))
}

pub fn executable(file: &Path) -> Checks<()> {
    integrity::check_elf_header(file).map_err(tool)?;
    fs::set_permissions(file, fs::Permissions::from_mode(0o500)).map_err(tool)?;
    integrity::check_elf(file).map_err(tool)
}

/// Whether an editor keeps this file beside an open one. These are the swap
/// files of Vim and Kate, the lock and autosave files of Emacs and backups.
fn beside(name: &str) -> bool {
    let swap = |end| ["swp", "swo", "swn", "swx", "kate-swp"].contains(&end);
    let hidden = name.strip_prefix('.');
    hidden.is_some_and(|rest| rest.starts_with('#') || rest.rsplit('.').next().is_some_and(swap))
        || name.ends_with('~')
        || name.len() > 2 && name.starts_with('#') && name.ends_with('#')
}

fn list<T>(
    path: &Path,
    prefix: &str,
    ignore: &[&str],
    out: &mut BTreeMap<String, T>,
    measure: &mut impl FnMut(&Path, &str, &fs::Metadata) -> Checks<T>,
) -> Checks<()> {
    for item in fs::read_dir(path).map_err(tool)? {
        let item = item.map_err(tool)?;
        let name = item
            .file_name()
            .into_string()
            .map_err(|_| deny("INPUT_NAME", "Non-UTF-8 input name"))?;
        let rel = format!("{prefix}{name}");
        relative(&rel)?;
        // Only a project has names to ignore. Skip these before a look at
        // the file, because it can vanish at any time.
        if !ignore.is_empty() && beside(&name) {
            continue;
        }
        let m = item.path().symlink_metadata().map_err(tool)?;
        require(
            !m.is_symlink(),
            "INDIRECT_INPUT",
            format!("Symbolic link at {rel}"),
        )?;
        if prefix.is_empty() && ignore.contains(&name.as_str()) {
            // In a linked Git worktree this name is a file that points to the
            // repository. It is no part of the project either way.
            require(
                m.is_dir() || name == ".git" && m.is_file(),
                "EXCLUDED_FILE",
                format!("Reserved directory {rel} is a file"),
            )?;
            continue;
        }
        if m.is_dir() {
            list(&item.path(), &format!("{rel}/"), ignore, out, measure)?;
        } else {
            require(
                m.is_file() && m.nlink() == 1,
                "INDIRECT_INPUT",
                format!("Not a direct regular file at {rel}"),
            )?;
            let hash = measure(&item.path(), &rel, &m)?;
            require(
                out.insert(rel, hash).is_none(),
                "INPUT_COLLISION",
                "Non-unique input name",
            )?;
        }
    }
    Ok(())
}

/// The files of a project. Version control, results and what an editor keeps
/// beside an open file are no part of it. No stage copies or reads those.
pub fn project_files(root: &Path) -> Checks<Map> {
    inventory(root, &[".git", "out"])
}

pub fn inventory(root: &Path, ignore: &[&str]) -> Checks<Map> {
    measured(root, ignore, &|| Ok(()))
}

/// Asked before every file of a long copy or measurement. An error ends it.
type Proceed<'a> = &'a dyn Fn() -> Checks<()>;

fn measured(root: &Path, ignore: &[&str], proceed: Proceed<'_>) -> Checks<Map> {
    inventory_with(root, ignore, |path, _, _| {
        proceed()?;
        file_digest(path).map_err(tool)
    })
}

pub(super) fn inventory_with<T>(
    root: &Path,
    ignore: &[&str],
    mut measure: impl FnMut(&Path, &str, &fs::Metadata) -> Checks<T>,
) -> Checks<BTreeMap<String, T>> {
    direct(root)?;
    let mut result = BTreeMap::new();
    list(root, "", ignore, &mut result, &mut measure)?;
    Ok(result)
}

pub fn copy(root: &Path, out: &Path, files: &Map) -> Checks<()> {
    duplicate(root, out, files, true, &|| Ok(()))
}

// Each Bazel invocation has a new disposable upstream cache. A crash
// invalidates that workspace. We still check the source, each file during
// copying, and all destination bytes before handing them to the verifier.
// This takes many seconds, so a cancelled invocation stops between files.
pub fn stage_cache(root: &Path, out: &Path, files: &Map, control: &Control) -> Checks<()> {
    duplicate(root, out, files, false, &|| control.check())
}

fn duplicate(
    root: &Path,
    out: &Path,
    files: &Map,
    durable: bool,
    proceed: Proceed<'_>,
) -> Checks<()> {
    fresh(out)?;
    for (rel, hash) in files {
        proceed()?;
        let src = checked_file(root, rel)?;
        let data = fs::read(&src).map_err(tool)?;
        require(
            digest(&data) == *hash,
            "COPY_DRIFT",
            format!("Changed during snapshot: {rel}"),
        )?;
        let output = exclusive(out, rel, &data)?;
        let mode = if src.metadata().map_err(tool)?.mode() & 0o111 != 0 {
            0o500
        } else {
            0o400
        };
        output
            .set_permissions(fs::Permissions::from_mode(mode))
            .map_err(tool)?;
        if durable {
            output.sync_all().map_err(tool)?;
        }
    }
    require(
        measured(out, &[], proceed)? == *files,
        "COPY_DRIFT",
        "Snapshot mismatch",
    )
}

pub fn snapshot(root: &Path, ignore: &[&str]) -> Checks<Map> {
    nonempty(root, inventory(root, ignore)?)
}

/// As [snapshot], for a tree that takes seconds to read.
pub fn snapshot_controlled(root: &Path, ignore: &[&str], control: &Control) -> Checks<Map> {
    nonempty(root, measured(root, ignore, &|| control.check())?)
}

fn nonempty(root: &Path, files: Map) -> Checks<Map> {
    require(
        !files.is_empty(),
        "EMPTY_SNAPSHOT",
        format!("No files under {}", root.display()),
    )?;
    Ok(files)
}

pub fn prefix(result: &mut Map, name: &str, items: &Map) -> Checks<()> {
    for (rel, hash) in items {
        let key = format!("{name}/{rel}");
        relative(&key)?;
        require(
            result.insert(key, hash.clone()).is_none(),
            "INPUT_CONFLICT",
            format!("Duplicate file in {name}"),
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_project_ignores_what_an_editor_keeps_beside_an_open_file() {
        let root = std::env::temp_dir().join(unique().unwrap());
        fresh(&root).unwrap();
        for name in [
            "api.toml",
            "bodies/add.rt",
            ".gitignore",
            "#",
            "bodies/a.swp",
        ] {
            write(&root, name, b"source").unwrap();
        }
        let files = project_files(&root).unwrap();
        assert_eq!(files.len(), 5);
        for name in [
            ".api.toml.swp",
            "bodies/.add.rt.swo",
            "bodies/.add.rt.swx",
            ".api.toml.kate-swp",
            ".swp",
            "bodies/#add.rt#",
            "api.toml~",
        ] {
            write(&root, name, b"unsaved").unwrap();
            assert_eq!(project_files(&root).unwrap(), files, "{name}");
        }
        // Emacs locks a file with a link that points nowhere.
        std::os::unix::fs::symlink("me@here.1:2", root.join("bodies/.#add.rt")).unwrap();
        assert_eq!(project_files(&root).unwrap(), files);
        // An SDK, a run or a snapshot has no such exception.
        assert_eq!(inventory(&root, &[]).unwrap_err()[0].code, "INDIRECT_INPUT");
        fs::remove_file(root.join("bodies/.#add.rt")).unwrap();
        assert_eq!(inventory(&root, &[]).unwrap().len(), 12);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_project_can_live_in_a_linked_git_worktree() {
        let root = std::env::temp_dir().join(unique().unwrap());
        fresh(&root).unwrap();
        write(&root, "api.toml", b"source").unwrap();
        let files = project_files(&root).unwrap();
        write(&root, ".git", b"gitdir: /elsewhere/.git/worktrees/one\n").unwrap();
        assert_eq!(project_files(&root).unwrap(), files);
        // The name is reserved at the top only, and results need a directory.
        write(&root, "bodies/.git", b"source").unwrap();
        assert_eq!(project_files(&root).unwrap().len(), 2);
        write(&root, "out", b"").unwrap();
        assert!(project_files(&root).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_cancelled_copy_stops_before_the_next_file() {
        let root = std::env::temp_dir().join(unique().unwrap());
        fresh(&root).unwrap();
        fresh(&root.join("from")).unwrap();
        for name in ["a", "b/c", "d"] {
            write(&root.join("from"), name, name.as_bytes()).unwrap();
        }
        let files = snapshot(&root.join("from"), &[]).unwrap();
        // Three files to copy and the same three to read back.
        for allowed in 0..=6 {
            let out = root.join(format!("to-{allowed}"));
            let asked = std::cell::Cell::new(0);
            let result = duplicate(&root.join("from"), &out, &files, false, &|| {
                asked.set(asked.get() + 1);
                require(asked.get() <= allowed, "CANCELLED", "Stop")
            });
            if allowed == 6 {
                result.unwrap();
            } else {
                assert_eq!(result.unwrap_err()[0].code, "CANCELLED");
                assert_eq!(asked.get(), allowed + 1);
                assert_eq!(inventory(&out, &[]).unwrap().len(), allowed.min(3));
            }
        }
        let control = Control::new(None);
        control.cancel();
        let stopped = snapshot_controlled(&root.join("from"), &[], &control);
        assert_eq!(stopped.unwrap_err()[0].code, "CANCELLED");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn verify_bytes_before_enabling_publication() {
        let root = std::env::temp_dir().join(unique().unwrap());
        fresh(&root).unwrap();
        let image = root.join("image");
        write(&root, "image", b"unrelated file").unwrap();
        assert!(executable(&image).is_err());
        assert_eq!(image.metadata().unwrap().permissions().mode() & 0o111, 0);
        // Only exercise the header/mode gate here. Actual publication also
        // requires the full program digest and positive checker receipt.
        let mut header = [0; 20];
        header[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        header[16..].copy_from_slice(&[2, 0, 62, 0]);
        fs::write(&image, header).unwrap();
        assert!(integrity::check_elf(&image).is_err());
        executable(&image).unwrap();
        assert_eq!(
            image.metadata().unwrap().permissions().mode() & 0o777,
            0o500
        );
        integrity::check_elf(&image).unwrap();
        fs::remove_dir_all(&root).unwrap();
    }
}
