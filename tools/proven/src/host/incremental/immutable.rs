//! Diagnostic-only index for private read-only copies of upstream libraries.
//! Linux inode change time covers writes and metadata changes, including
//! attempts to restore mtime. The operator owns this directory exclusively.
//! The index is never a verifier input, and is invalid on a different host.
use super::*;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

fn fixed(rel: &str) -> bool {
    let Some((unit, tail)) = rel.split_once('/') else {
        return false;
    };
    tail.strip_prefix(unit)
        .and_then(|p| p.strip_prefix(".runfiles/rattle+/"))
        .is_some_and(|p| p == "rattle" || (p.starts_with("library/") && p.ends_with(".contracts")))
}

fn stamp(meta: &fs::Metadata, rel: &str, hash: &str, owner: u32) -> Checks<String> {
    require(
        meta.is_file()
            && meta.nlink() == 1
            && meta.uid() == owner
            && meta.mode() & 0o7777
                == if rel.ends_with("/rattle") {
                    0o500
                } else {
                    0o400
                },
        "DEVELOPMENT_DRIFT",
        format!("Expected private read-only dependency {rel}"),
    )?;
    sha(&(
        rel,
        hash,
        meta.dev(),
        meta.ino(),
        meta.mode(),
        meta.uid(),
        meta.gid(),
        meta.size(),
        meta.ctime(),
        meta.ctime_nsec(),
        meta.mtime(),
        meta.mtime_nsec(),
    ))
}

// A copy from the read-only index is the only shortcut. Hash all remaining
// bytes on each side of the invocation with bounded parallelism. Keep the
// same sorted inventory on every worker count.
fn complete(directory: &Path, entries: BTreeMap<String, Option<String>>) -> Checks<Map> {
    let mut batches: [Vec<String>; 4] = Default::default();
    let mut measured = Map::new();
    for (i, (name, fixed_digest)) in entries.into_iter().enumerate() {
        if let Some(hash) = fixed_digest {
            measured.insert(name, hash);
        } else {
            batches[i % 4].push(name);
        }
    }
    std::thread::scope(|s| -> Checks<_> {
        let mut jobs = Vec::new();
        for batch in batches.into_iter().filter(|v| !v.is_empty()) {
            let job = std::thread::Builder::new()
                .spawn_scoped(s, move || -> Checks<Vec<_>> {
                    batch
                        .into_iter()
                        .map(|name| {
                            let path = directory.join(&name);
                            let hash = file_digest(&path).map_err(tool)?;
                            require(
                                path.symlink_metadata().map_err(tool)?.nlink() == 1,
                                "INDIRECT_INPUT",
                                format!("Linked dependency {name}"),
                            )?;
                            Ok((name, hash))
                        })
                        .collect()
                })
                .map_err(tool)?;
            jobs.push(job);
        }
        for job in jobs {
            measured.extend(
                job.join()
                    .map_err(|_| tool("Development measurement worker stopped"))??,
            );
        }
        Ok(measured)
    })
}

pub(super) fn measure(root: &Path, directory: &Path, sealed: Option<&Map>) -> Checks<Map> {
    let owner = fs::metadata("/proc/self").map_err(tool)?.uid();
    let mut index: Map = if sealed.is_some() {
        data(root, "immutable.json")?
    } else {
        Map::new()
    };
    let entries = inventory_with(directory, &[], |path, rel, meta| {
        if !fixed(rel) {
            return Ok(None);
        }
        if let Some(previous) = sealed {
            let hash = previous
                .get(rel)
                .ok_or_else(|| deny("DEVELOPMENT_DRIFT", format!("Unmeasured dependency {rel}")))?;
            let observed = stamp(meta, rel, hash, owner)?;
            require(
                index.remove(rel).as_ref() == Some(&observed),
                "DEVELOPMENT_DRIFT",
                format!("Expected the original read-only dependency at {rel}"),
            )?;
            return Ok(Some(hash.clone()));
        }
        let mode = if rel.ends_with("/rattle") {
            0o500
        } else {
            0o400
        };
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(tool)?;
        let before = path.symlink_metadata().map_err(tool)?;
        let hash = file_digest(path).map_err(tool)?;
        let pin = stamp(&before, rel, &hash, owner)?;
        let after = path.symlink_metadata().map_err(tool)?;
        require(
            stamp(&after, rel, &hash, owner)? == pin,
            "DEVELOPMENT_DRIFT",
            format!("Dependency changed while measuring {rel}"),
        )?;
        index.insert(rel.to_owned(), pin);
        Ok(Some(hash))
    })?;
    let files = complete(directory, entries)?;
    require(!files.is_empty(), "EMPTY_SNAPSHOT", "No development files")?;
    if sealed.is_some() {
        require(
            index.is_empty(),
            "DEVELOPMENT_DRIFT",
            "A measured read-only dependency is missing",
        )?;
    } else {
        json(root, "immutable.json", &index)?;
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    const DEP: &str = "hello.dev/hello.dev.runfiles/rattle+/library/core/core.contracts";
    const SOURCE: &str = "hello.dev/hello.dev.runfiles/_main/app/src/main.rt";

    fn setup() -> (PathBuf, PathBuf, Map) {
        let root = std::env::temp_dir().join(unique().unwrap());
        let directory = root.join("data");
        fresh(&root).unwrap();
        fresh(&directory).unwrap();
        write(&directory, DEP, b"core").unwrap();
        write(&directory, SOURCE, b"before").unwrap();
        let files = measure(&root, &directory, None).unwrap();
        assert_eq!(files, snapshot(&directory, &[]).unwrap());
        assert_eq!(measure(&root, &directory, Some(&files)).unwrap(), files);
        (root, directory, files)
    }

    #[test]
    fn rechecks_live_bytes_and_excludes_application_and_runtime() {
        let (root, dir, files) = setup();
        assert!(!fixed(
            "hello.dev/hello.dev.runfiles/_main/runtime/runtime.contracts"
        ));
        assert!(!fixed(
            "hello.dev/hello.dev.runfiles/rattle+/bazel/checked_logic/library.oantt"
        ));
        assert!(!fixed("hello.dev/hello.tests.dev.runfiles/rattle+/rattle"));
        assert!(fixed(
            "hello.tests.dev/hello.tests.dev.runfiles/rattle+/rattle"
        ));
        put(&dir, SOURCE, b"after").unwrap();
        let next = measure(&root, &dir, Some(&files)).unwrap();
        assert_ne!(next[SOURCE], files[SOURCE]);
        assert_eq!(next, snapshot(&dir, &[]).unwrap());
        let mut wrong = files;
        wrong.insert(DEP.into(), digest(b"other"));
        assert!(measure(&root, &dir, Some(&wrong)).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn refuses_renamed_replaced_relinked_or_retimestamped_files() {
        for action in 0..5 {
            let (root, dir, files) = setup();
            let path = dir.join(DEP);
            let prior = path.metadata().unwrap().modified().unwrap();
            match action {
                0 => fs::remove_file(&path).unwrap(),
                1 => fs::hard_link(&path, root.join("alias")).unwrap(),
                2 => fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap(),
                3 => put(&dir, DEP, b"core").unwrap(),
                _ => {
                    std::thread::sleep(Duration::from_millis(20));
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
                    fs::write(&path, b"evil").unwrap();
                    fs::File::open(&path).unwrap().set_modified(prior).unwrap();
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
                }
            }
            assert!(measure(&root, &dir, Some(&files)).is_err(), "case {action}");
            fs::remove_dir_all(root).unwrap();
        }
    }
}
