//! The installed CLI keeps a private copy under the actual run directory.
//! The live peer independently commits to every original stream.
use super::*;
use serde_json::Value;
use std::io::Read;
use std::os::unix::fs::MetadataExt;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Live,
    Replay,
}

fn direct(path: &Path) -> io::Result<fs::Metadata> {
    let stat = path.symlink_metadata()?;
    require(
        stat.is_file() && stat.nlink() == 1 && path.canonicalize()? == path,
        "indirect evidence",
    )?;
    Ok(stat)
}

pub(super) fn raw(path: &Path) -> io::Result<String> {
    direct(path)?;
    file_digest(path)
}

// The first read authenticates the bytes against the command digest.
// Every reuse still requires a direct, stable, byte-identical file.
// Only oversize logs take the original streaming and full digest path.
#[derive(Default)]
pub(crate) struct Snapshot(Option<(Role, String, Vec<u8>)>);

impl Snapshot {
    pub(crate) fn verify(&mut self, path: &Path, expected: &str, role: Role) -> io::Result<()> {
        let limit = match role {
            Role::Graph => 8,
            Role::Program => 16,
            Role::Upstream => 64,
        } * 1024
            * 1024;
        let before = direct(path)?;
        if self.0.is_none() && before.len() > limit {
            return require(file_digest(path)? == expected, "changed command stream");
        }
        let mut file = fs::File::open(path)?;
        let pending = if let Some((kind, hash, bytes)) = &self.0 {
            require(
                *kind == role && hash == expected && before.len() == bytes.len() as u64,
                "different command stream",
            )?;
            let mut buf = [0; 32768];
            for chunk in bytes.chunks(buf.len()) {
                file.read_exact(&mut buf[..chunk.len()])?;
                require(&buf[..chunk.len()] == chunk, "changed command bytes")?;
            }
            None
        } else {
            let mut bytes = vec![0; before.len() as usize];
            file.read_exact(&mut bytes)?;
            let hash = digest(&bytes);
            require(hash == expected, "changed command stream")?;
            Some((role, hash, bytes))
        };
        require(file.read(&mut [0])? == 0, "extended command stream")?;
        for after in [file.metadata()?, direct(path)?] {
            require(
                after.is_file()
                    && after.nlink() == 1
                    && after.dev() == before.dev()
                    && after.ino() == before.ino()
                    && after.len() == before.len()
                    && after.modified()? == before.modified()?,
                "archive changed during verification",
            )?;
        }
        if pending.is_some() {
            self.0 = pending;
        }
        Ok(())
    }

    /// Tie one bounded Upstream archive to the committed, direct broker log.
    /// No snapshot can be acquired through this operation. Compare every byte
    /// on both sides of the fused audit and reject any observed replacement.
    pub(in crate::engine) fn paired<T>(
        &mut self,
        receipt: &Receipt,
        check: impl FnOnce(&[u8]) -> io::Result<T>,
    ) -> io::Result<T> {
        require(
            receipt.role == Role::Upstream
                && receipt.sequence == 2
                && receipt.code == 0
                && receipt.files.keys().map(String::as_str).eq([
                    "events.jsonl",
                    "spawns.json",
                    "stderr",
                    "stdout",
                ])
                && receipt.output.as_os_str() == receipt.directory.join("spawns.json").as_os_str()
                && receipt.output.canonicalize()?.as_os_str() == receipt.output.as_os_str(),
            "unexpected paired Upstream command",
        )?;
        let path = &receipt.output;
        let pin = receipt
            .files
            .get("spawns.json")
            .ok_or_else(|| bad("missing paired Upstream digest"))?;
        require(
            self.bytes(Role::Upstream, pin)?.is_some(),
            "unmeasured Upstream archive",
        )?;
        let before = direct(path)?;
        self.verify(path, pin, Role::Upstream)?;
        let result = check(
            self.bytes(Role::Upstream, pin)?
                .ok_or_else(|| bad("lost Upstream archive"))?,
        )?;
        self.verify(path, pin, Role::Upstream)?;
        let after = direct(path)?;
        require(
            before.dev() == after.dev()
                && before.ino() == after.ino()
                && before.len() == after.len()
                && before.modified()? == after.modified()?
                && before.ctime() == after.ctime()
                && before.ctime_nsec() == after.ctime_nsec(),
            "Upstream original replaced during audit",
        )?;
        Ok(result)
    }

    pub(crate) fn bytes(&self, role: Role, expected: &str) -> io::Result<Option<&[u8]>> {
        let Some((kind, hash, bytes)) = &self.0 else {
            return Ok(None);
        };
        require(
            *kind == role && hash == expected,
            "snapshot outside command",
        )?;
        Ok(Some(bytes))
    }
}

pub(super) fn record(path: &Path, value: &impl Serialize, mode: Mode) -> io::Result<String> {
    let mut bytes = serde_json::to_vec(value)?;
    bytes.push(b'\n');
    if mode == Mode::Live {
        create(path)?.write_all(&bytes)?;
    }
    let sha = raw(path)?;
    require(
        sha == digest(&bytes),
        format!("mismatched authenticated {}", path.display()),
    )?;
    Ok(sha)
}

fn copy(from: &Path, to: &Path, mode: Mode) -> io::Result<()> {
    if mode == Mode::Live {
        let input = from.symlink_metadata()?;
        require(
            input.is_file() && input.nlink() == 1 && from.canonicalize()? == from,
            "indirect original",
        )?;
        io::copy(&mut fs::File::open(from)?, &mut create(to)?)?;
    }
    Ok(())
}

pub(super) fn command(
    link: &Path,
    receipt: &Receipt,
    mode: Mode,
    mut stored: Option<&mut Snapshot>,
) -> io::Result<Digests> {
    let base = match receipt.role {
        Role::Graph => "graph",
        Role::Upstream => "upstream",
        Role::Program => "program",
    };
    let dir = link.join(base);
    if mode == Mode::Live {
        directory(&dir)?;
    }
    tools::direct(&dir)?;
    let mut files = receipt.files.clone();
    files.insert("command.json".into(), receipt.stamp_hash()?);
    if receipt.role == Role::Program {
        // Preserve the actual stderr also at the standard diagnostics path.
        files.insert("launch.log".into(), receipt.files["stderr"].clone());
    }
    let mut logs = Digests::new();
    for (name, sha) in files {
        let original = if name == "launch.log" {
            "stderr"
        } else {
            &name
        };
        let path = dir.join(&name);
        copy(&receipt.directory.join(original), &path, mode)?;
        if name == "spawns.json"
            && let Some(snapshot) = stored.as_deref_mut()
        {
            snapshot.verify(&path, &sha, receipt.role)?;
        } else {
            require(raw(&path)? == sha, "changed command stream")?;
        }
        logs.insert(format!("{base}/{name}"), sha);
    }
    Ok(logs)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Entry {
    format: String,
    run_id: String,
    program: String,
    sequence: u64,
    command_sha256: String,
    inputs_sha256: String,
    decision_sha256: String,
}

fn id(value: &str) -> io::Result<&str> {
    require(
        value.len() == 34
            && value.starts_with("p-")
            && value[2..]
                .bytes()
                .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f')),
        "invalid personal run directory",
    )?;
    Ok(value)
}
fn scope(link: &Path) -> io::Result<(&Path, &str)> {
    tools::direct(link)?;
    let base = link
        .ancestors()
        .nth(2)
        .ok_or_else(|| bad("invalid run path"))?;
    require(base.join("build/link") == link, "unexpected build path")?;
    let run = id(base
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or_else(|| bad("missing run id"))?)?;
    let root = base.parent().ok_or_else(|| bad("missing project root"))?;
    require(
        root.file_name() == Some(OsStr::new("out")) && root.starts_with("/work/guest"),
        "run outside guest",
    )?;
    Ok((root, run))
}
use std::ffi::OsStr;
fn journal(receipt: &Receipt) -> PathBuf {
    Path::new(JOURNAL).join(format!("{}.json", receipt.invocation))
}
pub(super) fn resolve(current: &Path, r: &Receipt) -> io::Result<PathBuf> {
    let (root, _) = scope(current)?;
    let file = journal(r);
    raw(&file)?;
    let old: Entry = serde_json::from_slice(&fs::read(&file)?)?;
    let dir = root.join(id(&old.run_id)?).join("build/link");
    scope(&dir)?;
    Ok(dir)
}
pub(super) fn commit(link: &Path, r: &Receipt, result: &Decision, mode: Mode) -> io::Result<()> {
    let decision_sha256 = digest(&match result {
        Decision::Built(p) => serde_json::to_vec(p)?,
        Decision::Failed(e) => serde_json::to_vec(e)?,
    });
    let row = Entry {
        format: "proven.iteration-entry.v1".into(),
        run_id: scope(link)?.1.into(),
        program: r.invocation.clone(),
        sequence: r.sequence,
        command_sha256: r.stamp_hash()?,
        inputs_sha256: r.inputs_sha256.clone(),
        decision_sha256,
    };
    record(&journal(r), &row, mode)?;
    Ok(())
}

pub(super) fn origin(
    link: &Path,
    r: &Receipt,
    runtime: Option<Value>,
    cold: &Receipt,
    upstream: &Receipt,
    mode: Mode,
    grant: Option<&peer::ProgramAuthority>,
) -> io::Result<String> {
    let mut data = serde_json::json!({"format":"proven.iteration-program.v1","releaseCredit":false,
        "runId":scope(link)?.1,"sessionSha256":r.session()?,
        "inputsSha256":r.inputs_sha256,"commandSha256":r.stamp_hash()?,
        "libraryCommandSha256":upstream.stamp_hash()?,"firstCommandSha256":cold.stamp_hash()?,
        "runtimeOrigin":runtime});
    if let Some(auth) = grant {
        data["workerProgram"] = auth.profile()?;
    }
    record(&link.join("iteration.json"), &data, mode)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::tests::Scratch;

    #[test]
    fn only_a_verified_large_peer_log_may_fall_back() -> io::Result<()> {
        let tmp = Scratch::new();
        let log = tmp.0.join("spawns.json");
        fs::File::create(&log)?.set_len(16 * 1024 * 1024 + 1)?;
        let hash = file_digest(&log)?;
        let mut archive = Snapshot::default();
        assert!(
            archive
                .verify(&log, &digest(b"wrong"), Role::Program)
                .is_err()
        );
        archive.verify(&log, &hash, Role::Program)?;
        assert!(archive.bytes(Role::Program, &hash)?.is_none());
        Ok(())
    }

    #[test]
    fn retained_bytes_are_never_evidence_by_themselves() -> io::Result<()> {
        let tmp = Scratch::new();
        let first = tmp.0.join("original");
        let later = tmp.0.join("copy");
        let bytes = vec![b'x'; 65537];
        let sha = digest(&bytes);
        let mut archive = Snapshot::default();
        fs::write(&first, &bytes)?;
        assert!(
            archive
                .verify(&first, &digest(b"wrong"), Role::Upstream)
                .is_err()
        );
        assert!(archive.bytes(Role::Upstream, "wrong")?.is_none());
        archive.verify(&first, &sha, Role::Upstream)?;
        assert!(archive.bytes(Role::Program, &sha).is_err());
        assert_eq!(archive.bytes(Role::Upstream, &sha)?, Some(bytes.as_slice()));
        assert!(archive.bytes(Role::Upstream, "wrong").is_err());
        assert!(archive.verify(&later, &sha, Role::Upstream).is_err());
        fs::write(&later, &bytes)?;
        archive.verify(&later, &sha, Role::Upstream)?;
        assert!(
            archive
                .verify(&later, &digest(b"wrong"), Role::Upstream)
                .is_err()
        );
        for i in [0, 32768, 65536] {
            let mut changed = bytes.clone();
            changed[i] ^= 1;
            fs::write(&later, &changed)?;
            assert!(archive.verify(&later, &sha, Role::Upstream).is_err());
            assert!(
                archive
                    .verify(&later, &digest(&changed), Role::Upstream)
                    .is_err()
            );
        }
        fs::write(&later, &bytes[..65536])?;
        assert!(archive.verify(&later, &sha, Role::Upstream).is_err());
        fs::write(&later, vec![b'x'; 65538])?;
        assert!(archive.verify(&later, &sha, Role::Upstream).is_err());
        fs::remove_file(&later)?;
        std::os::unix::fs::symlink(&first, &later)?;
        assert!(archive.verify(&later, &sha, Role::Upstream).is_err());
        fs::remove_file(&later)?;
        fs::hard_link(&first, &later)?;
        assert!(archive.verify(&later, &sha, Role::Upstream).is_err());
        Ok(())
    }

    #[test]
    fn only_a_direct_run_is_admissible() {
        for value in [
            "p-",
            "p-ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef",
            "../malicious",
            "p-10101010",
            "P-0123456789abcdef0123456789abcdef",
        ] {
            assert!(super::id(value).is_err());
        }
        assert!(super::id("p-0123456789abcdef0123456789abcdef").is_ok());
    }
}
