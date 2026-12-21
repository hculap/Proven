//! The installed CLI keeps a private copy under the actual run directory.
//! The live peer independently commits to every original stream.
use super::*;
use serde_json::Value;
use std::os::unix::fs::MetadataExt;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Live,
    Replay,
}

pub(super) fn raw(path: &Path) -> io::Result<String> {
    let stat = path.symlink_metadata()?;
    require(
        stat.is_file() && stat.nlink() == 1 && path.canonicalize()? == path,
        "indirect evidence",
    )?;
    file_digest(path)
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

fn copy(from: &Path, to: &Path, sha: &str, mode: Mode) -> io::Result<()> {
    if mode == Mode::Live {
        let input = from.symlink_metadata()?;
        require(
            input.is_file() && input.nlink() == 1 && from.canonicalize()? == from,
            "indirect original",
        )?;
        io::copy(&mut fs::File::open(from)?, &mut create(to)?)?;
    }
    require(raw(to)? == sha, "changed command stream")
}

pub(super) fn command(link: &Path, receipt: &Receipt, mode: Mode) -> io::Result<Digests> {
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
        copy(
            &receipt.directory.join(original),
            &dir.join(&name),
            &sha,
            mode,
        )?;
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
) -> io::Result<String> {
    let data = serde_json::json!({"format":"proven.iteration-program.v1","releaseCredit":false,
        "runId":scope(link)?.1,"sessionSha256":r.session()?,
        "inputsSha256":r.inputs_sha256,"commandSha256":r.stamp_hash()?,
        "libraryCommandSha256":upstream.stamp_hash()?,"firstCommandSha256":cold.stamp_hash()?,
        "runtimeOrigin":runtime});
    record(&link.join("iteration.json"), &data, mode)
}

#[cfg(test)]
mod tests {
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
