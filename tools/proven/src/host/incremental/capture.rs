//! Snapshot Bazel's exact .dev launch tree. Symlinks from the authenticated
//! cold workspace are resolved once into private, ordinary files.
use super::*;

pub(super) fn static_files(files: &Map) -> BTreeMap<&str, &str> {
    files
        .iter()
        .filter(|(k, _)| {
            !k.split_once('/')
                .is_some_and(|(_, p)| p.starts_with("state/"))
        })
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect()
}

fn materialize(source: &Path, out: &Path, allowed: &[&Path], control: &Control) -> Checks<()> {
    let source = source.canonicalize().map_err(tool)?;
    require(
        allowed.iter().any(|root| source.starts_with(root)),
        "RUNFILES_ORIGIN",
        format!("Unmeasured runfiles dependency at {}", source.display()),
    )?;
    let meta = source.symlink_metadata().map_err(tool)?;
    if meta.is_dir() {
        control.check()?;
        fresh(out)?;
        for entry in fs::read_dir(source).map_err(tool)? {
            let item = entry.map_err(tool)?;
            let name = item
                .file_name()
                .into_string()
                .map_err(|_| tool("Runfiles name is not UTF-8"))?;
            relative(&name)?;
            materialize(&item.path(), &out.join(&name), allowed, control)?;
        }
    } else {
        require(
            meta.is_file(),
            "RUNFILES_TYPE",
            "Expected a regular development dependency",
        )?;
        fs::copy(&source, out).map_err(tool)?;
        require(
            file_digest(&source).map_err(tool)? == file_digest(out).map_err(tool)?,
            "RUNFILES_DRIFT",
            format!("Development input changed at {}", source.display()),
        )?;
    }
    Ok(())
}

pub(super) fn import(
    ctx: &Context,
    build: &engine::Build<'_>,
    name: &str,
    data: &Path,
    control: &Control,
) -> Checks<()> {
    let (sdk, _) = ctx.sdk.as_ref().ok_or_else(|| tool("Missing SDK"))?;
    let private = build
        .workspace
        .parent()
        .ok_or_else(|| tool("Missing scratch root"))?;
    let allowed = [private, sdk.as_path()];
    let bin = build.workspace.join("bazel-bin/app");
    let unit = data.join(name);
    fresh(&unit)?;
    materialize(&bin.join(name), &unit.join(name), &allowed, control)?;
    let dir = format!("{name}.runfiles");
    let output = unit.join(&dir);
    fresh(&output)?;
    for item in fs::read_dir(bin.join(dir)).map_err(tool)? {
        let item = item.map_err(tool)?;
        let repo = item
            .file_name()
            .into_string()
            .map_err(|_| tool("Invalid runfiles repository"))?;
        // Rattle's launcher addresses its files directly, relative to _main.
        if matches!(repo.as_str(), "MANIFEST" | "_repo_mapping") {
            continue;
        }
        require(
            repo == "_main" || repo.starts_with("rattle+"),
            "RUNFILES_ORIGIN",
            format!("Unrecognized runfiles repository {repo}"),
        )?;
        materialize(&item.path(), &output.join(repo), &allowed, control)?;
    }
    let exe = output.join("rattle+/rattle");
    require(
        file_digest(&exe).map_err(tool)? == build.compiler_sha256,
        "DEVELOPMENT_COMPILER",
        "Bazel selected a different compiler",
    )?;
    integrity::check_elf(&exe).map_err(tool)?;
    require(
        one(&unit, name)? == one(&output, &format!("_main/app/{name}"))?,
        "DEVELOPMENT_LAUNCHER",
        "Runfiles script differs from the launched target",
    )?;
    let state = bin.join(format!("{name}.state"));
    if state.is_dir() {
        materialize(&state, &unit.join("state"), &allowed, control)
    } else {
        Err(deny(
            "DEVELOPMENT_STATE",
            format!("Missing native trial state for {name}"),
        ))
    }
}

pub(super) fn refresh(
    data: &Path,
    target: &str,
    inputs: &engine::Inputs,
    prepared: &mut Map,
    workspace: &Path,
    control: &Control,
) -> Checks<()> {
    control.check()?;
    let base = format!("{target}/{target}.runfiles/_main/app/");
    for (name, hash) in &inputs["app"] {
        let rel = format!("{base}{name}");
        let Some(old) = prepared.get_mut(&rel) else {
            // The regular target can omit test-only sources and metadata.
            require(
                name != "src/main.rt" && !name.ends_with(".antt"),
                "RUNFILES_SOURCE",
                format!("Missing current {name} in {target}"),
            )?;
            continue;
        };
        if old != hash {
            require(
                name != "BUILD.bazel" && name != target,
                "DEVELOPMENT_DRIFT",
                "Incompatible launcher",
            )?;
            let bytes = read(workspace, &format!("app/{name}"))?;
            require(
                digest(&bytes) == *hash,
                "DEVELOPMENT_DRIFT",
                format!("Changed input {name}"),
            )?;
            put(data, &rel, &bytes)?;
            require(
                one(data, &rel)? == *hash,
                "DEVELOPMENT_DRIFT",
                format!("Incorrect input {name}"),
            )?;
            old.clone_from(hash);
        }
    }
    integrity::check_elf(&data.join(format!("{target}/{target}.runfiles/rattle+/rattle")))
        .map_err(tool)
}
