use super::{
    Build, LinkedProfile, Path, PathBuf, Tools, bad, create, digest, directory, file_digest, fs,
    io, require,
};
use crate::integrity::{BAZEL, Manifest, check_elf};
use std::os::unix::fs::DirBuilderExt;

const RC: &str = include_str!("../../../../.bazelrc");
const MODULE: &str = include_str!("../../../../MODULE.bazel");
const LOCK: &[u8] = include_bytes!("../../../../MODULE.bazel.lock");
const VERSION: &str = include_str!("../../../../.bazelversion");

/// Never interpolate a path with shell or rc option syntax into the rc.
pub(super) fn path(path: &Path) -> io::Result<&str> {
    let text = path.to_str().ok_or_else(|| bad("non-UTF-8 build path"))?;
    require(
        path.is_absolute()
            && !text.chars().any(|c| {
                c.is_control() || c.is_whitespace() || matches!(c, '"' | '\'' | '\\' | '#' | ':')
            }),
        format!("invalid absolute Bazel path {text:?}"),
    )?;
    Ok(text)
}

pub(super) fn direct(dir: &Path) -> io::Result<()> {
    path(dir)?;
    require(
        dir.symlink_metadata()?.is_dir() && dir.canonicalize()? == dir,
        format!("indirect build path {}", dir.display()),
    )
}

fn absent(name: &Path) -> io::Result<()> {
    match name.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
        Ok(_) => Err(bad(format!(
            "unexpected existing artifact {}",
            name.display()
        ))),
    }
}

impl Tools<'_> {
    pub(super) fn bazel(self) -> PathBuf {
        match self {
            Self::Installed { sdk, .. } | Self::Resident { sdk, .. } => sdk.join(BAZEL),
            Self::Prepared { bazel, .. } => bazel.into(),
        }
    }
    fn upstream(self) -> PathBuf {
        match self {
            Self::Installed { sdk, .. } | Self::Resident { sdk, .. } => {
                sdk.join("lib/upstream/rattle")
            }
            Self::Prepared { upstream, .. } => upstream.into(),
        }
    }
    fn repositories(self) -> PathBuf {
        match self {
            Self::Installed { sdk, .. } | Self::Resident { sdk, .. } => sdk.join("lib/repos"),
            Self::Prepared {
                repository_cache, ..
            } => repository_cache.into(),
        }
    }
}

/// Generate this exact file in the approved workspace. The caller supplies
/// the same absolute home and SDK/repository paths for the subsequent build.
pub fn bazelrc(build: &Build<'_>) -> io::Result<String> {
    layout_rc(build.home, build.tools)
}

fn layout_rc(home: &Path, tools: Tools<'_>) -> io::Result<String> {
    let mut text = RC.to_owned();
    if let Tools::Installed { sdk, .. } | Tools::Resident { sdk, .. } = tools {
        text.push_str(&format!("common --repo_env=CC={}/bin/cc\n", path(sdk)?));
    }
    text.push_str(&format!(
        "common --repository_cache={}\ncommon --repo_contents_cache={}/repos\ncommon --repository_disable_download\n",
        path(&tools.repositories())?,path(home)?));
    Ok(text)
}

pub(super) fn verify_workspace(build: &Build<'_>) -> io::Result<()> {
    if let Some(auth) = super::iteration::program(build)? {
        return verify_layout_for(build.workspace, build.home, build.tools, auth.upstream());
    }
    verify_layout(build.workspace, build.home, build.tools)
}

pub(super) fn verify_layout(cwd: &Path, home: &Path, tools: Tools<'_>) -> io::Result<()> {
    verify_layout_for(cwd, home, tools, &tools.upstream())
}

pub(super) fn verify_layout_for(
    cwd: &Path,
    home: &Path,
    tools: Tools<'_>,
    upstream: &Path,
) -> io::Result<()> {
    direct(cwd)?;
    for (name, expected) in [
        (".bazelrc", digest(layout_rc(home, tools)?.as_bytes())),
        (".bazelversion", digest(VERSION.as_bytes())),
        ("MODULE.bazel.lock", digest(LOCK)),
    ] {
        require(
            file_digest(&cwd.join(name))? == expected,
            format!("changed workspace {name}"),
        )?;
    }
    absent(&cwd.join("user.bazelrc"))?;
    let module = cwd.join("MODULE.bazel");
    require(
        module.symlink_metadata()?.is_file(),
        "indirect MODULE.bazel",
    )?;
    let contents = fs::read_to_string(module)?;
    let (begin, end) = MODULE
        .split_once("upstream/rattle")
        .ok_or_else(|| bad("missing module template"))?;
    let target = contents
        .strip_prefix(begin)
        .and_then(|s| s.strip_suffix(end))
        .ok_or_else(|| bad("unexpected module declaration"))?;
    require(
        !target.contains(['"', '\\', '\n', '\r']) && cwd.join(target).canonicalize()? == upstream,
        "module override differs from authenticated Rattle source",
    )
}

pub(super) fn verify_tools(build: &Build<'_>, poll: super::Poll<'_>) -> io::Result<()> {
    let auth = super::iteration::program(build)?;
    let original = auth
        .as_ref()
        .map_or(build.compiler_sha256, |a| a.original());
    let pin = include_str!("../../../../toolchain/pins.env")
        .lines()
        .find_map(|s| s.strip_prefix("BAZEL_SHA256="))
        .ok_or_else(|| bad("missing Bazel pin"))?;
    let origin = match build.tools {
        Tools::Installed {
            sdk,
            manifest_sha256,
        } => {
            direct(sdk)?;
            Some(Manifest::verify_controlled(sdk, manifest_sha256, poll)?.origin)
        }
        Tools::Resident {
            sdk,
            manifest_sha256,
            custody,
        } => {
            direct(sdk)?;
            Some(custody.verify(sdk, manifest_sha256)?)
        }
        Tools::Prepared { bazel_sha256, .. } => {
            require(bazel_sha256 == pin, "unexpected prepared Bazel")?;
            None
        }
    };
    if let Some(origin) = origin {
        require(
            origin.bazel_sha256 == pin && origin.compiler_sha256 == original,
            "SDK and build tool pins disagree",
        )?;
    }
    let upstream = build.tools.upstream();
    direct(&upstream)?;
    direct(&upstream.join("build"))?;
    direct(&build.tools.repositories())?;
    direct(
        &build
            .tools
            .repositories()
            .join("content_addressable/sha256"),
    )?;
    for (program, wanted) in [
        (build.tools.bazel(), pin),
        (upstream.join("build/rattle"), original),
    ] {
        path(&program)?;
        check_elf(&program)?;
        require(
            program.canonicalize()? == program,
            format!("untrusted tool {}", program.display()),
        )?;
        if let Tools::Resident {
            sdk,
            manifest_sha256,
            custody,
        } = build.tools
        {
            custody.check_tool(sdk, manifest_sha256, &program, wanted)?;
        } else {
            require(
                file_digest(&program)? == wanted,
                format!("untrusted tool {}", program.display()),
            )?;
        }
    }
    if let Some(grant) = auth {
        for (path, pin) in [
            (grant.upstream().join("build/rattle"), grant.client()),
            (PathBuf::from(super::peer::dispatch::WORKER), grant.worker()),
        ] {
            check_elf(&path)?;
            require(
                path.canonicalize()? == path && file_digest(&path)? == pin,
                "wrong supplemental tool identity",
            )?;
        }
    }
    Ok(())
}

pub(super) fn preflight(build: &Build<'_>, poll: super::Poll<'_>) -> io::Result<()> {
    require(
        super::iteration::program(build)?.is_none(),
        "worker outside peer invocation",
    )?;
    verify_workspace(build)?;
    verify_tools(build, poll)?;
    let cache = build.cache()?;
    if let Some(dir) = &cache {
        direct(dir)?;
    }
    let mut roots = vec![
        build.workspace.to_owned(),
        build.tools.upstream(),
        build.tools.repositories(),
    ];
    if let Tools::Installed { sdk, .. } | Tools::Resident { sdk, .. } = build.tools {
        roots.push(sdk.to_owned());
    }
    for dir in [build.home, build.evidence] {
        path(dir)?;
        direct(dir.parent().ok_or_else(|| bad("invalid output parent"))?)?;
        absent(dir)?;
    }
    for dir in [Some(build.home), Some(build.evidence), cache.as_deref()]
        .into_iter()
        .flatten()
    {
        require(
            !roots
                .iter()
                .any(|p| p.starts_with(dir) || dir.starts_with(p)),
            "overlapping workspace, SDK, home, evidence or cache",
        )?;
        roots.push(dir.to_owned());
    }
    Ok(())
}

// Bazel owns convenience links. Follow one only into the new HOME's
// private output tree, then read a direct file at its expected location.
pub(super) fn output(build: &Build<'_>, link: &str, suffix: &str) -> io::Result<PathBuf> {
    let target = build.workspace.join(link).canonicalize()?;
    require(
        target.starts_with(build.home.join(".cache/bazel"))
            && target.ends_with(format!("execroot/_main/bazel-out/k8-fastbuild/{suffix}")),
        "Bazel output outside this build",
    )?;
    Ok(target)
}

fn copy(source: &Path, to: &Path) -> io::Result<()> {
    require(
        source.symlink_metadata()?.is_file() && source.canonicalize()? == source,
        "indirect published file",
    )?;
    let mut input = fs::File::open(source)?;
    let mut target = create(to)?;
    io::copy(&mut input, &mut target)?;
    target.sync_data()
}

pub(super) fn no_program(build: &Build<'_>) -> io::Result<()> {
    for suffix in ["", ".verdict", ".verdict.axioms"] {
        absent(
            &build
                .workspace
                .join("bazel-bin/app")
                .join(format!("{}{suffix}", build.name)),
        )?;
    }
    Ok(())
}

/// Only ordinary failure diagnostics use this check. A successful sibling
/// of a failed validation target stays in the disposable private Bazel
/// workspace. Never archive, launch or promote it to a Proven artifact.
pub(super) fn failed_outputs(build: &Build<'_>, sibling: Option<&str>) -> io::Result<()> {
    let Some(expected) = sibling else {
        return no_program(build);
    };
    let dir = output(build, "bazel-bin", "bin")?.join("app");
    direct(&dir)?;
    absent(&dir.join(format!("{}.verdict.axioms", build.name)))?;
    for suffix in ["", ".verdict"] {
        let file = dir.join(format!("{}{suffix}", build.name));
        crate::integrity::check_elf_header(&file)?;
        require(
            file_digest(&file)? == expected,
            "private sibling differs from its verified action",
        )?;
    }
    Ok(())
}

pub(super) fn archive_program(build: &Build<'_>) -> io::Result<()> {
    let source = output(build, "bazel-bin", "bin")?.join("app");
    let folder = build.evidence.join("products");
    directory(&folder)?;
    absent(&source.join(format!("{}.verdict.axioms", build.name)))?;
    for suffix in ["", ".verdict"] {
        let name = format!("{}{suffix}", build.name);
        copy(&source.join(&name), &folder.join(&name))?;
    }
    Ok(())
}

pub(super) fn archive_tests(build: &Build<'_>, profile: &LinkedProfile) -> io::Result<()> {
    let source = output(build, "bazel-testlogs", "testlogs")?;
    let folder = build.evidence.join("testlogs");
    directory(&folder)?;
    for label in profile.test_targets() {
        let package = label.trim_start_matches("//").replace(':', "/");
        let destination = folder.join(&package);
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&destination)?;
        for name in ["test.log", "test.xml"] {
            copy(&source.join(&package).join(name), &destination.join(name))?;
        }
    }
    Ok(())
}
