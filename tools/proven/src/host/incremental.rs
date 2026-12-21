//! Installed diagnostic trials only. Bazel builds the first launcher and
//! runfiles, then the pinned Rattle authoring script checks edited material.
//! The operator's private directory, like the receipt store, is outside the
//! application. Neither build nor any stage of verdict checking reads it.
use super::*;
use build::{Activity, Driver, Output};
use std::os::unix::fs::OpenOptionsExt;

mod capture;
mod evidence;
mod immutable;

pub(super) fn check(
    driver: &Driver<'_>,
    run: &mut Run,
    only: Option<&str>,
) -> Checks<engine::Development> {
    let source = run.directory.join("generated");
    match driver.drive(run, "check", &source, Activity::Development(only))? {
        Output::Development(d) => Ok(d),
        _ => Err(tool("Expected development result")),
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Seal {
    key: String,
    origins: Map,
    files: Map,
}

pub(super) struct Session {
    _lock: fs::File,
    root: PathBuf,
    data: PathBuf,
    key: String,
    previous: Seal,
    miss: Option<&'static str>,
    prepared: Map,
}

fn targets(name: &str, inputs: &engine::Inputs, only: Option<&str>) -> Vec<String> {
    let tests = inputs["app"].contains_key("src/witnesses.rt");
    let mut list = Vec::new();
    if !tests || !only.is_some_and(|p| p.starts_with("witnesses-")) {
        list.push(format!("{name}.dev"));
    }
    if tests && only.is_none_or(|p| "witnesses-".starts_with(p) || p.starts_with("witnesses-")) {
        list.push(format!("{name}.tests.dev"));
    }
    list
}

fn cache_lock(root: &Path, control: &Control) -> Checks<fs::File> {
    let path = root.join("session.lock");
    require(
        !path.is_symlink(),
        "STATE_LOCK",
        "Indirect development lock",
    )?;
    let file = fs::OpenOptions::new()
        .mode(0o600)
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)
        .map_err(tool)?;
    checked_file(root, "session.lock")?;
    loop {
        control.check()?;
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(fs::TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(25)),
            Err(e) => return Err(tool(e)),
        }
    }
}

fn layout_key(ctx: &Context, inputs: &engine::Inputs) -> Checks<String> {
    // All non-application prerequisites, build rules, and the set of
    // generated files must be identical. Their contents can change only
    // where the actual launcher reads a fresh copy from its runfiles.
    let app = &inputs["app"];
    sha(&(
        "proven.incremental.v1",
        ctx.private_id()?,
        &ctx.sdk,
        &ctx.plan.cli_sha256,
        ctx.program_name()?,
        &inputs["runtime"],
        &app["BUILD.bazel"],
        app.keys().collect::<Vec<_>>(),
    ))
}

fn inspect(root: &Path, key: &str, targets: &[String]) -> Checks<(Seal, Option<&'static str>)> {
    let data_root = root.join("data");
    if !root.join("seal.json").try_exists().map_err(tool)? {
        let miss = if data_root.try_exists().map_err(tool)? {
            "INTERRUPTED"
        } else {
            "EMPTY"
        };
        return Ok((Seal::default(), Some(miss)));
    }
    let previous: Seal = data(root, "seal.json")?;
    direct(&data_root)?;
    require(
        previous.key == key
            && !previous.origins.is_empty()
            && immutable::measure(root, &data_root, Some(&previous.files))? == previous.files,
        "DEVELOPMENT_DRIFT",
        "A measured diagnostic dependency or AnTT cache was changed",
    )?;
    if targets
        .iter()
        .any(|name| !previous.origins.contains_key(name))
    {
        return Ok((Seal::default(), Some("MISSING_UNIT")));
    }
    Ok((previous, None))
}

impl Session {
    pub(super) fn begin(
        ctx: &Context,
        workspace: &Path,
        inputs: &engine::Inputs,
        only: Option<&str>,
        control: &Control,
    ) -> Checks<Self> {
        let key = layout_key(ctx, inputs)?;
        let base = ctx.plan.private.join("development");
        private(&base)?;
        let root = base.join(&key);
        private(&root)?;
        let lock = cache_lock(&root, control)?;
        let data = root.join("data");
        let labels = targets(&ctx.program_name()?, inputs, only);
        let (previous, miss) = inspect(&root, &key, &labels)?;
        // A crash cannot promote partial writes to future cache inputs.
        if root.join("seal.json").try_exists().map_err(tool)? {
            fs::remove_file(checked_file(&root, "seal.json")?).map_err(tool)?;
        }
        let mut prepared = previous.files.clone();
        if miss.is_some() {
            ctx.verify_installed()?;
            if data.try_exists().map_err(tool)? {
                direct(&data)?;
                require(
                    data.is_dir(),
                    "DEVELOPMENT_DRIFT",
                    "Invalid development data root",
                )?;
                fs::remove_dir_all(&data).map_err(tool)?;
            }
            fresh(&data)?;
        } else {
            for target in &labels {
                capture::refresh(&data, target, inputs, &mut prepared, workspace, control)?;
            }
        }
        Ok(Self {
            _lock: lock,
            root,
            data,
            key,
            previous,
            miss,
            prepared,
        })
    }

    pub(super) fn direct(&self) -> Option<&Path> {
        self.miss.is_none().then_some(&self.data)
    }

    pub(super) fn finish(
        self,
        ctx: &Context,
        run: &Run,
        build: &engine::Build<'_>,
        trial: &engine::Development,
        control: &Control,
    ) -> Checks<()> {
        control.check()?;
        if trial.attempts.is_empty() || trial.status == engine::DevStatus::Error {
            // A tool failure or unlaunched trial has no transferable state.
            return Ok(());
        }
        let labels = targets(build.name, build.inputs, trial.only.as_deref());
        let mut origins = self.previous.origins.clone();
        let mut used = Vec::new();
        for (target, attempts) in labels
            .iter()
            .zip([&trial.attempts, &trial.validation_attempts])
        {
            if attempts.is_empty() {
                break;
            }
            if self.miss.is_some() {
                capture::import(ctx, build, target, &self.data, control)?;
            }
            origins.insert(target.clone(), run.id().into());
            used.push((target, attempts));
        }
        let files = immutable::measure(
            &self.root,
            &self.data,
            self.miss.is_none().then_some(&self.prepared),
        )?;
        if self.miss.is_none() {
            require(
                capture::static_files(&self.prepared) == capture::static_files(&files),
                "DEVELOPMENT_DRIFT",
                "A launcher or dependency changed in the course of a trial",
            )?;
        }
        let mut units = Vec::new();
        for (target, attempts) in used {
            units.push(evidence::unit(&self, build, &files, target, attempts)?);
        }
        let (sdk, lock) = ctx.sdk.as_ref().ok_or_else(|| tool("Missing SDK"))?;
        // A warm diagnostic may use this process's revalidated SDK images.
        // Cold runs and ordinary installations retain their full input scan.
        match ctx.custody.as_deref() {
            Some(session) if session.is_sealed() && self.miss.is_none() => {
                session.verify_development(sdk, lock)
            }
            _ => integrity::Manifest::verify_development(sdk, lock),
        }
        .map_err(|e| deny("SDK_PIN", e.to_string()))?;
        control.check()?;
        json(
            &run.directory,
            "check/incremental.json",
            &json!({
                "format":"proven.incremental.v1","cacheKey":self.key,"runId":run.id(),
                "originRunId": self.previous.origins.get(&labels[0]),
                "sourceSha256":ctx.source_id()?,"cliSha256":ctx.plan.cli_sha256,
                "sdkSha256":lock,"compilerSha256":build.compiler_sha256,
                "mode":if self.miss.is_some(){"COLD"}else{"WARM"},"missReason":self.miss,
                "complete":false,"strict":false,"units":units
            }),
        )?;
        run.remeasure(ctx)?;
        control.check()?;
        json(
            &self.root,
            "seal.json",
            &Seal {
                key: self.key,
                origins,
                files,
            },
        )
    }
}
