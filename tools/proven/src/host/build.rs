//! Generate and remeasure the working program and its observed build.
//! A successful build remains private until a positive, bound stage-3
//! decision. An upstream-only cache is restored into fresh writable storage.
use super::*;
use action::binding;
use model::{hash, pin};
use std::os::unix::fs::PermissionsExt;
use store::Proof;
const MODULE: &str = include_str!("../../../../MODULE.bazel");
const LOCK: &[u8] = include_bytes!("../../../../MODULE.bazel.lock");
const VERSION: &str = include_str!("../../../../.bazelversion");

pub(super) struct Scratch(pub(super) PathBuf);
impl Scratch {
    pub(super) fn new(ctx: &Context) -> Checks<Self> {
        let dir = ctx.plan.private.join(unique()?);
        fresh(&dir)?;
        Ok(Self(dir))
    }

    // A successful host operation must finish disposing of its private tree.
    // Earlier failures retain their original diagnostic through Drop.
    fn finish(mut self) -> Checks<()> {
        let path = std::mem::take(&mut self.0);
        remove_scratch(&path).map_err(tool)
    }

    // The mutation suite recognizes a single intentional TIMEOUT. A second
    // error must disqualify that control while preserving the original cause.
    fn rejected(self, mut issues: Vec<Diagnostic>) -> Vec<Diagnostic> {
        if let Err(other) = self.finish() {
            issues.extend(other);
        }
        issues
    }
}

// Bazel seals some directories read-only. Pin each directory while changing
// its mode and walking it, without chmod on a path or a symlink target.
fn unseal(path: &Path) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;
    let before = path.symlink_metadata()?;
    if !before.is_dir() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let directory = fs::File::open(path)?;
    let current = directory.metadata()?;
    if (before.dev(), before.ino()) != (current.dev(), current.ino()) {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    if current.mode() & 0o777 != 0o700 {
        directory.set_permissions(fs::Permissions::from_mode(0o700))?;
    }
    let pinned = format!("/proc/self/fd/{}", directory.as_raw_fd());
    for entry in fs::read_dir(pinned)? {
        let descend = || -> std::io::Result<()> {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                unseal(&entry.path())?;
            }
            Ok(())
        };
        // A stopped action can still be releasing its working directories.
        if let Err(e) = descend()
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(e);
        }
    }
    Ok(())
}

fn remove_scratch(path: &Path) -> std::io::Result<()> {
    use std::io::ErrorKind::{DirectoryNotEmpty, NotFound};
    let mut retries = [10, 20, 40, 80, 160, 320].into_iter();
    loop {
        match unseal(path).and_then(|()| fs::remove_dir_all(path)) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == NotFound && !path.try_exists()? && !path.is_symlink() => {
                return Ok(());
            }
            Err(e) if matches!(e.kind(), NotFound | DirectoryNotEmpty) => {
                let delay = retries.next().ok_or(e)?;
                std::thread::sleep(Duration::from_millis(delay));
            }
            Err(e) => return Err(e),
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty()
            && let Err(e) = remove_scratch(&self.0)
        {
            eprintln!("Scratch cleanup failed: {e}");
        }
    }
}
type Authorized<'a> = Option<&'a engine::peer::ProgramAuthority>;
fn library_bytes(auth: Authorized<'_>) -> &[u8] {
    auth.map_or(policy::LIBRARY, engine::peer::ProgramAuthority::bytes)
}
fn library(auth: Authorized<'_>) -> Checks<Value> {
    serde_json::from_slice(library_bytes(auth)).map_err(tool)
}
fn cache_source(sdk: &Path, auth: Authorized<'_>) -> (PathBuf, &'static str) {
    if let Some(grant) = auth {
        (
            grant.installed_cache().to_owned(),
            "share/locks/worker-cache.json",
        )
    } else {
        (sdk.join("lib/upstream-cache"), "share/locks/cache.json")
    }
}
fn variant(mode: Variant) -> binding::Variant {
    match mode {
        Variant::Production => binding::Variant::Production,
        Variant::Pressure => binding::Variant::Pressure,
        Variant::Counts => binding::Variant::Counts,
    }
}
fn hash_tree(tree: &Tree) -> Checks<Map> {
    tree.files
        .iter()
        .map(|(path, data)| {
            Ok((
                path.to_str()
                    .ok_or_else(|| deny("INPUT_NAME", "Non-UTF-8 generated path"))?
                    .into(),
                digest(data),
            ))
        })
        .collect()
}

// Only the entry-counting test variant adds this typed parameter. Match
// the whole protected declaration, including every contract clause, against
// that exact ABI. The canonical policy and published function stay unchanged.
fn bound_formula(formula: String, operation: &str, mode: Variant) -> String {
    let prefix = format!("#[total]\npub fn {operation}(");
    if mode == Variant::Counts && formula.starts_with(&prefix) {
        formula.replacen(") -> ", ", counters: &mut EntryCounts) -> ", 1)
    } else {
        formula
    }
}

impl Context {
    pub fn sources_tree(&self, input: &Path, mode: Variant) -> Checks<Tree> {
        let project = Project::load(input, &self.baseline)?;
        let parents = self
            .parent_roots
            .iter()
            .map(|root| Project::load(root, root))
            .collect::<Checks<Vec<_>>>()?;
        project.extending(mode, &parents)
    }

    pub fn verify_binding(
        &self,
        root: &Path,
        files: &Map,
        mode: Variant,
    ) -> Checks<binding::Receipt> {
        let routes = self.routes(&self.baseline)?;
        let bodies = self
            .plan
            .reviewed
            .iter()
            .filter(|(p, _)| p.starts_with("bodies/"))
            .map(|(p, h)| (p.clone(), h.clone()))
            .collect();
        let declaration = read(&self.baseline, "api.toml")?;
        let current = binding::audit_variant(
            root,
            &binding::Authority {
                declaration: &declaration,
                files,
                bodies: &bodies,
                routes: &routes,
            },
            variant(mode),
        )
        .map_err(|e| {
            deny(
                &format!("BINDING_{:?}", e.kind).to_ascii_uppercase(),
                e.to_string(),
            )
        })?;
        let app_spec = String::from_utf8(read(root, "app/specs/Lib.antt")?).map_err(tool)?;
        let app_body = String::from_utf8(read(root, "app/src/main.rt")?).map_err(tool)?;
        for c in self.catalogue()?.properties {
            let formula = bound_formula(c.formula(self)?.formula, &c.operation_id, mode);
            require(
                app_spec.matches(&formula).count() + app_body.matches(&formula).count() == 1,
                "CLAUSE_DRIFT",
                format!("No unique reviewed formula for {}", c.key()),
            )?;
        }
        let mut history = Vec::new();
        let mut parents = Vec::new();
        for root in &self.parent_roots {
            let scratch = Scratch::new(self)?;
            let project = Project::load(root, root)?;
            let tree = project.extending(Variant::Production, &parents)?;
            let files = hash_tree(&tree)?;
            tree.write(&scratch.0)?;
            let bodies = snapshot(root, &[])?
                .into_iter()
                .filter(|(p, _)| p.starts_with("bodies/"))
                .collect();
            let routes = self.routes(root)?;
            let declaration = read(root, "api.toml")?;
            let prior = binding::audit(
                &scratch.0,
                &binding::Authority {
                    declaration: &declaration,
                    files: &files,
                    bodies: &bodies,
                    routes: &routes,
                },
            )
            .map_err(|e| deny("HISTORICAL_BINDING", e.to_string()))?;
            prior
                .check_history(&history.iter().collect::<Vec<_>>())
                .map_err(|e| deny("HISTORICAL_BINDING", e.to_string()))?;
            scratch.finish()?;
            parents.push(project);
            history.push(prior);
        }
        current
            .check_history(&history.iter().collect::<Vec<_>>())
            .map_err(|e| deny("HISTORICAL_BINDING", e.to_string()))?;
        let added = current
            .predecessors
            .iter()
            .map(|p| p.inserted.clone())
            .collect::<BTreeSet<_>>();
        require(
            added == self.rules.added,
            "OVERLAY_AUTHORITY",
            "Actual operation insertions differ from approved overlay",
        )?;
        Ok(current)
    }

    pub fn generate(&self, input: &Path, mode: Variant) -> Checks<Tree> {
        let workspace = Scratch::new(self)?;
        let staged = workspace.0.join("approved");
        copy(&self.source_root, &staged, &self.plan.reviewed)?;
        let expected = self.sources_tree(&staged, mode)?;
        let candidate = self.sources_tree(input, mode)?;
        require(
            candidate.files == expected.files,
            "NONDETERMINISM",
            "Generated files differ from independently staged inputs",
        )?;
        let reference = read(&self.plan.bundle, &self.rules.reference)?;
        require(
            expected.files.get(Path::new("openapi.json")) == Some(&reference)
                && expected.files.get(Path::new("app/src/openapi.json")) == Some(&reference),
            "SCHEMA_MISMATCH",
            "Independent OpenAPI reference, generated document and embedded source must agree",
        )?;
        workspace.finish()?;
        Ok(candidate)
    }

    fn tools(&self) -> Checks<(engine::Tools<'_>, PathBuf)> {
        if let Some(t) = &self.plan.prepared {
            Ok((
                engine::Tools::Prepared {
                    bazel: &t.bazel,
                    bazel_sha256: &t.bazel_sha256,
                    upstream: &t.upstream,
                    repository_cache: &t.repository_cache,
                },
                t.upstream.clone(),
            ))
        } else {
            let (sdk, sha) = self
                .sdk
                .as_ref()
                .ok_or_else(|| deny("SDK_PIN", "Missing installed toolchain"))?;
            Ok((
                match &self.custody {
                    Some(session) => engine::Tools::Resident {
                        sdk,
                        manifest_sha256: sha,
                        custody: session,
                    },
                    None => engine::Tools::Installed {
                        sdk,
                        manifest_sha256: sha,
                    },
                },
                sdk.join("lib/upstream/rattle"),
            ))
        }
    }

    fn cache(
        &self,
        auth: Authorized<'_>,
        control: &Control,
    ) -> Checks<Option<(PathBuf, Map, String)>> {
        let expected = library(auth)?["cacheSha256"]
            .as_str()
            .ok_or_else(|| tool("library cache identity"))?
            .to_owned();
        if let Some(prepared) = &self.plan.prepared {
            if let Some(path) = &prepared.cache {
                require(
                    prepared.archive_sha256.as_ref() == Some(&expected)
                        && snapshot_controlled(path, &[], control)? == prepared.cache_inputs,
                    "CACHE_DRIFT",
                    "Prepared cache differs from authenticated capsule",
                )?;
                return Ok(Some((
                    path.clone(),
                    prepared.cache_inputs.clone(),
                    expected,
                )));
            }
            require(
                prepared.cache_inputs.is_empty() && prepared.archive_sha256.is_none(),
                "CACHE_SOURCE",
                "Missing upstream cache",
            )?;
        } else if let Some((sdk, _)) = &self.sdk {
            let (path, manifest) = cache_source(sdk, auth);
            if path.is_dir() {
                let record: Value = data(sdk, manifest)?;
                let inputs = snapshot_controlled(&path, &[], control)?;
                require(
                    record["archiveSha256"] == expected && record["files"] == json!(inputs),
                    "CACHE_DRIFT",
                    "Installed cache was changed",
                )?;
                return Ok(Some((path, inputs, expected)));
            }
        }
        Ok(None)
    }

    fn index(&self, auth: Authorized<'_>) -> Checks<(PathBuf, Map, String)> {
        let (sdk, _) = self.sdk.as_ref().ok_or_else(|| tool("SDK required"))?;
        let (root, manifest) = cache_source(sdk, auth);
        let trusted: Value = data(sdk, manifest)?;
        let expected = library(auth)?["cacheSha256"]
            .as_str()
            .ok_or_else(|| tool("missing cache identity"))?
            .to_owned();
        let from = root.join("ac");
        let files = snapshot(&from, &[])?;
        let map: Map = serde_json::from_value(trusted["files"].clone()).map_err(tool)?;
        let selected: Map = map
            .into_iter()
            .filter_map(|(name, hash)| name.strip_prefix("ac/").map(|k| (k.to_owned(), hash)))
            .collect();
        require(
            trusted["archiveSha256"] == expected && files == selected,
            "CACHE_DRIFT",
            "Changed upstream action index",
        )?;
        Ok((from, files, expected))
    }

    pub fn suites(&self) -> Checks<engine::Suites> {
        let mut suites: engine::Suites = data(&self.baseline, "policy/unit.json")?;
        let shared: engine::Suites = data(&self.plan.bundle, "framework/runtime-tests.json")?;
        require(
            suites.len() == 1
                && shared.len() == 1
                && !suites.contains_key("//runtime:runtime_test"),
            "TEST_SUITE",
            "Malformed protected suite names",
        )?;
        suites.extend(shared);
        Ok(suites)
    }
    pub fn program_name(&self) -> Checks<String> {
        let m: proven::manifest::Catalogue = data(&self.baseline, "policy/catalogue.json")?;
        require(
            m.crate_name == self.rules.publication,
            "PROGRAM_NAME",
            "Different approved publication target",
        )?;
        require(
            proven::manifest::identifier(&m.crate_name),
            "PROGRAM_NAME",
            "Invalid crate identifier",
        )?;
        Ok(m.crate_name)
    }

    fn workspace(
        &self,
        generated: &Path,
        root: &Path,
        auth: Authorized<'_>,
    ) -> Checks<engine::Inputs> {
        fresh(root)?;
        let mut inputs = engine::Inputs::new();
        for (area, path) in [
            ("runtime", self.plan.bundle.join("runtime")),
            ("app", generated.join("app")),
        ] {
            let files = snapshot(&path, &[])?;
            copy(&path, &root.join(area), &files)?;
            inputs.insert(area.to_owned(), files);
        }
        let (_, upstream) = self.tools()?;
        let upstream = auth.map_or(upstream, |a| a.upstream().to_owned());
        let location = upstream
            .to_str()
            .ok_or_else(|| deny("SDK_LOCATION", "Unsupported path"))?;
        write(
            root,
            "MODULE.bazel",
            MODULE.replace("upstream/rattle", location).as_bytes(),
        )?;
        write(root, "MODULE.bazel.lock", LOCK)?;
        write(root, ".bazelversion", VERSION.as_bytes())?;
        Ok(inputs)
    }

    pub fn prepare(&self, run: &mut Run, request: &Request, control: &Control) -> Checks<()> {
        self.validate_review()?;
        let receipt = self.authorize(request, "generate", run.id(), None, control)?;
        run.record(self, &receipt)?;
        let source = run.directory.join("source");
        copy(&self.source_root, &source, &self.plan.reviewed)?;
        let tree = self.generate(&source, Variant::Production)?;
        run.generated(self, tree)?;
        let audit = self.verify_binding(
            &run.directory.join("generated"),
            &run.state.generated,
            Variant::Production,
        )?;
        json(&run.directory, "binding-audit.json", &audit)?;
        json(
            &run.directory,
            "world.json",
            &self.world(&self.baseline, &self.plan.reviewed)?,
        )?;
        Ok(())
    }
}

pub enum Activity<'a> {
    Program,
    Tests,
    DeadlineControl,
    Development(Option<&'a str>),
    Mutant {
        original: &'a engine::Inputs,
        operation: &'a str,
        property: &'a str,
        edit: action::PlannedEdit<'a>,
        expected: &'a [action::ExpectedDiagnostic<'a>],
    },
}
pub enum Output {
    Complete(Box<engine::Run>),
    Development(engine::Development),
}

impl Output {
    pub fn full(self) -> Checks<engine::Run> {
        match self {
            Self::Complete(run) => Ok(*run),
            Self::Development(_) => Err(tool("The verifier returned no full program result")),
        }
    }
}

pub struct Driver<'a> {
    pub ctx: &'a Context,
    pub request: &'a Request,
    pub control: &'a Control,
}

// A caller deadline can expire while the engine is sealing its own timeout.
// The interface owns the rejection, but the child may already have a log.
fn deadline_log(root: &Path, job: &str, log: &Path, issues: &mut [Diagnostic]) {
    use std::io::{BufReader, Read};
    let Some(name) = log.to_str() else { return };
    let relative = format!("{job}/link/{name}");
    let Ok(path) = checked_file(root, &relative) else {
        return;
    };
    let Ok(file) = fs::File::open(path) else {
        return;
    };
    // The launcher opens the log before any bytes arrive. An interrupted
    // command can leave that file empty. Keep the inline diagnostic then.
    let recorded = BufReader::new(file)
        .bytes()
        .map_while(Result::ok)
        .any(|byte| !byte.is_ascii_whitespace() && byte != 0x0b);
    if !recorded {
        return;
    }
    for issue in issues {
        if issue.code == "TIMEOUT" && issue.log_ref.is_none() {
            issue.log_ref = Some(relative.clone());
        }
    }
}

impl Driver<'_> {
    pub fn drive(
        &self,
        run: &mut Run,
        rel: &str,
        source: &Path,
        job: Activity<'_>,
    ) -> Checks<Output> {
        let ctx = self.ctx;
        let measured = snapshot(source, &[])?;
        let gate = ctx.authorize(self.request, rel, run.id(), Some(&measured), self.control)?;
        run.record(ctx, &gate)?;
        let directory = mkdirs(&run.directory, rel)?;
        let staging = Scratch::new(ctx)?;
        let staged = staging.0.join("module");
        let name = ctx.program_name()?;
        let (tools, _) = ctx.tools()?;
        let mut peer = if matches!(job, Activity::Program) && rel == "build" {
            engine::iteration::Workspace::open(tools, &name, &|| self.control.poll())
                .map_err(tool)?
        } else {
            None
        };
        let authority = peer
            .as_ref()
            .map(|_| engine::iteration::authority(tools, &name))
            .transpose()
            .map_err(tool)?
            .flatten();
        let auth = authority.as_ref();
        let inputs = ctx.workspace(source, &staged, auth)?;
        let root = peer
            .as_ref()
            .map(|w| w.module().to_owned())
            .unwrap_or_else(|| staged.clone());
        let mut trial =
            match job {
                Activity::Development(only) if ctx.sdk.is_some() => Some(
                    incremental::Session::begin(ctx, &root, &inputs, only, self.control)?,
                ),
                _ => None,
            };
        let direct = trial.as_ref().and_then(incremental::Session::direct);
        let cache = if direct.is_some() {
            None
        } else if peer.as_ref().is_some_and(|p| p.warm()) {
            Some(ctx.index(auth)?)
        } else {
            ctx.cache(auth, self.control)?
        };
        if let Some((from, files, _)) = &cache {
            let target = peer
                .as_ref()
                .map(|w| w.destination().to_owned())
                .unwrap_or_else(|| staging.0.join("upstream-cache"));
            files::stage_cache(from, &target, files, self.control)?;
            for name in files.keys() {
                let file = target.join(name);
                let access = file.metadata().map_err(tool)?.permissions().mode();
                fs::set_permissions(&file, fs::Permissions::from_mode(access | 0o200))
                    .map_err(tool)?;
            }
        }
        let lock = library(auth)?;
        let home = peer
            .as_ref()
            .map(|w| w.home().to_owned())
            .unwrap_or_else(|| staging.0.join("home"));
        let link = directory.join("link");
        let compiler = lock["compilerSha256"]
            .as_str()
            .ok_or_else(|| tool("missing compiler identity"))?;
        let baseline = if let Activity::Mutant { original, .. } = &job {
            *original
        } else {
            &inputs
        };
        let build = engine::Build {
            workspace: &root,
            home: &home,
            evidence: &link,
            tools,
            name: &name,
            compiler_sha256: compiler,
            library_lock: library_bytes(auth),
            cache_archive_sha256: if direct.is_some() {
                lock["cacheSha256"].as_str()
            } else {
                cache.as_ref().map(|cache| cache.2.as_str())
            },
            inputs: baseline,
        };
        write(
            &staged,
            ".bazelrc",
            engine::bazelrc(&build).map_err(tool)?.as_bytes(),
        )?;
        if let Some(w) = &mut peer {
            w.activate(&build, &staged).map_err(tool)?;
        }
        for name in [
            "MODULE.bazel",
            "MODULE.bazel.lock",
            ".bazelrc",
            ".bazelversion",
        ] {
            write(&directory, name, &read(&root, name)?)?;
        }
        let source_hash = sha(&inputs)?;
        json(
            &directory,
            "request.json",
            &json!({"runId":run.id(),"revision":ctx.plan.revision,
            "project":ctx.rules.project,"profile":ctx.rules.profile,"before":sha(&run.state.inputs)?,
            "generated":sha(&measured)?,"source":source_hash,"root":root,"link":link,
            "compiler":compiler,"name":name,"cache":build.cache_archive_sha256}),
        )?;
        let suites = ctx.suites()?;
        self.control.check()?;
        run.remeasure(ctx)?;
        let watchdog = Instant::now();
        let timing = matches!(job, Activity::DeadlineControl);
        let poll = || {
            self.control.poll()?;
            if timing && watchdog.elapsed() >= Duration::from_secs(8) {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            Ok(())
        };
        let result = match job {
            Activity::Program if peer.is_some() => peer
                .as_mut()
                .ok_or_else(|| tool("lost enrolled workspace"))?
                .compile(&build, &poll)
                .map(Box::new)
                .map(Output::Complete),
            Activity::Development(only) => match direct {
                Some(root) => engine::develop_incremental(&build, root, only, &poll),
                None => engine::develop_controlled(&build, only, &poll),
            }
            .map(Output::Development),
            _ => {
                let task = match job {
                    Activity::Tests => engine::Request::Tests(&suites),
                    Activity::Mutant {
                        operation,
                        property,
                        edit,
                        expected,
                        ..
                    } => engine::Request::Mutation {
                        inputs: &inputs,
                        operation_id: operation,
                        property_id: property,
                        edit,
                        diagnostics: expected,
                    },
                    _ => engine::Request::Program,
                };
                engine::compile_controlled(&build, task, &poll)
                    .map(Box::new)
                    .map(Output::Complete)
            }
        };
        let rechecked = run.remeasure(ctx)?;
        require(
            snapshot(source, &[])? == measured,
            "GENERATION_DRIFT",
            "Build inputs changed inside this invocation",
        )?;
        json(
            &directory,
            "after.json",
            &json!({"runId":run.id(),"inputs":sha(&rechecked)?, "source":source_hash}),
        )?;
        if let Err(mut issues) = self.control.check() {
            if let Err(e) = &result
                && e.timeout
                && let Some(log) = &e.log
            {
                deadline_log(&run.directory, rel, log, &mut issues);
            }
            return Err(staging.rejected(issues));
        }
        match result {
            Ok(ok) => {
                if let (Some(session), Output::Development(d)) = (trial.take(), &ok) {
                    session.finish(ctx, run, &build, d, self.control)?;
                }
                staging.finish()?;
                Ok(ok)
            }
            Err(e) => {
                json(&directory, "rejection.json", &e)?;
                if matches!(job, Activity::Program | Activity::Tests) {
                    let original = engine::program_diagnostics(&build, &e, &poll);
                    // An interrupted check attributes nothing.
                    if let Err(issues) = self.control.check() {
                        return Err(staging.rejected(issues));
                    }
                    if let Some(original) = original {
                        let issues = diagnostics::project(ctx, run, rel, &original)?;
                        if !issues.is_empty() {
                            return Err(staging.rejected(issues));
                        }
                    }
                }
                let log = e
                    .log
                    .as_deref()
                    .map(|p| format!("{rel}/link/{}", p.display()));
                let code = if matches!(e.stage, engine::Stage::Tests) && e.exit_code == Some(3) {
                    5
                } else {
                    6
                };
                let mut d = Diagnostic::error(
                    code,
                    "build",
                    if e.timeout {
                        "TIMEOUT"
                    } else {
                        "BUILD_FAILURE"
                    },
                    e.message,
                    "Inspect the complete build log, target and compiler status before retrying.",
                );
                d.log_ref = log;
                d.facts.extend([
                    format!("stage {:?}", e.stage),
                    format!("status {:?}", e.exit_code),
                ]);
                Err(staging.rejected(vec![d]))
            }
        }
    }
}

pub struct Checked {
    pub program: action::LinkedProgram,
    pub bound: ck::Bound,
    pub evidence: ck::Build,
    pub proof: ck::ProofInputs,
}

fn step<'a>(
    program: &'a action::LinkedProgram,
    mnemonic: &str,
) -> Checks<&'a action::FailureAction> {
    let mut matching = program
        .actions
        .iter()
        .filter(|a| a.target == program.target && a.mnemonic == mnemonic);
    let first = matching
        .next()
        .ok_or_else(|| deny("MISSING_ACTION", format!("No executed {mnemonic} action")))?;
    require(
        matching.next().is_none() && first.exit_code == 0,
        "AMBIGUOUS_ACTION",
        format!("Non-unique or failed {mnemonic}"),
    )?;
    Ok(first)
}

impl Context {
    pub fn replay(
        &self,
        run: &Run,
        rel: &str,
        generated: &Path,
        variant: Variant,
    ) -> Checks<(action::LinkedProgram, binding::Receipt)> {
        relative(rel)?;
        let name = self.program_name()?;
        let root = &run.directory;
        let link = root.join(rel).join("link");
        let meta: Value = data(root, &format!("{rel}/request.json"))?;
        let after: Value = data(root, &format!("{rel}/after.json"))?;
        let initial = sha(&run.state.inputs)?;
        require(
            meta["runId"] == run.id()
                && after["runId"] == run.id()
                && meta["project"] == self.rules.project
                && meta["profile"] == self.rules.profile
                && meta["revision"] == self.plan.revision
                && meta["before"] == initial
                && after["inputs"] == initial
                && meta["name"] == name,
            "OTHER_PROGRAM",
            "Program origin differs from the selected project, input, revision or run",
        )?;
        let scratch = Scratch::new(self)?;
        let (tools, _) = self.tools()?;
        let enrolled = rel == "build"
            && variant == Variant::Production
            && engine::iteration::enrolled(tools, &name).map_err(tool)?;
        let authority = if enrolled {
            engine::iteration::authority(tools, &name).map_err(tool)?
        } else {
            None
        };
        let auth = authority.as_ref();
        let independent = self.workspace(generated, &scratch.0.join("module"), auth)?;
        let files = snapshot(generated, &[])?;
        require(
            meta["generated"] == sha(&files)?,
            "PROGRAM_INPUT",
            "Mismatch with generated file set",
        )?;
        if variant == Variant::Production {
            require(
                files == run.state.generated,
                "OTHER_PROGRAM",
                "Production generation changed",
            )?;
        } else {
            let expected = self.sources_tree(&run.directory.join("source"), variant)?;
            require(
                files == hash_tree(&expected)?,
                "UNAPPROVED_VARIANT",
                "The variant contains unapproved edits",
            )?;
        }
        let receipt = self.verify_binding(generated, &files, variant)?;
        let source = sha(&independent)?;
        let lock = library(auth)?;
        let cache = meta["cache"].as_str();
        require(
            meta["source"] == source
                && after["source"] == source
                && meta["compiler"] == lock["compilerSha256"]
                && (cache.is_none() || cache == lock["cacheSha256"].as_str()),
            "PROGRAM_INPUT",
            "Recorded source or compiler mismatch",
        )?;
        let profile = if let Some(a) = auth {
            a.profile_for(&name, independent.clone())
        } else {
            action::LinkedProfile::pinned(
                &name,
                lock["compilerSha256"]
                    .as_str()
                    .ok_or_else(|| tool("compiler"))?,
                policy::LIBRARY,
                cache,
                independent.clone(),
            )
        }
        .map_err(|e| deny("PROGRAM_PROFILE", e.to_string()))?;
        let worker = Path::new(
            meta["root"]
                .as_str()
                .ok_or_else(|| deny("WORKER_PATH", "Missing original workspace"))?,
        );
        let archive = Path::new(
            meta["link"]
                .as_str()
                .ok_or_else(|| deny("WORKER_PATH", "Missing original link path"))?,
        );
        require(
            (if enrolled {
                worker == Path::new("/work/module")
            } else {
                worker.starts_with(&self.plan.private)
            }) && archive == link,
            "WORKER_PATH",
            "Unauthorized replay paths",
        )?;
        let live = scratch.0.join("module");
        profile
            .verify_inputs(&live, &link)
            .map_err(|e| deny("SOURCE_MISMATCH", e.to_string()))?;
        let program = if enrolled {
            let build = engine::Build {
                workspace: worker,
                home: Path::new("/work/guest/home"),
                evidence: archive,
                tools,
                name: &name,
                compiler_sha256: lock["compilerSha256"]
                    .as_str()
                    .ok_or_else(|| tool("compiler"))?,
                library_lock: library_bytes(auth),
                cache_archive_sha256: cache,
                inputs: &independent,
            };
            engine::iteration::replay(&build, &live)
        } else {
            action::audit_linked(&live, &link, &profile, Some((worker, archive)))
        }
        .map_err(|e| deny("PUBLICATION_DRIFT", e.to_string()))?;
        receipt
            .check_program(&program)
            .map_err(|e| deny("BINDING_DRIFT", e.to_string()))?;
        let recorded: Value = data(&link, "engine.json")?;
        require(
            recorded["kind"] == "BUILT" && recorded["program"] == json!(&program),
            "BUILD_EVIDENCE",
            "Executed production actions differ from the build record",
        )?;
        if !recorded["tests"].is_null() {
            let suites = self.suites()?;
            let tests = action::audit_linked_tests(
                &live,
                &link,
                &profile,
                &program,
                &suites,
                Some((worker, archive)),
            )
            .map_err(|e| deny("TEST_EVIDENCE", e.to_string()))?;
            require(
                recorded["tests"] == json!(tests),
                "TEST_EVIDENCE",
                "Changed test action record",
            )?;
        }
        scratch.finish()?;
        Ok((program, receipt))
    }

    pub fn proof_evidence(
        &self,
        run: &Run,
        rel: &str,
        program: action::LinkedProgram,
        receipt: &binding::Receipt,
        elf: &Path,
        generated: &Map,
    ) -> Checks<Checked> {
        let name = self.program_name()?;
        let root = run.directory.join(rel).join("link");
        let verdict = step(&program, "RattleVerdict")?;
        let publish = step(&program, "RattlePublish")?;
        let theorem = step(&program, "RattleTheorem")?;
        let bodies = step(&program, "RattleBodies")?;
        let output = one(&root, &format!("products/{name}"))?;
        let verdict_file = one(&root, &format!("products/{name}.verdict"))?;
        direct(elf)?;
        let actual = file_digest(elf).map_err(tool)?;
        require(
            verdict.outputs.get(&verdict.output) == Some(&verdict_file)
                && publish.outputs.get(&publish.output) == Some(&output)
                && actual == program.archived_sha256
                && receipt.files == *generated,
            "PAYLOAD_DRIFT",
            "Verdict, publication, generated source or executable identity mismatch",
        )?;
        let seal = ck::Seal {
            verdict: hash(verdict)?,
            publication: hash(publish)?,
            verdict_bytes: pin(verdict_file)?,
            published_bytes: pin(output)?,
            elf: pin(actual)?,
        };
        let primary = generated == &run.state.generated;
        let before = if primary {
            run.state.inputs.clone()
        } else {
            self.world_inputs(&self.sources, Some(generated))?
        };
        let after = if primary {
            run.remeasure(self)?
        } else {
            self.world_inputs(&self.fresh()?, Some(generated))?
        };
        let scope = self.scope(run.id(), &before)?;
        let bound = ck::Bound {
            scope: scope.clone(),
            seal: seal.clone(),
        };
        let world = self.world(&self.baseline, &self.plan.reviewed)?;
        let mut logs = BTreeMap::new();
        let mut obligations = Vec::new();
        let declared = program
            .sources
            .keys()
            .filter(|name| name.starts_with("app/specs/") || name.starts_with("app/proofs/"))
            .collect::<Vec<_>>();
        require(
            declared
                .iter()
                .any(|name| name.ends_with("/Generality.antt"))
                && declared
                    .iter()
                    .any(|name| name.ends_with("/G7Declaration.antt"))
                && declared
                    .iter()
                    .any(|name| name.ends_with("proofs/Lib.antt"))
                && declared.iter().any(|name| name.ends_with("specs/Lib.antt")),
            "PROOF_CLOSURE",
            "Missing checked application, theorem or concrete declaration",
        )?;
        for node in world.protected {
            let structural = node.role == ck::Role::Structural;
            let evidence = hash(&(
                node.role,
                &bound,
                &node,
                &program.sources,
                &program.logs,
                receipt,
                if structural { bodies } else { theorem },
                verdict,
                publish,
            ))?;
            require(
                logs.insert(node.key.clone(), evidence.clone()).is_none(),
                "DUPLICATE_NODE",
                "Non-unique obligation",
            )?;
            obligations.push(ck::Evidence {
                node,
                bound: bound.clone(),
                status: if structural {
                    ck::Status::Structural
                } else {
                    ck::Status::Proved
                },
                full: true,
                executed: true,
                production: true,
                log: Some(evidence),
            });
        }
        let proof = ck::ProofInputs { seal, logs };
        let evidence = ck::Build {
            before: scope,
            after: self.scope(run.id(), &after)?,
            verdict: bound.clone(),
            published: bound.clone(),
            transport: ck::Transport::Native,
            obligations,
        };
        Ok(Checked {
            program,
            bound,
            evidence,
            proof,
        })
    }
}

impl Driver<'_> {
    pub fn attest(
        &self,
        run: &mut Run,
        checked: &Checked,
        step: &str,
        generated: &Map,
    ) -> Checks<String> {
        let receipt = self.ctx.decide(
            gate::Use {
                command: self.request,
                step,
                run: run.id(),
                generated: Some(generated),
                stage: ck::Stage::Prove,
                trusted: ck::TrustedEvidence::Artifact {
                    proof: &checked.proof,
                },
                observed: ck::Observations::Artifact {
                    build: &checked.evidence,
                },
            },
            self.control,
        )?;
        run.record(self.ctx, &receipt)
    }

    pub fn existing(&self, run: &mut Run) -> Checks<Checked> {
        let proof = run
            .state
            .proof
            .as_ref()
            .ok_or_else(|| deny("MISSING_PROOF", "This run has no full checked program"))?;
        let program = run.directory.join(&proof.executable);
        let (actual, binding) = self.ctx.replay(
            run,
            &proof.directory,
            &run.directory.join("generated"),
            Variant::Production,
        )?;
        let checked = self.ctx.proof_evidence(
            run,
            &proof.directory,
            actual,
            &binding,
            &program,
            &run.state.generated,
        )?;
        require(
            checked.bound.seal.elf.as_str() == proof.identity
                && one(&run.directory, &proof.executable)? == proof.identity,
            "ELF_MISMATCH",
            "Unexpected active executable",
        )?;
        let source = run.state.generated.clone();
        self.attest(run, &checked, "use-checked-program", &source)?;
        Ok(checked)
    }

    pub fn prove(&self, run: &mut Run) -> Checks<Checked> {
        self.prove_guarded(run, |_| Ok(()))
            .map(|(checked, ())| checked)
    }

    pub fn prove_guarded<G>(
        &self,
        run: &mut Run,
        before: impl FnOnce(&Run) -> Checks<G>,
    ) -> Checks<(Checked, G)> {
        let start = Instant::now();
        let source = run.directory.join("generated");
        let engine::Run::Built { program, .. } = self
            .drive(run, "build", &source, Activity::Program)?
            .full()?
        else {
            return Err(tool("No production program returned"));
        };
        let ctx = self.ctx;
        let (replay, audit) = ctx.replay(run, "build", &source, Variant::Production)?;
        require(
            hash(&program)? == hash(&replay)?,
            "REPLAY_MISMATCH",
            "Independent action replay mismatch",
        )?;
        let name = ctx.program_name()?;
        let file = format!("build/link/products/{name}");
        let staging = checked_file(&run.directory, &file)?;
        let approved = run.state.generated.clone();
        let checked = ctx.proof_evidence(run, "build", replay, &audit, &staging, &approved)?;
        let guard = before(run)?;
        let receipt = self.attest(run, &checked, "publish-checked-program", &approved)?;
        self.control.check()?;
        run.remeasure(ctx)?;
        let executable = format!("bin/{name}");
        write(&run.directory, &executable, &read(&run.directory, &file)?)?;
        let identity = one(&run.directory, &executable)?;
        require(
            identity == checked.program.archived_sha256,
            "ELF_MISMATCH",
            "Final installed program no longer matches the verdict",
        )?;
        files::executable(&run.directory.join(&executable))?;
        let proof = Proof {
            name,
            directory: "build".into(),
            executable,
            identity,
            receipt,
            elapsed_ms: start.elapsed().as_millis() as u64,
            input_sha256: sha(&run.state.inputs)?,
            status: "PROVED".into(),
        };
        json(&run.directory, "bin/publication.json", &proof)?;
        run.state.proof = Some(proof);
        Ok((checked, guard))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupted_build_discards_private_tree_even_as_actions_disappear() {
        use std::os::unix::fs::symlink;
        use std::sync::{Arc, Barrier};
        let parent = std::env::temp_dir().join(unique().unwrap());
        fresh(&parent).unwrap();
        let outside = mkdirs(&parent, "external").unwrap();
        write(&outside, "sentinel", b"unchanged").unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o750)).unwrap();
        for i in 0..8 {
            let root = mkdirs(&parent, &format!("staged-{i}")).unwrap();
            let scratch = Scratch(root.clone());
            let module = mkdirs(&root, "module").unwrap();
            symlink(&outside, module.join("bazel-testlogs")).unwrap();
            fs::set_permissions(&module, fs::Permissions::from_mode(0o555)).unwrap();
            let jobs = mkdirs(&root, "workers").unwrap();
            for n in 0..256 {
                fs::create_dir(jobs.join(n.to_string())).unwrap();
            }
            let start = Arc::new(Barrier::new(2));
            let gate = Arc::clone(&start);
            let worker = std::thread::spawn(move || {
                gate.wait();
                for n in 0..256 {
                    let _ = fs::remove_dir(jobs.join(n.to_string()));
                }
            });
            start.wait();
            if i % 2 == 0 {
                scratch.finish().unwrap()
            } else {
                drop(scratch)
            }
            worker.join().unwrap();
            assert!(!root.try_exists().unwrap());
            remove_scratch(&root).unwrap();
        }
        let alias = parent.join("alias");
        symlink(&outside, &alias).unwrap();
        assert!(remove_scratch(&alias).is_err());
        let issues = Scratch(alias.clone()).rejected(vec![Diagnostic::error(
            6, "build", "TIMEOUT", "timeout", "inspect",
        )]);
        assert_eq!(issues.len(), 2);
        assert_eq!(issues[0].code, "TIMEOUT");
        assert_eq!(issues[1].code, "HOST_ERROR");
        assert!(alias.is_symlink());
        assert_eq!(
            fs::metadata(&outside).unwrap().permissions().mode() & 0o777,
            0o750
        );
        assert_eq!(fs::read(outside.join("sentinel")).unwrap(), b"unchanged");
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn deadline_refers_only_to_a_captured_private_log() {
        let root = std::env::temp_dir().join(unique().unwrap());
        fresh(&root).unwrap();
        let dir = mkdirs(&root, "build/link").unwrap();
        write(&dir, "graph.log", b"interrupted").unwrap();
        write(&dir, "empty.log", b"").unwrap();
        write(&dir, "blank.log", b"\n \x0b\t\r").unwrap();
        std::os::unix::fs::symlink("graph.log", dir.join("alias.log")).unwrap();
        let mut errors = [
            Diagnostic::error(6, "interface", "TIMEOUT", "timeout", "inspect"),
            Diagnostic::error(6, "interface", "CANCELLED", "cancelled", "inspect"),
        ];
        for name in [
            "missing.log",
            "empty.log",
            "blank.log",
            "../link/graph.log",
            "/graph.log",
            "alias.log",
        ] {
            deadline_log(&root, "build", Path::new(name), &mut errors);
            assert!(errors.iter().all(|d| d.log_ref.is_none()));
        }
        deadline_log(&root, "build", Path::new("graph.log"), &mut errors);
        assert_eq!(errors[0].log_ref.as_deref(), Some("build/link/graph.log"));
        assert_eq!(errors[0].exit, 6);
        assert!(errors[1].log_ref.is_none());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn only_entry_probe_changes_the_reviewed_formals() {
        let declaration =
            "#[total]\npub fn f(s: S, x: X) -> Y\n    ensures valid { specs.Safe result }";
        let probe = "#[total]\npub fn f(s: S, x: X, counters: &mut EntryCounts) -> Y\n    ensures valid { specs.Safe result }";
        for variant in [Variant::Production, Variant::Pressure] {
            assert_eq!(bound_formula(declaration.into(), "f", variant), declaration);
        }
        assert_eq!(
            bound_formula(declaration.into(), "f", Variant::Counts),
            probe
        );
        assert_eq!(
            bound_formula(declaration.into(), "g", Variant::Counts),
            declaration
        );
        assert_ne!(
            bound_formula(declaration.into(), "f", Variant::Counts),
            probe.replace("Safe", "Other")
        );
    }
}
