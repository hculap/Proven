//! Verification authority is supplied by the isolated operator. The two
//! environment entries are *host configuration*, never accepted over MCP,
//! forwarded to children, loaded from dotenv or read from project files.
//! Only the protected CI process can issue a CI result.
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

pub const LIBRARY: &[u8] = include_bytes!("../../../../toolchain/library.lock.json");
const CHECKER: &[u8] = include_bytes!("../../../../toolchain/cycle/acceptance.lock.json");

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Prepared {
    pub bazel: PathBuf,
    pub bazel_sha256: String,
    pub upstream: PathBuf,
    pub repository_cache: PathBuf,
    pub cache: Option<PathBuf>,
    pub cache_inputs: Map,
    pub archive_sha256: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Plan {
    pub schema_version: u8,
    pub application: PathBuf,
    pub private: PathBuf,
    pub bundle: PathBuf,
    pub bundle_files: Map,
    pub rules: String,
    pub reviewed: Map,
    pub revision: String,
    pub image: String,
    pub cli_sha256: String,
    pub mcp: BTreeSet<String>,
    pub timeout_seconds: u64,
    pub active: bool,
    #[serde(default)]
    pub development_only: bool,
    pub prepared: Option<Prepared>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Review {
    pub project: String,
    pub profile: String,
    pub baseline: String,
    #[serde(default)]
    pub parents: Vec<String>,
    #[serde(default)]
    pub added: BTreeSet<String>,
    pub publication: String,
    pub reference: String,
    pub writable: BTreeSet<String>,
    #[serde(default)]
    pub approved_edits: Vec<Map>,
    pub required: Vec<u64>,
    pub b15: bool,
    pub tests: String,
    pub mutations: String,
    pub claims: String,
    #[serde(default)]
    pub operator: Option<String>,
}

pub struct Context {
    pub plan: Plan,
    pub rules: Review,
    pub app: PathBuf,
    pub source_root: PathBuf,
    pub authority: String,
    pub baseline: PathBuf,
    pub checked: Map,
    pub sdk: Option<(PathBuf, String)>,
    pub(super) custody: Option<std::sync::Arc<integrity::resident::Session>>,
    pub exe: PathBuf,
    pub checker: ck::Controller,
    pub parent_roots: Vec<PathBuf>,
    pub invocation: String,
    pub start: Instant,
    pub started: u64,
    pub control_path: Option<PathBuf>,
    pub sources: Map,
    pub path_root: PathBuf,
    /// Whether an installed review accepted a machine that has other network
    /// interfaces than loopback, at the start or in a later decision. Replies
    /// and runs say so.
    pub(super) networked: AtomicBool,
}

fn refusal(trigger: &str) -> Vec<Diagnostic> {
    deny(
        "OPERATOR_REQUIRED",
        format!(
            "Missing or invalid external review ({trigger}). Use the installed SDK starter or the isolated operator's reviewed project."
        ),
    )
}

fn dir(path: &Path) -> Checks<()> {
    require(
        path.is_absolute() && path.is_dir(),
        "BAD_ROOT",
        format!("Expected an absolute directory at {}", path.display()),
    )?;
    direct(path)
}

/// The x86-64-v3 processor features that the SDK's programs use.
const FEATURES: [&str; 12] = [
    "avx", "avx2", "bmi1", "bmi2", "f16c", "fma", "movbe", "abm", "sse4_2", "popcnt", "cx16",
    "lahf_lm",
];

/// Why this machine cannot run the SDK's programs, if it cannot.
fn unsupported() -> Option<String> {
    let (system, processor) = (std::env::consts::OS, std::env::consts::ARCH);
    if (system, processor) != ("linux", "x86_64") {
        return Some(format!("this is {system} on {processor}"));
    }
    match fs::read_to_string("/proc/cpuinfo") {
        Ok(info) => lacking(&info),
        Err(error) => Some(format!("/proc/cpuinfo is unreadable ({error})")),
    }
}

fn lacking(info: &str) -> Option<String> {
    let flags = info
        .lines()
        .find(|line| line.starts_with("flags"))
        .unwrap_or("")
        .split_ascii_whitespace()
        .collect::<BTreeSet<_>>();
    let missing = FEATURES
        .into_iter()
        .filter(|feature| !flags.contains(feature))
        .collect::<Vec<_>>();
    (!missing.is_empty()).then(|| format!("this processor lacks {}", missing.join(", ")))
}

/// Whether this machine has other network interfaces than loopback now.
fn networked() -> bool {
    !fs::read_to_string("/proc/net/dev").is_ok_and(|devices| secluded(&devices))
}

/// Whether loopback is the only network interface.
fn secluded(devices: &str) -> bool {
    devices
        .lines()
        .skip(2)
        .filter_map(|line| line.split_once(':'))
        .map(|(name, _)| name.trim())
        .eq(["lo"])
}

/// The policy of an installed SDK accepts an ordinary machine. Its tools are
/// told to download nothing, and a checked program listens only on 127.0.0.1.
/// An operator's grant needs a guest without other networks.
fn admissible(unsupported: Option<String>, granted: bool, networked: bool) -> Checks<()> {
    if let Some(reason) = unsupported {
        return Err(vec![Diagnostic::error(
            3,
            "policy",
            "UNSUPPORTED_MACHINE",
            format!("Proven needs x86-64-v3 Linux with AVX2, but {reason}"),
            "Use an x86-64 Linux machine with AVX2, for example a cloud server.",
        )]);
    }
    require(
        !granted || !networked,
        "ISOLATION",
        "An external grant needs an isolated Linux guest with only the loopback interface",
    )
}

type HostPlan = (Plan, String, Option<PathBuf>, Option<(PathBuf, String)>);
fn host_plan(
    app: &Path,
    exe: &Path,
    diagnostic: bool,
    custody: Option<&integrity::resident::Session>,
    poll: engine::Poll<'_>,
) -> Checks<HostPlan> {
    let hash = std::env::var("PROVEN_AUTHORITY_SHA256");
    let path = std::env::var_os("PROVEN_AUTHORITY").map(PathBuf::from);
    if let Some(session) = custody {
        require(
            (!diagnostic || session.is_sealed())
                && path.is_none()
                && std::env::var_os("PROVEN_AUTHORITY_SHA256").is_none()
                && option_env!("PROVEN_SDK_DIGEST").is_some(),
            "SDK_MODE",
            "Resident verification requires the installed policy",
        )?;
    }
    let sdk = if let Some(lock) = option_env!("PROVEN_SDK_DIGEST") {
        let root = exe
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| refusal("SDK path"))?;
        require(
            root.join("bin/proven") == exe,
            "CLI_LOCATION",
            "The installed executable was moved",
        )?;
        if let Some(session) = custody {
            if diagnostic {
                session.verify_development(root, lock)
            } else {
                session.verify(root, lock).map(drop)
            }
        } else if diagnostic {
            integrity::Manifest::verify_development(root, lock)
        } else {
            integrity::Manifest::verify_controlled(root, lock, poll).map(drop)
        }
        .map_err(|e| deny("SDK_PIN", e.to_string()))?;
        Some((root.to_owned(), lock.to_owned()))
    } else {
        None
    };
    if path.is_none() && hash.is_err() {
        let (root, lock) = sdk
            .as_ref()
            .ok_or_else(|| refusal("no installed trust anchor"))?;
        let plan = installed(root, lock, app, exe, custody)?;
        return Ok((plan, lock.clone(), None, sdk));
    }
    let path = path.ok_or_else(|| refusal("grant path"))?;
    let hash = hash.map_err(|_| refusal("grant digest"))?;
    direct(&path)?;
    require(
        path.is_absolute()
            && path.is_file()
            && !path.starts_with(app)
            && file_digest(&path).map_err(tool)? == hash,
        "GRANT_DRIFT",
        "External grant is missing, indirect or changed",
    )?;
    let bytes = fs::read(&path).map_err(tool)?;
    require(
        digest(&bytes) == hash,
        "GRANT_DRIFT",
        "External grant changed during measurement",
    )?;
    let plan: Plan =
        serde_json::from_slice(&bytes).map_err(|e| deny("GRANT_FORMAT", e.to_string()))?;
    require(
        plan.prepared.is_some() == sdk.is_none(),
        "SDK_MODE",
        "The grant cannot override the installed toolchain",
    )?;
    Ok((plan, hash, Some(path), sdk))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Distribution {
    revision: String,
    image: String,
    starter: String,
    policies: Vec<String>,
}

pub(super) fn running_cli(
    exe: &Path,
    custody: Option<&integrity::resident::Session>,
) -> Checks<String> {
    match custody.filter(|session| session.is_sealed()) {
        Some(session) => session
            .measured_cli(exe)
            .map_err(|e| deny("CLI_DRIFT", e.to_string())),
        None => file_digest(exe).map_err(tool),
    }
}

pub(super) struct SealedBundle<'a> {
    session: &'a integrity::resident::Session,
    root: &'a Path,
    pin: &'a str,
}

/// An installed CLI can also receive an external operator grant. Any
/// bundle outside the measured share directory keeps the physical walk.
pub(super) fn sealed_bundle<'a>(
    bundle: &Path,
    sdk: Option<&'a (PathBuf, String)>,
    custody: Option<&'a integrity::resident::Session>,
) -> Option<SealedBundle<'a>> {
    let (root, pin) = sdk?;
    let session = custody.filter(|s| s.is_sealed())?;
    (root.join("share").as_os_str() == bundle.as_os_str()).then_some(SealedBundle {
        session,
        root,
        pin,
    })
}

pub(super) fn check_bundle(
    bundle: &Path,
    expected: &Map,
    sealed: Option<SealedBundle<'_>>,
    reason: &str,
) -> Checks<()> {
    let compare = |observed: Map| require(&observed == expected, "TRUSTED_INPUT", reason);
    let Some(SealedBundle { session, root, pin }) = sealed else {
        return compare(snapshot(bundle, &[])?);
    };
    session
        .check_bundle(root, pin, bundle, |measure| {
            checked_file(root, integrity::MANIFEST)?;
            let observed = inventory_with(bundle, &[], |path, name, meta| {
                measure(path, name, meta).map_err(tool)
            })?;
            require(
                !observed.is_empty(),
                "EMPTY_SNAPSHOT",
                format!("No files under {}", bundle.display()),
            )?;
            compare(observed)
        })
        .map_err(|e| deny("SDK_DRIFT", e.to_string()))?
}

fn installed(
    root: &Path,
    lock: &str,
    app: &Path,
    exe: &Path,
    custody: Option<&integrity::resident::Session>,
) -> Checks<Plan> {
    let bundle = root.join("share");
    let dist: Distribution = data(&bundle, "projects.json")?;
    relative(&dist.starter)?;
    let private = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
        .ok_or_else(|| refusal("private home"))?;
    require(
        private.is_absolute() && !private.starts_with(app),
        "PRIVATE_HOME",
        "Choose a private cache directory outside the project",
    )?;
    if !private.is_dir() {
        fresh(&private)?;
    }
    dir(&private)?;
    let base = private.join("proven");
    files::private(&base)?;
    let key = sha(&(app, lock))?;
    let state = base.join(key);
    files::private(&state)?;
    let actual = if app.is_dir() {
        project_files(app)?
    } else {
        Map::new()
    };
    let mut selected = None;
    for name in &dist.policies {
        let rule: Review = data(&bundle, name)?;
        relative(&rule.baseline)?;
        let frozen = snapshot(&bundle.join(&rule.baseline), &[])?;
        let equal = frozen == actual;
        // A pre-reviewed edit applies only to its own baseline. Even a
        // partial match cannot carry an unrelated change into the grant.
        for edit in &rule.approved_edits {
            require(
                !edit.is_empty()
                    && edit
                        .keys()
                        .all(|k| rule.writable.contains(k) && frozen.contains_key(k)),
                "INVALID_REVIEW",
                "Only an explicitly writable file may be pre-reviewed",
            )?;
            let mut candidate = frozen.clone();
            candidate.extend(edit.clone());
            if candidate == actual {
                selected = Some((name.clone(), candidate));
                break;
            }
        }
        if selected.as_ref().is_some_and(|(key, _)| key == name) {
            break;
        }
        if equal || rule.baseline == dist.starter && selected.is_none() {
            selected = Some((name.clone(), frozen));
        }
        if equal {
            break;
        }
    }
    let (rules, reviewed) = selected.ok_or_else(|| refusal("starter"))?;
    Ok(Plan {
        schema_version: 1,
        application: app.to_owned(),
        private: state,
        bundle_files: snapshot(&bundle, &[])?,
        bundle,
        rules,
        reviewed,
        revision: dist.revision,
        image: dist.image,
        cli_sha256: running_cli(exe, custody)?,
        mcp: BTreeSet::new(),
        timeout_seconds: 10800,
        active: true,
        development_only: false,
        prepared: None,
    })
}

impl Context {
    pub(super) fn verify_installed(&self) -> Checks<()> {
        let (root, pin) = self
            .sdk
            .as_ref()
            .ok_or_else(|| tool("Missing installed SDK"))?;
        if let Some(session) = self.custody.as_ref().filter(|s| s.is_sealed()) {
            session.verify(root, pin).map(drop)
        } else {
            integrity::Manifest::verify(root, pin).map(drop)
        }
        .map_err(|e| deny("SDK_PIN", e.to_string()))
    }

    pub fn open(path: &Path) -> Checks<Self> {
        Self::resolve(path, false, false, None, &|| Ok(()))
    }
    /// The full opening of a development session. An edit or a signal ends
    /// it early through the callback, because it reads the whole SDK.
    pub(super) fn open_watched(
        path: &Path,
        custody: Option<std::sync::Arc<integrity::resident::Session>>,
        poll: engine::Poll<'_>,
    ) -> Checks<Self> {
        Self::resolve(path, false, false, custody, poll)
    }
    pub fn diagnostic(path: &Path) -> Checks<Self> {
        Self::resolve(path, false, true, None, &|| Ok(()))
    }
    /// The diagnostic scope for an unverified preview. The compiler, tools
    /// and policy are measured again, the rest of the SDK is not.
    pub(super) fn open_preview(
        path: &Path,
        custody: Option<std::sync::Arc<integrity::resident::Session>>,
    ) -> Checks<Self> {
        Self::resolve(path, false, true, custody, &|| Ok(()))
    }
    pub fn create(path: &Path) -> Checks<Self> {
        Self::resolve(path, true, false, None, &|| Ok(()))
    }
    fn resolve(
        path: &Path,
        creation: bool,
        diagnostic: bool,
        custody: Option<std::sync::Arc<integrity::resident::Session>>,
        poll: engine::Poll<'_>,
    ) -> Checks<Self> {
        let start = Instant::now();
        let custody = match custody {
            Some(session) => Some(session),
            None => integrity::resident::Session::sealed()
                .map_err(|e| deny("SDK_MODE", e.to_string()))?
                .map(std::sync::Arc::new),
        };
        let started = now()?;
        let app = if creation {
            let parent = path.parent().ok_or_else(|| refusal("starter path"))?;
            dir(parent)?;
            require(
                !path.try_exists().map_err(tool)? && !path.is_symlink(),
                "COLLISION",
                format!("Destination already exists: {}", path.display()),
            )?;
            path.to_owned()
        } else {
            direct(path)?;
            let root = path.canonicalize().map_err(tool)?;
            dir(&root)?;
            root
        };
        require(
            app.parent().is_some(),
            "PROJECT_PATH",
            "An application cannot occupy the root filesystem",
        )?;
        let exe = std::env::current_exe().map_err(tool)?;
        direct(&exe)?;
        let (plan, authority, control_path, sdk) =
            host_plan(&app, &exe, diagnostic, custody.as_deref(), poll)?;
        require(
            plan.schema_version == 1
                && plan.application == app
                && plan.active
                && plan.revision.len() == 40
                && plan.revision.bytes().all(|b| b.is_ascii_hexdigit())
                && !plan.image.is_empty()
                && plan.timeout_seconds > 0
                && plan.cli_sha256 == running_cli(&exe, custody.as_deref())?,
            "GRANT_IDENTITY",
            "Grant, project, revision, CLI or activation does not match the operator",
        )?;
        dir(&plan.bundle)?;
        dir(&plan.private)?;
        private(&plan.private)?;
        require(
            !plan.bundle.starts_with(&app)
                && !app.starts_with(&plan.bundle)
                && !plan.private.starts_with(&app)
                && !app.starts_with(&plan.private)
                && !plan.private.starts_with(&plan.bundle)
                && !plan.bundle.starts_with(&plan.private),
            "AUTHORITY_LOCATION",
            "Operator state, authority and project roots must be disjoint",
        )?;
        check_bundle(
            &plan.bundle,
            &plan.bundle_files,
            sealed_bundle(&plan.bundle, sdk.as_ref(), custody.as_deref()),
            "The protected inputs changed",
        )?;
        let rules: Review = data(&plan.bundle, &plan.rules)?;
        for path in [
            &rules.baseline,
            &rules.publication,
            &rules.reference,
            &rules.claims,
            &rules.tests,
            &rules.mutations,
        ] {
            relative(path)?;
        }
        require(
            rules.parents.len() == rules.added.len()
                && !rules.project.is_empty()
                && safe_name(&rules.project)
                && safe_name(&rules.profile)
                && if plan.development_only {
                    sdk.is_some()
                        && rules.profile == "general-v1"
                        && !rules.b15
                        && rules.required.is_empty()
                        && rules.operator.is_none()
                        && plan.mcp.iter().all(|capability| capability == "check")
                } else {
                    rules.b15 || !rules.required.is_empty()
                }
                && rules.required.iter().all(|n| *n > 1000)
                && rules.required.windows(2).all(|p| p[0] < p[1]),
            "INVALID_SCOPE",
            "Invalid review profile",
        )?;
        let baseline = plan.bundle.join(&rules.baseline);
        let checked = snapshot(&baseline, &[])?;
        let mut parent_roots = Vec::new();
        for path in &rules.parents {
            relative(path)?;
            let dir = plan.bundle.join(path);
            snapshot(&dir, &[])?;
            parent_roots.push(dir);
        }
        let lock: Value = serde_json::from_slice(CHECKER).map_err(tool)?;
        let pin = ck::CheckerPin::from_binding(
            checked_file(&plan.bundle, "checker/program")?,
            ck::Digest::parse(
                lock["bindingSha256"]
                    .as_str()
                    .ok_or_else(|| refusal("checker"))?,
            )
            .map_err(tool)?,
            &read(&plan.bundle, "checker/binding.json")?,
        )
        .map_err(|e| deny("CHECKER_PIN", e.to_string()))?;
        let state = plan.private.join("checker");
        private(&state)?;
        let checker = ck::Controller::open(pin, &state, Duration::from_secs(30))
            .map_err(|e| deny("CHECKER_UNAVAILABLE", e.to_string()))?;
        let source_root = if creation {
            baseline.clone()
        } else {
            app.clone()
        };
        let sources = project_files(&source_root)?;
        let path_root = app.join("out");
        if path_root.try_exists().map_err(tool)? {
            dir(&path_root)?;
        }
        Ok(Self {
            plan,
            rules,
            app,
            source_root,
            authority,
            baseline,
            checked,
            sdk,
            custody,
            exe,
            checker,
            parent_roots,
            invocation: unique()?,
            start,
            started,
            networked: AtomicBool::new(control_path.is_none() && networked()),
            control_path,
            sources,
            path_root,
        })
    }

    /// Whether this machine may execute anything under the selected policy.
    /// The checker receives the answer as its isolation input. An interface
    /// can appear while a command works, so every decision measures again.
    pub(super) fn admit_machine(&self) -> Checks<()> {
        let (granted, networked) = (self.control_path.is_some(), networked());
        if networked && !granted {
            self.networked.store(true, Ordering::Relaxed);
        }
        admissible(unsupported(), granted, networked)
    }

    /// Whether any decision so far accepted a machine with a network.
    pub(super) fn networked(&self) -> bool {
        self.networked.load(Ordering::Relaxed)
    }

    /// Whether the installed SDK has no review for this exact source. Such
    /// a source can be shown. It can never be proved or published.
    /// An external grant names its own source and has no such exception.
    pub(super) fn unreviewed(&self) -> bool {
        self.control_path.is_none() && self.sources != self.plan.reviewed
    }

    pub fn access(&self) -> Checks<interface::Access> {
        let mut access =
            interface::Access::read_only(self.rules.project.clone(), self.source_id()?)
                .with_timeout(Duration::from_secs(self.plan.timeout_seconds));
        for command in &self.plan.mcp {
            access = access.allow(match command.as_str() {
                "check" => interface::Permission::Check,
                "prove" => interface::Permission::Prove,
                "test" => interface::Permission::Test,
                "mutate" => interface::Permission::Mutate,
                _ => return Err(deny("UNKNOWN_GRANT", "Unsupported MCP capability")),
            });
        }
        Ok(access)
    }
    pub fn source_id(&self) -> Checks<String> {
        self.source_id_for(&self.sources)
    }

    pub(super) fn source_id_for(&self, sources: &Map) -> Checks<String> {
        sha(&(
            &self.rules.project,
            &self.rules.profile,
            sources,
            &self.plan.bundle_files,
            &self.plan.revision,
            &self.plan.cli_sha256,
        ))
    }

    pub fn world_inputs(&self, source: &Map, generated: Option<&Map>) -> Checks<Map> {
        let mut files = Map::new();
        prefix(&mut files, "project", source)?;
        prefix(&mut files, "authority", &self.plan.bundle_files)?;
        if let Some(outputs) = generated {
            prefix(&mut files, "generated", outputs)?;
        } else {
            files.insert("scope/generated-absent".into(), digest(b"source only"));
        }
        files.insert("toolchain/cli".into(), self.plan.cli_sha256.clone());
        if self.plan.development_only {
            files.insert(
                "scope/development-only".into(),
                digest(b"no verdict or publication"),
            );
        }
        files.insert(
            "toolchain/settings".into(),
            sha(&(
                &self.plan.image,
                &self.plan.revision,
                &self.rules,
                &self.plan.mcp,
                self.plan.timeout_seconds,
            ))?,
        );
        files.insert("toolchain/library.lock.json".into(), digest(LIBRARY));
        files.insert("toolchain/acceptance.lock.json".into(), digest(CHECKER));
        if let Some((_, hash)) = &self.sdk {
            files.insert("toolchain/sdk.lock.json".into(), hash.clone());
        }
        if let Some(tools) = &self.plan.prepared {
            files.insert("toolchain/bazel".into(), tools.bazel_sha256.clone());
            files.insert(
                "toolchain/cache".into(),
                sha(&(&tools.cache_inputs, &tools.archive_sha256))?,
            );
        }
        Ok(files)
    }
}

#[cfg(test)]
mod bundle_tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn only_an_operators_grant_needs_a_machine_without_a_network() {
        let code = |unsupported: Option<&str>, granted, networked| {
            admissible(unsupported.map(String::from), granted, networked)
                .err()
                .map(|errors| (errors[0].code.clone(), errors[0].exit))
        };
        assert_eq!(code(None, false, false), None);
        assert_eq!(code(None, false, true), None);
        assert_eq!(code(None, true, false), None);
        assert_eq!(code(None, true, true), Some(("ISOLATION".into(), 3)));
        for (granted, networked) in [(false, false), (false, true), (true, false), (true, true)] {
            assert_eq!(
                code(Some("this is linux on aarch64"), granted, networked),
                Some(("UNSUPPORTED_MACHINE".into(), 3))
            );
        }
        let header = "Inter-| Receive\n face |bytes\n";
        assert!(secluded(&format!("{header}    lo: 1 2 3\n")));
        assert!(!secluded(&format!("{header}    lo: 1 2\n  eth0: 0 0\n")));
        assert!(!secluded(&format!("{header}  eth0: 0 0\n")));
        assert!(!secluded(header));
        let every = format!("processor : 0\nflags : fpu {}\n", FEATURES.join(" "));
        assert_eq!(lacking(&every), None);
        assert_eq!(
            lacking(&every.replace(" avx2", "").replace(" bmi2", "")).unwrap(),
            "this processor lacks avx2, bmi2"
        );
        assert!(lacking("Features : asimd").unwrap().contains("avx"));
    }

    #[test]
    fn unsealed_notice_names_never_authorize_cached_bytes() {
        let root = std::env::temp_dir().join(unique().unwrap());
        let bundle = root.join("share");
        let dir = bundle.join("notices/repository/notices");
        fs::create_dir_all(&dir).unwrap();
        let notice = dir.join(digest(b"notice"));
        fs::write(&notice, b"notice").unwrap();
        let expected = snapshot(&bundle, &[]).unwrap();
        let sdk = (root.clone(), digest(b"manifest"));
        let verify = || {
            let sealed = sealed_bundle(&bundle, Some(&sdk), None);
            assert!(sealed.is_none());
            check_bundle(&bundle, &expected, sealed, "changed")
        };
        verify().unwrap();
        let handle = fs::File::open(&notice).unwrap();
        let modified = handle.metadata().unwrap().modified().unwrap();
        fs::write(&notice, b"edited").unwrap();
        handle.set_modified(modified).unwrap();
        for _ in 0..2 {
            assert_eq!(verify().unwrap_err()[0].code, "TRUSTED_INPUT");
        }
        fs::write(&notice, b"notice").unwrap();
        verify().unwrap();
        let extra = bundle.join("extra");
        fs::write(&extra, b"added").unwrap();
        assert_eq!(verify().unwrap_err()[0].code, "TRUSTED_INPUT");
        fs::remove_file(extra).unwrap();
        fs::rename(&notice, root.join("outside")).unwrap();
        symlink(root.join("outside"), &notice).unwrap();
        assert_eq!(verify().unwrap_err()[0].code, "INDIRECT_INPUT");
        fs::remove_file(notice).unwrap();
        assert_eq!(verify().unwrap_err()[0].code, "EMPTY_SNAPSHOT");
        fs::remove_dir_all(root).unwrap();
    }
}
