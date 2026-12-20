//! Combine measured SDK inputs and independently prepared application data.
//! No application controls which files are trusted or which predecessor applies.
use super::*;
use proven::action::binding;
use proven::generation::{Project, Tree, Variant};
use proven::manifest::{Profile, canonical};
use std::os::unix::fs::PermissionsExt;

pub(super) type Payload = BTreeMap<String, Vec<u8>>;
pub(super) struct Checked {
    pub(super) registry: Registry,
    pub(super) share: Map,
    pub(super) extra: Payload,
    pub(super) app: Map,
    pub(super) summary: Value,
}
pub(super) fn check_scope(scope: &Scope) -> Check<()> {
    let draft = scope.kind == Kind::Development;
    let installed = scope.kind == Kind::Installed;
    let rules_key = scope
        .rules
        .strip_prefix("reviews/")
        .and_then(|s| s.strip_suffix(".json"));
    require(
        scope.format == "proven.scope.v1"
            && component(&scope.id)
            && component(&scope.project)
            && component(&scope.profile)
            && rules_key.is_some_and(component)
            && (installed || rules_key == Some(scope.id.as_str()))
            && (installed || draft) == scope.files.is_empty()
            && [
                &scope.sdk_lock_sha256,
                &scope.cli_sha256,
                &scope.intent_sha256,
            ]
            .into_iter()
            .all(|s| is_digest(s))
            && scope.timeout_seconds > 0
            && std::time::Instant::now()
                .checked_add(std::time::Duration::from_secs(scope.timeout_seconds))
                .is_some()
            && (!draft || scope.profile == "general-v1"),
        "SCOPE",
        "Invalid project, identity, timeout, profile, source or policy path",
    )?;
    require(
        no_duplicates(&scope.mcp)
            && scope.mcp.iter().all(|cap| {
                cap == "check" || (!draft && matches!(cap.as_str(), "prove" | "test" | "mutate"))
            }),
        "CAPABILITY",
        "Unsupported, duplicate or unreviewable MCP capability",
    )?;
    require(
        no_duplicates(&scope.editable)
            && scope
                .editable
                .iter()
                .all(|p| policy::allowed_selector(p, scope.kind)),
        "EDIT_SCOPE",
        "Permission outside published author inputs",
    )?;
    for (name, pin) in &scope.files {
        relative(name)?;
        require(
            is_digest(pin)
                && matches!(
                    name.split('/').next(),
                    Some(
                        "reviews"
                            | "claims"
                            | "examples"
                            | "clauses"
                            | "checks"
                            | "mutations"
                            | "references"
                    )
                ),
            "PACKAGE_INPUT",
            name,
        )?;
    }
    Ok(())
}

pub(super) fn sdk(options: &Options, scope: &Scope) -> Check<(Registry, Map)> {
    direct(&options.sdk, true)?;
    let launcher = options.sdk.join(integrity::CLI);
    let lock = options.sdk.join(integrity::MANIFEST);
    direct(&launcher, false)?;
    direct(&lock, false)?;
    integrity::check_elf(&launcher).map_err(|e| deny("SDK_CLI", e))?;
    require(
        integrity::file_digest(&launcher).map_err(host)? == scope.cli_sha256,
        "SDK_CLI",
        "CLI digest changed",
    )?;
    let manifest = integrity::Manifest::verify(&options.sdk, &scope.sdk_lock_sha256)
        .map_err(|e| deny("SDK_LOCK", e))?;
    let mut files = Map::new();
    for (key, row) in manifest.entries {
        if let Some(name) = key.strip_prefix("share/") {
            relative(name)?;
            match row {
                integrity::Entry::File { sha256, .. } => {
                    files.insert(name.into(), sha256);
                }
                integrity::Entry::Directory => {}
                integrity::Entry::Link { .. } => {
                    return Err(deny("SDK_SHARE", "Indirect SDK policy input"));
                }
            }
        }
    }
    let base = options.sdk.join("share");
    require(
        snapshot(&base, false)? == files,
        "SDK_SHARE",
        "Incomplete or changed SDK share",
    )?;
    let registry: Registry = data(&get(&base, &files, "projects.json")?)?;
    let checker_pins: Value = data(include_bytes!(
        "../../../../../toolchain/cycle/acceptance.lock.json"
    ))?;
    relative(&registry.starter)?;
    require(
        !registry.policies.is_empty()
            && no_duplicates(&registry.policies)
            && !registry.image.trim().is_empty()
            && registry.revision == manifest.origin.source_revision
            && files.get("framework/specs/Generality.antt")
                == Some(&digest(include_bytes!(
                    "../../../../../framework/specs/Generality.antt"
                )))
            && files
                .get("checker/program")
                .is_some_and(|pin| checker_pins["programSha256"] == *pin)
            && files
                .get("checker/binding.json")
                .is_some_and(|pin| checker_pins["bindingSha256"] == *pin),
        "SDK_REGISTRY",
        "Missing or mismatched framework, checker or SDK registry",
    )?;
    Ok((registry, files))
}

pub(super) fn scope_files(root: &Path, scope: &Scope, pin: &str) -> Check<()> {
    let mut expected: Map = scope
        .files
        .iter()
        .map(|(k, v)| (format!("bundle/{k}"), v.clone()))
        .collect();
    expected.insert("scope.json".into(), pin.to_owned());
    require(
        snapshot(root, false)? == expected,
        "PACKAGE_DRIFT",
        "Unexpected or changed scope files",
    )
}

fn additive(share: &Map, extra: &Payload) -> Check<()> {
    for name in extra.keys() {
        relative(name)?;
        if let Some(subpath) = name.strip_prefix("examples/") {
            let project = subpath.split('/').next().unwrap_or("");
            let root = format!("examples/{project}/");
            require(
                !share
                    .range(root.clone()..)
                    .next()
                    .is_some_and(|(k, _)| k.starts_with(&root)),
                "EXAMPLE_COLLISION",
                name,
            )?;
        }
        require(
            !share.contains_key(name)
                && name
                    .match_indices('/')
                    .all(|(i, _)| !share.contains_key(&name[..i]))
                && !share
                    .range(format!("{name}/")..)
                    .next()
                    .is_some_and(|(k, _)| k.starts_with(&format!("{name}/"))),
            "SDK_COLLISION",
            name,
        )?;
    }
    Ok(())
}
pub(super) fn generated(tree: &Tree, path: &str) -> Check<Vec<u8>> {
    tree.files
        .get(Path::new(path))
        .cloned()
        .ok_or_else(|| deny("MISSING_GENERATION", path))
}
fn principal(root: &Path, name: &str) -> Check<PathBuf> {
    relative(name)?;
    let path = root.join(name);
    direct(&path, true)?;
    Ok(path)
}
fn baseline_inputs(scope: &Scope, rule: &ReviewRule) -> Check<()> {
    let full = !matches!(scope.kind, Kind::Development);
    let is_extension = scope.kind == Kind::Extension;
    let installed = scope.kind == Kind::Installed;
    require(
        rule.project == scope.project
            && rule.profile == scope.profile
            && !rule.b15
            && rule.operator.is_none()
            && !rule.required.is_empty() == full
            && rule.required.iter().all(|k| *k > 1000)
            && rule.required.windows(2).all(|w| w[0] < w[1])
            && no_duplicates(&rule.writable)
            && rule.writable.iter().all(|p| policy::implementation(p))
            && (!full || scope.editable.iter().all(|p| rule.writable.contains(p)))
            && rule.parents.len() == rule.added.len()
            && !rule.parents.is_empty() == is_extension
            && no_duplicates(&rule.parents)
            && no_duplicates(&rule.added)
            && !rule.parents.contains(&rule.baseline)
            && rule.added.iter().all(|k| proven::manifest::identifier(k))
            && (installed || rule.approved_edits.is_empty()),
        "RULE_SCOPE",
        "The application profile, grant or extension does not match the operator review",
    )?;
    for path in std::iter::once(&rule.baseline).chain(&rule.parents) {
        require(
            path.strip_prefix("examples/").is_some_and(component),
            "INVALID_BASELINE",
            path,
        )?;
    }
    for (name, start) in [
        (&rule.reference, "references/"),
        (&rule.tests, "checks/"),
        (&rule.mutations, "mutations/"),
        (&rule.claims, "claims/"),
    ] {
        relative(name)?;
        require(
            name.strip_prefix(start)
                .is_some_and(|s| s.strip_suffix(".json").is_some_and(component)),
            "REGISTRY_PATH",
            name,
        )?;
    }
    Ok(())
}

fn archive(scope: &Scope, rule: &ReviewRule, extra: &Payload, claims: &Catalogue) -> Check<()> {
    if scope.kind == Kind::Installed {
        return Ok(());
    }
    let mut expected = BTreeSet::from([
        scope.rules.as_str(),
        &rule.claims,
        &rule.reference,
        &rule.tests,
        &rule.mutations,
    ]);
    for p in &claims.properties {
        if p.source.starts_with("clauses/") {
            expected.insert(&p.source);
        } else {
            require(
                p.source.starts_with(&format!("{}/", rule.baseline)),
                "CLAIM_OWNER",
                &p.source,
            )?;
        }
    }
    for key in extra.keys() {
        require(
            expected.contains(key.as_str())
                || std::iter::once(&rule.baseline)
                    .chain(&rule.parents)
                    .any(|dir| key.starts_with(&format!("{dir}/"))),
            "EXTRA_PACKAGE_FILE",
            key,
        )?;
    }
    require(
        expected.iter().all(|k| extra.contains_key(*k)),
        "REVIEW_FILES",
        "Missing independent project metadata",
    )
}

pub(super) fn project(
    options: &Options,
    scope: &Scope,
    approval: Option<&Review>,
) -> Check<Checked> {
    let (registry, share) = sdk(options, scope)?;
    inspect(options, scope, approval, registry, share)
}

pub(super) fn inspect(
    options: &Options,
    scope: &Scope,
    approval: Option<&Review>,
    registry: Registry,
    share: Map,
) -> Check<Checked> {
    let base = options.sdk.join("share");
    let supplements = options.scope.join("bundle");
    let source = options.app.as_path();
    let app = snapshot(source, true)?;
    require(!app.is_empty(), "EMPTY_PROJECT", "No application input")?;
    let installed = scope.kind == Kind::Installed;
    let draft = scope.kind == Kind::Development;
    let mut extra = Payload::new();
    if installed {
        require(
            registry.policies.contains(&scope.rules),
            "INSTALLED_PROFILE",
            "Unknown installed policy",
        )?;
    } else {
        for name in &registry.policies {
            let item: ReviewRule = data(&get(&base, &share, name)?)?;
            require(
                item.project != scope.project && name != &scope.rules,
                "PROJECT_COLLISION",
                "Installed application identity is reserved",
            )?;
        }
        for name in scope.files.keys() {
            let file = supplements.join(name);
            require(
                direct(&file, false)?.permissions().mode() & 0o111 == 0,
                "EXECUTABLE_POLICY",
                name,
            )?;
            extra.insert(name.clone(), get(&supplements, &scope.files, name)?);
        }
        additive(&share, &extra)?;
    }
    let policy_root = if installed { &base } else { &supplements };
    let mut rule: ReviewRule = if draft {
        draft::rule(scope)
    } else {
        data(&get(
            policy_root,
            if installed { &share } else { &scope.files },
            &scope.rules,
        )?)?
    };
    let declaration = if draft {
        source.to_owned()
    } else {
        principal(policy_root, &rule.baseline)?
    };
    let original = if draft {
        subset(&share, &registry.starter)
    } else {
        snapshot(&declaration, false)?
    };
    let edits = policy::edits(scope, &rule, &original, &app, approval)?;
    for path in &edits {
        if app.contains_key(path) {
            policy::examine(path, &get(source, &app, path)?)?;
        }
    }
    for name in [
        "policy/catalogue.json",
        "policy/bindings.json",
        "policy/documentation.json",
        "policy/unit.json",
    ] {
        data::<Value>(&get(source, &app, name)?)?;
    }
    let app_project = Project::load(source, &declaration)?;
    let krate = &app_project.catalogue.crate_name;
    if draft {
        require(
            app_project.ir().profile == Profile::GeneralV1,
            "DRAFT_PROFILE",
            "Only general projects can use development grants",
        )?;
        let state = app_project.ir().state.as_deref().unwrap_or("EmptyState");
        let initial = format!("state/{state}.rt");
        for key in edits.iter().filter(|k| app.contains_key(*k)) {
            if let Some(name) = key
                .strip_prefix("bodies/")
                .and_then(|k| k.strip_suffix(".rt"))
            {
                require(
                    app_project
                        .registry
                        .operations
                        .get(name)
                        .is_some_and(|b| matches!(b.kind, proven::generation::Kind::Handler)),
                    "UNBOUND_HANDLER",
                    key,
                )?;
            }
            if key.starts_with("state/") {
                require(key == &initial, "UNBOUND_STATE", key)?;
            }
        }
        rule.publication = krate.clone();
        rule.writable = app
            .keys()
            .filter(|p| policy::implementation(p) && policy::matches_selector(scope, p))
            .cloned()
            .collect();
    }
    baseline_inputs(scope, &rule)?;
    require(
        rule.publication == *krate && proven::manifest::identifier(krate),
        "CRATE_NAME",
        "Different publication identity",
    )?;
    let predecessors = rule
        .parents
        .iter()
        .map(|path| {
            let root = if subset(&share, path).is_empty() {
                &supplements
            } else {
                &base
            };
            principal(root, path)
        })
        .collect::<Check<Vec<_>>>()?;
    let parents = predecessors
        .iter()
        .map(|p| Project::load(p, p))
        .collect::<Check<Vec<_>>>()?;
    let routes = binding::routes(
        &get(source, &app, "api.toml")?,
        &get(source, &app, "policy/catalogue.json")?,
        &get(source, &app, "policy/bindings.json")?,
    )
    .map_err(|e| deny("BINDING", e))?;
    let tree = app_project.extending(Variant::Production, &parents)?;
    let oas = generated(&tree, "openapi.json")?;
    let instance: Value = data(&generated(&tree, "instance.json")?)?;
    let approved = rule
        .added
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let observed = instance["predecessors"]
        .as_array()
        .ok_or_else(|| deny("EXTENSION", "Missing predecessor array"))?
        .iter()
        .filter_map(|row| row["inserted"].as_str())
        .collect::<BTreeSet<_>>();
    require(
        approved == observed,
        "EXTENSION",
        "Incorrect application predecessor set",
    )?;
    if draft {
        draft::derive(&mut extra, scope, &rule, &app_project, &tree, &app, source)?;
        additive(&share, &extra)?;
    }
    let item = |name: &str| -> Check<Vec<u8>> {
        if installed {
            get(&base, &share, name)
        } else {
            extra
                .get(name)
                .cloned()
                .ok_or_else(|| deny("PACKAGE_FILE", name))
        }
    };
    require(
        item(&rule.reference)? == oas,
        "REFERENCE",
        "Schema bytes conflict with the reviewed operation reference",
    )?;
    let claims: Catalogue = data(&item(&rule.claims)?)?;
    archive(scope, &rule, &extra, &claims)?;
    let ids = policy::rosters(&rule, &item(&rule.tests)?, &item(&rule.mutations)?, draft)?;
    policy::claims(&claims, &routes, &ids, &tree, item, draft)?;
    let summary = json!({
        "kind":scope.kind,"profile":scope.profile,"project":scope.project,"scopeId":scope.id,
        "sourceFiles":app,"changes":edits,"intentSha256":scope.intent_sha256,
        "openapiSha256":digest(&oas),"operations":routes,"permissions":scope.editable,
        "developmentOnly":draft,"mcp":scope.mcp,"timeoutSeconds":scope.timeout_seconds,
        "ownerReview":if approval.is_some() {"INTENT_ONLY"}else{"NOT_ASSESSED"},"assessment":if draft {"DIAGNOSTICS_ONLY_PENDING_REVIEW"}else{"SEPARATE_PROOF_AND_TESTS_REQUIRED"},
        "sdkLockSha256":scope.sdk_lock_sha256,"cliSha256":scope.cli_sha256,
        "sourceRevision":registry.revision,
    });
    require(
        snapshot(source, true)? == app,
        "INPUT_DRIFT",
        "Application changed during static inspection",
    )?;
    Ok(Checked {
        registry,
        share,
        extra,
        app,
        summary,
    })
}

pub(super) fn store<T: Serialize>(out: &mut Payload, path: &str, value: &T) -> Check<()> {
    require(
        out.insert(path.to_owned(), canonical(value).map_err(host)?)
            .is_none(),
        "DUPLICATE_POLICY",
        path,
    )
}
