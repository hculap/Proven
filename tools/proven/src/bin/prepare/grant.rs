//! The digest is written last. Existing grants are compared, never replaced.
//! The operator must keep issued controls immutable and mount private state
//! only inside a single trusted worker. The agent never shares this account.
use super::*;
use package::Checked;
use std::os::unix::fs::PermissionsExt;

fn ensure_current(
    options: &Options,
    request: &Issue,
    scope: &Scope,
    pin: &str,
    inputs: &Checked,
) -> Check<()> {
    policy::review(request, pin, scope, &options.app)?;
    package::scope_files(&options.scope, scope, pin)?;
    require(
        snapshot(&options.app, true)? == inputs.app
            && snapshot(&options.sdk.join("share"), false)? == inputs.share
            && integrity::file_digest(&options.sdk.join(integrity::CLI)).map_err(host)?
                == scope.cli_sha256
            && integrity::file_digest(&options.sdk.join(integrity::MANIFEST)).map_err(host)?
                == scope.sdk_lock_sha256,
        "INPUT_DRIFT",
        "Operator, SDK or application changed during grant preparation",
    )
}

fn file_mode(name: &str) -> u32 {
    if name == "checker/program" {
        0o500
    } else {
        0o400
    }
}

fn frozen(path: &Path, mode: u32) -> Check<()> {
    require(
        direct(path, false)?.permissions().mode() & 0o777 == mode,
        "GRANT_MODE",
        shown(path)?,
    )
}

pub(super) fn publish(
    options: &Options,
    request: &Issue,
    scope: &Scope,
    pin: &str,
    inputs: &Checked,
) -> Check<Value> {
    let out = &request.out;
    let app = &options.app;
    let draft = scope.kind == Kind::Development;
    let state = out.join("private");
    let bundle = out.join("bundle");
    let control = out.join("authority.json");
    let marker = out.join("authority.sha256");
    let mut keys = inputs.share.clone();
    for (name, raw) in &inputs.extra {
        require(
            keys.insert(name.clone(), digest(raw)).is_none(),
            "OVERLAP",
            name,
        )?;
    }
    let metadata = encode(&json!({
        "format":"proven.issued.v1","id":scope.id,"kind":scope.kind,
        "project":scope.project, "intentSha256":scope.intent_sha256,
        "scopeSha256":pin,"reviewSha256":request.pin,"developmentOnly":draft,
        "operatorSha256":integrity::file_digest(&std::env::current_exe().map_err(host)?).map_err(host)?,
        "ownerScope":"INTENT_ONLY",
    }))?;
    let link = "operator/issuance.json";
    require(
        keys.insert(link.into(), digest(&metadata)).is_none(),
        "RESERVED_OPERATOR",
        link,
    )?;
    let source = stamp(&(
        &scope.project,
        &scope.profile,
        &inputs.app,
        &keys,
        &inputs.registry.revision,
        &scope.cli_sha256,
    ))?;
    let body = encode(&json!({
        "schemaVersion":1,"application":app,"private":state,"bundle":bundle,
        "bundleFiles":keys,"rules":scope.rules,"reviewed":inputs.app,
        "revision":inputs.registry.revision,"image":inputs.registry.image,
        "cliSha256":scope.cli_sha256,"timeoutSeconds":scope.timeout_seconds,
        "mcp":scope.mcp,"active":true,"prepared":null,"developmentOnly":draft,
    }))?;
    let identity = digest(&body);
    let sealed = format!("{identity}\n");
    private(
        out.parent()
            .ok_or_else(|| deny("OUTPUT_PARENT", "Missing operator parent"))?,
    )?;
    ensure_current(options, request, scope, pin, inputs)?;
    let reused = out.try_exists().map_err(host)?;
    if reused {
        private(out)?;
        private(&state)?;
        private(&bundle)?;
        require(
            bytes(&control)? == body && bytes(&marker)? == sealed.as_bytes(),
            "EXISTING_GRANT",
            "Different or stale grant. Use a fresh private destination for another reviewed snapshot.",
        )?;
    } else {
        create(out)?;
        create(&state)?;
        create(&bundle)?;
        let share = options.sdk.join("share");
        for name in inputs.share.keys() {
            put(
                &bundle,
                name,
                &get(&share, &inputs.share, name)?,
                file_mode(name),
            )?;
        }
        for (name, raw) in &inputs.extra {
            put(&bundle, name, raw, file_mode(name))?;
        }
        put(&bundle, link, &metadata, 0o400)?;
    }
    require(
        snapshot(&bundle, false)? == keys,
        "BUNDLE_DRIFT",
        "Merged operator inputs do not match",
    )?;
    for name in keys.keys() {
        frozen(&bundle.join(name), file_mode(name))?;
    }
    ensure_current(options, request, scope, pin, inputs)?;
    if !reused {
        put(out, "authority.json", &body, 0o400)?;
        put(out, "authority.sha256", sealed.as_bytes(), 0o400)?;
        fs::File::open(out)
            .map_err(host)?
            .sync_all()
            .map_err(host)?;
    }
    frozen(&control, 0o400)?;
    frozen(&marker, 0o400)?;
    require(
        bytes(&control)? == body && bytes(&marker)? == sealed.as_bytes(),
        "SEALED_GRANT",
        "The grant changed during issuance",
    )?;
    Ok(json!({
        "authority":control,"authoritySha256":identity,"sourceId":source,
        "project":scope.project,"developmentOnly":draft,"reused":reused,
        "proof":"NOT_ASSESSED","execution":"NOT_STARTED",
    }))
}
