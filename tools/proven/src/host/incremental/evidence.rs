//! Attribute cache reuse only to positive observations of the verifier.
//! An unchanged file alone gives no credit.
use super::*;

fn below(table: &Map, prefix: &str) -> Map {
    table
        .iter()
        .filter_map(|(name, hash)| {
            name.strip_prefix(prefix)
                .map(|path| (path.to_string(), hash.clone()))
        })
        .collect()
}

fn module_path(name: &str) -> String {
    if name.len() > 128 {
        format!("long/{}.oantt", digest(name.as_bytes()))
    } else {
        format!("{name}.oantt")
    }
}

fn classify(
    before: &Map,
    after: &Map,
    hits: &BTreeSet<String>,
    rebuilt: &BTreeSet<String>,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let invalidated: BTreeSet<_> = before
        .iter()
        .filter(|(key, value)| after.get(*key) != Some(*value))
        .map(|(key, _)| key.clone())
        .chain(
            rebuilt
                .iter()
                .map(|name| module_path(name))
                .filter(|k| before.contains_key(k)),
        )
        .collect();
    let reused = hits
        .iter()
        .map(|name| module_path(name))
        .filter(|key| before.contains_key(key) && !invalidated.contains(key))
        .collect();
    (reused, invalidated)
}

pub(super) fn unit(
    session: &Session,
    build: &engine::Build<'_>,
    files: &Map,
    name: &str,
    attempts: &[engine::DevAttempt],
) -> Checks<Value> {
    let runfiles = below(files, &format!("{name}/{name}.runfiles/"));
    let launcher = files
        .get(&format!("{name}/{name}"))
        .ok_or_else(|| tool("Missing launcher"))?;
    require(
        runfiles.get("rattle+/rattle").map(String::as_str) == Some(build.compiler_sha256)
            && runfiles.get(&format!("_main/app/{name}")) == Some(launcher),
        "RUNFILES_IDENTITY",
        "Development launcher or compiler changed",
    )?;
    let mut inputs = Map::new();
    for (path, hash) in &build.inputs["app"] {
        let rel = format!("app/{path}");
        if let Some(actual) = runfiles.get(&format!("_main/{rel}")) {
            require(hash == actual, "RUNFILES_DRIFT", format!("Stale {rel}"))?;
            inputs.insert(rel, hash.clone());
        } else {
            require(
                path != "src/main.rt" && !path.ends_with(".antt"),
                "RUNFILES_SOURCE",
                format!("Missing {rel} in {name}"),
            )?;
        }
    }
    let prefix = format!("{name}/state/theorem.cache/");
    let before = below(&session.previous.files, &prefix);
    let after = below(files, &prefix);
    let mut commands = Vec::new();
    let mut logs = Vec::new();
    for attempt in attempts {
        let folder = attempt
            .log_ref
            .parent()
            .ok_or_else(|| tool("Missing attempt directory"))?;
        let rel = folder.to_str().ok_or_else(|| tool("Invalid attempt"))?;
        relative(rel)?;
        commands.push(format!("check/link/{rel}/launch.command.json"));
        if session.miss.is_none() {
            let lines: Vec<String> = data(build.evidence, &format!("{rel}/antt.json"))?;
            logs.extend(lines);
        }
    }
    let hits = engine::cache_hits(&logs);
    let rebuilt = engine::cache_rebuilt(&logs);
    let (reused, invalidated) = classify(&before, &after, &hits, &rebuilt);
    Ok(json!({
        "target":format!("//app:{name}"),"commands":commands,
        "originRunId":session.previous.origins.get(name),
        "launcherSha256":launcher,"runfiles":runfiles,"inputs":inputs,
        "before":before,"after":after,"observedModules":hits,"rebuiltModules":rebuilt,
        "reused":reused,"invalidated":invalidated
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unchanged_bytes_are_not_cache_hit_evidence() {
        let mut before = Map::new();
        for key in ["same", "used", "gone", "new", "rebuilt"] {
            before.insert(module_path(key), digest(b"original"));
        }
        let mut after = before.clone();
        after.remove(&module_path("gone"));
        after.insert(module_path("new"), digest(b"changed"));
        let hits = ["used", "gone", "new", "rebuilt", "absent"]
            .map(String::from)
            .into();
        let (used, changed) = classify(&before, &after, &hits, &["rebuilt".into()].into());
        assert_eq!(used, BTreeSet::from([module_path("used")]));
        assert_eq!(
            changed,
            BTreeSet::from(["gone", "new", "rebuilt"].map(module_path))
        );
    }
}
