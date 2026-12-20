use super::{Digests, Invocation, LinkedProfile, Path, bad, check, grammar::Graph, io};
use crate::action::archive::{self, Outcome, Request, path_text, utc};
use crate::integrity::file_digest;

pub(super) struct Capture {
    pub invocation: Invocation,
    pub graph: Graph,
    pub logs: Digests,
    pub sources: Digests,
}

fn command(mode: &str, cache: Option<&str>) -> Vec<String> {
    let mut args = [
        "bazel",
        "--nosystem_rc",
        "--nohome_rc",
        "--batch",
        mode,
        "--define",
        "checked=off",
        "--lockfile_mode=error",
        "--jobs=4",
    ]
    .map(str::to_owned)
    .to_vec();
    if let Some(cache) = cache {
        args.push(format!("--disk_cache={cache}"));
    }
    args
}

pub(super) fn capture(
    root: &Path,
    link: &Path,
    profile: &LinkedProfile,
    original: Option<(&Path, &Path)>,
    tests: bool,
    outcome: Outcome,
) -> io::Result<Capture> {
    let name = if tests { "tests" } else { "program" };
    check(
        link.symlink_metadata()?.is_dir() && link.join(name).symlink_metadata()?.is_dir(),
        "expected direct linked capture",
    )?;
    let (workspace, original_link) = match original {
        Some((w, b)) => (w.to_owned(), b.to_owned()),
        None => (root.canonicalize()?, link.canonicalize()?),
    };
    let sources = profile.check_inputs(root, link, outcome == Outcome::Failure)?;
    read(
        link,
        profile,
        (&workspace, &original_link),
        name,
        sources,
        outcome,
        "app",
    )
}

pub(super) fn read(
    link: &Path,
    profile: &LinkedProfile,
    original: (&Path, &Path),
    name: &str,
    sources: Digests,
    outcome: Outcome,
    package: &str,
) -> io::Result<Capture> {
    let (workspace, original_link) = original;
    let tests = name == "tests";
    let mode = if tests { "test" } else { "build" };
    let targets = if tests {
        profile.test_targets().to_vec()
    } else {
        vec![format!("//{package}:{}", profile.name)]
    };
    let folder = original_link.join(name);
    let cwd = path_text(workspace)?;
    let parent = workspace
        .parent()
        .ok_or_else(|| bad("invalid workspace root"))?;
    let cache_dir = parent.join("upstream-cache");
    let cache = if profile.cache.is_some() {
        Some(path_text(&cache_dir)?)
    } else {
        None
    };
    let mut logs = Digests::new();
    let graph_name = format!("{name}-graph");
    let launch = format!("{name}/launch");
    let mut names = vec![
        "inputs.json".to_owned(),
        format!("{name}.json"),
        format!("{name}/events.jsonl"),
        format!("{name}/spawns.json"),
    ];
    for prefix in [&graph_name, &launch] {
        for suffix in ["command.json", "exit", "log", "metrics.json"] {
            names.push(format!("{prefix}.{suffix}"));
        }
    }
    for file in names {
        logs.insert(file.clone(), file_digest(&link.join(file))?);
    }
    let graph = Graph::parse(
        &std::fs::read(link.join(format!("{name}.json")))?,
        profile,
        tests,
        package,
    )?;
    let checksum = if tests {
        super::grammar::TEST_CONFIGURATION
    } else {
        &graph.checksum
    };
    let request = Request {
        command: mode,
        targets: &targets,
        checksum,
        cache,
    };
    let invocation = archive::events(
        &link.join(name).join("events.jsonl"),
        &request,
        &folder,
        outcome,
    )?;
    check(invocation.workspace == cwd, "different linked workspace")?;
    let mut query = command("aquery", cache);
    query.extend(
        [
            "--include_commandline",
            "--include_param_files",
            "--output=jsonproto",
        ]
        .map(str::to_owned),
    );
    let expression = if tests {
        format!("set({})", targets.join(" "))
    } else {
        targets[0].clone()
    };
    query.push(format!("deps({expression})"));
    let mut actual = command(mode, cache);
    actual.extend([
        format!("--invocation_id={}", invocation.invocation_id),
        format!(
            "--execution_log_json_file={}",
            path_text(&folder.join("spawns.json"))?
        ),
        format!(
            "--build_event_json_file={}",
            path_text(&folder.join("events.jsonl"))?
        ),
    ]);
    actual.extend(targets);
    let analysis = archive::measured(link, &logs, &graph_name, cwd, &query, Outcome::Success)?;
    let process = archive::measured(link, &logs, &launch, cwd, &actual, outcome)?;
    check(
        utc(&analysis.start)? <= utc(&analysis.end)?
            && utc(&analysis.end)? <= utc(&process.start)?
            && utc(&process.start)? <= utc(&invocation.start)?
            && utc(&invocation.start)? <= utc(&invocation.finish)?
            && utc(&invocation.finish)? <= utc(&process.end)?,
        "linked analysis or build outside measured invocation",
    )?;
    Ok(Capture {
        invocation,
        graph,
        logs,
        sources,
    })
}
