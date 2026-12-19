//! Test-only graph and log mutations. Only real hosted evidence can establish
//! a proof or a release result. Supply retained inputs to the opt-in replays.
//!
//! From the repo root, use `out/input/rust/dev cargo test --offline --locked
//! --test actions -- --include-ignored --test-threads=2` for preflight
//! graphs from run 50548198513. Set PROVEN_ACTION_FIXTURES inside the
//! sandbox to use another directory with the same retained records.
//! See action/README.md for the separate real archive replay.
use proven::action::{Plan, audit};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};

#[test]
fn rejects_ambiguous_labels_before_decoding() {
    for name in [
        "//pkg",
        "program",
        "@rattle//:program",
        "//a/../b:p",
        "//a//b:p",
        "///root:p",
        "//:p.dev",
        "//:p/other",
        "//:",
    ] {
        let err = Plan::parse(b"", name).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
        assert!(!err.to_string().contains("EOF"), "{name}");
    }
}

fn rejected(graph: &Value, message: &str) {
    let error =
        Plan::parse(&serde_json::to_vec(graph).unwrap(), "//numeric:proof_probe").unwrap_err();
    assert!(
        error.to_string().contains(message),
        "expected {message}, got {error}"
    );
}

#[test]
fn rejects_incomplete_duplicate_and_cyclic_graphs() {
    let graph = json!({"targets":[], "configuration":[], "pathFragments":[], "artifacts":[], "depSetOfFiles":[], "actions":[]});
    rejected(&graph, "upstream action dependencies");
    let mut broken = graph.clone();
    broken["targets"] = json!([{"id": 1, "label": "//:a"}, {"id": 1, "label": "//:b"}]);
    rejected(&broken, "duplicate graph ID");
    let mut broken = graph.clone();
    broken["depSetOfFiles"] =
        json!([{"id": 1, "transitiveDepSetIds": [2]}, {"id": 2, "transitiveDepSetIds": [1]}]);
    rejected(&broken, "cyclic graph depset");
    let mut broken = graph.clone();
    broken["artifacts"] = json!([{"id": 1, "pathFragmentId": 2}]);
    broken["pathFragments"] = json!([{"id": 2, "label": "file", "parentId": 2}]);
    rejected(&broken, "cyclic or invalid graph path");
    broken["pathFragments"] = json!([{"id": 2, "label": ".."}]);
    rejected(&broken, "invalid graph path");
    broken["pathFragments"] = json!([{"id": 2, "label": "untracked.verdict.axioms"}]);
    rejected(&broken, "axiom artifact declared");
}

#[test]
fn rejects_unpinned_or_incomplete_builds() {
    let none = Path::new("absent");
    let err = audit(none, none, "//:p", "abc", None).unwrap_err();
    assert!(err.to_string().contains("compiler digest"));
    let err = audit(none, Path::new("tests"), "//:p", &"1".repeat(64), None).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
}

fn fixture() -> PathBuf {
    std::env::var_os("PROVEN_ACTION_FIXTURES")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("../../out/input/50548198513"))
}

#[test]
#[ignore = "requires retained preflight graphs, see module docs"]
fn hosted_programs_and_requested_replay() {
    if let Some(path) = std::env::var_os("PROVEN_ACTION_REPLAY") {
        replay(Path::new(&path));
        return;
    }
    let folder = fixture();
    for (name, label, root) in [
        (
            "external",
            "//:program",
            "../../out/upstream/rattle/tests/outside",
        ),
        ("numeric", "//numeric:proof_probe", "../../toolchain/m0"),
        ("tcp", "//tcp:tcp_probe", "../../toolchain/m0"),
    ] {
        let graph = fs::read(folder.join(format!("{name}-actions.json"))).unwrap();
        let plan = Plan::parse(&graph, label).unwrap();
        let sources = plan.sources(Path::new(root)).unwrap();
        assert!(sources.keys().any(|k| k.ends_with("src/main.rt")));
        assert_eq!(plan.program()[1].mnemonic, "RattleVerdict");
        assert_eq!(plan.program()[2].primary, plan.binary());
        let err = plan
            .execution(&folder.join("hash-spawns.jsonl"), &sources, &"1".repeat(64))
            .unwrap_err();
        assert!(err.to_string().contains("missing execution"), "{err}");
    }
}

fn replay(bundle: &Path) {
    let variable = |key| std::env::var(key).unwrap_or_else(|_| panic!("missing {key}"));
    let target = variable("PROVEN_ACTION_TARGET");
    let workspace = variable("PROVEN_ACTION_WORKSPACE");
    let original = variable("PROVEN_ACTION_ORIGINAL");
    let seal = variable("PROVEN_ACTION_SEAL");
    let compiler = json_file(Path::new("../../toolchain/compiler.lock.json"));
    let root = match target.as_str() {
        "//:program" => Path::new("../../out/upstream/rattle/tests/outside"),
        "//numeric:proof_probe" | "//tcp:tcp_probe" => Path::new("../../toolchain/m0"),
        _ => panic!("expected an M0 label"),
    };
    let binding = audit(
        root,
        bundle,
        &target,
        compiler["compilerSha256"].as_str().unwrap(),
        Some((Path::new(&workspace), Path::new(&original))),
    )
    .unwrap();
    binding
        .verify_seal(&bundle.join("binding.json"), &seal)
        .unwrap();
    assert!(
        binding
            .verify_seal(&bundle.join("binding.json"), &"0".repeat(64))
            .is_err()
    );
    if let Some(folder) = std::env::var_os("PROVEN_ACTION_LIBRARY") {
        let folder = Path::new(&folder);
        let read = |name| json_file(&folder.join(name));
        binding
            .execution
            .verify_library(
                &serde_json::from_value(read("logic.json")).unwrap(),
                &serde_json::from_value(read("logic-sources.json")).unwrap(),
                &serde_json::from_value(read("proof-products.json")).unwrap(),
                &serde_json::from_value(read("theorems.json")).unwrap(),
            )
            .unwrap();
    }
    println!(
        "reconstructed {} invocation {} ELF {}",
        target, binding.invocation.invocation_id, binding.archived_sha256
    );
}

const NUMERIC: &str = "//numeric:proof_probe";

fn numeric() -> Vec<u8> {
    fs::read(fixture().join("numeric-actions.json")).unwrap()
}

fn step<'a>(graph: &'a mut Value, key: &str) -> &'a mut Value {
    graph["actions"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|row| row["actionKey"] == key)
        .unwrap()
}

#[test]
#[ignore = "requires retained preflight graphs, see module docs"]
fn hosted_graph_tampering() {
    let bytes = numeric();
    let plan = Plan::parse(&bytes, NUMERIC).unwrap();
    let fresh = || serde_json::from_slice::<Value>(&bytes).unwrap();
    let [theorem, verdict, publish, validation, bodies] = plan.program();
    for (node, option) in [
        (theorem, "--axiom"),
        (verdict, "--only=one"),
        (publish, "--unproved"),
    ] {
        let mut graph = fresh();
        step(&mut graph, &node.key)["arguments"]
            .as_array_mut()
            .unwrap()
            .push(json!(option));
        rejected(&graph, "forbidden action option");
    }
    let mut graph = fresh();
    step(&mut graph, &theorem.key)["arguments"]
        .as_array_mut()
        .unwrap()
        .extend([json!("--unproved-module"), json!("Lib")]);
    rejected(&graph, "unexpected module coverage");
    let mut graph = fresh();
    step(&mut graph, &theorem.key)["environmentVariables"]
        .as_array_mut()
        .unwrap()
        .push(json!({"key":"ANTT_CACHE_DIR", "value":"/tmp"}));
    rejected(&graph, "unexpected environment");
    let mut graph = fresh();
    step(&mut graph, &bodies.key)["paramFiles"] = json!([{"arguments":["--only"]}]);
    rejected(&graph, "parameter file");
    let mut graph = fresh();
    step(&mut graph, &verdict.key)["executionInfo"] = json!([{"key":"no-sandbox"}]);
    rejected(&graph, "unexpected execution property");
    // Both paths map to the same AnTT specification module.
    let mut graph = fresh();
    let fragments = graph["pathFragments"].as_array_mut().unwrap();
    let mut id = fragments
        .iter()
        .filter_map(|v| v["id"].as_u64())
        .max()
        .unwrap();
    let mut artifact_ids = Vec::new();
    for path in [
        "numeric/specs/Lemmas/Shared.antt",
        "numeric/lemmas/Shared.antt",
    ] {
        let mut parent = None;
        for label in path.split('/') {
            id += 1;
            fragments.push(json!({"id":id, "parentId":parent, "label":label}));
            parent = Some(id);
        }
        artifact_ids.push(id);
    }
    for file in &artifact_ids {
        graph["artifacts"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id":file,"pathFragmentId":file}));
    }
    let set = id + 1;
    graph["depSetOfFiles"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":set,"directArtifactIds":artifact_ids}));
    for action in [theorem, validation] {
        step(&mut graph, &action.key)["inputDepSetIds"]
            .as_array_mut()
            .unwrap()
            .push(json!(set));
    }
    rejected(&graph, "ambiguous module mapping");
    let mut graph = fresh();
    graph["actions"]
        .as_array_mut()
        .unwrap()
        .retain(|n| n["actionKey"] != validation.key);
    rejected(&graph, "missing //numeric:proof_probe.tests");
    let mut graph = fresh();
    let output = step(&mut graph, &theorem.key)["outputIds"][1].clone();
    let file = graph["artifacts"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|f| f["id"] == output)
        .unwrap();
    file["isTreeArtifact"] = json!(false);
    rejected(&graph, "wrong proof outputs");
    let mut graph = fresh();
    step(&mut graph, &publish.key)["arguments"][4] = json!("elsewhere.verdict");
    rejected(&graph, "unexpected publish action");
    let mut graph = fresh();
    let upstream = plan
        .actions()
        .values()
        .find(|a| a.owner == "@@rattle+//library/std:std" && a.mnemonic == "RattleTheorem")
        .unwrap();
    step(&mut graph, &upstream.key)["outputIds"]
        .as_array_mut()
        .unwrap()
        .pop();
    rejected(&graph, "changed upstream action dependencies");
}

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
        let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("action-test-{}-{id}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
#[ignore = "requires retained preflight graphs, see module docs"]
fn hosted_source_closure() {
    let plan = Plan::parse(&numeric(), NUMERIC).unwrap();
    let root = Path::new("../../toolchain/m0");
    let sources = plan.sources(root).unwrap();
    let scratch = Scratch::new();
    for name in sources.keys() {
        let path = scratch.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::copy(root.join(name), path).unwrap();
    }
    assert_eq!(plan.sources(&scratch.0).unwrap(), sources);
    let extra = scratch.0.join("numeric/proofs/Impls.antt");
    fs::write(&extra, b"extra input").unwrap();
    assert!(plan.sources(&scratch.0).is_err());
    fs::remove_file(extra).unwrap();
    let main = scratch.0.join("numeric/src/main.rt");
    fs::remove_file(&main).unwrap();
    assert!(plan.sources(&scratch.0).is_err());
    std::os::unix::fs::symlink(
        root.join("numeric/src/main.rt").canonicalize().unwrap(),
        &main,
    )
    .unwrap();
    assert!(plan.sources(&scratch.0).is_err());
}

// These rows model only the JSON shape for tamper tests. Every apparent
// published file hashes the same non-ELF text. No executable can be produced.
const NON_ELF: &[u8] =
    b"SYNTHETIC LOG TEST ONLY. Invalid ELF. No proof evidence or runnable file has been generated.";
const SYNTHETIC_START: &str = "2024-01-02T03:04:05.001Z";
fn synthetic(plan: &Plan, sources: &proven::action::Digests) -> Vec<Value> {
    use proven::integrity::digest;
    let file = |path: &str| {
        let hash = if path == plan.binary() || path.ends_with(".verdict") {
            digest(NON_ELF)
        } else if path.ends_with("/rattle") {
            digest(b"synthetic compiler")
        } else {
            sources
                .get(path)
                .cloned()
                .unwrap_or_else(|| digest(path.as_bytes()))
        };
        json!({"path":path,"digest":{"hashFunctionName":"SHA-256","hash":hash}})
    };
    plan.program().into_iter().map(|node| {
        let outputs = node.outputs.iter().filter(|(_,tree)| !**tree).map(|(p,_)| file(p)).collect::<Vec<_>>();
        let inputs = node.inputs.iter().map(|(p,tree)| if *tree {file(&format!("{p}/entry"))} else { file(p) }).collect::<Vec<_>>();
        let env = if node.mnemonic == "RattlePublish" {json!([])} else {
            json!([{"name":"GLIBC_TUNABLES","value":"glibc.malloc.top_pad=67108864:glibc.malloc.hugetlb=1:glibc.malloc.tcache_count=1000"}]) };
        json!({"commandArgs":node.arguments, "targetLabel":node.owner, "environmentVariables":env, "mnemonic":node.mnemonic,
            "cacheHit":false, "exitCode":0, "runner":"processwrapper-sandbox", "status":"",
            "metrics":{"startTime":SYNTHETIC_START}, "inputs":inputs, "actualOutputs":outputs,
            "listedOutputs":node.outputs.keys().collect::<Vec<_>>()})
    }).collect()
}

fn write_stream(path: &Path, rows: &[Value]) {
    let mut f = std::io::BufWriter::new(fs::File::create(path).unwrap());
    for r in rows {
        serde_json::to_writer(&mut f, r).unwrap();
    }
    std::io::Write::flush(&mut f).unwrap();
}

#[test]
#[ignore = "requires retained preflight graphs, see module docs"]
fn synthetic_log_tampering_on_hosted_plan() {
    use proven::integrity::digest;
    let plan = Plan::parse(&numeric(), NUMERIC).unwrap();
    let sources = plan.sources(Path::new("../../toolchain/m0")).unwrap();
    let scratch = Scratch::new();
    let path = scratch.0.join("spawns.json");
    let check = || plan.execution(&path, &sources, &digest(b"synthetic compiler"));
    let rows = synthetic(&plan, &sources);
    let reject = |rows: &[Value], text: &str| {
        write_stream(&path, rows);
        let e = check().unwrap_err();
        assert!(e.to_string().contains(text), "expected {text}, got {e}");
    };
    write_stream(&path, &rows);
    let projection = check().unwrap();
    assert_eq!(projection.published_sha256, digest(NON_ELF));
    assert_eq!(projection.executed.len(), 5);
    assert_eq!(projection.logic_inputs.len(), 2);
    let products: proven::action::Digests = projection
        .library_inputs
        .values()
        .flat_map(|m| m.clone().into_iter())
        .collect();
    projection
        .verify_library(
            &projection.logic_inputs,
            &projection.logic_sources,
            &products,
            &projection.verdict_inputs,
        )
        .unwrap();
    assert!(
        projection
            .verify_library(
                &projection.logic_inputs,
                &projection.logic_sources,
                &products,
                &Default::default()
            )
            .is_err()
    );
    assert!(
        projection
            .verify_library(
                &projection.logic_inputs,
                &projection.logic_sources,
                &Default::default(),
                &projection.verdict_inputs
            )
            .is_err()
    );
    assert!(
        plan.execution(&path, &sources, &digest(b"other compiler"))
            .is_err()
    );
    reject(&rows[..4], "missing execution");
    let mut changed = rows.clone();
    changed.push(rows[1].clone());
    reject(&changed, "multiple executions");
    let mut changed = rows.clone();
    changed[2]["metrics"]["startTime"] = json!("2024-01-02T03:04:05.000Z");
    reject(&changed, "out-of-order execution");
    let mut changed = rows.clone();
    changed[0]["mnemonic"] = json!("CopyFile");
    reject(&changed, "non-Rattle producer");
    let mut changed = rows.clone();
    changed[2]["listedOutputs"]
        .as_array_mut()
        .unwrap()
        .push(json!("extra.verdict.axioms"));
    reject(&changed, "executed axiom output");
    for (i, key, value, message) in [
        (1, "cacheHit", json!(true), "cached"),
        (1, "runner", json!("remote"), "nonlocal"),
        (2, "exitCode", json!(1), "failed"),
        (3, "targetLabel", json!(NUMERIC), "wrong producer"),
        (
            0,
            "metrics",
            json!({"startTime":"2024-02-31T12:00:00Z"}),
            "invalid UTC",
        ),
    ] {
        let mut changed = rows.clone();
        changed[i][key] = value;
        reject(&changed, message);
    }
    let mut changed = rows.clone();
    changed[2]["inputs"][0]["digest"]["hash"] = json!(digest(b"other verdict"));
    reject(&changed, "different bytes on edge");
    let mut changed = rows.clone();
    changed[2]["actualOutputs"][0]["digest"]["hash"] = json!(digest(b"substituted ELF"));
    reject(&changed, "publication changed");
    let mut changed = rows.clone();
    let extra = rows[0]["inputs"][0].clone();
    changed[0]["inputs"].as_array_mut().unwrap().push(extra);
    reject(&changed, "duplicate spawn file");
    let mut changed = rows.clone();
    let entry = changed[3]["inputs"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|i| i["path"] == "numeric/src/main.rt")
        .unwrap();
    entry["digest"]["hash"] = json!(digest(b"changed input"));
    reject(&changed, "different source bytes");
    let mut changed = rows.clone();
    changed[2]["inputs"][0]["digest"]["hashFunctionName"] = json!("unknown");
    reject(&changed, "invalid SHA-256");
    fs::write(&path, b"{\"mnemonic\":\"RattleVerdict\"").unwrap();
    assert!(check().is_err());
}

fn json_file(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn write_json(path: &Path, value: &Value) {
    fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
}

#[test]
#[ignore = "requires retained preflight graphs and calibration records, see module docs"]
fn synthetic_archive_rejects_non_elf_and_stale_events() {
    // Exercise the real metadata shapes using the unrelated hash calibration,
    // a synthetic execution stream and conspicuously invalid application data.
    use proven::integrity::{digest, file_digest};
    let scratch = Scratch::new();
    let bundle = &scratch.0;
    let original = fixture().join("calibrate");
    let source = Path::new("../../toolchain/m0");
    let bytes = numeric();
    let plan = Plan::parse(&bytes, NUMERIC).unwrap();
    let sources = plan.sources(source).unwrap();
    let mut spawns = synthetic(&plan, &sources);
    let mut command = json_file(&original.join("build.command.json"));
    let workspace = PathBuf::from(command["cwd"].as_str().unwrap());
    let args = command["argv"].as_array_mut().unwrap();
    args.retain(|v| !v.as_str().unwrap().starts_with("--disk_cache="));
    *args.last_mut().unwrap() = json!(NUMERIC);
    let recorded = args
        .iter()
        .find_map(|v| v.as_str().unwrap().strip_prefix("--build_event_json_file="))
        .unwrap();
    let folder = Path::new(recorded).parent().unwrap().to_owned();
    write_json(&bundle.join("build.command.json"), &command);
    let mut events = Vec::new();
    for line in fs::read_to_string(original.join("events.jsonl"))
        .unwrap()
        .lines()
    {
        let mut event = serde_json::from_str::<Value>(line).unwrap();
        if let Some(start) = event.get("started") {
            for step in &mut spawns {
                step["metrics"]["startTime"] = start["startTime"].clone();
            }
        }
        if event["structuredCommandLine"]["commandLineLabel"] == "canonical" {
            for section in event["structuredCommandLine"]["sections"]
                .as_array_mut()
                .unwrap()
            {
                if section["sectionLabel"] == "residual" {
                    section["chunkList"]["chunk"] = json!([NUMERIC]);
                } else if section["sectionLabel"] == "command options" {
                    section["optionList"]["option"]
                        .as_array_mut()
                        .unwrap()
                        .retain(|o| o["optionName"] != "disk_cache");
                }
            }
        }
        if event["id"].get("targetCompleted").is_some() {
            event["id"]["targetCompleted"]["label"] = json!(NUMERIC);
            event["id"]["targetCompleted"]["configuration"]["id"] =
                json!(plan.configuration_sha256());
        }
        events.push(serde_json::to_string(&event).unwrap());
    }
    fs::write(bundle.join("events.jsonl"), events.join("\n")).unwrap();
    write_stream(&bundle.join("spawns.json"), &spawns);
    let mut query = json_file(&fixture().join("cat-plan/analysis.command.json"));
    query["cwd"] = json!(workspace);
    *query["argv"].as_array_mut().unwrap().last_mut().unwrap() = json!(format!("deps({NUMERIC})"));
    write_json(&bundle.join("analysis.command.json"), &query);
    fs::write(bundle.join("aquery.json"), &bytes).unwrap();
    write_json(&bundle.join("sources.json"), &json!(sources));
    for name in ["program", "program.verdict"] {
        fs::write(bundle.join(name), NON_ELF).unwrap();
    }
    let metrics = json_file(&original.join("build.metrics.json"));
    for name in ["build.log", "build.exit", "build.metrics.json"] {
        fs::copy(original.join(name), bundle.join(name)).unwrap();
    }
    fs::write(bundle.join("analysis.log"), b"Synthetic fixture").unwrap();
    fs::write(bundle.join("analysis.exit"), "0\n").unwrap();
    write_json(
        &bundle.join("analysis.metrics.json"),
        &json!({
            "start":metrics["start"], "end":metrics["start"], "exitCode":0, "timeout":false,
            "logSha256":file_digest(&bundle.join("analysis.log")).unwrap(), "stdoutSha256":digest(&bytes)
        }),
    );
    let reject = |expected: &str| {
        let e = audit(
            source,
            bundle,
            NUMERIC,
            &digest(b"synthetic compiler"),
            Some((&workspace, &folder)),
        )
        .unwrap_err();
        assert!(
            e.to_string().contains(expected),
            "expected {expected}, got {e}"
        );
    };
    reject("expected x86-64 ELF");
    spawns[3]["metrics"]["startTime"] = json!(SYNTHETIC_START);
    write_stream(&bundle.join("spawns.json"), &spawns);
    reject("execution outside invocation");
    let mut bad = metrics.clone();
    bad["timeout"] = json!(true);
    write_json(&bundle.join("build.metrics.json"), &bad);
    reject("inconsistent build record");
    events.pop();
    fs::write(bundle.join("events.jsonl"), events.join("\n")).unwrap();
    reject("truncated build events");
}
