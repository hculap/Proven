//! Replay authenticated cold and restored runs, independently of any
//! successful product execution. No external program is invoked here.
mod paired;

use super::*;
use crate::action::LinkedProfile;
use crate::engine::{Stage, tests::Scratch};

const COLD: &str = "../../out/input/50549998132/review";
const WARM: &str = "../../out/input/50554661517/review";
const WORKER: &str = "/home/runner/work/Proven/Proven/out/build/external";
const LOCK: &[u8] = include_bytes!("../../../../../toolchain/library.lock.json");

fn reviewed(root: &str, pin: &str, names: &[&str]) -> std::path::PathBuf {
    let dir = Path::new(root);
    let bytes = fs::read_to_string(dir.join("checksums.txt")).unwrap();
    assert_eq!(digest(bytes.as_bytes()), pin);
    let sums: Digests = bytes
        .lines()
        .map(|line| {
            let (sha, name) = line.split_once("  ").unwrap();
            (name.to_owned(), sha.to_owned())
        })
        .collect();
    for name in names {
        let key = format!("evidence/{name}");
        assert_eq!(file_digest(&dir.join(&key)).unwrap(), sums[&key]);
    }
    dir.join("evidence")
}

fn fixture() -> (std::path::PathBuf, String, LinkedPlan) {
    let dir = reviewed(
        WARM,
        "1c4b73a02bcad0d5c12e2ec3a29b42f67a25d0b961e89adaf0ffd014add28f2b",
        &[
            "link/inputs.json",
            "link/program.json",
            "upstream/upstream.command.json",
            "upstream/upstream.metrics.json",
            "upstream/upstream.log",
            "upstream/events.jsonl",
            "upstream/spawns.json",
            "library.lock.json",
        ],
    );
    assert_eq!(fs::read(dir.join("library.lock.json")).unwrap(), LOCK);
    let lock: serde_json::Value = serde_json::from_slice(LOCK).unwrap();
    let compiler = lock["compilerSha256"].as_str().unwrap();
    let inputs = serde_json::from_slice(&fs::read(dir.join("link/inputs.json")).unwrap()).unwrap();
    let profile = LinkedProfile::pinned(
        "probe_app",
        compiler,
        LOCK,
        lock["cacheSha256"].as_str(),
        inputs,
    )
    .unwrap();
    let plan = profile
        .plan(&fs::read(dir.join("link/program.json")).unwrap(), false)
        .unwrap();
    (dir.join("upstream"), compiler.to_owned(), plan)
}

fn read_json(path: &Path) -> serde_json::Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

#[test]
#[ignore = "uses the pinned upstream-only warm evidence"]
fn warm_projection() {
    let (dir, compiler, plan) = fixture();
    let metrics = read_json(&dir.join("upstream.metrics.json"));
    let command = CommandResult {
        stage: Stage::Upstream,
        log: "upstream/upstream.log".into(),
        code: 0,
        timeout: false,
        invocation: "d34d4c4f-31f1-4516-9abc-2efacd138614".into(),
        argv: serde_json::from_value(read_json(&dir.join("upstream.command.json"))["argv"].take())
            .unwrap(),
        start: metrics["start"].as_str().unwrap().into(),
        end: metrics["end"].as_str().unwrap().into(),
    };
    let observed = events::read(&dir, Path::new(WORKER), &command, &plan.checksum).unwrap();
    let mut ledger = Ledger::default();
    let log = dir.join("spawns.json");
    ledger
        .read(&log, &plan, &compiler, true, &observed)
        .unwrap();
    assert_eq!(ledger.records.len(), 56);
    assert!(ledger.records.values().all(|step| step.cache_hit));
    let pin = ledger.verify(LOCK, &compiler).unwrap();
    println!("restored {} {pin}", observed.invocation_id);
    let failure = Ledger::default()
        .read(&log, &plan, &compiler, false, &observed)
        .unwrap_err();
    assert!(
        failure.to_string().contains("unapproved upstream reuse"),
        "{failure}"
    );
    ledger.records.first_entry().unwrap().get_mut().sha256 = digest(&[]);
    assert!(ledger.verify(LOCK, &compiler).is_err());
    ledger.records.pop_first();
    assert!(ledger.verify(LOCK, &compiler).is_err());
    let tmp = Scratch::new();
    let original = fs::read_to_string(dir.join("events.jsonl")).unwrap();
    fs::copy(dir.join("upstream.log"), tmp.0.join("upstream.log")).unwrap();
    for (before, after) in [
        ("\"overallSuccess\":true", "\"overallSuccess\":false"),
        (
            "d34d4c4f-31f1-4516-9abc-2efacd138614",
            "414686fc-19d1-4481-a269-e955fc1a6c1a",
        ),
        (
            "\"label\":\"@@rattle+//library/std:std\"",
            "\"label\":\"//app:other\"",
        ),
    ] {
        assert!(original.contains(before));
        fs::write(tmp.0.join("events.jsonl"), original.replace(before, after)).unwrap();
        assert!(events::read(&tmp.0, Path::new(WORKER), &command, &plan.checksum).is_err());
    }
}

#[test]
#[ignore = "uses the authenticated M0 and aquery probe archives"]
fn cold_projection() {
    let (_, compiler, plan) = fixture();
    let lock: serde_json::Value = serde_json::from_slice(LOCK).unwrap();
    let dir = reviewed(
        COLD,
        lock["checksumsSha256"].as_str().unwrap(),
        &["hash-spawns.jsonl", "tools/library/spawns.json"],
    );
    let mut ledger = Ledger::default();
    let mut hashes = Ledger::default();
    for (capture, file, id, start, end) in [
        (
            &mut hashes,
            "hash-spawns.jsonl",
            "46b037fd-e887-4987-a45a-f46b3d86e816",
            "2026-12-19T22:51:51.554Z",
            "2026-12-19T22:51:56.645Z",
        ),
        (
            &mut ledger,
            "tools/library/spawns.json",
            "95341fcf-cfcc-4d8c-b662-a27c8900d71f",
            "2026-12-19T23:01:45.855Z",
            "2026-12-19T23:11:38.683Z",
        ),
    ] {
        let invocation = Invocation {
            invocation_id: id.to_owned(),
            bazel: "9.3.1".into(),
            workspace: WORKER.into(),
            start: start.into(),
            finish: end.into(),
            status: "SUCCESS".into(),
        };
        capture
            .read(&dir.join(file), &plan, &compiler, false, &invocation)
            .unwrap();
    }
    assert_eq!(hashes.records.len(), 4);
    for (path, row) in hashes.records {
        assert_eq!(ledger.records[&path].sha256, row.sha256);
    }
    assert_eq!(ledger.records.len(), 56);
    assert!(ledger.records.values().all(|step| !step.cache_hit));
    let pin = ledger.verify(LOCK, &compiler).unwrap();
    println!("cold M0 {pin}");
}

#[test]
#[ignore = "uses the authenticated 50560709832 development captures"]
fn reordered_bep_requires_unique_complete_successors() {
    let (dir, request, cmd) = crate::engine::tests::dev_capture("syntax");
    let workspace = Path::new(request["workspace"].as_str().unwrap());
    let checksum = "060db1ce816a256d28a878df4c169a62aeaa4d8240ab5c5cf71e6a2c349378f2";
    let raw = dir.join("link/upstream");
    let invocation = events::read(&raw, workspace, &cmd, checksum).unwrap();
    assert_eq!(invocation.invocation_id, cmd.invocation);
    let original = fs::read_to_string(raw.join("events.jsonl")).unwrap();
    let lines: Vec<_> = original.lines().collect();
    let find = |n| {
        lines
            .iter()
            .position(|line| {
                line.starts_with(&format!(r#"{{"id":{{"progress":{{"opaqueCount":{n}}}"#))
            })
            .unwrap()
    };
    let (a, b) = (find(20), find(21));
    assert!(a > b);
    println!(
        "50560709832 upstream {} event 21 before 20",
        invocation.invocation_id
    );
    let tmp = Scratch::new();
    fs::copy(raw.join("upstream.log"), tmp.0.join("upstream.log")).unwrap();
    for edit in ["missing", "extra", "wrong child"] {
        let mut tampered: Vec<_> = lines.iter().map(|line| line.to_string()).collect();
        match edit {
            "missing" => {
                tampered.remove(b);
            }
            "extra" => tampered.insert(b, lines[b].to_string()),
            _ => tampered[a] = lines[a].replace(r#""opaqueCount":21"#, r#""opaqueCount":22"#),
        }
        fs::write(tmp.0.join("events.jsonl"), tampered.join("\n")).unwrap();
        assert!(
            events::read(&tmp.0, workspace, &cmd, checksum).is_err(),
            "{edit}"
        );
    }
}

#[test]
#[ignore = "uses the retained 50571631514 upstream progress records"]
fn upstream_closed_stream() {
    let dir = Path::new(
        "../../out/input/50571631514-failure/evidence/sensitivity/inventory/route/link/upstream",
    );
    let metrics = read_json(&dir.join("upstream.metrics.json"));
    let cmd = read_json(&dir.join("upstream.command.json"));
    let workspace = Path::new(cmd["cwd"].as_str().unwrap());
    let checksum = "060db1ce816a256d28a878df4c169a62aeaa4d8240ab5c5cf71e6a2c349378f2";
    assert_eq!(
        file_digest(&dir.join("events.jsonl")).unwrap(),
        "654260abbe58cee6d9470c187db97c01af3a502465877c0022df080faf1f41fb"
    );
    assert_eq!(
        file_digest(&dir.join("upstream.log")).unwrap(),
        "ea163ace569601e29a5e75de429a4122c8dfae5e2b27c0884fbdb5b882309bf3"
    );
    let command = CommandResult {
        stage: Stage::Upstream,
        log: "upstream/upstream.log".into(),
        code: 0,
        timeout: false,
        invocation: "ed995654-56f4-43d6-8d9c-239437f94e2b".into(),
        argv: serde_json::from_value(cmd["argv"].clone()).unwrap(),
        start: metrics["start"].as_str().unwrap().into(),
        end: metrics["end"].as_str().unwrap().into(),
    };
    let observed = events::read(dir, workspace, &command, checksum).unwrap();
    assert_eq!(observed.invocation_id, command.invocation);
    let sample = fs::read_to_string(dir.join("upstream.log")).unwrap();
    let scratch = Scratch::new();
    fs::copy(dir.join("events.jsonl"), scratch.0.join("events.jsonl")).unwrap();
    let trailer = "INFO: \nINFO: \nINFO: Build Event Protocol";
    assert!(sample.contains(trailer));
    for (change, valid) in [
        ("INFO: \n", true),
        ("", false),
        ("INFO: \nINFO: \nINFO: \n", false),
        ("INFO: \nINFO: altered\n", false),
        ("INFO: \nerror: changed\n", false),
    ] {
        let text = sample.replace(trailer, &format!("{change}INFO: Build Event Protocol"));
        fs::write(scratch.0.join("upstream.log"), text).unwrap();
        assert_eq!(
            events::read(&scratch.0, workspace, &command, checksum).is_ok(),
            valid,
            "{change:?}"
        );
    }
}
