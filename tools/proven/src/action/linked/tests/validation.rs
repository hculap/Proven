//! The native test theorem can fail while the requested program's theorem,
//! verdict and publication succeed. Only the diagnostic path may use this
//! observation. It is neither evidence of a good build nor a mutant kill.
use super::*;
use crate::action::failure::{FailedBuild, ordinary};

#[test]
#[ignore = "requires authenticated assessment fixture, see docs/operator/diagnostics.md"]
fn validation_only_capture() {
    let dir = Path::new("../../out/input/study/ai06-validation");
    let sums = fs::read_to_string(dir.join("checksums.txt")).unwrap();
    assert_eq!(
        digest(sums.as_bytes()),
        "04c9c3514068c8a330a2cfa3c7f603be82a14acd9c64383ad25838a27cf155fe"
    );
    let root = "state/guest/credits-api/out/p-b83e1863c3353172113c596c86c54461";
    let key = format!("{root}/build/link/");
    for line in sums.lines() {
        let (sha, path) = line.split_once("  ").unwrap();
        if path.starts_with(&key) {
            assert_eq!(crate::integrity::file_digest(&dir.join(path)).unwrap(), sha);
        }
    }
    let link = dir.join(key);
    let inputs = serde_json::from_slice(&fs::read(link.join("inputs.json")).unwrap()).unwrap();
    let bytes = include_bytes!("../../../../../../toolchain/library.lock.json");
    let lock: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    let p = LinkedProfile::pinned(
        "credits",
        lock["compilerSha256"].as_str().unwrap(),
        bytes,
        lock["cacheSha256"].as_str(),
        inputs,
    )
    .unwrap();
    let workspace = Path::new(
        "/work/operator/issued/83ce4278fa0b64efc17bc2a542d524ededf77efadc54b0ed2696ec99abaad3a6/private/p-7bff4d6aebae7bc60883d6b7163588be/module",
    );
    let remote =
        Path::new("/work/guest/credits-api/out/p-b83e1863c3353172113c596c86c54461/build/link");
    let cap = capture::read(
        &link,
        &p,
        (workspace, remote),
        "program",
        p.sources(),
        Outcome::Failure,
        "app",
    )
    .unwrap();
    let bundle = link.join("program");
    let log = bundle.join("spawns.json");
    let observation = execute::failed_program(&log, &cap, &p).unwrap();
    assert_eq!(
        observation
            .actions
            .iter()
            .filter(|a| a.exit_code != 0)
            .count(),
        1
    );
    assert!(
        observation
            .actions
            .iter()
            .any(|a| a.mnemonic == "RattlePublish" && a.exit_code == 0)
    );

    let tmp = Scratch::new();
    let rows = fs::read_to_string(&log).unwrap();
    let entries: Vec<serde_json::Value> = serde_json::Deserializer::from_str(&rows)
        .into_iter()
        .map(Result::unwrap)
        .collect();
    for variant in [
        "missing publication",
        "success",
        "cached",
        "absent validation",
        "wrong verdict",
    ] {
        let mut all = entries.clone();
        let validation = all
            .iter_mut()
            .find(|r| r["targetLabel"] == "//app:credits.tests")
            .unwrap();
        match variant {
            "missing publication" => all.retain(|r| r["mnemonic"] != "RattlePublish"),
            "success" => validation["exitCode"] = 0.into(),
            "cached" => validation["cacheHit"] = true.into(),
            "absent validation" => all.retain(|r| r["targetLabel"] != "//app:credits.tests"),
            "wrong verdict" => {
                all.iter_mut()
                    .find(|r| r["mnemonic"] == "RattlePublish")
                    .unwrap()["actualOutputs"][0]["digest"]["hash"] = "1".repeat(64).into()
            }
            _ => unreachable!(),
        }
        let altered = tmp.0.join("spawns.json");
        fs::write(
            &altered,
            all.iter().map(|r| format!("{r}\n")).collect::<String>(),
        )
        .unwrap();
        assert!(
            execute::failed_program(&altered, &cap, &p).is_err(),
            "{variant}"
        );
    }
    let result = ordinary(
        &bundle,
        "//app:credits",
        &p.compiler,
        FailedBuild {
            actions: observation.actions,
            invocation: cap.invocation,
            logs: cap.logs,
            sources: cap.sources,
            graph: &cap.graph.actions,
            checksum: &cap.graph.checksum,
            logfile: "launch.log",
        },
    )
    .unwrap();
    assert!(result.validation_failed && !result.body_failed);
    // The Verdict action has cached AnTT objects in addition to the one
    // executable file. No cache leaf may replace the primary digest.
    let sibling = result.sibling_digest("credits").unwrap().unwrap();
    assert_eq!(sibling.len(), 64);
    assert!(result.sibling_digest("other").is_err());
    assert_eq!(
        result.transcript.matches("\nerror: ").count()
            + usize::from(result.transcript.starts_with("error: ")),
        3
    );
    assert!(
        result.transcript.contains("witnesses-check_read")
            && result.validation_transcript.is_none()
    );
}
