//! Replay raw input projections from a separately acquired engineering
//! capture as data only. This exercises the graph and spawn reader, with
//! independent process, observer and trust checks outside this unit.

use super::super::{Digests, archive, execute, program_receipt};
use super::*;
use crate::action::archive::{Outcome, Request};
use crate::integrity::{digest, file_digest};
use std::fs;
use std::path::{Path, PathBuf};

const COMPILER: &str = "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0";
const CACHE: &str = "73224be9ac00616921adaba4f16662fdeb6af268c43043a68acbc4e3df792ef8";
const LIBRARY: &[u8] = include_bytes!("../../../../../../toolchain/library.lock.json");

fn request(root: &Path, label: &str, outcome: Outcome) -> io::Result<(LinkedProfile, Capture)> {
    let inputs = root.join(format!("{label}.inputs.json"));
    let folder = root.join(label);
    let query = root.join(format!("{label}-graph/program.json"));
    let profile = LinkedProfile::pinned(
        "hello",
        COMPILER,
        LIBRARY,
        Some(CACHE),
        serde_json::from_slice(&fs::read(&inputs)?)?,
    )?;
    let graph = profile.plan(&fs::read(&query)?, false)?;
    let req = Request {
        command: "build",
        targets: &[profile.target()],
        checksum: &graph.checksum,
        cache: Some("/work/cache"),
    };
    let invocation = archive::events(
        &folder.join("events.jsonl"),
        &req,
        &Path::new("/result").join(label),
        outcome,
    )?;
    let mut logs = Digests::new();
    for file in [
        "spawns.json",
        "events.jsonl",
        "command.json",
        "stdout",
        "stderr",
    ] {
        logs.insert(file.into(), file_digest(&folder.join(file))?);
    }
    logs.insert("program.json".into(), file_digest(&query)?);
    logs.insert("inputs.json".into(), file_digest(&inputs)?);
    let sources = profile.sources();
    Ok((
        profile,
        Capture {
            invocation,
            graph,
            sources,
            logs,
        },
    ))
}

#[test]
#[ignore = "set PROVEN_RETAINED_CAPTURE to verified loopback evidence/result"]
fn hosted() -> io::Result<()> {
    let root = PathBuf::from(std::env::var_os("PROVEN_RETAINED_CAPTURE").unwrap());
    // Simulate only the controller's session token for this unit. Capture
    // authentication is a separate, mandatory controller check.
    let key = digest(&fs::read(root.join("admission.json"))?);
    let (a, cold) = request(&root, "baseline", Outcome::Success)?;
    let row = execute::observe(&root.join("baseline/spawns.json"), &cold, &a, None, None)?;
    assert_eq!(row.actions.len(), 11);
    let mut receipt = program_receipt(&root.join("baseline"), &a, cold, row)?;
    let (_, before) = request(&root, "baseline", Outcome::Success)?;
    let mut runtime = RuntimeOrigin::issue(&receipt, &a, &before.graph, &key)?;
    assert_eq!(runtime.actions.len(), 6);
    assert!(runtime.bind(&before, &a, &key).is_err());
    let (mut b, mut current) = request(&root, "edited", Outcome::Success)?;
    let log = root.join("edited/spawns.json");
    // All default readers must still refuse incomplete fresh action lists.
    assert!(execute::observe(&log, &current, &b, None, None).is_err());
    let warm = execute::retained(&log, &current, &b, runtime.bind(&current, &b, &key)?)?;
    assert_eq!(warm.actions.len(), 5);
    assert_ne!(
        receipt.archived_sha256,
        warm.products[&current.graph.binary]
    );
    assert!(
        warm.actions
            .iter()
            .all(|row| row.target.starts_with("//app:"))
    );
    assert!(
        runtime
            .bind(&current, &b, &digest(b"different session"))
            .is_err()
    );
    assert!(runtime.bind(&current, &a, &key).is_err());
    assert!(
        execute::retained(
            &root.join("baseline/spawns.json"),
            &current,
            &b,
            runtime.bind(&current, &b, &key)?
        )
        .is_err()
    );
    let node = runtime.actions.keys().next().unwrap().clone();
    current.graph.actions.get_mut(&node).unwrap().key.push('0');
    assert!(runtime.bind(&current, &b, &key).is_err());
    current.graph.actions.get_mut(&node).unwrap().key.pop();
    b.inputs
        .get_mut("runtime")
        .unwrap()
        .insert("BUILD.bazel".into(), digest(b"new rule"));
    assert!(runtime.bind(&current, &b, &key).is_err());
    let (b, current) = request(&root, "edited", Outcome::Success)?;
    let edited = program_receipt(&root.join("edited"), &b, current, warm)?;
    assert!(RuntimeOrigin::issue(&edited, &b, &before.graph, &key).is_err());
    receipt.actions.pop();
    assert!(RuntimeOrigin::issue(&receipt, &a, &before.graph, &key).is_err());
    let (_, current) = request(&root, "edited", Outcome::Success)?;
    runtime.products.remove(&node);
    assert!(runtime.bind(&current, &b, &key).is_err());
    Ok(())
}

#[test]
#[ignore = "set PROVEN_RETAINED_CAPTURE to verified four-view evidence/result"]
fn sequence() -> io::Result<()> {
    use super::super::events::audit_peer;
    use crate::action::failure::{FailedBuild, ordinary};
    let root = PathBuf::from(std::env::var_os("PROVEN_RETAINED_CAPTURE").unwrap());
    let key = digest(&fs::read(root.join("admission.json"))?);
    let (a, cold) = request(&root, "baseline", Outcome::Success)?;
    audit_peer(&root.join("baseline"), &cold.invocation)?;
    let row = execute::observe(&root.join("baseline/spawns.json"), &cold, &a, None, None)?;
    let receipt = program_receipt(&root.join("baseline"), &a, cold, row)?;
    let (_, before) = request(&root, "baseline", Outcome::Success)?;
    let runtime = RuntimeOrigin::issue(&receipt, &a, &before.graph, &key)?;
    let mut ids = BTreeSet::from([receipt.invocation.invocation_id.clone()]);
    let mut last = receipt.invocation.finish.clone();
    for label in ["edited", "broken", "repair"] {
        let refusal = label == "broken";
        let folder = root.join(label);
        let (p, current) = request(
            &root,
            label,
            if refusal {
                Outcome::Failure
            } else {
                Outcome::Success
            },
        )?;
        assert!(ids.insert(current.invocation.invocation_id.clone()));
        assert!(utc(&last)? <= utc(&current.invocation.start)?);
        last.clone_from(&current.invocation.finish);
        let log = folder.join("spawns.json");
        let observed = execute::retained(&log, &current, &p, runtime.bind(&current, &p, &key)?)?;
        if refusal {
            assert_eq!(observed.actions.len(), 3);
            assert_eq!(
                observed.actions.iter().filter(|a| a.exit_code == 1).count(),
                2
            );
            for name in ["hello", "hello.verdict", "hello.verdict.axioms"] {
                super::super::check_absent(&folder, name)?;
            }
            let failed = ordinary(
                &folder,
                &p.target(),
                COMPILER,
                FailedBuild {
                    actions: observed.actions,
                    invocation: current.invocation,
                    logs: current.logs,
                    sources: current.sources,
                    graph: &current.graph.actions,
                    checksum: &current.graph.checksum,
                    logfile: "stderr",
                },
            )?;
            assert!(failed.transcript.contains("error: this hole needs "));
            assert!(failed.transcript.contains("app/proofs/Lib.antt:9:41"));
            assert!(failed.sibling_digest("hello")?.is_none());
        } else {
            assert_eq!(observed.actions.len(), 5);
            audit_peer(&folder, &current.invocation)?;
            let product = program_receipt(&folder, &p, current, observed)?;
            assert_eq!(
                product.archived_sha256 == receipt.archived_sha256,
                label == "repair"
            );
        }
    }
    assert_eq!(ids.len(), 4);
    Ok(())
}
