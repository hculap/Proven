//! Internal review of a measured two-crate archive. Never publishes or starts a process.
use proven::action::{LinkedProfile, audit_linked, audit_linked_tests};
use serde_json::{Value, json};
use std::fs;
use std::io;
use std::path::Path;

fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [stage, root, log, metadata, required, name, rest @ ..] = args.as_slice() else {
        return Err(io::Error::other(
            "expected stage workspace capture inputs tests crate [original-workspace original-capture]",
        ));
    };
    let original = match rest {
        [] => None,
        [a, b] => Some((Path::new(a), Path::new(b))),
        _ => return Err(io::Error::other("supply both worker paths")),
    };
    let workspace = Path::new(root);
    let link = Path::new(log);
    let bytes = include_bytes!("../../../../toolchain/library.lock.json");
    let lock: Value = serde_json::from_slice(bytes)?;
    let inputs = serde_json::from_slice(&fs::read(metadata)?)?;
    let profile = LinkedProfile::pinned(
        name,
        lock["compilerSha256"].as_str().unwrap(),
        bytes,
        lock["cacheSha256"].as_str(),
        inputs,
    )?;
    let sources = profile.verify_inputs(workspace, link)?;
    let output = match stage.as_str() {
        "inputs" => json!({"sources":sources}),
        "graphs" => {
            let program = profile.plan(&fs::read(link.join("program.json"))?, false)?;
            let tests = profile.plan(&fs::read(link.join("tests.json"))?, true)?;
            json!({"program":program.checksum,"tests":tests.checksum})
        }
        "program" | "tests" => {
            let program = audit_linked(workspace, link, &profile, original)?;
            let tests = if stage == "tests" {
                let required = serde_json::from_slice(&fs::read(required)?)?;
                Some(audit_linked_tests(
                    workspace, link, &profile, &program, &required, original,
                )?)
            } else {
                None
            };
            json!({"program":program,"tests":tests})
        }
        _ => return Err(io::Error::other("unknown measurement stage")),
    };
    println!("{output}");
    Ok(())
}
