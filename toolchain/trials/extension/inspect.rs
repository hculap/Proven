//! Separate operator adapter for T13. The ordinary proven-inspect command has
//! no historical inputs. This binary requires exactly one trusted predecessor.
use proven::action::{self, binding};
use proven::diagnostic::{Diagnostic, exit_code};
use proven::generation::{Project, Variant};
use proven::integrity::{digest, file_digest};
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::process::ExitCode;

type Failure = Box<dyn std::error::Error>;

fn variant(name: &str) -> Result<(Variant, binding::Variant), Failure> {
    Ok(match name {
        "generate" => (Variant::Production, binding::Variant::Production),
        "counts" => (Variant::Counts, binding::Variant::Counts),
        "pressure" => (Variant::Pressure, binding::Variant::Pressure),
        _ => return Err("unreviewed instrumentation".into()),
    })
}

fn generate(
    mode: Variant,
    trusted: &Path,
    fixture: &Path,
    prior: &Path,
    out: &Path,
) -> Result<(), Vec<Diagnostic>> {
    let old = Project::load(prior, prior)?;
    Project::load(fixture, trusted)?
        .extending(mode, &[old])?
        .write(out)
}

fn review(
    source: &Path,
    generated: &Path,
    parents: &[Project<'_>],
    mode: &str,
) -> Result<binding::Receipt, Failure> {
    let (generation, audit) = variant(mode)?;
    let project = Project::load(source, source).map_err(|d| format!("Invalid project {d:?}"))?;
    let expected = project
        .extending(generation, parents)
        .map_err(|d| format!("Invalid history {d:?}"))?;
    let files = expected
        .files
        .iter()
        .map(|(k, data)| (k.to_str().unwrap().to_owned(), digest(data)))
        .collect();
    let declaration = fs::read(source.join("api.toml"))?;
    let routes = binding::routes(
        &declaration,
        &fs::read(source.join("policy/catalogue.json"))?,
        &fs::read(source.join("policy/bindings.json"))?,
    )?;
    let mut bodies = action::Digests::new();
    for file in fs::read_dir(source.join("bodies"))? {
        let file = file?;
        if !file.file_type()?.is_file() {
            return Err("unexpected body input".into());
        }
        let key = format!(
            "bodies/{}",
            file.file_name().to_str().ok_or("bad filename")?
        );
        if bodies.insert(key, file_digest(&file.path())?).is_some() {
            return Err("duplicate body".into());
        }
    }
    let authority = binding::Authority {
        declaration: &declaration,
        files: &files,
        bodies: &bodies,
        routes: &routes,
    };
    Ok(binding::audit_variant(generated, &authority, audit)?)
}

fn audit(args: &[String]) -> Result<Value, Failure> {
    let [
        mode,
        source,
        generated,
        prior,
        old_tree,
        workspace,
        folder,
        inputs,
        tests,
        rest @ ..,
    ] = args
    else {
        return Err("expected MODE SOURCE GENERATED PRIOR OLD_TREE WORKSPACE LINK INPUTS TESTS [ORIGINAL_WORKSPACE ORIGINAL_LINK]".into());
    };
    let original = match (mode.as_str(), rest) {
        ("generate", [root, link]) => Some((Path::new(root), Path::new(link))),
        ("counts" | "pressure", []) => None,
        _ => return Err("unbound original or diagnostic variant".into()),
    };
    let prior = Path::new(prior);
    let old = review(prior, Path::new(old_tree), &[], "generate")?;
    old.check_history(&[])?;
    let parent = Project::load(prior, prior).map_err(|d| format!("Invalid predecessor {d:?}"))?;
    let current = review(Path::new(source), Path::new(generated), &[parent], mode)?;
    current.check_history(&[&old])?;
    let missing = current
        .check_history(&[])
        .expect_err("missing predecessor accepted");
    let swapped = current
        .check_history(&[&current])
        .expect_err("different predecessor accepted");
    if missing.kind != binding::Kind::Evidence || swapped.kind != binding::Kind::Evidence {
        return Err("unexpected refusal class".into());
    }

    let workspace = Path::new(workspace);
    let link = Path::new(folder);
    let bytes = include_bytes!("../../library.lock.json");
    let lock: Value = serde_json::from_slice(bytes)?;
    let profile = action::LinkedProfile::pinned(
        "inventory",
        lock["compilerSha256"].as_str().ok_or("compiler pin")?,
        bytes,
        Some(lock["cacheSha256"].as_str().ok_or("cache pin")?),
        serde_json::from_slice(&fs::read(inputs)?)?,
    )?;
    profile.verify_inputs(workspace, link)?;
    let program = action::audit_linked(workspace, link, &profile, original)?;
    current.check_program(&program)?;
    let suites = if tests == "-" {
        if original.is_none() {
            return Err("instrumented program requires linked tests".into());
        }
        None
    } else {
        let required = serde_json::from_slice(&fs::read(tests)?)?;
        Some(action::audit_linked_tests(
            workspace, link, &profile, &program, &required, original,
        )?)
    };
    Ok(
        json!({"program":program,"tests":suites,"binding":current,"prior":old,
        "negative":{"missing":missing,"substituted":swapped}}),
    )
}

fn main() -> Result<ExitCode, Failure> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [stage, mode, source, fixture, prior, out] if stage == "generate" => {
            let issues = generate(
                variant(mode)?.0,
                Path::new(source),
                Path::new(fixture),
                Path::new(prior),
                Path::new(out),
            )
            .err()
            .unwrap_or_default();
            let status = exit_code(&issues);
            println!("{}", json!({"exit":status,"diagnostics":issues}));
            Ok(ExitCode::from(status))
        }
        [stage, rest @ ..] if stage == "audit" => {
            println!("{}", audit(rest)?);
            Ok(ExitCode::SUCCESS)
        }
        _ => Err("expected generate or audit".into()),
    }
}
