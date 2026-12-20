//! Host test adapter. Never invokes a compiler or runs the candidate.
use proven::diagnostic::{Diagnostic, exit_code};
use proven::generation::{Project, Variant};
use proven::manifest::{self, Catalogue, body};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

type Checks = Result<(), Vec<Diagnostic>>;

fn io(e: impl ToString) -> Vec<Diagnostic> {
    vec![Diagnostic::error(
        6,
        "inspector",
        "INSPECT_IO",
        e.to_string(),
        "Restore the input and collect a fresh measurement.",
    )]
}

fn inspect() -> Checks {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [
        base,
        fixture,
        output,
        profile_key,
        _profile,
        phase_key,
        phase,
    ] = args.as_slice()
    else {
        return Err(io(
            "Expected BASE FIXTURE OUTPUT --profile NAME --phase NAME",
        ));
    };
    if profile_key != "--profile" || phase_key != "--phase" {
        return Err(io("Missing named fields"));
    }
    let trusted = Path::new(base);
    let read = |path: &str| fs::read_to_string(Path::new(fixture).join(path)).map_err(io);
    let catalogue: Catalogue =
        serde_json::from_slice(&fs::read(trusted.join("policy/catalogue.json")).map_err(io)?)
            .map_err(io)?;
    match phase.as_str() {
        "generate" | "counts" | "pressure" => {
            let mode = match phase.as_str() {
                "counts" => Variant::Counts,
                "pressure" => Variant::Pressure,
                _ => Variant::Production,
            };
            Project::load(Path::new(fixture), trusted)?
                .server(mode)?
                .write(Path::new(output))
        }
        "caller" => Project::load(Path::new(fixture), trusted)?
            .caller()?
            .write(Path::new(output)),
        "declaration" | "policy" => {
            let declaration = manifest::parse(&read("api.toml")?, &catalogue)?;
            if phase == "policy" {
                let approved = manifest::parse(
                    &fs::read_to_string(trusted.join("api.toml")).map_err(io)?,
                    &catalogue,
                )?;
                let mut defects = manifest::compare(&declaration, &approved);
                defects.extend(manifest::coverage(&declaration, &catalogue));
                if !defects.is_empty() {
                    return Err(defects);
                }
            }
            Ok(())
        }
        "body" | "assembly" => {
            let protected = catalogue
                .properties
                .keys()
                .chain(catalogue.reserved.iter())
                .cloned()
                .collect::<BTreeSet<_>>();
            let block = read("body.rt")?;
            body::check("body.rt", &block, &protected)?;
            if phase == "assembly" {
                let expected = format!("{}{block}{}", read("header.rt")?, read("footer.rt")?);
                body::assembled(&expected, &read("assembled.rt")?, "assembled.rt")?
            }
            Ok(())
        }
        _ => Err(io("Unrecognized inspection phase")),
    }
}

fn main() -> ExitCode {
    let issues = inspect().err().unwrap_or_default();
    let code = exit_code(&issues);
    println!("{}", serde_json::json!({"diagnostics":issues,"exit":code}));
    ExitCode::from(code)
}
