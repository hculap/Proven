//! Release operator executable. Not part of the installed product.
//! Only accepts records from the authenticated, isolated host.
#[path = "adjudicate/approval.rs"]
mod approval;
#[path = "adjudicate/compose.rs"]
mod compose;
#[path = "adjudicate/denial.rs"]
mod denial;
#[path = "adjudicate/release.rs"]
mod release;
#[path = "adjudicate/reproduction.rs"]
mod reproduction;
#[path = "adjudicate/strict.rs"]
mod strict;

use proven::{checker as ck, integrity::digest, report as rep};
use serde::Serialize;
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn ensure(pass: bool, why: &str) -> Result<()> {
    if pass {
        Ok(())
    } else {
        Err(why.to_string().into())
    }
}

fn json_line(v: &(impl Serialize + ?Sized)) -> Result<Vec<u8>> {
    let mut raw = serde_json::to_vec(v)?;
    raw.push(b'\n');
    Ok(raw)
}

fn pinned() -> Result<ck::Digest> {
    let lock: Value = serde_json::from_slice(include_bytes!(
        "../../../toolchain/cycle/acceptance.lock.json"
    ))?;
    Ok(ck::Digest::parse(
        lock["bindingSha256"].as_str().ok_or("checker lock")?,
    )?)
}

fn direct(path: &Path) -> Result<Vec<u8>> {
    ensure(
        path.is_absolute() && path.canonicalize()? == path && path.is_file(),
        "indirect evidence path",
    )?;
    Ok(fs::read(path)?)
}
fn record(path: &Path) -> Result<Value> {
    Ok(serde_json::from_slice(&direct(path)?)?)
}

struct Audited {
    report: rep::Report,
    prior: strict::Prior,
    receipt: Value,
}

fn audit(root: &Path, report_pin: &str, record_pin: &str) -> Result<Audited> {
    let body = direct(&root.join("report.json"))?;
    ensure(digest(&body) == report_pin, "wrong report digest")?;
    let report = rep::Report::parse(&body).map_err(|why| format!("Invalid report: {why:?}"))?;
    ensure(
        report.run.status == rep::Status::Pass
            && report.run.transport == rep::Transport::Native
            && report.diagnostics.is_empty(),
        "expected a full strict pass for this profile",
    )?;
    // The checker input no longer shows this difference.
    ensure(
        !report
            .checks
            .limitations
            .iter()
            .any(|line| line == rep::NETWORKED),
        "the run comes from a machine with a network",
    )?;
    report
        .verify_links(root)
        .map_err(|why| format!("Missing report links: {why:?}"))?;
    let rendered = report
        .render()
        .map_err(|why| format!("Report views: {why:?}"))?;
    ensure(
        direct(&root.join("report.md"))? == rendered.markdown
            && direct(&root.join("inputs.json"))? == rendered.inputs
            && direct(&root.join("diagnostics.jsonl"))? == rendered.diagnostics,
        "different report views",
    )?;
    let path = report
        .checks
        .checker_receipt
        .as_deref()
        .ok_or("missing receipt")?;
    let raw_receipt = direct(&root.join(path))?;
    let receipt: Value = serde_json::from_slice(&raw_receipt)?;
    let checker = pinned()?;
    let request = receipt["challenge"]["request"]
        .as_u64()
        .ok_or("no request")?;
    let nonce = receipt["challenge"]["nonce"].as_u64().ok_or("no nonce")?;
    ensure(
        request > 0
            && nonce > 0
            && receipt["stage"] == "strict"
            && receipt["checker"] == checker.as_str()
            && receipt["record"] == record_pin
            && path == format!("acceptance/{request}/receipt.json"),
        "wrong receipt role or pin",
    )?;
    let folder = root.join("acceptance").join(request.to_string());
    let closed = direct(&folder.join("final.json"))?;
    ensure(digest(&closed) == record_pin, "unauthenticated decision")?;
    let final_record: Value = serde_json::from_slice(&closed)?;
    ensure(
        final_record["status"] == "consumed"
            && final_record["failure"].is_null()
            && final_record["challenge"] == receipt["challenge"],
        "unconsumed decision",
    )?;
    let mut files = std::collections::BTreeMap::new();
    for key in [
        "invocation.json",
        "identities.json",
        "process.json",
        "session.json",
        "stdin",
        "stderr",
        "stdout",
    ] {
        files.insert(key, digest(&direct(&folder.join(key))?));
    }
    ensure(
        json!(files) == final_record["files"] && receipt["invocation"] == files["invocation.json"],
        "changed strict evidence",
    )?;
    let data = direct(&folder.join("invocation.json"))?;
    let prior = strict::Prior::project(&data, &checker)?;
    let process = record(&folder.join("process.json"))?;
    let session = record(&folder.join("session.json"))?;
    ensure(
        session["challenge"] == receipt["challenge"]
            && session["stage"] == "strict"
            && session["checker"]["binding"] == checker.as_str()
            && process["exit"] == 0
            && process["signal"].is_null()
            && process["failure"].is_null()
            && process["sent"] == direct(&folder.join("stdin"))?.len()
            && direct(&folder.join("stdout"))? == format!("1 4 {nonce} {request} 0\n").as_bytes()
            && direct(&folder.join("stderr"))?.is_empty(),
        "invalid checker execution",
    )?;
    let bound = &prior.report.live;
    let elf = bound.seal.elf.as_str();
    let publication = record(&root.join("bin/publication.json"))?;
    let executable = publication["executable"]
        .as_str()
        .ok_or("missing publication")?;
    ensure(
        executable.starts_with("bin/")
            && executable.split('/').count() == 2
            && !executable.contains("..")
            && digest(&direct(&root.join(executable))?) == elf,
        "different executable",
    )?;
    ensure(
        report.run.run_id == bound.scope.run.as_str()
            && report.run.commit == bound.scope.revision.as_str()
            && report.run.profile == bound.scope.profile.as_str()
            && report.inputs.sha256 == bound.scope.inputs.as_str()
            && report.inputs.sha256 == report.inputs.after_sha256
            && publication["inputSha256"] == report.inputs.sha256
            && publication["identity"] == elf
            && report.build.published_sha256.as_deref() == Some(elf)
            && report.build.executed_sha256.as_deref() == Some(elf),
        "mixed report, source, executable, or run",
    )?;
    let check = record(&root.join(format!("strict/{request}.json")))?;
    ensure(
        check == json!({"receipt":path,"observations":prior.report,"links":prior.links}),
        "strict checks differ from the reviewed record",
    )?;
    Ok(Audited {
        report,
        prior,
        receipt,
    })
}

fn run() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if let [op, root] = &args[..]
        && op == "inventory"
    {
        let files = approval::tree(Path::new(root))?;
        println!(
            "{}",
            json!({"filesSha256":digest(&json_line(&files)?), "files":files})
        );
        return Ok(());
    }
    if let [op, parent, dossier, pin, out] = &args[..]
        && op == "refuse"
    {
        denial::emit(Path::new(parent), Path::new(dossier), pin, Path::new(out))?;
        return Err("Release refused. Review the archived failure and retry instructions.".into());
    }
    if let [op, role, inputs, pin, checker, binding, state, out] = &args[..]
        && op == "release"
    {
        let public = match role.as_str() {
            "native" => false,
            "public" => true,
            _ => return Err("unknown release stage".into()),
        };
        let host = release::Operator {
            source: Path::new(inputs),
            pin,
            checker: Path::new(checker),
            binding: Path::new(binding),
            state: Path::new(state),
            output: Path::new(out),
        };
        return host.decide(public);
    }
    if let [op, root, expected, final_pin] = &args[..]
        && op == "inspect"
    {
        let checked = audit(&PathBuf::from(root), expected, final_pin)?;
        reproduction::generated(Path::new(root), &checked)?;
        println!(
            "{}",
            json!({"observation":"strict","run":checked.report.run.run_id,
            "receipt":checked.receipt,"binding":checked.prior.report.live})
        );
        return Ok(());
    }
    if let [op, first, a, fa, second, b, fb] = &args[..]
        && op == "compare"
    {
        let x = Path::new(first);
        let y = Path::new(second);
        let original = audit(x, a, fa)?;
        let repeated = audit(y, b, fb)?;
        println!("{}", reproduction::compare((x, &original), (y, &repeated))?);
        return Ok(());
    }
    Err(concat!(
        "usage: adjudicate inventory DIRECTORY\n",
        "       adjudicate inspect RUN REPORT_SHA256 STRICT_RECORD_SHA256\n",
        "       adjudicate compare RUN REPORT_SHA256 STRICT_RECORD_SHA256 REPEAT REPORT_SHA256 STRICT_RECORD_SHA256\n",
        "       adjudicate refuse PARENT FAILURE_DIRECTORY FAILURE_SHA256 OUTPUT\n",
        "       adjudicate release native|public SOURCE DOCKET_SHA256 CHECKER BINDING STATE OUTPUT",
    ).into())
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            std::process::ExitCode::from(3)
        }
    }
}
