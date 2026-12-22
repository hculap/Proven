// Isolated engineering projection. No cache grants, no goal/success inference.
// The only success is that of an ordinary, current, non-exporting last run.
use super::{
    Accepted, BUILT_IN, Error, FAULT, JOINER, Leaves, Library, NO_LOCATION, PathBuf, Project,
    Report, Source, StackBudget,
};
use crate::interface::provenance::{Contract, Probe};
use crate::records::{IN_CACHE, records_length};
use antt_text::hash::Sha256;
use manifest::{Generated, Owner};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::{Mutex, mpsc};
use std::time::Instant;

type Fail = Vec<Error>;
fn bad(message: &str) -> Fail {
    eprintln!("sdk-link-v1 refused {message}");
    vec![Error::without_location(format!(
        "SDK link experiment: {message}"
    ))]
}
fn require(valid: bool, message: &str) -> Result<(), Fail> {
    if valid { Ok(()) } else { Err(bad(message)) }
}

fn hashed(value: &impl std::hash::Hash) -> manifest::Hash {
    let mut buffer = crate::module::Bytes::default();
    value.hash(&mut buffer);
    Sha256::digest(buffer.sha256().as_bytes()).0
}

const CHECKED: &str = "bazel-out/k8-fastbuild/bin/external/rattle+/bazel/checked_linux_logic";
const LINKS: &str = "e289e5b20834b48246640ca287d99a05d3b97beb86d3913302010af065194827";

fn fixed(p: &Project, cache: &Path, stack: StackBudget) -> Result<(), Fail> {
    require(
        p.normal_final_context()
            && matches!(Leaves::of(p), Leaves::Nothing)
            && p.exports.is_empty()
            && p.whole.is_empty()
            && p.axioms.is_empty()
            && p.reported_alone.is_empty()
            && p.computed.is_empty()
            && p.indirect.is_empty()
            && p.stand_in_tables.is_empty()
            && p.interfaces.iter().all(|(_, passed)| !passed)
            && p.problems.is_empty()
            && !cache.join(FAULT).exists()
            && p.caches.len() == 1
            && p.caches[0] == Path::new(CHECKED)
            && p.folders.len() == 42
            && p.hashed.libraries.len() == 42,
        "project obligations or grants",
    )?;
    p.hashed.intact().map_err(|why| bad(&why))?;
    let contracts: Vec<_> = p
        .folders
        .iter()
        .map(|(name, path)| format!("{name}={}", path.display()))
        .collect();
    let command: Vec<_> = std::env::args().collect();
    let wanted: Vec<_> = command
        .windows(2)
        .filter(|args| args[0] == "--logic")
        .map(|args| args[1].clone())
        .collect();
    require(
        contracts == wanted
            && command
                .windows(2)
                .filter(|args| args[0] == "--output")
                .map(|pair| PathBuf::from(format!("{}.cache", pair[1])))
                .eq([cache.to_path_buf()]),
        "project mappings",
    )?;
    let mut refused = super::in_place::modules_in_place(&p.libraries);
    refused.extend(super::renamed_constructors(&p.libraries, stack));
    if !refused.is_empty() {
        return Err(refused);
    }
    let mut names = BTreeSet::new();
    for lib in &p.libraries {
        require(
            names.insert(&lib.name) && matches!(&lib.source, Source::Module(_) | Source::Interface),
            "unexpected library kind or duplicate library",
        )?;
    }
    let Some(Library {
        name,
        source: Source::Module(program),
        ..
    }) = p.libraries.last()
    else {
        return Err(bad("no final Program"));
    };
    require(
        name == "Program"
            && program.path.names() == ["Program"]
            && program
                .definitions
                .iter()
                .any(|d| d.opaque && d.name == "theorem"),
        "missing current Program theorem",
    )
}

fn fingerprint(lib: &Library, owned: &str) -> Result<Generated, Fail> {
    let Source::Module(module) = &lib.source else {
        return Err(bad("missing native module"));
    };
    require(
        lib.name == owned
            && module.path.names().join(JOINER) == lib.name
            && lib.has_no_text()
            && module.withheld.is_empty()
            && module.authors.is_empty()
            && module.opened.is_empty()
            && module.used.is_empty()
            && !module.has_wrong_parts
            && module
                .definitions
                .iter()
                .all(|d| d.location_id == NO_LOCATION)
            && module.has_level,
        "foreign or malformed generated module",
    )?;
    let names: Vec<_> = module.definitions.iter().map(|d| d.name.as_str()).collect();
    if owned.ends_with("-slice") {
        require(names == ["code", "own", "table"], "unrecognized SDK slice")?;
    } else {
        require(
            names.starts_with(&["items", "below", "imports"])
                && module
                    .definitions
                    .last()
                    .is_some_and(|d| d.name == "theorem" && d.opaque),
            "unrecognized SDK link",
        )?;
    }
    let imports = module
        .imports
        .values()
        .map(|imp| imp.split('.').next().unwrap_or_default().to_owned())
        .collect();
    // Includes typed and claimed body terms (including all opaque bodies),
    // signature, full import mapping, levels, scopes and location IDs.
    let fingerprint = module.fingerprint();
    Ok(Generated {
        name: lib.name.clone(),
        fingerprint: std::array::from_fn(|i| fingerprint.word(i)),
        definitions: names.len(),
        imports,
    })
}

fn subject(p: &Project, contract: &Contract, workers: usize) -> Result<(Owner, usize), Fail> {
    let mut roots = BTreeSet::from([BUILT_IN.to_string()]);
    for step in &contract.providers {
        roots.extend(step.labels.iter().cloned());
    }
    let mut folders = Vec::new();
    for (name, path) in &p.folders {
        let Some(text) = p.hashed.libraries.get(name) else {
            return Err(bad("unbound source"));
        };
        require(roots.insert(name.clone()), "ambiguous dependency root")?;
        folders.push((name, path, text.for_sdk()));
    }
    let records =
        fs::read(Path::new(CHECKED).join(IN_CACHE)).map_err(|_| bad("missing logic records"))?;
    let stamped = Sha256::digest(&records);
    require(
        stamped.to_hex() == LINKS && records_length(&records) == records.len(),
        "wrong logic records",
    )?;
    let head = p
        .libraries
        .iter()
        .take_while(|l| matches!(&l.source, Source::Interface))
        .count();
    let mut declarations = Vec::new();
    for (i, name) in manifest::roster().iter().enumerate() {
        let Some(lib) = p.libraries.get(head + i) else {
            return Err(bad("missing SDK module"));
        };
        declarations.push(fingerprint(lib, name)?);
    }
    let owner = Owner {
        authority: contract.pin.clone(),
        workers,
        in_order: contract.providers.iter().map(hashed).collect(),
        folders: hashed(&folders),
        records: stamped.0,
        declarations,
    };
    manifest::narrow(&owner, roots).map_err(bad)?;
    Ok((owner, head))
}

struct Held {
    owner: Owner,
    turn: u8,
    bytes: Vec<u8>,
    seal: manifest::Hash,
}

fn issue(
    current: &Project,
    sources: &Contract,
    modules: Vec<Library>,
    owner: Owner,
    threads: usize,
    stack: StackBudget,
) -> Result<Held, Fail> {
    let folder = PathBuf::from(format!("/result/native-link-{}", std::process::id()));
    fs::create_dir(&folder).map_err(|_| bad("cannot start isolated SDK step"))?;
    let cache = folder.join("cache");
    fs::create_dir(&cache).map_err(|_| bad("unexpected SDK cache"))?;
    let mut lower = current.folders_alone();
    for item in &sources.providers {
        item.append_to(&mut lower)
            .map_err(|_| bad("reopening SDK dependency"))?;
    }
    let first = lower.libraries.len();
    let mut labels: BTreeSet<_> = lower.libraries.iter().map(|lib| lib.name.clone()).collect();
    require(
        labels.len() == first
            && labels == lower.shared
            && lower
                .libraries
                .iter()
                .all(|l| matches!(l.source, Source::Interface))
            && lower.exports.is_empty()
            && lower.axioms.is_empty()
            && lower.problems.is_empty(),
        "non-SDK provider",
    )?;
    for lib in modules {
        require(
            labels.insert(lib.name.clone()) && lower.exports.insert(lib.name.clone()),
            "duplicate SDK export",
        )?;
        // Only the freshly generated module is moved. Neither source roots,
        // lookup tables nor inferred names move across the boundary.
        lower.libraries.push(Library::new(&lib.name, lib.source));
    }
    require(
        matches!(Leaves::of(&lower), Leaves::Interface(_))
            && lower.exports.len() == owner.declarations.len()
            && lower.libraries.len() == first + lower.exports.len(),
        "SDK step is not an export",
    )?;
    let accepted = super::run(lower, cache, threads, stack)?;
    let bytes = accepted.interface;
    let n = records_length(&bytes);
    manifest::packet_len(bytes.len(), n).map_err(bad)?;
    require(
        accepted.axioms.is_empty() && accepted.computed.is_empty(),
        "unexpected SDK result",
    )?;
    let mut out =
        fs::File::create_new(folder.join("prefix.records")).map_err(|_| bad("record collision"))?;
    out.write_all(&bytes[..n])
        .and_then(|_| out.sync_all())
        .map_err(|_| bad("record write"))?;
    let seal = Sha256::digest(&bytes).0;
    Ok(Held {
        owner,
        turn: sources.turn,
        bytes,
        seal,
    })
}

fn load(p: &mut Project, held: &Held, head: usize) -> Result<(), Fail> {
    require(Sha256::digest(&held.bytes).0 == held.seal, "corrupt packet")?;
    let before = p.libraries.len();
    let index = p.interfaces.len();
    let prior = p.records.to_vec();
    // Includes both record parsing and the stock all-block scan, including
    // parts that would not be visited by the application.
    p.add_interface(&held.bytes);
    require(
        p.problems.is_empty() && p.interfaces.len() == index + 1 && !p.interfaces[index].1,
        "error decoding native SDK interface",
    )?;
    let current = p.records.to_vec();
    require(
        current.len() == prior.len() + 1
            && prior.iter().all(|row| current.binary_search(row).is_ok()),
        "lost or extra dependency records",
    )?;
    let roots = p.interfaces[index].0.exported_names();
    let order = manifest::output_order(roots).map_err(bad)?;
    let mut lifted: BTreeMap<_, _> = p
        .libraries
        .split_off(before)
        .into_iter()
        .map(|lib| (lib.name.clone(), lib))
        .collect();
    require(
        lifted.len() == order.len()
            && lifted
                .values()
                .all(|l| matches!(l.source, Source::Interface)),
        "overlapping or incomplete interface",
    )?;
    // Native add_interface appends its libraries. Put them at the original
    // dependency positions, with each optional private layer before its root,
    // preserving the original order of every application module.
    for (n, name) in order.into_iter().enumerate() {
        let lib = lifted
            .remove(&name)
            .ok_or_else(|| bad("wrong native export name"))?;
        p.libraries.insert(head + n, lib);
    }
    require(
        lifted.is_empty()
            && p.exports.is_empty()
            && p.whole.is_empty()
            && matches!(Leaves::of(p), Leaves::Nothing),
        "link would export a library",
    )
}

fn evaluate(
    mut project: Project,
    cache: PathBuf,
    threads: usize,
    stack: StackBudget,
    contract: Contract,
    previous: Option<Held>,
) -> Result<(Accepted, Held), Fail> {
    let instant = Instant::now();
    if let Some(why) = project.problems.first() {
        return Err(bad(why));
    }
    if let Some(why) = project.find_shadowing_folder() {
        return Err(bad(why));
    }
    project.share_roots();
    if let Some((_, why)) = project.find_shadowing_file() {
        return Err(bad(why));
    }
    fixed(&project, &cache, stack)?;
    let (owner, head) = subject(&project, &contract, threads)?;
    let key = antt_text::hash::Digest(hashed(&owner)).to_hex();
    let steps = antt_text::hash::Digest(hashed(&owner.in_order)).to_hex();
    let declarations = antt_text::hash::Digest(hashed(&owner.declarations)).to_hex();
    let sources = antt_text::hash::Digest(owner.folders).to_hex();
    let n = owner.declarations.len();
    let total: usize = owner.declarations.iter().map(|d| d.definitions).sum();
    let before = super::definition_count(&project.libraries);
    let at = Instant::now();
    let cold = previous.is_none();
    eprintln!(
        "sdk-link-v1 input pid={} turn={} pin={} mode={} sources={} packets={} declarations={} owner={} roots={} definitions={}",
        std::process::id(),
        contract.turn,
        contract.pin,
        if cold { "build" } else { "attach" },
        sources,
        steps,
        declarations,
        key,
        n,
        total
    );
    manifest::eligible(
        contract.turn,
        &owner,
        previous.as_ref().map(|s| (&s.owner, s.turn)),
    )
    .map_err(bad)?;
    let drain = project.libraries.drain(head..head + n).collect::<Vec<_>>();
    require(
        super::definition_count(&project.libraries).checked_add(total) == Some(before),
        "declarations changed while partitioning",
    )?;
    let held = match previous {
        Some(mut it) => {
            drop(drain);
            it.turn = contract.turn;
            it
        }
        None => issue(&project, &contract, drain, owner, threads, stack)?,
    };
    let attach = Instant::now();
    load(&mut project, &held, head)?;
    let n = records_length(&held.bytes);
    let records = Sha256::digest(&held.bytes[..n]).to_hex();
    let run = Instant::now();
    eprintln!(
        "sdk-link-v1 import pid={} turn={} owner={} payload={} bytes={} records={} record_bytes={} current_roots={} current_defs={} gate_ns={} step_ns={} attach_ns={}",
        std::process::id(),
        contract.turn,
        key,
        antt_text::hash::Digest(held.seal).to_hex(),
        held.bytes.len(),
        records,
        n,
        super::own_modules(&project.libraries).len(),
        before - total,
        at.duration_since(instant).as_nanos(),
        attach.duration_since(at).as_nanos(),
        run.duration_since(attach).as_nanos()
    );
    // Placeholder-free non-exporting native run. options() unconditionally
    // selects Taken::LinkedBy and the genuine full root verdict is required.
    let actual = super::run(project, cache, threads, stack)?;
    require(
        actual.interface.is_empty() && actual.computed.is_empty() && actual.axioms.is_empty(),
        "final check did not close the build",
    )?;
    eprintln!(
        "sdk-link-v1 checked pid={} turn={} owner={} run_ns={}",
        std::process::id(),
        contract.turn,
        key,
        run.elapsed().as_nanos()
    );
    Ok((actual, held))
}

pub(super) fn check(probe: Probe, project: Project, cache: PathBuf, threads: usize) -> Report {
    static NEXT: Mutex<Option<Held>> = Mutex::new(None);
    let Ok(mut next) = NEXT.try_lock() else {
        return Report(Err(bad("busy or broken workspace")));
    };
    let prior = next.take();
    let Ok(contract) = probe.certificate(&project) else {
        return Report(Err(bad("unbound original provider")));
    };
    let turn = contract.turn;
    let (sender, receiver) = mpsc::sync_channel(1);
    let actual = super::report_of(move |stack| {
        let (accepted, hold) = evaluate(project, cache, threads, stack, contract, prior)?;
        sender.send(hold).map_err(|_| bad("lost process state"))?;
        Ok(accepted)
    });
    let accepted = actual.is_accepted();
    let carry = receiver.try_recv().ok();
    if accepted != carry.is_some() || probe.finish(accepted).is_err() {
        return Report(Err(bad("failed to seal request")));
    }
    if turn < 8 {
        *next = carry;
    }
    eprintln!(
        "sdk-link-v1 end pid={} turn={} status={} retained={}",
        std::process::id(),
        turn,
        if accepted { "accepted" } else { "refused" },
        next.is_some()
    );
    actual
}
