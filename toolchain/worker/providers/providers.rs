// Engineering experiment. Admission is always the ordinary AnTT run on
// the whole original Project. Never import an application step or a
// result. An additional lower directory can only supply already-checked
// immutable providers, with every native eligibility rule in force.
use super::{
    Accepted, BUILT_IN, Error, FAULT, JOINER, Leaves, Library, NO_LOCATION, PathBuf, Project,
    Report, Source, StackBudget,
};
use crate::interface::provenance::{self, Packet, Stamp};
use crate::records::{IN_CACHE, records_length};
use antt_elab::session::{Below, ModuleReport};
use antt_text::hash::Sha256;
use files::Snapshot;
use policy::{Generated, Owner};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::{Mutex, mpsc};
use std::time::Instant;

type Fail = Vec<Error>;
fn bad(message: &str) -> Fail {
    eprintln!("sdk-provider-v1 refusal {message}");
    vec![Error::without_location(format!(
        "SDK provider experiment: {message}"
    ))]
}
fn require(valid: bool, message: &str) -> Result<(), Fail> {
    if valid { Ok(()) } else { Err(bad(message)) }
}
fn filesystem(error: std::io::Error) -> Fail {
    bad(&format!("I/O or binding failure: {error}"))
}
fn hash(value: &impl std::hash::Hash) -> policy::Hash {
    let mut buffer = crate::module::Bytes::default();
    value.hash(&mut buffer);
    Sha256::digest(buffer.sha256().as_bytes()).0
}
fn hex(value: &impl std::hash::Hash) -> String {
    antt_text::hash::Digest(hash(value)).to_hex()
}

const CHECKED: &str = "bazel-out/k8-fastbuild/bin/external/rattle+/bazel/checked_linux_logic";
const LINKS: &str = "e289e5b20834b48246640ca287d99a05d3b97beb86d3913302010af065194827";
fn fixed(p: &Project, cache: &Path, stack: StackBudget, cmd: &[u8]) -> Result<(), Fail> {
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
    let registered: Vec<_> = std::env::args_os().collect();
    eprintln!(
        "provider-argv-v1 proc={} rust={} folders={} bytes={}",
        cmd.iter().filter(|b| **b == 0).count(),
        registered.len(),
        contracts.len(),
        cmd.len()
    );
    policy::bind_command(cmd, &registered, &contracts, cache, CHECKED).map_err(bad)?;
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

fn fingerprint(lib: &Library) -> Result<Generated, Fail> {
    let Source::Module(module) = &lib.source else {
        return Err(bad("expected generated provider"));
    };
    require(
        module.path.names().join(JOINER) == lib.name
            && lib.has_no_text()
            && module.withheld.is_empty()
            && module.authors.is_empty()
            && module.opened.is_empty()
            && module.used.is_empty()
            && !module.has_wrong_parts
            && module.below.is_empty()
            && module.cited_floors.is_empty()
            && module.passed_on.is_empty()
            && module.passed_on_with_no_level.is_empty()
            && module.unfolded.is_empty(),
        "foreign or malformed provider",
    )?;
    let names: Vec<_> = module.definitions.iter().map(|d| d.name.as_str()).collect();
    if lib.name.starts_with("Quoted-") {
        require(
            !module.has_level && names.last() == Some(&"code"),
            "quotation signature",
        )?;
    } else {
        require(module.has_level, "missing SDK level")?;
        if lib.name.ends_with("-typing") {
            require(
                names.starts_with(&["headers", "is_its_table"]) && names.contains(&"typed"),
                "typing signature",
            )?;
        } else {
            require(
                module
                    .definitions
                    .iter()
                    .all(|d| d.location_id == NO_LOCATION),
                "SDK locations",
            )?;
            if lib.name.ends_with("-slice") {
                require(names == ["code", "own", "table"], "slice signature")?;
            } else {
                require(
                    lib.name.ends_with("-link")
                        && names.starts_with(&["items", "below", "imports"])
                        && module
                            .definitions
                            .last()
                            .is_some_and(|d| d.name == "theorem" && d.opaque),
                    "link signature",
                )?;
            }
        }
    }
    let imports = module
        .imports
        .values()
        .map(|s| s.split('.').next().unwrap_or_default().to_owned())
        .collect();
    require(lib.imported() == imports, "different native header")?;
    let sum = module.fingerprint();
    Ok(Generated {
        name: lib.name.clone(),
        fingerprint: std::array::from_fn(|i| sum.word(i)),
        definitions: names.len(),
        imports,
    })
}

struct Request {
    owner: Owner,
    packets: Vec<Packet>,
    logic: BTreeMap<String, Stamp>,
}

fn subject(p: &Project, workers: usize, log: &mut String) -> Result<Request, Fail> {
    let packets = provenance::certificate(p, &policy::NAMES).map_err(filesystem)?;
    let mut roots = BTreeSet::from([BUILT_IN.to_string()]);
    for (i, step) in packets.iter().enumerate() {
        roots.extend(step.labels.iter().cloned());
        for stamp in [&step.theorem, &step.body] {
            log.push_str(&format!(
                "input {} {} {}\n",
                stamp.path, stamp.bytes, stamp.sha
            ));
        }
        log.push_str(&format!(
            "packet {i} {} {} {} {}\n",
            step.start,
            step.length,
            hex(step),
            step.labels.len()
        ));
    }
    let mut folders = Vec::new();
    for (name, path) in &p.folders {
        let Some(text) = p.hashed.libraries.get(name) else {
            return Err(bad("unbound source"));
        };
        require(roots.insert(name.clone()), "ambiguous dependency root")?;
        folders.push((name, path, text.for_sdk()));
    }
    let records = fs::read(Path::new(CHECKED).join(IN_CACHE)).map_err(filesystem)?;
    let stamped = Sha256::digest(&records);
    require(
        stamped.to_hex() == LINKS && records_length(&records) == records.len(),
        "wrong logic records",
    )?;
    let logic = provenance::inventory(CHECKED).map_err(filesystem)?;
    let mut tree = Sha256::new();
    let mut shape = Sha256::new();
    let mut bytes = 0;
    for (name, s) in &logic {
        bytes += s.bytes;
        shape.update(format!("{name} {}\n", s.bytes).as_bytes());
        tree.update(format!("{name} {} {}\n", s.bytes, s.sha).as_bytes());
    }
    log.push_str(&format!(
        "logic {} {bytes} {} {}\n",
        logic.len(),
        tree.finish().to_hex(),
        hex(&folders)
    ));
    require(
        logic.len() == 3135
            && bytes == 157_497_035
            && shape.finish().to_hex()
                == "e1af6afbe44005b18b25a501f513d606217196cc5c9861b3ecf948e68309f428",
        "wrong checked logic roster or size",
    )?;
    let selected = policy::declarations();
    let mut declarations = Vec::new();
    for lib in &p.libraries {
        if selected.contains(&lib.name) {
            eprintln!("sdk-provider-v1 generating {}", lib.name);
            let d = fingerprint(lib)?;
            let sum: String = d.fingerprint.iter().map(|x| format!("{x:016x}")).collect();
            let names = Vec::from_iter(d.imports.iter().map(String::as_str)).join(",");
            log.push_str(&format!(
                "module {} {} {sum} {names}\n",
                d.name, d.definitions
            ));
            declarations.push(d);
        }
    }
    log.push_str(&format!(
        "roots {}\n",
        Vec::from_iter(roots.iter().map(String::as_str)).join(",")
    ));
    let owner = Owner {
        workers,
        in_order: packets.iter().map(hash).collect(),
        folders: hash(&(&folders, &logic)),
        records: stamped.0,
        declarations,
    };
    policy::narrow(&owner, roots).map_err(bad)?;
    log.push_str(&format!("owner {}\n", hex(&owner)));
    Ok(Request {
        owner,
        packets,
        logic,
    })
}
fn still_bound(req: &Request) -> Result<(), Fail> {
    for stamp in req
        .logic
        .values()
        .chain(req.packets.iter().flat_map(|x| [&x.body, &x.theorem]))
    {
        stamp.same().map_err(filesystem)?;
    }
    Ok(())
}

pub(super) struct Bound {
    dir: PathBuf,
}
impl Bound {
    pub(super) fn lower(&self) -> Below {
        // In particular, no archive and no "carried" directory: never an
        // earlier step which could relax the native over-parts checks.
        Below {
            dir: self.dir.clone(),
            modules: policy::modules(),
            under: Vec::new(),
            archive: None,
        }
    }
    pub(super) fn observed(&self, reports: &[ModuleReport]) -> Result<(), Fail> {
        let mut remain = policy::modules();
        let mut fresh = false;
        for r in reports {
            let here = r.checked_file_at.as_ref();
            let used = r.origin.taken_from_its_file().is_some();
            if remain.remove(&r.name) {
                if !used || here != Some(&self.dir.join(format!("{}.oantt", r.name))) {
                    eprintln!(
                        "sdk-provider-v1 miss {} used={} file={here:?}",
                        r.name, used
                    );
                    return Err(bad("provider not taken from current plain lower"));
                }
            } else {
                require(
                    !here.is_some_and(|p| p.starts_with(&self.dir)),
                    "unexpected lower admission",
                )?;
                if r.name == "Program" {
                    require(!used && !fresh, "cached or duplicate Program")?;
                    fresh = true;
                }
            }
        }
        if !remain.is_empty() {
            eprintln!("sdk-provider-v1 unobserved {remain:?}");
        }
        require(
            remain.is_empty() && fresh,
            "missing provider or Program admission",
        )
    }
}

fn closed(out: &Accepted) -> Result<(), Fail> {
    require(
        out.interface.is_empty() && out.axioms.is_empty() && out.computed.is_empty(),
        "unexpected result, export or axiom",
    )
}

fn cold(
    p: &Project,
    r: &Request,
    dir: &Path,
    threads: usize,
    stack: StackBudget,
    log: &mut String,
) -> Result<Snapshot, Fail> {
    // Build an independent, non-exporting check with no mutable roots.
    let mut lower = p.folders_alone();
    for packet in &r.packets {
        packet.append_to(&mut lower).map_err(filesystem)?;
    }
    let first = lower.libraries.len();
    let mut labels: BTreeSet<_> = lower.libraries.iter().map(|l| l.name.clone()).collect();
    require(
        labels.len() == first
            && labels == lower.shared
            && lower
                .libraries
                .iter()
                .all(|l| matches!(l.source, Source::Interface))
            && lower.exports.is_empty()
            && lower.axioms.is_empty()
            && lower.problems.is_empty()
            && lower.interfaces.len() == policy::NAMES.len(),
        "non-SDK provider context",
    )?;
    let selected = policy::declarations();
    let mut copied = Vec::new();
    for lib in &p.libraries {
        if !selected.contains(&lib.name) {
            continue;
        }
        let Source::Module(m) = &lib.source else {
            return Err(bad("SDK source changed"));
        };
        require(
            labels.insert(lib.name.clone()) && lower.handles.retain_provider(&p.handles, m),
            "duplicate names or locations",
        )?;
        let copy = Library::new(&lib.name, Source::Module(m.for_provider()));
        copied.push(fingerprint(&copy)?);
        lower.libraries.push(copy);
    }
    require(
        copied == r.owner.declarations
            && lower.libraries.len() == first + selected.len()
            && matches!(Leaves::of(&lower), Leaves::Nothing),
        "changed generated SDK definitions",
    )?;
    let checked = super::run(lower, dir.to_owned(), threads, stack)?;
    closed(&checked)?;
    Snapshot::read(dir, log).map_err(filesystem)
}

struct Held {
    turn: u8,
    owner: Owner,
    snapshot: Snapshot,
}

fn request(
    p: Project,
    cache: PathBuf,
    threads: usize,
    stack: StackBudget,
    prior: Option<Held>,
    turn: u8,
    log: &mut String,
) -> Result<(Accepted, Held), Fail> {
    let begin = Instant::now();
    let cmd = fs::read("/proc/self/cmdline").map_err(filesystem)?;
    let sha = Sha256::digest(&cmd).to_hex();
    require(
        sha == policy::CALL
            && cache == Path::new(policy::ACTIVE)
            && [
                "PROVEN_DECLS",
                "PROVEN_PHASES",
                "ANTT_CACHE_DEBUG",
                "PROVEN_LOWER",
                "PROVEN_PRELUDE",
                "PROVEN_DECODE",
            ]
            .iter()
            .all(|s| std::env::var_os(s).is_none()),
        "wrong invocation, role or flags",
    )?;
    files::empty(&cache).map_err(filesystem)?;
    fixed(&p, &cache, stack, &cmd)?;
    log.push_str(&format!("argv {sha} workers {threads}\n"));
    let req = subject(&p, threads, log)?;
    let pid = std::process::id();
    let dir = PathBuf::from(format!("/work/roles/providers-{pid}-{turn}"));
    files::fresh(&dir).map_err(filesystem)?;
    let bound = Bound { dir: dir.clone() };
    let selected = Instant::now();
    let warm = prior.is_some();
    let snapshot = if let Some(h) = prior {
        policy::same(turn, &h.owner, &req.owner, &h.snapshot.seals).map_err(bad)?;
        h.snapshot.project(&dir).map_err(filesystem)?;
        h.snapshot
    } else {
        require(turn == 1, "missing cold success")?;
        cold(&p, &req, &dir, threads, stack, log)?
    };
    snapshot.describe(log);
    still_bound(&req)?;
    files::empty(&cache).map_err(filesystem)?;
    let check = Instant::now();
    // Always retain every original root, record, interface and damage
    // checker. Full acceptance, including Program, comes from this call.
    let actual = super::run_at(p, cache.clone(), threads, stack, warm.then_some(&bound))?;
    let end = Instant::now();
    closed(&actual)?;
    still_bound(&req)?;
    if warm {
        snapshot.exact(&dir, true).map_err(filesystem)?;
        snapshot.distinct(&cache).map_err(filesystem)?;
    } else {
        snapshot.exact(&dir, false).map_err(filesystem)?;
        snapshot.exact(&cache, false).map_err(filesystem)?;
    }
    log.push_str(&format!(
        "result {} {} {} {} {}\n",
        if warm { "loaded" } else { "verified" },
        selected.duration_since(begin).as_nanos(),
        check.duration_since(selected).as_nanos(),
        end.duration_since(check).as_nanos(),
        end.elapsed().as_nanos()
    ));
    Ok((
        actual,
        Held {
            turn,
            owner: req.owner,
            snapshot,
        },
    ))
}

enum Epoch {
    Empty,
    Active(Held),
    Over,
}
pub(super) fn check(p: Project, cache: PathBuf, threads: usize) -> Report {
    static SESSION: Mutex<Epoch> = Mutex::new(Epoch::Empty);
    let Ok(mut session) = SESSION.try_lock() else {
        return Report(Err(bad("busy or poisoned")));
    };
    let prior = match std::mem::replace(&mut *session, Epoch::Over) {
        Epoch::Empty => None,
        Epoch::Active(h) => Some(h),
        Epoch::Over => return Report(Err(bad("expired or failed role"))),
    };
    let pid = std::process::id();
    let turn = prior.as_ref().map_or(1, |h| h.turn + 1);
    let dir = PathBuf::from(format!("/result/native-providers-{pid}"));
    if turn == 1
        && let Err(e) = files::fresh(&dir)
    {
        return Report(Err(filesystem(e)));
    }
    let (send, recv) = mpsc::sync_channel(1);
    let result = super::report_of(move |stack| {
        let mut log = format!("sdk-provider-v1 {pid} {turn}\n");
        let done = request(p, cache, threads, stack, prior, turn, &mut log);
        if done.is_err() {
            log.push_str("refused\n");
        }
        files::write(&dir.join(format!("turn-{turn}.txt")), log.as_bytes()).map_err(filesystem)?;
        let (actual, h) = done?;
        send.send(h)
            .map_err(|_| bad("cannot transfer verified SDK"))?;
        Ok(actual)
    });
    let next = recv.try_recv().ok();
    if result.is_accepted() != next.is_some() {
        return Report(Err(bad("inconsistent native result")));
    }
    if turn < 3
        && let Some(h) = next
    {
        *session = Epoch::Active(h);
    }
    eprintln!(
        "sdk-provider-v1 end pid={pid} turn={turn} accepted={}",
        result.is_accepted()
    );
    result
}

pub(super) fn active(cache: &Path) -> bool {
    cache == Path::new(policy::ACTIVE)
}
