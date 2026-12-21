"""Inject an extra native AnTT lower build step into the disposable timer.

Used only with a wholly rebuilt, separately identified experimental compiler.
It *adds* one ordinary linked input, keeping the complete program check, all
its original roots, source files, interfaces, axioms and records. The signed
compiler and its caches are never patched. No release credit.
"""

import hashlib
from pathlib import Path

FACADE = Path("compiler/antt-facade/src/check.rs")
AFTER_INTERIOR = "391d6fdb2278aa61a78bc31cfc082c213b328bf4eac5d7e697f7d7220322ed10"
LAYOUT = """
        let lower = std::env::var_os("PROVEN_LOWER")
            .filter(|_| matches!(leaves, Leaves::Nothing) && modules.contains_key("Program"))
            .map(|mode| (mode, layout(project)));
"""
ATTACH = """
        let step = lower.map(|(mode, plan)| proven_lower::attach(
            &mode, project, plan, libraries.0.as_deref().ok_or("lost libraries")?,
            &mut options, &roots,
        )).transpose()?;
"""
CONFIRM = """
        if let Some(step) = &step {
            if let Err(why) = step.consumed(&checked) {
                proven_lower::diagnose(&checked, &names, &modules, project);
                return Err(why);
            }
        }
"""
RUST = r"""
// Engineering-only lower build step. A separate cache is handed on *only*
// through AnTT's own checked-file, carried-hash and linked-step interfaces.
// The ordinary full check still gets every root and every original record.
mod proven_lower {
    use super::*;
    use antt_elab::session::FileBelow;
    use antt_text::hash::Sha256;
    use std::fs;
    use std::io::Read;
    use std::path::Path;

    const ROOT: &str = "/work/lower-step";
    const CRATES: [&str; 7] = ["core", "os", "access", "global", "alloc", "heap", "std"];

    fn io(e: std::io::Error) -> String {
        format!("lower step: {e}")
    }

    fn digest(bytes: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(bytes);
        h.finish().to_hex()
    }

    // Only the freshly created private lower directory is read. In addition
    // to the host's whole-tree check, pin each file to the seed manifest.
    fn contents(dir: &Path) -> Result<BTreeMap<PathBuf, String>, String> {
        let mut todo = vec![dir.to_owned()];
        let mut files = BTreeMap::new();
        while let Some(at) = todo.pop() {
            if !fs::symlink_metadata(&at).map_err(io)?.is_dir() {
                return Err("not a private lower directory".into());
            }
            for entry in fs::read_dir(at).map_err(io)? {
                let entry = entry.map_err(io)?;
                let kind = entry.file_type().map_err(io)?;
                if kind.is_dir() {
                    todo.push(entry.path());
                } else if kind.is_file() {
                    let path = entry.path();
                    if path.to_str().is_none() {
                        return Err("invalid lower path".into());
                    }
                    files.insert(path.clone(), digest(&fs::read(path).map_err(io)?));
                } else {
                    return Err("indirect lower path".into());
                }
            }
        }
        Ok(files)
    }

    pub(super) struct Step {
        dir: PathBuf,
        own: BTreeSet<String>,
        files: BTreeMap<PathBuf, String>,
    }

    impl Step {
        pub(super) fn consumed(&self, checked: &LibraryChecked) -> Result<(), String> {
            for name in &self.own {
                let file = FileBelow::Checked(name).place_in(&self.dir);
                let used = checked.module(name).is_some_and(|it| {
                    it.checked_file_at.as_ref() == Some(&file)
                        && it.origin.taken_from_its_file().is_some()
                });
                if !used {
                    if let Some(m) = checked.module(name) {
                        eprintln!(
                            "lower-detail origin {} {:?} {:?} expected {:?} asked={} verdict={:?}",
                            name,
                            m.origin,
                            m.checked_file_at,
                            file,
                            m.asked_for,
                            m.verdict()
                        );
                    }
                    return Err(format!("did not consume lower file for {name}"));
                }
            }
            if self.files != contents(&self.dir)? {
                return Err("lower files changed during check".into());
            }
            eprintln!("proven-lower consumed {}", self.own.len());
            Ok(())
        }
    }

    // Keep the entire layout and normal plug-ins. Omit all later crate
    // archives from the lower pass, so a recorded read can never refer to
    // the previous application's theorem. The ordered inputs here are the
    // seven sliced std crates of the pinned SDK (see read_theorems).
    fn below(opts: &CheckOptions) -> Result<(Vec<Below>, Vec<String>), String> {
        let mut below = Vec::new();
        let mut sums = Vec::new();
        let mut standard = CRATES.into_iter();
        for entry in &opts.cache_below {
            let hash = match &entry.archive {
                None => fs::read(FileBelow::Sum.place_in(&entry.dir)).map_err(io)?,
                Some(archive) => {
                    let Some(krate) = standard.next() else {
                        continue;
                    };
                    let prefix = format!("Rattle-{krate}-");
                    if !archive.parts().iter().any(|name| name.starts_with(&prefix)) {
                        return Err(format!("expected {krate} interface at {:?}", entry.dir));
                    }
                    let (length, mut data) = archive.open(FileBelow::Sum).map_err(io)?;
                    let mut sum = Vec::new();
                    data.read_to_end(&mut sum).map_err(io)?;
                    if length != 32 {
                        return Err("unexpected lower interface sum".into());
                    }
                    sum
                }
            };
            if hash.len() != 32 {
                return Err("invalid lower sum".into());
            }
            sums.push(digest(&hash));
            below.push(entry.clone());
        }
        if standard.next().is_some() {
            return Err("missing lower interfaces".into());
        }
        Ok((below, sums))
    }

    // A crate prefix alone is insufficient. layouts.rt::imported looks at
    // all linked crates, including later providers of types and functions.
    // These typing modules belong to the full pass. Likewise defer a whole
    // library (including every piece) if it imports any late library, whether
    // directly or through other generated libraries. Never retry a rejection
    // on a smaller set. No source or root of the final attempt is altered.
    fn closed(
        proposed: &BTreeMap<String, BTreeSet<String>>,
        supplied: &BTreeSet<String>,
    ) -> BTreeSet<String> {
        let mut selected: BTreeSet<_> = proposed.keys().cloned().collect();
        loop {
            let mut deferred = BTreeSet::new();
            for name in &selected {
                let late = proposed[name]
                    .iter()
                    .filter(|dep| {
                        !selected.contains(*dep)
                            && (proposed.contains_key(*dep) || !supplied.contains(*dep))
                    })
                    .collect::<Vec<_>>();
                let typing = CRATES.into_iter().any(|k| {
                    let prefix = format!("Rattle-{k}-crate-typing");
                    name == &prefix || name.starts_with(&format!("{prefix}-"))
                });
                if typing || !late.is_empty() {
                    eprintln!("lower-detail defer {name} linked-typing={typing} late={late:?}");
                    deferred.insert(name.clone());
                }
            }
            if deferred.is_empty() {
                return selected;
            }
            selected.retain(|name| !deferred.contains(name));
        }
    }

    // Regenerate the module set and marks from this verdict's real slicing
    // result. A new dependency, body, slice, layout or limit never inherits
    // authority from the previous build.
    fn modules(
        libraries: &[Arc<Library>],
        roots: &[String],
        stable: &[Below],
        project: &Project,
    ) -> Result<BTreeMap<String, String>, String> {
        let mut supplied: BTreeSet<_> = project.folders.iter().map(|p| p.0.clone()).collect();
        supplied.insert(BUILT_IN.to_owned());
        for entry in stable {
            if let Some(archive) = &entry.archive {
                supplied.extend(
                    archive
                        .parts()
                        .iter()
                        .filter_map(|s| s.split('.').next().map(str::to_owned)),
                );
            }
        }
        let mut proposed = BTreeMap::new();
        let mut marks = BTreeMap::new();
        for name in roots {
            let library = name.split('.').next().ok_or("empty lower name")?;
            if !CRATES.iter().any(|k| {
                library.starts_with(&format!("Rattle-{k}-crate-"))
                    || library == format!("Quoted-{k}")
            }) {
                continue;
            }
            let source = libraries
                .iter()
                .find(|it| it.name == library)
                .ok_or_else(|| format!("no library for {name}"))?;
            let mark = source
                .mark(name)
                .ok_or_else(|| format!("no mark for {name}"))?;
            proposed
                .entry(source.name.clone())
                .or_insert_with(|| source.imported());
            marks.insert(name.clone(), mark);
        }
        for krate in CRATES {
            for role in ["slice", "link", "typing"] {
                let name = format!("Rattle-{krate}-crate-{role}");
                if !marks.contains_key(&name) {
                    return Err(format!("missing generated {name}"));
                }
            }
        }
        let all = marks.len();
        let selected = closed(&proposed, &supplied);
        marks.retain(|name, _| {
            name.split('.')
                .next()
                .is_some_and(|lib| selected.contains(lib))
        });
        eprintln!(
            "lower-detail selected {} of {all} generated modules in {} of {} libraries",
            marks.len(),
            selected.len(),
            proposed.len()
        );
        if marks.len() < 21 {
            return Err("insufficient independent lower roots".into());
        }
        Ok(marks)
    }

    // Preserve native diagnostics, including root-vs-support distinctions.
    // Do not mistake every imported AcceptedWithAxioms for a root refusal.
    pub(super) fn diagnose(
        checked: &LibraryChecked,
        paths: &Paths,
        own: &BTreeMap<String, u32>,
        project: &Project,
    ) -> usize {
        let mut count = 0;
        for m in &checked.modules {
            let file = own.get(&m.name).copied();
            for error in errors_in(m, file, paths, &project.handles) {
                count += 1;
                eprintln!(
                    "lower-detail error {} at={} {:?}",
                    m.name,
                    error.location_id(),
                    error.message()
                );
            }
        }
        count
    }

    fn explain(checked: &LibraryChecked, own: &BTreeSet<String>, project: &Project) {
        eprintln!(
            "lower-detail verdict {:?} unusable={:?} carried={:?} packs_unwritten={:?}",
            Verdict::of_file(&[], None, &checked.modules),
            checked.unusable,
            checked.carried,
            checked.packs_unwritten
        );
        if let Some(attempt) = &checked.first_attempt {
            eprintln!(
                "lower-detail restarted {} {:?} {:?}",
                attempt.module, attempt.why, attempt.came_upon
            );
        }
        for (name, fault) in checked.all_caught() {
            eprintln!(
                "lower-detail fault {name} {:?} {:?}",
                fault.declaration, fault.what
            );
        }
        for name in own {
            if checked.module(name).is_none() {
                eprintln!("lower-detail missing {name}");
            }
        }
        for m in &checked.modules {
            if m.verdict() != Verdict::Accepted {
                let rests = axioms_rested_on([m]);
                let axioms: Vec<_> = rests
                    .iter()
                    .map(|a| (a.whole_name(), project.axioms.contains_key(a)))
                    .collect();
                eprintln!(
                    "lower-detail module {} {:?} root={} asked={} axiom-name-and-allowed={axioms:?}",
                    m.name,
                    m.verdict(),
                    own.contains(&m.name),
                    m.asked_for
                );
                if let Some(stop) = &m.stopped {
                    eprintln!(
                        "lower-detail stopped {} {:?}",
                        m.name,
                        stop.message.finding()
                    );
                }
                for d in &m.decls {
                    for err in &d.errors {
                        eprintln!(
                            "lower-detail declaration {} {} {:?} {:?}",
                            m.name,
                            d.name,
                            d.status,
                            err.message.finding()
                        );
                    }
                }
            }
        }
    }

    fn produce(
        project: &Project,
        layout: antt::Project,
        libraries: &[Arc<Library>],
        mut opts: CheckOptions,
        own: &BTreeSet<String>,
        dir: &Path,
    ) -> Result<Vec<u8>, String> {
        let roots: Vec<_> = own.iter().cloned().collect();
        let last = layout
            .libraries
            .len()
            .checked_sub(1)
            .ok_or("empty lower project")?;
        let source = ProjectModules::new(layout, last);
        let texts = HeldTexts::new(Box::new(project.hashed.over(source)));
        let plugins = libraries
            .iter()
            .map(|it| it.clone() as Arc<dyn Plugin>)
            .collect();
        let mut resolver = WithPlugins::new(Box::new(texts), Plugins::new(plugins)?)?;
        let filed = Filed::needed_by(project, dir)?;
        let folders = project.folders.iter().map(|it| &it.0);
        opts.cache = Some(Cache {
            dir: dir.into(),
            threads: 0,
        });
        opts.carry = Some(Own {
            modules: own.clone(),
            interface: true,
            everywhere: folders.chain(&project.shared).cloned().collect(),
            ..Own::default()
        });
        opts.interfaces = Taken::Unlinked;
        observe_proven_phase("begin_lower");
        let checked = check_modules(&roots, &mut resolver, opts).map_err(|why| why.to_string())?;
        observe_proven_phase("end_lower");
        project.hashed.intact()?;
        let paths = Paths::of(libraries.iter().map(|l| &l.name));
        let positions = own.iter().map(|name| (name.clone(), NO_LOCATION)).collect();
        let errors = diagnose(&checked, &paths, &positions, project);
        filed.were_taken(&checked.modules)?;
        // The entire lower output is generated standard-library data. Nothing
        // selected by name may pull a local program module into the seed.
        for m in &checked.modules {
            let from = m.name.split('.').next().ok_or("unnamed lower dependency")?;
            if !own.contains(&m.name)
                && libraries
                    .iter()
                    .any(|lib| lib.name == from && lib.at_hand())
            {
                return Err(format!("foreign generated lower dependency: {}", m.name));
            }
        }
        let used = axioms_rested_on(roots.iter().filter_map(|root| checked.module(root)));
        let accepted = |v| {
            v == Verdict::Accepted
                || v == Verdict::AcceptedWithAxioms
                    && !project.axioms.is_empty()
                    && used.iter().all(|it| project.axioms.contains_key(it))
        };
        if errors != 0
            || !checked.unusable.is_empty()
            || !checked.all_caught().is_empty()
            || checked.first_attempt.is_some()
            || checked.packs_unwritten.is_some()
            || !accepted(Verdict::of_file(&[], None, &checked.modules))
            || !roots
                .iter()
                .all(|k| checked.module(k).is_some_and(|m| accepted(m.verdict())))
        {
            explain(&checked, own, project);
            return Err("lower check failed".into());
        }
        let parts = checked
            .carried
            .as_ref()
            .ok_or("missing lower output")?
            .as_ref()
            .map_err(Clone::clone)?;
        if !parts.is_empty() {
            return Err(format!("unexpected additional lower parts: {parts:?}"));
        }
        let met = checked
            .table
            .interfaces()
            .ok_or("no lower interface record")?;
        let sum = fs::read(FileBelow::Sum.place_in(dir)).map_err(io)?;
        if sum.len() != 32 {
            return Err("missing lower step checksum".into());
        }
        let result = record("Proven-verdict-slices", &sum, met);
        drop(FreedAside(Some(checked)));
        Ok(result)
    }

    pub(super) fn attach(
        mode: &std::ffi::OsStr,
        project: &Project,
        layout: antt::Project,
        libraries: &[Arc<Library>],
        opts: &mut CheckOptions,
        roots: &[String],
    ) -> Result<Step, String> {
        if opts.kernel.is_some()
            || opts.allow_holes
            || opts.carry.is_some()
            || !project.whole.is_empty()
            || !project.computed.is_empty()
            || libraries.iter().any(|it| !it.has_no_text())
        {
            return Err("unavailable outside full program verdict".into());
        }
        let base = Path::new(ROOT);
        let dir = base.join("step");
        let manifest = base.join("manifest");
        let proof = dir.join("record");
        let (stable, sums) = below(opts)?;
        let marks = modules(libraries, roots, &stable, project)?;
        let own: BTreeSet<_> = marks.keys().cloned().collect();
        if !antt_elab::artifact::build_is_identified() {
            return Err("unidentified compiler".into());
        }
        let kernel = antt_elab::artifact::kernel_id();
        // Keep configured stack size, not this invocation's address or thread.
        let l = opts.limits;
        let limits = (l.max_bytes, l.max_steps, l.arena, l.stack.bytes());
        let key = digest(format!("{kernel:?} {layout:?} {marks:?} {sums:?} {limits:?}").as_bytes());
        let seed = mode == "seed";
        let expected = std::env::var_os("PROVEN_LOWER_SHA256");
        if seed && expected.is_none() {
            fs::create_dir(base).map_err(io)?;
            fs::create_dir(&dir).map_err(io)?;
            let mut first = opts.clone();
            first.cache_below = stable;
            let evidence = produce(project, layout, libraries, first, &own, &dir)?;
            fs::write(&proof, evidence).map_err(io)?;
        } else if mode != "use" || expected.is_none() {
            return Err("bad lower mode or manifest pin".into());
        }
        if !fs::symlink_metadata(base).map_err(io)?.is_dir() {
            return Err("indirect lower directory".into());
        }
        let files = contents(&dir)?;
        for name in &own {
            for file in [FileBelow::Checked(name), FileBelow::Rests(name)] {
                if !files.contains_key(&file.place_in(&dir)) {
                    return Err(format!("missing lower output for {name}"));
                }
            }
        }
        let bytes = format!("{key}\n{files:?}\n");
        let pin = digest(bytes.as_bytes());
        if seed {
            fs::write(&manifest, &bytes).map_err(io)?;
        } else if !fs::symlink_metadata(&manifest).map_err(io)?.is_file()
            || expected.as_deref().and_then(|it| it.to_str()) != Some(pin.as_str())
            || fs::read(&manifest).map_err(io)? != bytes.as_bytes()
        {
            return Err(format!("lower manifest mismatch ({key} / {pin})"));
        }
        let Taken::LinkedBy(records) = &mut opts.interfaces else {
            return Err("missing original linking check".into());
        };
        records.push(fs::read(proof).map_err(io)?);
        opts.cache_below.push(Below {
            dir: dir.clone(),
            modules: own.clone(),
            under: Vec::new(),
            archive: None,
        });
        eprintln!(
            "proven-lower {} {} {key} {pin}",
            if seed { "seed" } else { "use" },
            own.len()
        );
        Ok(Step { dir, own, files })
    }
}
"""


def project():
    here = Path.cwd()
    marker = here.parent / ".disposable-observer"
    if (
        here.name != "rattle"
        or here.parent.name != "copy"
        or not marker.is_file()
        or marker.is_symlink()
        or (here.parent / ".git").exists()
        or (here / ".git").exists()
        or FACADE.resolve() != FACADE.absolute()
        or FACADE.stat().st_nlink != 1
    ):
        raise ValueError("isolated timing projection required")
    raw = FACADE.read_bytes()
    if hashlib.sha256(raw).hexdigest() != AFTER_INTERIOR:
        raise ValueError("requires exact reviewed interior timing projection")
    source = raw.decode()
    for anchor, code in (
        ("        let (libraries, mut resolver) = resolver(project)?;", LAYOUT),
        ('        observe_proven_phase("check_modules");', ATTACH),
        ('        observe_proven_phase("modules_checked");', CONFIRM),
    ):
        if source.count(anchor) != 1:
            raise ValueError(f"unreviewed insertion point {anchor}")
        source = source.replace(anchor, code + anchor)
    FACADE.write_text(source + RUST)


if __name__ == "__main__":
    project()
