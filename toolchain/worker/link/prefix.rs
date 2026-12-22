// Synthetic, engineering-only linking controls. No file or record is supplied
// from outside this test. Only a final, non-exporting check closes a build.
#![forbid(unsafe_code)]
use antt_facade::{Files, Module, NO_LOCATION, Path, Project, Report, Term, records_length};
use std::fs;
use std::time::Instant;

const SLICE: &str = "Rattle.lower.crate.slice";
const LINK: &str = "Rattle.lower.crate.link";
const QUOTE: &str = "Quoted.example";
const TYPING: &str = "Rattle.example.crate.typing";

fn path(name: &str) -> Path {
    let mut p = Path::default();
    for n in name.split('.') {
        p.push(n);
    }
    p
}

fn global(owner: &str, name: &str) -> Term {
    Term::global(path(owner), name)
}

fn same(a: Term, b: Term) -> Term {
    Term::apply(Term::apply(global("Lower", "Same"), a), b)
}

fn output(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("case-{tag}"))
}

fn save(tag: &str, bytes: &[u8]) {
    let file = output(tag);
    assert!(!file.exists());
    fs::write(file, bytes).unwrap();
}

fn check(tag: &str, cache: &str, project: Project, ok: bool, export: bool) -> Report {
    let dir = output(&format!("cache-{cache}"));
    eprintln!("link-v1 start {tag} cache={cache} export={export}");
    let start = Instant::now();
    let r = antt_facade::check(project, dir.to_str().unwrap(), 2);
    let elapsed = start.elapsed().as_nanos();
    let records = records_length(r.interface());
    eprintln!(
        "link-v1 end {tag} ok={} output={} records={records} errors={} ns={elapsed}",
        r.is_accepted(),
        r.interface().len(),
        r.error_count()
    );
    for i in 0..r.error_count() {
        eprintln!("link-v1 {tag} error[{i}]={}", r.error(i).message());
    }
    assert_eq!(r.is_accepted(), ok, "{tag}");
    assert_eq!(r.error_count() == 0, ok, "{tag}");
    if ok && export {
        assert!(records > 0 && r.interface().len() > records + 16);
        save(&format!("{tag}.interface"), r.interface());
    } else {
        assert!(r.interface().is_empty());
    }
    r
}

fn base(tag: &str, value: u8) -> Vec<u8> {
    let mut p = Project::default();
    let mut files = Files::default();
    let text = format!(
        "from Prim.Native.Nat use ℕ
abbrev pub Natural : Type 0
Natural = ℕ
abbrev pub n : ℕ
n = {value}
abbrev pub one : ℕ
one = 1
abbrev pub two : ℕ
two = 2
abbrev pub Same : ℕ → ℕ → Type 0
Same a b = Id ℕ a b
pub equal : Same n n
equal = refl
pub selfEq : (x : ℕ) → Same x x
selfEq x = refl
"
    );
    files.add("Lib.antt", &text, NO_LOCATION);
    p.add_files(&path("Lower"), files);
    p.export(&path("Lower"));
    check(tag, tag, p, true, true).interface().to_vec()
}

// Use the same framed range and sharing flags as the upstream linking tests.
fn stored(p: &mut Project, tag: &str, bytes: &[u8]) {
    let (records, rest) = bytes.split_at(records_length(bytes));
    let name = format!("{tag}.stored");
    save(
        &name,
        &[b"before".as_slice(), rest, b"after".as_slice()].concat(),
    );
    p.add_stored_interface(
        records,
        output(&name).to_str().unwrap(),
        6,
        rest.len() as u64,
        &rest[..16],
        true,
        false,
    );
}

fn modules(p: &mut Project, export: bool, broken: bool) {
    for (name, dep, term) in [(SLICE, "Lower", "equal"), (LINK, SLICE, "law")] {
        let n = || global("Lower", "n");
        let mut m = Module::default();
        let body = if broken && name == LINK {
            n()
        } else {
            global(dep, term)
        };
        m.define("law", same(n(), n()), body, true, NO_LOCATION);
        p.add_module(&path(name), m);
        if export {
            p.export(&path(name));
        }
    }
}

fn export(tag: &str, lower: &[u8], broken: bool) -> Vec<u8> {
    let mut p = Project::default();
    stored(&mut p, tag, lower);
    modules(&mut p, true, broken);
    check(tag, tag, p, !broken, true).interface().to_vec()
}

// A new quote and a new subject-dependent proof on every request.
fn current(p: &mut Project, input: &str, expected: &str) {
    let mut q = Module::default();
    q.define(
        "subject",
        global("Lower", "Natural"),
        global("Lower", input),
        false,
        NO_LOCATION,
    );
    p.add_module(&path(QUOTE), q);
    let n = || global("Lower", "n");
    let mut t = Module::default();
    t.define(
        "joined",
        same(n(), n()),
        global(LINK, "law"),
        true,
        NO_LOCATION,
    );
    p.add_module(&path(TYPING), t);
    let mut top = Module::default();
    top.define(
        "parent",
        same(n(), n()),
        global(TYPING, "joined"),
        true,
        NO_LOCATION,
    );
    let subject = || global(QUOTE, "subject");
    let body = Term::apply(global("Lower", "selfEq"), subject());
    top.define(
        "matches",
        same(subject(), global("Lower", expected)),
        body,
        true,
        NO_LOCATION,
    );
    p.add_module(&path("Program"), top);
}

fn link(key: &str, tag: &str, lower: &[u8], prefix: &[u8], pair: (&str, &str), ok: bool) -> Report {
    let mut p = Project::default();
    let who = format!("{key}-{tag}");
    if !lower.is_empty() {
        stored(&mut p, &who, lower);
    }
    match key {
        "whole" => modules(&mut p, false, false),
        "memory" => p.add_interface(prefix),
        "stored" => stored(&mut p, &format!("{who}-upper"), prefix),
        _ => panic!(),
    }
    current(&mut p, pair.0, pair.1);
    check(&who, key, p, ok, false)
}

#[test]
fn fresh_final_step() {
    let a = base("sdk-A", 1);
    let b = base("sdk-B", 2);
    let old = export("first", &a, false);
    let independent = export("again", &a, false);
    assert!(old == independent);
    assert!(export("broken", &a, true).is_empty());
    let new = export("new", &b, false);
    assert!(old != new);

    for (tag, pair) in [
        ("baseline", ("one", "one")),
        ("change", ("two", "two")),
        ("repeat", ("two", "two")),
        ("old-subject", ("one", "two")),
        ("old-target", ("two", "one")),
        ("repair", ("two", "two")),
    ] {
        let ok = pair.0 == pair.1;
        let full = link("whole", tag, &a, &[], pair, ok);
        for lane in ["memory", "stored"] {
            let split = link(lane, tag, &a, &old, pair, ok);
            if !ok {
                assert_eq!(full.error(0).message(), split.error(0).message());
            }
        }
    }

    let good = ("two", "two");
    for lane in ["memory", "stored"] {
        link(lane, "missing-owner", &[], &old, good, false);
        let stale = link(lane, "mixed-owner", &b, &old, good, false);
        assert!(stale.error(0).message().contains("one build"));
        let missing = link(
            lane,
            "lost-record",
            &a,
            &old[records_length(&old)..],
            good,
            false,
        );
        assert!(missing.error(0).message().contains("no step wrote"));
        link(lane, "repaired-owner", &b, &new, good, true);
        link(lane, "restored-owner", &a, &old, good, true);
    }
}
