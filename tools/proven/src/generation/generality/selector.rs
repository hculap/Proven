//! A boolean and a canonical index come from the same verified scan.
//! Out-of-range indices never enter the dispatcher. It branches on the
//! original closed enumeration, keeping its proof independent of ordinals.
use super::*;

const BYTES: &str = r#"
#[total]
fn proven_same(mut expected: &[u8], mut actual: &[u8]) -> bool
    ensures { result ≡ g7.equal expected.now actual.now }
{
    'rows: while let [first, rest @ ..] = expected {
        let [offered, more @ ..] = actual else {
            return false;
        };
        if *first != *offered {
            return false;
        }
        expected = rest;
        actual = more;
    }
    actual.is_empty()
}

#[total]
fn proven_nonempty(part: &[u8]) -> bool
    ensures { result ≡ g7.nonempty part.now }
{
    if let [_, ..] = part { true } else { false }
}

#[total]
fn proven_end(segments: &[Vec<u8>]) -> bool
    ensures { result ≡ g7.matches [] segments.now }
{
    if let [_, ..] = segments { false } else { true }
}
"#;

pub(super) fn invariants(name: &str) -> String {
    format!(
        r#"from RattleGenerated.Prelude use ThisTarget
mod invariants ⦃this_target : ThisTarget⦄ where

from native.List use length
from std.Path use ◌≡◌
use Rattle.{name}.crate.given as given
use Rattle.{name}.specs as s7
use Rattle.{name}.specs.Generality as G

abbrev pub proven_same {{𝓁}} : given.proven_same-given {{𝓁, _}}
proven_same = record {{
  rows = λ now. G.equal now.expected.now now.actual.now
      ≡ G.equal now.args.expected.now now.args.actual.now;
  rows-measure = λ now. length now.expected;
}}
"#
    )
}

fn path(out: &mut String, spec: &mut String, row: &Operation, i: usize) -> String {
    let mut next = String::from("proven_end");
    let mut tail = format!("D.entry_{}.template", row.operation_id);
    for j in 0..row.segments.len() {
        writeln!(
            spec,
            "abbrev pub g7-pattern-{i}-{j} : G.Template\ng7-pattern-{i}-{j} = {tail}\n"
        )
        .unwrap();
        tail = format!("g7-suffix g7-pattern-{i}-{j}");
    }
    for (j, seg) in row.segments.iter().enumerate().rev() {
        let name = format!("proven_match_{i}_{j}");
        let condition = match seg {
            Segment::Literal(l) => format!("proven_same(&{}, first.as_slice())", bytes(l)),
            Segment::Parameter(_) => String::from("proven_nonempty(first.as_slice())"),
        };
        writeln!(out,"\n#[total]\nfn {name}(segments: &[Vec<u8>]) -> bool\n    ensures {{ result ≡ g7.matches specs.g7-pattern-{i}-{j} segments.now }}\n{{\n    let [first, rest @ ..] = segments else {{ return false; }};\n    {condition} & {next}(rest)\n}}").unwrap();
        next = name;
    }
    next
}

pub(super) fn emit(project: &Project, parts: &mut Parts) {
    let name = &project.catalogue.crate_name;
    let ops = &project.ir().operations;
    let n = ops.len();
    let rt = &mut parts.rt;
    let spec = &mut parts.spec;
    let imports = &mut parts.spec_prefix;
    let slots = ops
        .iter()
        .map(|o| format!("At_{}", o.operation_id))
        .collect::<Vec<_>>()
        .join(", ");
    writeln!(imports,"from Rattle.{name}.types use ProvenKey, NoBinding, {slots}\nfrom std.Bool use cond as g7-cond, ◌&&◌, ◌||◌\nfrom std.Option use Option as G7Option, some as g7-some, none as g7-none\nuse Rattle.{name}.specs.Generality as G\nuse Rattle.{name}.specs.G7Declaration as D").unwrap();
    parts.invariants = invariants(name);
    writeln!(rt,"\nghost {{ use Rattle.{name}.specs.Generality as g7 }};\n\n#[derive(Clone, Copy)]\npub enum ProvenKey {{ NoBinding, {slots} }}\ntype ProvenScan = (ProvenKey, bool, bool);\n{BYTES}").unwrap();
    spec.push_str(
        r#"
abbrev pub g7-suffix : G.Template → G.Template
g7-suffix [] = []
g7-suffix (_ ∷ rest) = rest

abbrev pub G7Scan : Type 0
G7Scan = ProvenKey × Bool × Bool
"#,
    );
    writeln!(
        spec,
        "\nabbrev pub g7-ordinal : ProvenKey → ℕ\ng7-ordinal NoBinding = {n}"
    )
    .unwrap();
    writeln!(rt,"#[total]\nfn proven_index(slot: ProvenKey) -> usize\n    ensures {{ result ≡ specs.g7-ordinal slot }}\n{{\n    match slot {{\n        ProvenKey::NoBinding => {n},").unwrap();
    for (i, row) in ops.iter().enumerate() {
        let id = &row.operation_id;
        writeln!(spec, "g7-ordinal At_{id} = {i}").unwrap();
        writeln!(rt, "        ProvenKey::At_{id} => {i},").unwrap();
    }
    rt.push_str("    }\n}\n");
    writeln!(
        spec,
        "\nabbrev pub g7-slot : ProvenKey → G7Option (G.Binding D.Key)\ng7-slot NoBinding = g7-none"
    )
    .unwrap();
    for row in ops {
        let id = &row.operation_id;
        writeln!(spec, "g7-slot At_{id} = g7-some D.entry_{id}").unwrap();
    }
    writeln!(spec,"\nabbrev pub g7-scan-{n} : G.Bytes → G.Segments → G7Scan\ng7-scan-{n} m p = (NoBinding, false, false)\n").unwrap();
    for (i, row) in ops.iter().enumerate().rev() {
        let id = &row.operation_id;
        let path = path(rt, spec, row, i);
        let tail = i + 1;
        let (a, b, aa, bb) = if row.method == "GET" {
            ("fits || tail.1", "tail.2", "fits | rest.1", "rest.2")
        } else {
            ("tail.1", "fits || tail.2", "rest.1", "fits | rest.2")
        };
        writeln!(spec,"abbrev pub g7-add-{i} : Bool → Bool → G7Scan → G7Scan\ng7-add-{i} matched fits tail = (g7-cond (matched && fits) At_{id} tail.0, {a}, {b})\n\nabbrev pub g7-scan-{i} : G.Bytes → G.Segments → G7Scan\ng7-scan-{i} m p = g7-add-{i} (G.equal D.entry_{id}.verb m) (G.matches D.entry_{id}.template p) (g7-scan-{tail} m p)\n").unwrap();
        let rest = if tail == n {
            "(ProvenKey::NoBinding, false, false)".to_string()
        } else {
            format!("proven_scan_{tail}(method, segments)")
        };
        writeln!(rt,"\n#[total]\nfn proven_add_{i}(matched: bool, fits: bool, rest: ProvenScan) -> ProvenScan\n    ensures {{ result ≡ specs.g7-add-{i} matched fits rest }}\n{{\n    let key = if matched & fits {{ ProvenKey::At_{id} }} else {{ rest.0 }};\n    (key, {aa}, {bb})\n}}\n\n#[total]\nfn proven_scan_{i}(method: &[u8], segments: &[Vec<u8>]) -> ProvenScan\n    ensures {{ result ≡ specs.g7-scan-{i} method.now segments.now }}\n{{\n    let rest = {rest};\n    proven_add_{i}(proven_same(&{}, method), {path}(segments), rest)\n}}",bytes(&row.method)).unwrap();
    }
    writeln!(spec, "abbrev pub g7-tail-{n} : List (G.Binding D.Key)\ng7-tail-{n} = []\n\npub g7-exact-{n} : (m : G.Bytes) (p : G.Segments) → D.Scan g7-slot (g7-scan-{n} m p) g7-none []\ng7-exact-{n} m p = record {{ selection = refl; get = refl; post = refl; available = refl }}\n").unwrap();
    for (i, row) in ops.iter().enumerate().rev() {
        let id = &row.operation_id;
        let add = row.method.to_ascii_lowercase();
        let tail = i + 1;
        writeln!(spec, "abbrev pub g7-tail-{i} : List (G.Binding D.Key)\ng7-tail-{i} = D.entry_{id} ∷ g7-tail-{tail}\n\npub g7-exact-{i} : (m : G.Bytes) (p : G.Segments) → D.Scan g7-slot (g7-scan-{i} m p) (G.select g7-tail-{i} m p) (G.allow g7-tail-{i} p)\ng7-exact-{i} m p =\n  D.scan-{add} g7-slot At_{id} D.entry_{id} refl (G.equal D.entry_{id}.verb m) (G.matches D.entry_{id}.template p)\n      (g7-scan-{tail} m p) (G.select g7-tail-{tail} m p) (G.allow g7-tail-{tail} p) (g7-exact-{tail} m p)\n").unwrap();
    }
    spec.push_str(
        r#"pub g7-scan-exact : (m : G.Bytes) (p : G.Segments)
    → D.Scan g7-slot (g7-scan-0 m p) (G.select D.plan m p) (G.allow D.plan p)
g7-scan-exact = g7-exact-0

abbrev pub g7-lookup : G.Bytes → G.Segments → ℕ × Bool × Bool
g7-lookup m p = let v = g7-scan-0 m p in (g7-ordinal v.0, v.1, v.2)
"#,
    );
    rt.push_str(
        r#"
#[total]
pub fn proven_select(method: &[u8], segments: &[Vec<u8>]) -> (usize, bool, bool)
    ensures { result ≡ specs.g7-lookup method.now segments.now }
{
    let result = proven_scan_0(method, segments);
    (proven_index(result.0), result.1, result.2)
}
"#,
    );
}
