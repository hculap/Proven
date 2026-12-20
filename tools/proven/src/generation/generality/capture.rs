//! An admitted numeric path value must be the canonical decimal carried
//! by that path segment. The field type alone cannot express this link.
use super::{model::Row, *};

fn digits(parts: &mut Parts, bits: u8) {
    let ty = format!("u{bits}");
    let out = &mut parts.rt;
    let spec = &mut parts.spec;
    let max = match bits {
        32 => 9,
        64 => 19,
        _ => unreachable!(),
    };
    writeln!(out,"\n#[total]\nfn proven_scale_{bits}(n: {ty}) -> {ty}\n    ensures {{ result ≡ specs.g7-scale-{bits} n }}\n{{").unwrap();
    let mut clauses = "1".to_string();
    for power in 1..=max {
        let d = 10_u64.pow(power);
        clauses = format!("g7-cond (g7-le {d} n) {d} ({clauses})");
    }
    for power in (1..=max).rev() {
        let d = 10_u64.pow(power);
        writeln!(out, "    if {d} <= n {{ return {d}; }}").unwrap();
    }
    out.push_str("    1\n}\n");
    writeln!(
        spec,
        "\nabbrev pub g7-scale-{bits} : ℕ → ℕ\ng7-scale-{bits} n = {clauses}\n"
    )
    .unwrap();
    writeln!(
        out,
        r#"
#[total]
fn proven_decimal_{bits}(n: {ty}, mut scale: {ty}, mut word: &[u8]) -> bool
    ensures {{ result ≡ specs.g7-decimal n scale word.now }}
{{
    'digits: while let [first, rest @ ..] = word {{
        if scale == 0 {{ return false; }}
        if *first as {ty} != ((n / scale) % 10) + 48 {{ return false; }}
        if scale == 1 {{ return !proven_nonempty(rest); }}
        scale /= 10;
        word = rest;
    }}
    false
}}"#
    )
    .unwrap();
    writeln!(
        parts.invariants,
        r#"
abbrev pub proven_decimal_{bits} {{𝓁}} : given.proven_decimal_{bits}-given {{𝓁, _}}
proven_decimal_{bits} = record {{
  digits = λ now. s7.g7-decimal now.args.n now.scale now.word.now
      ≡ s7.g7-decimal now.args.n now.args.scale now.args.word.now;
  digits-measure = λ now. length now.word;
}}"#
    )
    .unwrap();
}

fn number(parts: &mut Parts) {
    parts.spec_prefix.push_str("from Prim.Native.Nat use ◌/◌, ◌%◌\nfrom native.Bool use eqb as g7-eq, leb as g7-le\nfrom std.Bool use not as g7-not\n");
    parts.spec.push_str(
        r#"
abbrev pub g7-decimal : ℕ → ℕ → G.Bytes → Bool
g7-decimal n scale [] = false
g7-decimal n scale (d ∷ ds) = g7-not (g7-eq scale 0)
    && (g7-eq d (((n / scale) % 10) + 48)
    && g7-cond (g7-eq scale 1) (g7-not (G.nonempty ds)) (g7-decimal n (scale / 10) ds))
"#,
    );
}

pub(super) fn emit(project: &Project, parts: &mut Parts) {
    let rows = Row::all(project)
        .filter(|r| !r.op.path.is_empty())
        .collect::<Vec<_>>();
    if rows.is_empty() {
        return;
    }
    let name = &project.catalogue.crate_name;
    parts.invariants = parts.invariants.replace(
        "from native.List use length",
        &format!("from native.List use length\nuse Rattle.{name}.specs as s7"),
    );
    number(parts);
    digits(parts, 32);
    parts.spec.push_str(
        r#"
abbrev pub g7-source-number : Field → G.Bytes → Bool
g7-source-number Missing word = false
g7-source-number InvalidField word = false
g7-source-number (Number n) word = g7-decimal n (g7-scale-32 n) word
"#,
    );
    parts.rt.push_str(
        r#"
#[total]
fn proven_source_number(value: Field, word: &[u8]) -> bool
    ensures { result ≡ specs.g7-source-number value word.now }
{
    match value {
        Field::Number(n) => proven_decimal_32(n, proven_scale_32(n), word),
        _ => false,
    }
}
"#,
    );
    for row in rows {
        row.capture(parts);
    }
}

impl Row<'_> {
    pub fn source(&self, cs: &str, c: &str) -> String {
        if self.op.path.is_empty() {
            "true".into()
        } else {
            format!("(g7-capture-{}-0 {cs} {c})", self.id)
        }
    }

    fn capture(&self, parts: &mut Parts) {
        let id = self.id;
        let ty = self.candidate();
        let mut next_fn = String::new();
        let mut next_proof = String::new();
        let mut has_params = false;
        for (i, s) in self.op.segments.iter().enumerate().rev() {
            let pat = format!(
                "g7-pattern-{}-{i}",
                self.project
                    .ir()
                    .operations
                    .iter()
                    .position(|o| o.operation_id == id)
                    .unwrap()
            );
            let fun = format!("proven_capture_{id}_{i}");
            let proof = format!("g7-capture-{id}-{i}");
            let (expr, logic) = match s {
                Segment::Literal(_) if !has_params => continue,
                Segment::Literal(_) => (format!("{next_fn}(rest, candidate)"), next_proof.clone()),
                Segment::Parameter(k) => {
                    let mut expr =
                        format!("proven_source_number(candidate.path_{k}, first.as_slice())");
                    let mut test = format!("g7-source-number c.path_{k} value.1");
                    if has_params {
                        expr.push_str(&format!(" & {next_fn}(rest, candidate)"));
                        test.push_str(&format!(" && ({next_proof} rest c)"));
                    }
                    has_params = true;
                    writeln!(parts.spec,"\nabbrev pub {proof} : G.Captures → {ty} → Bool\n{proof} [] c = false\n{proof} (value ∷ rest) c = {test}").unwrap();
                    (expr, proof)
                }
            };
            let first = if matches!(s, Segment::Literal(_)) {
                "_"
            } else {
                "first"
            };
            let rest = if next_fn.is_empty() {
                ".."
            } else {
                "rest @ .."
            };
            writeln!(parts.rt,"\n#[total]\nfn {fun}(segments: &[Vec<u8>], candidate: {ty}) -> bool\n    ensures {{ result ≡ specs.{logic} (g7.collect specs.{pat} segments.now) candidate }}\n{{\n    let [{first}, {rest}] = segments else {{ return false; }};\n    {expr}\n}}").unwrap();
            next_fn = fun;
            next_proof = logic;
        }
        let name = format!("g7-capture-{id}-0");
        if next_proof != name {
            writeln!(
                parts.spec,
                "\nabbrev pub {name} : G.Captures → {ty} → Bool\n{name} = {next_proof}"
            )
            .unwrap();
        }
    }
}
