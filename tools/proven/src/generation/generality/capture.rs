//! Each admitted path value must correspond to the actual path segment.
//! The field type alone cannot express the source relationship.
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

fn flat(parts: &mut Parts) {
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
}

// Minus zero has a single typed representation. The lexical profile
// accepts both spellings for a signed zero and only "0" for unsigned.
fn signed(parts: &mut Parts, bits: u8) {
    writeln!(
        parts.spec,
        r#"
abbrev pub g7-signed-{bits} : ℤ → G.Bytes → Bool
g7-signed-{bits} n [] = false
g7-signed-{bits} n (d ∷ ds) =
  let m = g7-magnitude n in
  let scale = g7-scale-{bits} m in
  g7-cond (g7-eq d 45)
    (g7-not (g7-below (g7-pos 0) n) && g7-decimal m scale ds)
    (g7-not (g7-below n (g7-pos 0)) && g7-decimal m scale (d ∷ ds))"#
    )
    .unwrap();
    writeln!(
        parts.rt,
        r#"
#[total]
fn proven_signed_{bits}(n: i{bits}, word: &[u8]) -> bool
    ensures {{ result ≡ specs.g7-signed-{bits} n word.now }}
{{
    let [first, rest @ ..] = word else {{ return false; }};
    let m = n.unsigned_abs();
    let scale = proven_scale_{bits}(m);
    if *first == 45 {{
        !n.is_positive() & proven_decimal_{bits}(m, scale, rest)
    }} else {{
        !n.is_negative() & proven_decimal_{bits}(m, scale, word)
    }}
}}"#
    )
    .unwrap();
}

fn scalar_sources(project: &Project, parts: &mut Parts, rows: &[Row]) {
    let ir = project.ir();
    let shapes = rows
        .iter()
        .flat_map(|r| r.op.path.values())
        .map(|v| {
            let Shape::Name(n) = v else {
                unreachable!("validated path scalar")
            };
            n.as_str()
        })
        .collect::<std::collections::BTreeSet<_>>();
    let small = shapes.contains("i32")
        || shapes.contains("u32")
        || shapes.iter().any(|k| ir.scalar.contains_key(*k));
    let large = shapes.contains("i64") || shapes.contains("u64");
    if small || large {
        number(parts);
        if shapes.contains("i32") || shapes.contains("i64") {
            parts.spec_prefix.push_str(
                "from RattleIntegers.Integer use magnitude as g7-magnitude, ltb_ℤ as g7-below\n",
            );
        }
        for (used, bits) in [(small, 32), (large, 64)] {
            if used {
                digits(parts, bits);
                if shapes.contains(format!("i{bits}").as_str()) {
                    signed(parts, bits);
                }
            }
        }
    }
    if shapes.contains("bool") {
        let yes = bytes("true");
        let no = bytes("false");
        writeln!(parts.spec,"\nabbrev pub g7-source-bool : Bool → G.Bytes → Bool\ng7-source-bool b word = g7-cond b (G.equal {yes} word) (G.equal {no} word)").unwrap();
        writeln!(parts.rt,"\n#[total]\nfn proven_source_bool(b: bool, word: &[u8]) -> bool\n    ensures {{ result ≡ specs.g7-source-bool b word.now }}\n{{\n    if b {{ proven_same(&{yes}, word) }} else {{ proven_same(&{no}, word) }}\n}}").unwrap();
    }
    for n in shapes {
        if let Some(labels) = ir.enums.get(n) {
            writeln!(parts.rt,"\n#[total]\nfn proven_source_enum_{n}(value: &{n}, word: &[u8]) -> bool\n    ensures {{ result ≡ g7.equal (specs.g7-label-{n} value.now) word.now }}\n{{\n    match value {{").unwrap();
            for (i, label) in labels.iter().enumerate() {
                writeln!(
                    parts.rt,
                    "        {n}::{n}_{i} => proven_same(&{}, word),",
                    bytes(label)
                )
                .unwrap();
            }
            parts.rt.push_str("    }\n}\n");
        }
    }
}

pub(super) fn emit(project: &Project, parts: &mut Parts) {
    let rows = Row::all(project)
        .filter(|r| !r.op.path.is_empty())
        .collect::<Vec<_>>();
    if rows.is_empty() {
        return;
    }
    if project.ir().profile == Profile::GeneralV1 {
        scalar_sources(project, parts, &rows);
    } else {
        flat(parts);
    }
    for row in rows {
        row.capture(parts);
    }
}

impl Row<'_> {
    fn source_field(&self, k: &str) -> (String, String) {
        if !self.general {
            return (
                format!("proven_source_number(candidate.path_{k}, first.as_slice())"),
                format!("g7-source-number c.path_{k} value.1"),
            );
        }
        let Shape::Name(n) = &self.op.path[k] else {
            unreachable!("validated path scalar")
        };
        match n.as_str() {
            "bool" => (
                format!("proven_source_bool(candidate.{k}, first.as_slice())"),
                format!("g7-source-bool c.{k} value.1"),
            ),
            "string" => (
                format!("proven_same(candidate.{k}.as_bytes(), first.as_slice())"),
                format!("G.equal c.{k} value.1"),
            ),
            "i32" | "i64" => {
                let bits = &n[1..];
                (
                    format!("proven_signed_{bits}(candidate.{k}, first.as_slice())"),
                    format!("g7-signed-{bits} c.{k} value.1"),
                )
            }
            _ if self.project.ir().enums.contains_key(n) => (
                format!("proven_source_enum_{n}(&candidate.{k}, first.as_slice())"),
                format!("G.equal (g7-label-{n} c.{k}) value.1"),
            ),
            _ => {
                let bits = if n == "u64" { 64 } else { 32 };
                (
                    format!(
                        "proven_decimal_{bits}(candidate.{k}, proven_scale_{bits}(candidate.{k}), first.as_slice())"
                    ),
                    format!("g7-decimal c.{k} (g7-scale-{bits} c.{k}) value.1"),
                )
            }
        }
    }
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
        let (borrow, now) = if self.general {
            ("&", ".now")
        } else {
            ("", "")
        };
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
                    let (mut expr, mut test) = self.source_field(k);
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
            writeln!(parts.rt,"\n#[total]\nfn {fun}(segments: &[Vec<u8>], candidate: {borrow}{ty}) -> bool\n    ensures {{ result ≡ specs.{logic} (g7.collect specs.{pat} segments.now) candidate{now} }}\n{{\n    let [{first}, {rest}] = segments else {{ return false; }};\n    {expr}\n}}").unwrap();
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
