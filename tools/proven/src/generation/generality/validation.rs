//! Executable general-profile validation on already decoded values.
//! The proof reflects *every* field, including list items and UTF-8 bytes.
use super::super::wire::field_type;
use super::{general::Codec, model::Row, *};

fn conjunction(items: impl DoubleEndedIterator<Item = String>) -> String {
    items
        .rev()
        .fold("true".to_string(), |tail, t| format!("({t} & {tail})"))
}
fn invariant(parts: &mut Parts, fun: &str, f: &str) {
    writeln!(
        parts.invariants,
        r#"
abbrev pub {fun} {{𝓁}} : given.{fun}-given {{𝓁, _}}
{fun} = record {{
  members = λ now. s7.{f} now.items.now ≡ s7.{f} now.args.items.now;
  members-measure = λ now. length now.items;
}}"#
    )
    .unwrap();
}

fn bytes_test(parts: &mut Parts) {
    parts.early_spec.push_str(
        r#"
abbrev pub g7-octets : G.Bytes → Bool
g7-octets xs = G.all-ok (λ c. g7-bound c 255) xs
"#,
    );
    invariant(parts, "proven_octets", "g7-octets");
    parts.rt.push_str(
        r#"
#[total]
fn proven_octets(mut items: &[u8]) -> bool
    ensures { result ≡ specs.g7-octets items.now }
{
    'members: while let [first, rest @ ..] = items {
        if 255 < *first { return false; }
        items = rest;
    }
    true
}
"#,
    );
}

impl Codec<'_> {
    fn list(&self, parts: &mut Parts, i: usize, child: &Shape, max: u8) -> String {
        let j = self.index(child);
        let schema = self.schema(child);
        let ty = self.ty(child);
        let rust = field_type(self.project.ir(), child);
        writeln!(
            parts.early_spec,
            r#"
abbrev pub g7-elements-{i} : List {ty} → Bool
g7-elements-{i} xs = G.all-ok (G.value-test {schema}) (g7-map g7-encode-{j} xs)

abbrev pub g7-size-{i} : List {ty} → ℕ
g7-size-{i} xs = g7-length (g7-map g7-encode-{j} xs)

pub g7-size-law-{i} : (xs : List {ty}) (n : ℕ) → n ≡ g7-length xs → n ≡ g7-size-{i} xs
g7-size-law-{i} xs n eq = eq ∙ sym (g7-map-length xs g7-encode-{j})"#
        )
        .unwrap();
        writeln!(
            parts.rt,
            r#"
#[total]
fn proven_size_{i}(xs: &[{rust}]) -> usize
    ensures {{ result ≡ specs.g7-size-{i} xs.now }}
{{
    xs.len()
}}

#[total]
fn proven_elements_{i}(mut items: &[{rust}]) -> bool
    ensures {{ result ≡ specs.g7-elements-{i} items.now }}
{{
    'members: while let [item, rest @ ..] = items {{
        if !proven_field_{j}(item) {{ return false; }}
        items = rest;
    }}
    true
}}"#
        )
        .unwrap();
        writeln!(
            parts.proofs,
            r#"
pub proven_size_{i}-returns {{𝓁}} : needs.proven_size_{i}-returns-goal {{𝓁}}
proven_size_{i}-returns known =
    specs.g7-size-law-{i} known.args.xs.now _ known.len.ensures.value"#
        )
        .unwrap();
        invariant(
            parts,
            &format!("proven_elements_{i}"),
            &format!("g7-elements-{i}"),
        );
        format!(
            "let xs = value.as_slice();\n    (proven_size_{i}(xs) <= {max}) & proven_elements_{i}(xs)"
        )
    }

    fn scalar(&self, name: &str) -> String {
        let ir = self.project.ir();
        match name {
            "string" => {
                "let bytes = value.as_bytes();\n    (bytes.len() <= 256) & proven_octets(bytes)"
                    .to_string()
            }
            "bool" => "true".into(),
            "i32" => "(-2147483648 <= *value) & (*value <= 2147483647)".into(),
            "i64" => "(-9223372036854775808 <= *value) & (*value <= 9223372036854775807)".into(),
            "u32" => "*value <= 4294967295".into(),
            "u64" => "*value <= 18446744073709551615".into(),
            n if ir.scalar.contains_key(n) => {
                let range = &ir.scalar[n];
                format!("({} <= *value) & (*value <= {})", range.min, range.max)
            }
            n if ir.enums.contains_key(n) => {
                let variants = (0..ir.enums[n].len())
                    .map(|i| format!("        {n}::{n}_{i} => true,"))
                    .collect::<Vec<_>>()
                    .join("\n");
                format!("match value {{\n{variants}\n    }}")
            }
            n => format!("proven_model_{n}(value)"),
        }
    }

    fn field(&self, parts: &mut Parts, i: usize, t: &Shape) {
        let rust = field_type(self.project.ir(), t);
        let ty = self.ty(t);
        let schema = self.schema(t);
        let body = match t {
            Shape::List { list, max } => self.list(parts, i, list, *max),
            Shape::Optional { optional } => format!(
                "match value {{\n        Some(item) => proven_field_{}(item),\n        None => true,\n    }}",
                self.index(optional)
            ),
            Shape::Name(n) => self.scalar(n),
        };
        writeln!(parts.early_spec,"\nabbrev pub g7-valid-{i} : {ty} → Bool\ng7-valid-{i} x = G.value-test {schema} (g7-encode-{i} x)").unwrap();
        writeln!(parts.rt,"\n#[total]\nfn proven_field_{i}(value: &{rust}) -> bool\n    ensures {{ result ≡ specs.g7-valid-{i} value.now }}\n{{\n    {body}\n}}").unwrap();
    }
    fn object(&self, parts: &mut Parts, name: &str, fields: &Fields) {
        let body = conjunction(
            fields
                .iter()
                .map(|(k, t)| format!("proven_field_{}(&value.{k})", self.index(t))),
        );
        writeln!(parts.early_spec,"\nabbrev pub g7-model-test-{name} : {name} → Bool\ng7-model-test-{name} v = G.value-test D.ty-{name} (g7-pack-model-{name} v)").unwrap();
        writeln!(parts.rt,"\n#[total]\nfn proven_model_{name}(value: &{name}) -> bool\n    ensures {{ result ≡ specs.g7-model-test-{name} value.now }}\n{{\n    {body}\n}}").unwrap();
    }
    fn arguments(&self, parts: &mut Parts, row: &Row) {
        let id = row.id;
        let path = conjunction(
            row.path_order()
                .map(|k| format!("proven_field_{}(&a.{k})", self.index(&row.op.path[k]))),
        );
        let query = conjunction(
            row.op
                .query
                .iter()
                .map(|(k, t)| format!("proven_field_{}(&a.{k})", self.index(t))),
        );
        let body = row.op.body.as_ref().map_or_else(
            || "true".to_string(),
            |name| format!("proven_model_{name}(&a.r)"),
        );
        writeln!(
            parts.early_spec,
            r#"
abbrev pub g7-argument-test-{id} : Args_{id} → Bool
g7-argument-test-{id} a = G.request-test g7-app D.key_{id} (g7-pack-{id} a)

abbrev pub g7-classify-{id} : Args_{id} → Bool → Type 0
g7-classify-{id} a true = ValidArgs_{id} a
g7-classify-{id} a false = ValidArgs_{id} a → ⊥

pub g7-argument-law-{id} : (a : Args_{id}) (b : Bool)
    → b ≡ g7-argument-test-{id} a → g7-classify-{id} a b
g7-argument-law-{id} a true h =
    (G.request-exact g7-app D.key_{id} (g7-pack-{id} a)).0 (sym h)
g7-argument-law-{id} a false h =
    λ valid. g7-impossible (h ∙ (G.request-exact g7-app D.key_{id} (g7-pack-{id} a)).1 valid)"#
        )
        .unwrap();
        writeln!(
            parts.rt,
            r#"
#[total]
fn proven_arguments_{id}(a: &Args_{id}) -> bool
    ensures {{ result ≡ specs.g7-argument-test-{id} a.now }}
{{
    {path} & ({query} & {body})
}}

#[total]
fn proven_valid_{id}(a: &Args_{id}) -> bool
    ensures {{ specs.g7-classify-{id} a.now result }}
{{
    proven_arguments_{id}(a)
}}"#
        )
        .unwrap();
        writeln!(
            parts.proofs,
            r#"
pub proven_valid_{id}-returns {{𝓁}} : needs.proven_valid_{id}-returns-goal {{𝓁}}
proven_valid_{id}-returns known =
    specs.g7-argument-law-{id} known.args.a.now _ known.proven_arguments_{id}.ensures.value"#
        )
        .unwrap();
    }
    pub(super) fn checks(&self, parts: &mut Parts) {
        if self.project.handlers().next().is_none() {
            return;
        }
        if self
            .shapes
            .iter()
            .any(|t| matches!(t,Shape::Name(n) if n=="string"))
        {
            parts
                .spec_prefix
                .push_str("from native.Bool use leb as g7-bound\n");
            bytes_test(parts);
        }
        if self.shapes.iter().any(|t| matches!(t, Shape::List { .. })) {
            parts.spec_prefix.push_str(
                "from native.List use length as g7-length, length-map as g7-map-length\n",
            );
        }
        for (i, t) in self.shapes.iter().enumerate() {
            self.field(parts, i, t)
        }
        for (n, fields) in &self.project.ir().model {
            self.object(parts, n, fields);
        }
        for row in Row::all(self.project).filter(|r| matches!(r.binding.kind, Kind::Handler)) {
            self.arguments(parts, &row);
        }
    }
}
