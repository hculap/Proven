//! Bidirectional translations for the general wire profile. Equality
//! after a round trip rules out substituted values, coercions, reordered
//! collections, and loss of optionality in the actual handler arguments.
use super::{
    model::{Row, component},
    *,
};
use std::collections::BTreeMap;

pub(super) struct Codec<'a> {
    pub project: &'a Project<'a>,
    pub shapes: Vec<Shape>,
    indices: BTreeMap<String, usize>,
}

impl<'a> Codec<'a> {
    fn new(project: &'a Project<'a>) -> Self {
        Self {
            project,
            shapes: Vec::new(),
            indices: BTreeMap::new(),
        }
    }

    pub fn ty(&self, t: &Shape) -> String {
        match t {
            Shape::Optional { optional } => format!("(G7Option {})", self.ty(optional)),
            Shape::List { list, .. } => format!("(List {})", self.ty(list)),
            Shape::Name(n) => match n.as_str() {
                "string" => "G.Bytes".into(),
                "i32" | "i64" => "ℤ".into(),
                "u32" | "u64" => "ℕ".into(),
                "bool" => "Bool".into(),
                _ if self.project.ir().scalar.contains_key(n) => "ℕ".into(),
                _ => n.clone(),
            },
        }
    }

    pub fn schema(&self, t: &Shape) -> String {
        match t {
            Shape::Optional { optional } => format!("(G.optional {})", self.schema(optional)),
            Shape::List { list, max } => format!("(G.repeated {max} {})", self.schema(list)),
            Shape::Name(n) => match n.as_str() {
                "string" => "(G.scalar G.string256)".into(),
                "bool" => "(G.scalar G.boolean)".into(),
                "i32" | "i64" | "u32" | "u64" => format!("(G.scalar G.{n})"),
                _ => format!("(G.named {} D.ty-{n})", bytes(n)),
            },
        }
    }

    fn key(t: &Shape) -> String {
        serde_json::to_string(t).expect("serializable shape")
    }

    pub fn index(&self, t: &Shape) -> usize {
        self.indices[&Self::key(t)]
    }

    fn register(&mut self, out: &mut String, t: &Shape) -> usize {
        let key = Self::key(t);
        if let Some(i) = self.indices.get(&key) {
            return *i;
        }
        let (pack, unpack, law) = match t {
            Shape::Optional { optional } => {
                let i = self.register(out, optional);
                (
                    format!("g7-map-option g7-encode-{i}"),
                    format!("g7-map-option g7-decode-{i}"),
                    format!("g7-option-roundtrip g7-encode-{i} g7-decode-{i} g7-exact-value-{i}"),
                )
            }
            Shape::List { list, .. } => {
                let i = self.register(out, list);
                (
                    format!("g7-map g7-encode-{i}"),
                    format!("g7-map g7-decode-{i}"),
                    format!("g7-list-roundtrip g7-encode-{i} g7-decode-{i} g7-exact-value-{i}"),
                )
            }
            Shape::Name(n) if self.project.ir().model.contains_key(n) => (
                format!("g7-pack-model-{n}"),
                format!("g7-unpack-model-{n}"),
                format!("g7-restored-model-{n}"),
            ),
            Shape::Name(n) if self.project.ir().enums.contains_key(n) => (
                format!("g7-label-{n}"),
                format!("g7-enum-{n}"),
                format!("g7-restored-enum-{n}"),
            ),
            Shape::Name(n) if matches!(n.as_str(), "i32" | "i64") => (
                "g7-integers.encode".into(),
                "G.from-signed g7-pos g7-negsuc".into(),
                "g7-integers.restored".into(),
            ),
            _ => ("λ x. x".into(), "λ x. x".into(), "λ x. refl".into()),
        };
        let i = self.shapes.len();
        self.shapes.push(t.clone());
        self.indices.insert(key, i);
        let ty = self.ty(t);
        let schema = self.schema(t);
        writeln!(out,"\nabbrev pub g7-encode-{i} : {ty} → G.Value {schema}\ng7-encode-{i} = {pack}\n\nabbrev pub g7-decode-{i} : G.Value {schema} → {ty}\ng7-decode-{i} = {unpack}\n\npub g7-exact-value-{i} : (x : {ty}) → g7-decode-{i} (g7-encode-{i} x) ≡ x\ng7-exact-value-{i} = {law}").unwrap();
        i
    }

    fn model(&mut self, out: &mut String, name: &str, fields: &Fields) {
        let members = fields
            .iter()
            .map(|(k, t)| (k, self.register(out, t)))
            .collect::<Vec<_>>();
        let pack = each(members.iter().map(|(k, i)| format!("g7-encode-{i} x.{k}")));
        let unpack = members
            .iter()
            .enumerate()
            .map(|(index, (k, i))| format!("{k} = g7-decode-{i} {};", component("y", index)))
            .collect::<Vec<_>>()
            .join(" ");
        let proof = members
            .iter()
            .map(|(k, i)| format!("{k} = g7-exact-value-{i} x.{k} j;"))
            .collect::<Vec<_>>()
            .join(" ");
        writeln!(out,"\nabbrev pub g7-pack-model-{name} : {name} → G.Value D.ty-{name}\ng7-pack-model-{name} x = {pack}\n\nabbrev pub g7-unpack-model-{name} : G.Value D.ty-{name} → {name}\ng7-unpack-model-{name} y = record {{ {unpack} }}\n\npub g7-restored-model-{name} : (x : {name}) → g7-unpack-model-{name} (g7-pack-model-{name} x) ≡ x\ng7-restored-model-{name} x = λ j. record {{ {proof} }}").unwrap();
    }

    fn record(&mut self, out: &mut String, row: &Row) {
        let id = row.id;
        let mut unpack = Vec::new();
        let mut restored = Vec::new();
        let mut group = |name: &str, fields: Vec<(&str, &Shape)>| {
            let mut values = Vec::new();
            for (position, (k, shape)) in fields.iter().enumerate() {
                let i = self.register(out, shape);
                values.push(format!("g7-encode-{i} a.{k}"));
                unpack.push(format!(
                    "{k} = g7-decode-{i} {};",
                    component(&format!("q.{name}"), position)
                ));
                restored.push(format!("{k} = g7-exact-value-{i} a.{k} j;"));
            }
            each(values)
        };
        let path = group(
            "path",
            row.path_order().map(|k| (k, &row.op.path[k])).collect(),
        );
        let query = group(
            "query",
            row.op.query.iter().map(|(k, v)| (k.as_str(), v)).collect(),
        );
        let body = if let Some(name) = &row.op.body {
            unpack.push(format!("r = g7-unpack-model-{name} q.body;"));
            restored.push(format!("r = g7-restored-model-{name} a.r j;"));
            format!("g7-pack-model-{name} a.r")
        } else {
            "tt".to_string()
        };
        let fields = unpack.join(" ");
        let proof = restored.join(" ");
        writeln!(out,"\nabbrev pub g7-pack-{id} : Args_{id} → G.Request g7-app D.key_{id}\ng7-pack-{id} a = record {{ path = {path}; query = {query}; body = {body} }}\n\nabbrev pub g7-unpack-{id} : G.Request g7-app D.key_{id} → Args_{id}\ng7-unpack-{id} q = record {{ {fields} }}\n\npub g7-restored-{id} : (a : Args_{id}) → g7-unpack-{id} (g7-pack-{id} a) ≡ a\ng7-restored-{id} a = λ j. record {{ {proof} }}\n\nabbrev pub ValidArgs_{id} : Args_{id} → Type 0\nValidArgs_{id} a = G.Typed g7-app D.key_{id} (g7-pack-{id} a)").unwrap();
    }
}

fn enumeration(out: &mut String, name: &str, options: &[String]) {
    writeln!(out, "\nabbrev pub g7-label-{name} : {name} → G.Bytes").unwrap();
    for (i, key) in options.iter().enumerate() {
        writeln!(out, "g7-label-{name} {name}_{i} = {}", bytes(key)).unwrap();
    }
    let decode = options
        .iter()
        .enumerate()
        .rev()
        .fold(format!("{name}_0"), |tail, (i, key)| {
            format!("g7-cond (G.equal {} v) {name}_{i} ({tail})", bytes(key))
        });
    writeln!(out,"\nabbrev pub g7-enum-{name} : G.Bytes → {name}\ng7-enum-{name} v = {decode}\n\npub g7-restored-enum-{name} : (x : {name}) → g7-enum-{name} (g7-label-{name} x) ≡ x").unwrap();
    for i in 0..options.len() {
        writeln!(out, "g7-restored-enum-{name} {name}_{i} = refl").unwrap();
    }
}

pub(super) fn emit(project: &Project, parts: &mut Parts) -> Checks<()> {
    let ir = project.ir();
    let mut codec = Codec::new(project);
    let mut out = String::new();
    for (name, options) in &ir.enums {
        enumeration(&mut out, name, options);
    }
    for name in declare::Definitions::new(project).order()? {
        if let Some(fields) = ir.model.get(name) {
            codec.model(&mut out, name, fields);
        }
    }
    for row in Row::all(project).filter(|r| matches!(r.binding.kind, Kind::Handler)) {
        codec.record(&mut out, &row);
    }
    let signed = codec
        .shapes
        .iter()
        .any(|t| matches!(t,Shape::Name(n) if matches!(n.as_str(),"i32"|"i64")));
    parts
        .spec_prefix
        .push_str("from std.List use map as g7-map\n");
    parts.early_spec.push_str(include_str!("general.antt"));
    if signed {
        parts
            .spec_prefix
            .push_str("from RattleIntegers.Integer use ℤ, pos as g7-pos, negsuc as g7-negsuc\n");
        parts.early_spec.push_str(include_str!("signed.antt"));
    }
    parts.early_spec.push_str(&out);
    codec.checks(parts);
    Ok(())
}
