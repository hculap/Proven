//! One TOML parse supplies both semantic values and source coordinates.
//! No expressions, interpolation or imports are evaluated.
use super::{Diagnostic, Sources, Span};
use serde_json::{Map, Value};
use toml_edit::{Document, Item, TableLike};

pub(super) struct Input {
    pub values: Map<String, Value>,
    pub sources: Sources,
    pub errors: Vec<Diagnostic>,
}

impl Input {
    pub fn span(&self, name: &str) -> Span {
        let mut key = name;
        while !key.is_empty() {
            if let Some(span) = self.sources.get(key) {
                return span.clone();
            }
            key = key.rsplit_once('.').map_or("", |t| t.0);
        }
        self.sources[""].clone()
    }

    pub fn error(&mut self, field: &str, code: &str, message: impl Into<String>) {
        let mut d=Diagnostic::error(2,"declaration",code,message,
            "Check the declaration and its reviewed schema. Keep required domains, contracts and effects intact.").source(self.span(field));
        d.operation_id = field
            .strip_prefix("route.")
            .and_then(|k| k.split('.').next())
            .map(String::from);
        d.facts.push(format!("declaration key {field}"));
        self.errors.push(d);
    }
}

fn object(input: &str, out: &mut Input, table: &dyn TableLike, parent: &str) -> Map<String, Value> {
    let mut values = Map::new();
    for (name, item) in table.iter() {
        let key = if parent.is_empty() {
            name.into()
        } else {
            format!("{parent}.{name}")
        };
        if let Some(range) = table
            .key(name)
            .and_then(|k| k.span())
            .or_else(|| item.span())
        {
            out.sources
                .insert(key.clone(), Span::from_bytes("api.toml", input, range));
        }
        if name.contains('.') || name.is_empty() {
            out.error(&key, "DECL_KEY", "Empty or dotted key in a name position");
        }
        let value = if let Some(obj) = item.as_table_like() {
            Value::Object(object(input, out, obj, &key))
        } else if let Some(v) = item.as_str() {
            Value::String(v.into())
        } else if let Some(v) = item.as_integer() {
            Value::from(v)
        } else if let Some(xs) = item.as_array() {
            if !xs.iter().all(toml_edit::Value::is_str) {
                out.error(&key, "DECL_ARRAY", "Expected a list of enum strings");
            }
            Value::Array(
                xs.iter()
                    .filter_map(|x| x.as_str().map(Value::from))
                    .collect(),
            )
        } else {
            out.error(
                &key,
                "DECL_VALUE",
                match item {
                    Item::ArrayOfTables(_) => "Array of tables has no declaration meaning",
                    _ => "Expected a string, integer, enum options or table",
                },
            );
            Value::Null
        };
        values.insert(name.into(), value);
    }
    values
}

pub(super) fn read(input: &str) -> Result<Input, Vec<Diagnostic>> {
    let doc = Document::parse(input).map_err(|e| {
        vec![
            Diagnostic::error(
                2,
                "declaration",
                "DECL_TOML",
                e.message(),
                "Use unique TOML keys and literal data only.",
            )
            .source(Span::from_bytes(
                "api.toml",
                input,
                e.span().unwrap_or(0..0),
            )),
        ]
    })?;
    let mut out = Input {
        values: Map::new(),
        sources: Sources::from([(String::new(), Span::from_bytes("api.toml", input, 0..0))]),
        errors: vec![],
    };
    out.values = object(input, &mut out, doc.as_table(), "");
    Ok(out)
}
