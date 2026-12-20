//! Generate the typed boundary after runtime::router::inputs.
//! Each flat candidate carries the original source, presence flag and exact
//! u32 before the application range check. General argument records keep
//! optionality and list order. Encoders borrow typed response models.
//!
//! The caller declares the models, Field, Candidate_OP, and the enum
//! variants NAME_0, NAME_1, ... in IR order. This module emits candidate_OP
//! for flat handlers, Args_OP and decode_args_OP for general handlers,
//! decode_MODEL for general records, and encode_MODEL for both profiles.
//! Both argument builders borrow router::Inputs. Args_OP holds direct
//! path and query fields plus the request model in r when declared.
//! General decoders return None for an invalid present field or shape.
//! An omitted optional field is a successful decoding with a None member.
use super::*;

pub(super) fn field_type(ir: &Ir, shape: &Shape) -> String {
    match shape {
        Shape::Name(name) if ir.profile == manifest::Profile::GeneralV1 && name == "string" => {
            "String".into()
        }
        Shape::Name(name) => ir.scalar.get(name).map_or(name, |s| &s.base).clone(),
        Shape::List { list, .. } => format!("Vec<{}>", field_type(ir, list)),
        Shape::Optional { optional } => format!("Option<{}>", field_type(ir, optional)),
    }
}

pub(super) fn wire(app: &Project<'_>) -> Checks<String> {
    let ir = app.ir();
    let general = ir.profile == manifest::Profile::GeneralV1;
    let mut out = String::new();
    if general {
        for (name, variants) in &ir.enums {
            enum_codec(&mut out, name, variants);
        }
    }
    for (name, fields) in &ir.model {
        if general {
            model_decoder(&mut out, ir, name, fields)?;
        }
        model_encoder(&mut out, ir, name, fields)?;
    }
    for (op, _) in app.handlers() {
        if general {
            arguments_decoder(&mut out, ir, op)?;
        } else {
            candidate(&mut out, ir, op)?;
        }
    }
    Ok(out)
}

// Emit Rattle literals, including controls and non-ASCII enum spellings.
// No declaration value is ever used as a format string.
fn literal(text: &str) -> String {
    format!("\"{}\"", text.escape_default())
}

// Expressions may contain nested list loops or range checks. Indent all
// continuation lines to match the surrounding statement in the output.
fn indent(expr: &str, spaces: &str) -> String {
    expr.replace('\n', &format!("\n{spaces}"))
}

fn closed(record: &str, fields: &Fields) -> String {
    let names = fields.keys().map(|name| literal(name)).collect::<Vec<_>>();
    format!("{record}.closed(&[{}])", names.join(", "))
}

fn input_guard(op: &Operation, body: Option<&Fields>) -> String {
    let mut checks = vec![closed("x.path", &op.path), closed("x.query", &op.query)];
    if let Some(fields) = body {
        checks.push(closed("x.body", fields));
    } else if op.body.is_none() {
        // A body model in the general profile checks its own keys.
        checks.push(if op.method == "POST" {
            "x.body.closed(&[])".into()
        } else {
            "x.body.is_absent()".into()
        });
    }
    checks.join(" && ")
}

fn candidate(out: &mut String, ir: &Ir, op: &Operation) -> Checks<()> {
    let id = &op.operation_id;
    let mut sources = vec![("path", &op.path), ("query", &op.query)];
    let body = op
        .body
        .as_ref()
        .map(|name| {
            ir.model
                .get(name)
                .ok_or_else(|| bad(format!("Unknown body model {name}")))
        })
        .transpose()?;
    if let Some(fields) = body {
        sources.push(("body", fields));
    }
    writeln!(
        out,
        "fn candidate_{id}(x: &runtime::router::Inputs) -> Candidate_{id} {{"
    )
    .unwrap();
    writeln!(out, "    Candidate_{id} {{").unwrap();
    writeln!(out, "        closed: {},", input_guard(op, body)).unwrap();
    for (source, fields) in sources {
        for key in fields.keys() {
            writeln!(
                out,
                "        {source}_{key}: match runtime::schema::field_u32(&x.{source}, {}) {{",
                literal(key)
            )
            .unwrap();
            out.push_str("            None => Field::Missing,\n");
            out.push_str("            Some(None) => Field::InvalidField,\n");
            out.push_str("            Some(Some(n)) => Field::Number(n),\n        },\n");
        }
    }
    out.push_str("    }\n}\n\n");
    Ok(())
}

fn arguments_decoder(out: &mut String, ir: &Ir, op: &Operation) -> Checks<()> {
    let id = &op.operation_id;
    let mut members = BTreeSet::new();
    let mut init = String::new();
    writeln!(out, "#[derive(Drop)]\npub struct Args_{id} {{").unwrap();
    for (record, fields) in [("x.path", &op.path), ("x.query", &op.query)] {
        for (key, shape) in fields {
            if !members.insert(manifest::normalized(key)) {
                return Err(bad(format!("Conflicting argument {key} in {id}")));
            }
            writeln!(out, "    pub {key}: {},", field_type(ir, shape)).unwrap();
            decode_field(&mut init, ir, record, key, shape)?;
        }
    }
    if let Some(name) = &op.body {
        if members.contains("r") {
            return Err(bad(format!("Argument r conflicts with the body in {id}")));
        }
        writeln!(out, "    pub r: {name},").unwrap();
        writeln!(init, "        r: decode_{name}(&x.body)?,").unwrap();
    }
    out.push_str("}\n\n");
    writeln!(
        out,
        "fn decode_args_{id}(x: &runtime::router::Inputs) -> Option<Args_{id}> {{"
    )
    .unwrap();
    writeln!(
        out,
        "    if !({}) {{ return None; }}",
        input_guard(op, None)
    )
    .unwrap();
    writeln!(out, "    Some(Args_{id} {{\n{init}    }})\n}}\n").unwrap();
    Ok(())
}

fn enum_codec(out: &mut String, name: &str, variants: &[String]) {
    writeln!(
        out,
        "fn __wire_read_{name}(v: &runtime::json::Value) -> Option<{name}> {{"
    )
    .unwrap();
    out.push_str("    let text = runtime::schema::as_string(v)?;\n    match text.as_str() {\n");
    for (i, label) in variants.iter().enumerate() {
        writeln!(
            out,
            "        {} => Some({name}::{name}_{i}),",
            literal(label)
        )
        .unwrap();
    }
    out.push_str("        _ => None,\n    }\n}\n\n");
    writeln!(
        out,
        "fn __wire_write_{name}(v: &{name}) -> String {{\n    match v {{"
    )
    .unwrap();
    for (i, label) in variants.iter().enumerate() {
        writeln!(
            out,
            "        {name}::{name}_{i} => runtime::json::quote({}),",
            literal(label)
        )
        .unwrap();
    }
    out.push_str("    }\n}\n\n");
}

fn model_decoder(out: &mut String, ir: &Ir, name: &str, fields: &Fields) -> Checks<()> {
    writeln!(
        out,
        "fn decode_{name}(v: &runtime::json::Value) -> Option<{name}> {{"
    )
    .unwrap();
    writeln!(out, "    if !{} {{ return None; }}", closed("v", fields)).unwrap();
    writeln!(out, "    Some({name} {{").unwrap();
    for (key, shape) in fields {
        decode_field(out, ir, "v", key, shape)?;
    }
    out.push_str("    })\n}\n\n");
    Ok(())
}

fn decode_field(out: &mut String, ir: &Ir, record: &str, key: &str, shape: &Shape) -> Checks<()> {
    let lookup = format!("{record}.field({})", literal(key));
    let value = match shape {
        Shape::Optional { optional } => {
            let item = indent(&decode_value(ir, optional, "item", 0)?, "    ");
            format!("match {lookup} {{\n    None => None,\n    Some(item) => Some({item}),\n}}")
        }
        _ => decode_value(ir, shape, &format!("{lookup}?"), 0)?,
    };
    writeln!(out, "        {key}: {},", indent(&value, "        ")).unwrap();
    Ok(())
}

fn decode_value(ir: &Ir, shape: &Shape, token: &str, depth: usize) -> Checks<String> {
    Ok(match shape {
        Shape::Name(name) if ir.model.contains_key(name) => format!("decode_{name}({token})?"),
        Shape::Name(name) if ir.enums.contains_key(name) => format!("__wire_read_{name}({token})?"),
        Shape::Name(name) if ir.scalar.contains_key(name) => {
            let bounds = &ir.scalar[name];
            let mut s = format!("{{\n    let n = runtime::schema::as_u32({token})?;\n");
            if bounds.min != 0 {
                writeln!(s, "    if n < {} {{ return None; }}", bounds.min).unwrap();
            }
            if bounds.max != u32::MAX {
                writeln!(s, "    if n > {} {{ return None; }}", bounds.max).unwrap();
            }
            s.push_str("    n\n}");
            s
        }
        Shape::Name(name) if matches!(name.as_str(), "i32" | "i64") => {
            format!("runtime::schema::canonical_{name}({token})?")
        }
        Shape::Name(name) => format!("runtime::schema::as_{name}({token})?"),
        Shape::List { list, max } => {
            let elem = decode_value(ir, list, &format!("item{depth}"), depth + 1)?;
            let elem = indent(&elem, "        ");
            format!(
                "{{
    let items{depth} = ({token}).items()?;
    if items{depth}.len() > {max} {{ return None; }}
    let mut list{depth} = Vec::new();
    for item{depth} in items{depth} {{
        list{depth}.push({elem});
    }}
    list{depth}
}}"
            )
        }
        Shape::Optional { .. } => return Err(bad("Only a named field can be optional")),
    })
}

fn model_encoder(out: &mut String, ir: &Ir, name: &str, fields: &Fields) -> Checks<()> {
    writeln!(out, "fn encode_{name}(v: &{name}) -> String {{").unwrap();
    out.push_str("    let mut out = String::new();\n    out.push('{');\n");
    for (key, shape) in fields {
        let field = format!("&v.{key}");
        let (pad, value) = if shape.optional() {
            writeln!(out, "    if let Some(item) = {field} {{").unwrap();
            ("        ", "item")
        } else {
            ("    ", field.as_str())
        };
        let encoded = indent(&encode_value(ir, shape.required(), value, 0)?, pad);
        let label = literal(&format!("\"{key}\":"));
        writeln!(out, "{pad}if out.len() > 1 {{ out.push(','); }}").unwrap();
        writeln!(out, "{pad}out.push_str({label});").unwrap();
        writeln!(out, "{pad}out.push_str(&{encoded});").unwrap();
        if shape.optional() {
            out.push_str("    }\n");
        }
    }
    out.push_str("    out.push('}');\n    out\n}\n\n");
    Ok(())
}

fn encode_value(ir: &Ir, shape: &Shape, value: &str, depth: usize) -> Checks<String> {
    Ok(match shape {
        Shape::Name(name) if ir.model.contains_key(name) => format!("encode_{name}({value})"),
        Shape::Name(name) if ir.enums.contains_key(name) => format!("__wire_write_{name}({value})"),
        Shape::Name(name) if ir.profile == manifest::Profile::GeneralV1 && name == "string" => {
            format!("runtime::json::quote(({value}).as_str())")
        }
        Shape::Name(_) => format!("({value}).to_string()"),
        Shape::List { list, .. } => {
            let elem = encode_value(ir, list, &format!("item{depth}"), depth + 1)?;
            let elem = indent(&elem, "        ");
            format!(
                "{{
    let mut list{depth} = String::new();
    list{depth}.push('[');
    for item{depth} in ({value}).as_slice() {{
        if list{depth}.len() > 1 {{ list{depth}.push(','); }}
        list{depth}.push_str(&{elem});
    }}
    list{depth}.push(']');
    list{depth}
}}"
            )
        }
        Shape::Optional { .. } => return Err(bad("Only a named field can be optional")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use manifest::Profile;

    fn declaration(profile: Profile, body: &str) -> Ir {
        let (format, wire) = match profile {
            Profile::FlatV1 => (1, "flat-v1"),
            Profile::GeneralV1 => (2, "general-v1"),
        };
        let catalog = Catalogue {
            format,
            wire: wire.into(),
            profile,
            crate_name: "sample".into(),
            contracts: BTreeMap::new(),
            properties: BTreeMap::new(),
            reserved: BTreeSet::new(),
        };
        let text = format!(
            "format = {format}\nwire = \"{wire}\"\ntitle = \"Sample\"\nversion = \"1\"\nopenapi = \"/schema\"\n{body}"
        );
        manifest::parse(&text, &catalog).unwrap().ir
    }

    #[test]
    fn flat_fields_retain_distinct_sources_and_error_flags() {
        let ir = declaration(
            Profile::FlatV1,
            r#"
[scalar]
Small = { base = "u32", min = 5, max = 11 }
[model]
Entry = { size = "Small" }
[route.add]
post = "/x/{key}"
path = { key = "Small" }
query = { count = "Small" }
body = "Entry"
ok = "Entry"
access = "none"
"#,
        );
        let mut rt = String::new();
        candidate(&mut rt, &ir, &ir.operations[0]).unwrap();
        for (src, key) in [("path", "key"), ("query", "count"), ("body", "size")] {
            assert!(rt.contains(&format!("x.{src}.closed(&[\"{key}\"])")));
            assert!(rt.contains(&format!(
                "{src}_{key}: match runtime::schema::field_u32(&x.{src}, \"{key}\")"
            )));
        }
        assert_eq!(rt.matches("Some(None) => Field::InvalidField").count(), 3);
        assert_eq!(rt.matches("None => Field::Missing").count(), 3);
        assert_eq!(rt.matches("Some(Some(n)) => Field::Number(n)").count(), 3);
        assert!(!rt.contains("n < 5"));
    }

    #[test]
    fn flat_scalar_uses_declared_base_even_if_its_name_is_a_general_primitive() {
        let ir = declaration(
            Profile::FlatV1,
            r#"
[scalar]
string = { base = "u32", min = 5, max = 11 }
[model]
Entry = { size = "string" }
"#,
        );
        let fields = &ir.model["Entry"];
        assert_eq!(field_type(&ir, &fields["size"]), "u32");
        let mut rt = String::new();
        model_encoder(&mut rt, &ir, "Entry", fields).unwrap();
        assert!(rt.contains("(&v.size).to_string()"));
        assert!(!rt.contains("json::quote"));
    }

    #[test]
    fn no_body_model_distinguishes_get_and_empty_object_post() {
        let ir = declaration(
            Profile::GeneralV1,
            r#"
[model]
Empty = {}
[route.check]
get = "/check"
ok = "Empty"
access = "none"
[route.clear]
post = "/clear"
ok = "Empty"
access = "none"
"#,
        );
        for op in ir.operations.iter().filter(|o| !o.technical) {
            let guard = input_guard(op, None);
            assert_eq!(guard.contains("x.body.is_absent()"), op.method == "GET");
            assert_eq!(guard.contains("x.body.closed(&[])"), op.method == "POST");
        }
    }

    #[test]
    fn general_record_closes_shapes_and_preserves_optionality() {
        let ir = declaration(
            Profile::GeneralV1,
            r#"
[enum]
Mode = ["x", "y"]
[scalar]
Small = { base = "u32", min = 5, max = 11 }
[model]
Leaf = { text = "string", limit = "Small" }
Batch = { parts = { optional = { list = "Leaf", max = 2 } }, mode = "Mode" }
[route.add]
post = "/x/{key}"
path = { key = "Small" }
query = { flag = { optional = "bool" } }
body = "Batch"
ok = "Batch"
access = "none"
"#,
        );
        let fields = &ir.model["Batch"];
        assert_eq!(field_type(&ir, &fields["parts"]), "Option<Vec<Leaf>>");
        let mut rt = String::new();
        model_decoder(&mut rt, &ir, "Batch", fields).unwrap();
        model_encoder(&mut rt, &ir, "Batch", fields).unwrap();
        arguments_decoder(&mut rt, &ir, &ir.operations[0]).unwrap();
        assert!(rt.contains("v.closed(&[\"mode\", \"parts\"])"));
        assert!(rt.contains("items0.len() > 2"));
        assert!(rt.contains("decode_Leaf(item0)?"));
        assert!(rt.contains("if let Some(item) = &v.parts"));
        assert!(rt.contains("pub flag: Option<bool>"));
        assert!(rt.contains("r: decode_Batch(&x.body)?"));
        assert!(rt.contains("if n < 5"));
        assert!(rt.contains("if n > 11"));
        let mut clash = ir.operations[0].clone();
        clash.query.insert("r".into(), Shape::Name("bool".into()));
        assert!(arguments_decoder(&mut String::new(), &ir, &clash).is_err());
    }

    #[test]
    fn enum_labels_are_literal_data_in_both_directions() {
        let mut rt = String::new();
        enum_codec(&mut rt, "Mode", &["".into(), "x\"\\\n\u{202e}".into()]);
        assert_eq!(rt.matches("Mode::Mode_1").count(), 2);
        assert_eq!(rt.matches(r#""x\"\\\n\u{202e}""#).count(), 2);
        assert!(!rt.contains('\u{202e}'));
    }
}
