use super::{
    Edge, Kind, Result, Route, Value, Variant, fail, guard, proof::bytes, source::Program, string,
};

fn selector(program: &Program<'_>, routes: &[Route], ir: &Value) -> Result<()> {
    let count = routes.len();
    let mut ordinals = format!("{{ match slot {{ ProvenKey::NoBinding => {count},");
    for (i, row) in routes.iter().enumerate() {
        let id = &row.operation_id;
        ordinals += &format!("ProvenKey::At_{id} => {i},");
        let parts = ir["operations"][i]["segments"]
            .as_array()
            .ok_or_else(|| fail(Kind::Projection, "missing pattern"))?;
        let mut tail = "proven_end".to_string();
        for (j, part) in parts.iter().enumerate().rev() {
            let name = format!("proven_match_{i}_{j}");
            let predicate = if let Some(word) = part["literal"].as_str() {
                format!("proven_same(&{}, first.as_slice())", bytes(word))
            } else {
                "proven_nonempty(first.as_slice())".to_string()
            };
            let code = format!(
                "{{ let [first, rest @ ..] = segments else {{ return false; }};
                                   {predicate} & {tail}(rest) }}"
            );
            program
                .check(&name, &code, Kind::Coverage)
                .map_err(|e| e.at(row))?;
            tail = name;
        }
        let rest = if i + 1 == count {
            "(ProvenKey::NoBinding, false, false)".to_owned()
        } else {
            format!("proven_scan_{}(method,segments)", i + 1)
        };
        let scan = format!(
            "{{ let rest = {rest};
            proven_add_{i}(proven_same(&{}, method), {tail}(segments), rest) }}",
            bytes(&row.method)
        );
        program
            .check(&format!("proven_scan_{i}"), &scan, Kind::Coverage)
            .map_err(|e| e.at(row))?;
        let allowed = if row.method == "GET" {
            "fits | rest.1, rest.2"
        } else {
            "rest.1, fits | rest.2"
        };
        let add = format!(
            "{{ let key = if matched & fits {{ ProvenKey::At_{id} }} else {{ rest.0 }};
            (key, {allowed}) }}"
        );
        program
            .check(&format!("proven_add_{i}"), &add, Kind::Coverage)
            .map_err(|e| e.at(row))?;
    }
    ordinals += "}}";
    program.check("proven_index", &ordinals, Kind::Coverage)?;
    program.check("proven_select",
        "{ let result = proven_scan_0(method, segments); (proven_index(result.0), result.1, result.2) }",
        Kind::Coverage)
}

fn apply(program: &Program<'_>, row: &Route, op: &Value, pass: &str, flat: bool) -> Result<()> {
    let id = &row.operation_id;
    let branch = match string(&row.binding["kind"])? {
        "constant" => format!(
            "ProvenInput::Constant_{id} => proven_stop(s,ProvenReply::Returned_{id}({id}()))"
        ),
        "schema" => {
            format!("ProvenInput::Schema_{id} => proven_stop(s,ProvenReply::SchemaResult_{id})")
        }
        _ => {
            let capture = if op["path"].as_object().is_some_and(|p| !p.is_empty()) {
                // The general profile checks the path through a shared
                // reference, then moves that same argument into dispatch.
                // The flat profile passes its scalar candidate by value.
                let argument = if flat { "c" } else { "&c" };
                format!(
                    "if !proven_capture_{id}_0(segments,{argument}) {{ return proven_stop(s,ProvenReply::InvalidInput); }}"
                )
            } else {
                String::new()
            };
            format!("ProvenInput::Endpoint(Command::Call_{id}(c)) => {{
                {capture} let t = dispatch(s,Command::Call_{id}(c){pass});
                ProvenStep {{ after: t.after, commit: t.commit, effect: ProvenReply::ResultOf(t.effect) }}
            }}")
        }
    };
    let code =
        format!("{{ match input {{ {branch}, _ => proven_stop(s,ProvenReply::InvalidInput), }} }}");
    program
        .check(&format!("proven_apply_{id}"), &code, Kind::Arguments)
        .map_err(|e| e.at(row))
}

fn fields(v: &Value) -> Result<Vec<&str>> {
    v.as_object()
        .map(|m| m.keys().map(String::as_str).collect())
        .ok_or_else(|| fail(Kind::Projection, "missing field names"))
}

fn closed(names: &[&str]) -> String {
    names
        .iter()
        .map(|field| format!("{field:?}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn flat_candidate(program: &Program<'_>, id: &str, op: &Value, ir: &Value) -> Result<()> {
    let path = fields(&op["path"])?;
    let query = fields(&op["query"])?;
    let body = op["body"]
        .as_str()
        .map(|model| fields(&ir["model"][model]))
        .transpose()?;
    let condition = body.as_ref().map_or_else(
        || "x.body.is_absent()".into(),
        |f| format!("x.body.closed(&[{}])", closed(f)),
    );
    let mut expected = format!(
        "{{ Candidate_{id} {{
        closed: x.path.closed(&[{}]) && x.query.closed(&[{}]) && {condition},",
        closed(&path),
        closed(&query)
    );
    for (source, names) in [
        ("path", path),
        ("query", query),
        ("body", body.unwrap_or_default()),
    ] {
        for name in names {
            expected += &format!(
                "{source}_{name}: match runtime::schema::field_u32(&x.{source}, {name:?}) {{
                None => Field::Missing, Some(None) => Field::InvalidField,
                Some(Some(n)) => Field::Number(n), }},"
            );
        }
    }
    expected += "}}";
    program.check(&format!("candidate_{id}"), &expected, Kind::Guard)
}

pub(super) fn response(row: &Route, op: &Value, flat: bool) -> Result<String> {
    let id = &row.operation_id;
    let binding = &row.binding;
    let ty = string(&binding["decision"])?;
    let ok = string(&binding["success"])?;
    let model = string(&op["ok"])?;
    let selected = if row.access == "transition" {
        "o.decision"
    } else {
        "o"
    };
    // Flat effects retain each path and query scalar and the whole body.
    // General effects always retain a single Args value.
    let arity = if flat {
        fields(&op["path"])?.len()
            + fields(&op["query"])?.len()
            + usize::from(op["body"].is_string())
    } else {
        1
    };
    let ignored = "_,".repeat(arity);
    let mut body = format!(
        "ProvenReply::ResultOf(Effect::Ran_{id}({ignored}o)) => match {selected} {{
        {ty}::{ok}(body) => runtime::core::ok(encode_{model}(&body)),"
    );
    let errors = op["errors"]
        .as_object()
        .ok_or_else(|| fail(Kind::Projection, "missing error map"))?;
    if let Some(map) = binding["errors"].as_object() {
        guard(
            map.keys().eq(errors.keys()),
            Kind::Result,
            "handler error mapping differs",
        )?;
    }
    for (key, code) in errors {
        let variant = string(&binding["errors"][key])?;
        body += &format!("{ty}::{variant} => runtime::core::error({code}, {key:?}),");
    }
    body += "},";
    Ok(body)
}

// Reconstruct from the separately hashed file, independently of generation.
// Checking the whole body prevents inserting, dropping or reordering chunks.
fn schema_definition(document: &str) -> String {
    if document.len() <= 8192 {
        return "{ include_str!(\"openapi.json\").to_string() }".into();
    }
    let mut expected = String::from("{ let mut document = String::new();");
    let mut chunk = String::new();
    for ch in document.chars() {
        if chunk.len() + ch.len_utf8() > 4096 {
            expected += &format!("document.push_str({chunk:?});");
            chunk.clear();
        }
        chunk.push(ch);
    }
    expected + &format!("document.push_str({chunk:?}); document }}")
}

fn technical(program: &Program<'_>, row: &Route, document: &str) -> Result<Edge> {
    let id = &row.operation_id;
    let (caller, definition) = if row.binding["kind"] == "schema" {
        ("render".to_string(), schema_definition(document))
    } else {
        program.function(&format!("proven_constant_{id}"))?;
        (
            format!("proven_apply_{id}"),
            format!("{{ proven_constant_{id}() }}"),
        )
    };
    program.check(id, &definition, Kind::Result)?;
    let calls = program.calls(id);
    let source = program.function(&caller)?;
    guard(
        calls.len() == 1 && source.opening < calls[0] && calls[0] < source.last,
        Kind::Callee,
        "technical call missing, duplicated or misdirected",
    )?;
    Ok(Edge {
        operation_id: id.clone(),
        symbol: row.symbol.clone(),
        caller,
        line: calls[0],
        arguments: String::new(),
        access: row.access.clone(),
        claims: row.claims.clone(),
        validator: None,
        body_sha256: None,
    })
}

pub(super) fn check(
    program: &Program<'_>,
    ir: &Value,
    routes: &[Route],
    edges: &mut Vec<Edge>,
    variant: Variant,
    document: &str,
) -> Result<()> {
    selector(program, routes, ir)?;
    program.check("proven_initial", "{ initial() }", Kind::Commit)?;
    program.check(
        "proven_stop",
        "{ ProvenStep { after: s, commit: false, effect } }",
        Kind::Commit,
    )?;
    let pass = variant.pass();
    let mut plan = String::from(
        "{ match scan.0 {
        ProvenKey::NoBinding => {
            let effect = if scan.1 | scan.2 { ProvenReply::Mismatch(scan.1, scan.2) }
                         else { ProvenReply::MissingRoute };
            proven_stop(s, effect)
        }",
    );
    let mut prepare = format!(
        "{{ router::admissible(frame,index < {})?; match index {{",
        routes.len()
    );
    let mut render = String::from(
        "{ match effect {
        ProvenReply::MissingRoute => runtime::core::error(404, \"route_not_found\"),
        ProvenReply::Mismatch(get, post) => router::mismatch(get,post),
        ProvenReply::InvalidInput => runtime::core::invalid(),",
    );
    let mut handlers = String::new();
    let flat = ir["format"] == 1;
    for (i, row) in routes.iter().enumerate() {
        let id = &row.operation_id;
        let op = &ir["operations"][i];
        plan += &format!("ProvenKey::At_{id} => proven_apply_{id}(s,segments,input{pass}),");
        apply(program, row, op, pass, flat)?;
        prepare += &format!(
            "{i} => {{ let x = router::inputs(frame, {:?}, {flat})?;",
            row.template
        );
        if row.binding["kind"] == "handler" {
            if flat {
                flat_candidate(program, id, op, ir).map_err(|e| e.at(row))?;
                prepare +=
                    &format!("Ok(ProvenInput::Endpoint(Command::Call_{id}(candidate_{id}(&x))))");
            } else {
                program.function(&format!("decode_args_{id}"))?;
                program.function(&format!("proven_valid_{id}"))?;
                prepare += &format!(
                    "match decode_args_{id}(&x) {{
                    Some(a) => Ok(ProvenInput::Endpoint(Command::Call_{id}(a))),
                    None => Ok(ProvenInput::Invalid), }}"
                );
            }
            handlers += &response(row, op, flat).map_err(|e| e.at(row))?;
        } else {
            let choice = if row.binding["kind"] == "schema" {
                render += &format!("ProvenReply::SchemaResult_{id} => runtime::core::ok({id}()),");
                "Schema"
            } else {
                let model = string(&op["ok"])?;
                render += &format!(
                    "ProvenReply::Returned_{id}(v) => runtime::core::ok(encode_{model}(&v)),"
                );
                "Constant"
            };
            let body = if row.method == "POST" {
                "x.body.closed(&[])"
            } else {
                "x.body.is_absent()"
            };
            prepare += &format!(
                "if x.query.closed(&[]) && x.path.closed(&[]) && {body}
                {{ Ok(ProvenInput::{choice}_{id}) }} else {{ Ok(ProvenInput::Invalid) }}"
            );
            edges.push(technical(program, row, document).map_err(|e| e.at(row))?);
        }
        prepare += "}";
    }
    if !handlers.is_empty() {
        render += "ProvenReply::ResultOf(Effect::NoCall) => runtime::core::invalid(),";
        render += &handlers;
    }
    render += "}}";
    plan += "}}";
    prepare += "_ => Ok(ProvenInput::Invalid), }}";
    program.check("prepare", &prepare, Kind::Guard)?;
    program.check("render", &render, Kind::Result)?;
    program.check("proven_apply", &plan, Kind::Coverage)?;
    program.check(
        "proven_dispatch",
        &format!(
            "{{let scan = proven_scan_0(method,segments);
        proven_apply(s,segments,scan,input{pass})}}"
        ),
        Kind::Arguments,
    )?;
    main_loop(program, routes, variant)
}

fn main_loop(program: &Program<'_>, routes: &[Route], variant: Variant) -> Result<()> {
    let trace = variant == Variant::Counts;
    let pressure = variant == Variant::Pressure;
    let failed = if trace {
        "emit(\"-\",empty_counts());"
    } else {
        ""
    };
    let setup = if trace {
        let mut labels = String::new();
        for (i, row) in routes.iter().enumerate() {
            labels += &format!("{i} => {:?},", row.operation_id);
        }
        format!(
            "let mut counts=empty_counts(); let operation=match index {{ {labels} _ => \"-\", }};"
        )
    } else if pressure {
        "let mut written=false;".into()
    } else {
        String::new()
    };
    let extra = if trace { ", &mut counts" } else { "" };
    let update = if pressure { "written=true;" } else { "" };
    let evidence = if trace { "emit(operation,counts);" } else { "" };
    let output = if pressure { "written" } else { "false" };
    let expected = format!(
        "{{
        let listener=http::listen()?;
        let mut state=proven_initial();
        'serve: loop {{
            let (mut client,_)=listener.accept()?;
            let Some(frame)=http::receive(&mut client) else {{ {failed} continue; }};
            let method=frame.method.as_bytes();
            let segments=router::labels(&frame);
            let (index,_,_)=proven_select(method,segments.as_slice());
            {setup}
            let response=match prepare(index,&frame) {{
                Err(reply)=>reply,
                Ok(input)=>{{
                    let outcome=proven_dispatch(state,method,segments.as_slice(),input{extra});
                    if outcome.commit {{ state=outcome.after; {update} }}
                    render(outcome.effect)
                }}
            }};
            {evidence}
            http::send(&mut client,&frame,&response,{output});
        }}
    }}"
    );
    program.check("main", &expected, Kind::Commit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn schema_projection_binds_every_literal_and_its_order() {
        let first = "a".repeat(4095);
        let second = format!("🗳{}", "b".repeat(4092));
        let tail = "c".repeat(1810);
        let whole = format!("{first}{second}{tail}");
        let expected = schema_definition(&whole);
        let check = |parts: &[&str]| {
            let mut source =
                String::from("pub fn schema() -> String {\n let mut document = String::new();\n");
            for part in parts {
                source += &format!("document.push_str({part:?});\n");
            }
            source += "document\n}\n";
            Program::parse(&source)
                .unwrap()
                .check("schema", &expected, Kind::Result)
        };
        assert!(check(&[&first, &second, &tail]).is_ok());
        assert!(check(&[&second, &first, &tail]).is_err());
        assert!(check(&[&first, &tail]).is_err());
        assert!(check(&[&first, &second, &tail, &tail]).is_err());
        assert!(check(&[&first, &second, "different"]).is_err());
        assert!(check(&[&whole]).is_err());
    }

    #[test]
    fn path_capture_preserves_the_declared_argument_passing_mode() {
        let row = Route {
            operation_id: "read".into(),
            method: "GET".into(),
            template: "/items/{key}".into(),
            access: "read".into(),
            symbol: "service::read".into(),
            claims: vec![],
            binding: json!({"kind":"handler"}),
        };
        let op = json!({"path":{"key":"Key"}});
        for flat in [false, true] {
            for arg in ["&c", "c", "&other", "other", "c.clone()"] {
                let src = r#"fn proven_apply_read() {
                    match input {
                        ProvenInput::Endpoint(Command::Call_read(c)) => {
                            if !proven_capture_read_0(segments, ARG) {
                                return proven_stop(s, ProvenReply::InvalidInput);
                            }
                            let t = dispatch(s, Command::Call_read(c));
                            ProvenStep { after: t.after, commit: t.commit, effect: ProvenReply::ResultOf(t.effect) }
                        },
                        _ => proven_stop(s, ProvenReply::InvalidInput),
                    }
                }"#.replace("ARG",arg);
                let parsed = Program::parse(&src).unwrap();
                let result = apply(&parsed, &row, &op, "", flat);
                if arg == if flat { "c" } else { "&c" } {
                    result.unwrap();
                } else {
                    assert_eq!(result.unwrap_err().kind, Kind::Arguments);
                }
            }
        }
    }
}
