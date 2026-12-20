use super::{
    BTreeSet, Digests, Edge, Kind, Result, Route, Value, Variant, declaration, digest, fail, guard,
    json,
    source::{self, Program, same},
    string,
};

fn map(v: &Value) -> Result<&serde_json::Map<String, Value>> {
    v.as_object()
        .ok_or_else(|| fail(Kind::Projection, "expected field map"))
}

fn list(v: &Value) -> Result<&[Value]> {
    v.as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| fail(Kind::Projection, "expected list"))
}

fn matches_body(
    program: &Program<'_>,
    id: &str,
    data: &Value,
    assembly: &[Value],
    approved: &Digests,
    instrumented: bool,
) -> Result<String> {
    let path = format!("bodies/{id}.rt");
    let file = &data["body"];
    let hash = approved
        .get(&path)
        .ok_or_else(|| fail(Kind::Authority, "unapproved handler body"))?;
    let (begin, end, body) = program.region(&file["generated"])?;
    let (first, last) = source::interval(&file["source"], &path)?;
    let function = program.function(id)?;
    let (start, stop, _) = program.region(&data["header"])?;
    guard(
        file["sha256"] == *hash
            && digest(body.as_bytes()) == *hash
            && first == 1
            && last - first == end - begin
            && assembly.iter().filter(|b| *b == file).count() == 1
            && start + 1 == function.start
            && stop == function.opening,
        Kind::Source,
        "wrong assembled body, header or source span",
    )?;
    if instrumented {
        guard(
            begin == function.opening + 2
                && end + 1 == function.last
                && same(
                    function.body,
                    &format!("{{ count_entry(&mut counters.entries_{id}); {body} }}"),
                )?,
            Kind::Source,
            "instrumentation must wrap the exact handler body once",
        )?;
    } else {
        guard(
            begin == function.opening && end == function.last + 1 && body.trim() == function.body,
            Kind::Source,
            "handler body outside approved block",
        )?;
    }
    let clauses = list(&data["clauses"])?;
    let protected = list(&data["binding"]["clauses"])?;
    guard(
        !protected.is_empty() && clauses.len() == protected.len(),
        Kind::Projection,
        "different clause set",
    )?;
    let mut seen = BTreeSet::new();
    for (row, claim) in clauses.iter().zip(protected) {
        let (line, until, code) = program.region(&row["generated"])?;
        let mut arguments = vec![];
        for name in list(&claim["args"])? {
            let name = string(name)?;
            arguments.push(
                if data["dispatch"]["arguments"]
                    .as_str()
                    .is_some_and(|s| s.contains("&a"))
                    && name == "a"
                {
                    "a.now"
                } else {
                    name
                },
            );
        }
        let clause = format!(
            "ensures {} {{ specs.{} {} }}",
            string(&claim["id"])?,
            string(&claim["predicate"])?,
            arguments.join(" ")
        );
        guard(
            row["clause"] == *claim
                && line > start
                && until <= stop
                && line + 1 == until
                && seen.insert(line)
                && same(code, &clause)?,
            Kind::Projection,
            "changed clause or clause location",
        )
        .map_err(|e| e.line(line))?;
    }
    Ok(hash.clone())
}

fn flat_guard(
    program: &Program<'_>,
    ir: &Value,
    op: &Value,
    data: &Value,
    id: &str,
) -> Result<String> {
    let reject = format!("return Checked_{id}::Bad_{id};");
    let mut checks = format!("{{ if !c.closed {{ {reject} }}");
    let mut args = vec![];
    let mut values = vec![];
    let mut fields = vec![];
    for group in ["path", "query"] {
        for (field, ty) in map(&op[group])? {
            args.push(field.as_str());
            let wire = format!("{group}_{field}");
            values.push(wire.clone());
            fields.push((wire, string(ty)?));
        }
    }
    if let Some(model) = op["body"].as_str() {
        let mut members = vec![];
        for (field, ty) in map(&ir["model"][model])? {
            let wire = format!("body_{field}");
            members.push(format!("{field}: {wire}"));
            fields.push((wire, string(ty)?));
        }
        args.push("r");
        values.push(format!("{model} {{ {} }}", members.join(", ")));
    }
    for (field, ty) in fields {
        let scalar = &ir["scalar"][ty];
        let bounds = |k: &str| {
            scalar[k]
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| fail(Kind::Guard, "missing scalar bound"))
        };
        let (min, max) = (bounds("min")?, bounds("max")?);
        guard(
            min <= max && scalar["base"] == "u32",
            Kind::Guard,
            "invalid flat scalar",
        )?;
        checks += &format!("let Field::Number({field}) = c.{field} else {{ {reject} }};");
        if min > 0 {
            checks += &format!("if {field} < {min} {{ {reject} }}")
        }
        if max < u32::MAX {
            checks += &format!("if {field} > {max} {{ {reject} }}")
        }
    }
    checks += &format!("Checked_{id}::Accept_{id}({}) }}", values.join(", "));
    let validator = format!("validate_{id}");
    let f = program.function(&validator)?;
    program.check(&validator, &checks, Kind::Guard)?;
    let (start, end, _) = program.region(&data["validation"])?;
    guard(
        start + 1 == f.start
            && end == f.last + 2
            && same(
                f.header,
                &format!(
                    "fn validate_{id}(c: Candidate_{id}) -> Checked_{id}
            ensures input {{ specs.Validation_{id} c result }}"
                ),
            )?,
        Kind::Guard,
        "validator metadata or contract mismatch",
    )?;
    Ok(args.join(", "))
}

fn branch(
    row: &Route,
    binding: &Value,
    names: &str,
    args: &str,
    general: bool,
    variant: Variant,
) -> Result<String> {
    let id = &row.operation_id;
    let rejection = "Transition { after: s, commit: false, effect: Effect::NoCall }";
    let mut body = if general {
        format!("Command::Call_{id}(a) => {{ if !proven_valid_{id}(&a) {{ return {rejection}; }}")
    } else {
        format!(
            "Command::Call_{id}(c) => match validate_{id}(c) {{
            Checked_{id}::Bad_{id} => {rejection},
            Checked_{id}::Accept_{id}({names}) => {{"
        )
    };
    body += &format!("let o = {id}({args}{});", variant.pass());
    let (after, commit) = if row.access == "transition" {
        let decision = string(&binding["decision"])?;
        let success = string(&binding["success"])?;
        let borrow = if general { "&" } else { "" };
        body +=
            &format!("let commit = match {borrow}o.decision {{ {decision}::{success}(_) => true,");
        if general {
            for error in map(&binding["errors"])?.values() {
                body += &format!("{decision}::{} => false,", string(error)?);
            }
        } else {
            body += "_ => false,";
        }
        body += "};";
        ("o.next", "commit")
    } else {
        ("s", "false")
    };
    body += &format!(
        "Transition {{ after: {after}, commit: {commit}, effect: Effect::Ran_{id}({names}, o) }} }}"
    );
    if !general {
        body += "},"
    }
    Ok(body)
}

fn general_guard(program: &Program<'_>, id: &str) -> Result<()> {
    let rule = format!("proven_valid_{id}");
    let args = format!("proven_arguments_{id}");
    let validator = program.function(&rule)?;
    let arguments = program.function(&args)?;
    guard(
        same(
            validator.header,
            &format!(
                "fn {rule}(a: &Args_{id}) -> bool ensures {{ specs.g7-classify-{id} a.now result }}"
            ),
        )? && same(
            arguments.header,
            &format!(
                "fn {args}(a: &Args_{id}) -> bool ensures {{ result ≡ specs.g7-argument-test-{id} a.now }}"
            ),
        )?,
        Kind::Guard,
        "different typed argument validator or classification",
    )?;
    program.check(&rule, &format!("{{ {args}(a) }}"), Kind::Guard)
}

pub(super) fn check(
    program: &Program<'_>,
    ir: &Value,
    bindings: &Value,
    sources: &Value,
    routes: &[Route],
    bodies: &Digests,
    variant: Variant,
) -> Result<Vec<Edge>> {
    let assembly = list(&sources["assembly"])?;
    let general = ir["format"] == 2;
    guard(
        map(bindings)?
            .keys()
            .eq(routes.iter().map(|r| &r.operation_id)),
        Kind::Coverage,
        "different binding set",
    )?;
    let mut edges = vec![];
    let mut expected = String::from("{ match cmd {");
    for (row, op) in routes.iter().zip(list(&ir["operations"])?) {
        let id = &row.operation_id;
        let data = &bindings[id];
        let policy = declaration::binding(row)?;
        guard(
            data["binding"] == policy
                && data["operationId"] == *id
                && data["symbol"] == row.symbol
                && data["access"] == row.access
                && data["claims"] == json!(row.claims),
            Kind::Projection,
            "changed handler, claims, assumptions or specification",
        )
        .map_err(|e| e.at(row))?;
        if policy["kind"] != "handler" {
            guard(
                map(data)?.len() == 5,
                Kind::Projection,
                "technical operation with handler metadata",
            )
            .map_err(|e| e.at(row))?;
            continue;
        }
        let edge = (|| {
            let actor = program.function("dispatch")?;
            let validator = if general {
                format!("proven_valid_{id}")
            } else {
                format!("validate_{id}")
            };
            let (names, args) = if general {
                general_guard(program, id)?;
                (
                    "a".to_owned(),
                    if row.access == "none" {
                        "&a".to_owned()
                    } else {
                        "s, &a".to_owned()
                    },
                )
            } else {
                let names = flat_guard(program, ir, op, data, id)?;
                let args = format!("s, {names}");
                (names, args)
            };
            let meta = &data["dispatch"];
            let (line, end, call) = program.region(&meta["call"])?;
            guard(
                line + 1 == end && line > actor.opening && line < actor.last,
                Kind::Callee,
                "call outside dispatch",
            )?;
            let actual_args = format!("{args}{}", variant.pass());
            source::direct_call(call, id, &actual_args).map_err(|e| e.line(line))?;
            guard(
                matches!(program.calls(&validator).as_slice(), [n] if actor.opening < *n && *n < line),
                Kind::Guard,
                "missing or duplicated validation before the dispatcher call",
            )?;
            guard(
                program.calls(id) == [line],
                Kind::Callee,
                "missing or additional direct handler call",
            )?;
            let writes = row.access == "transition";
            guard(
                meta["arguments"] == args
                    && meta["edge"] == format!("Edge_{id}")
                    && map(meta)?.len() == 5,
                Kind::Arguments,
                "different call projection",
            )?;
            guard(
                meta["after"] == if writes { "o.next" } else { "s" }
                    && meta["commit"] == if writes { "commit" } else { "false" },
                Kind::Commit,
                "different state projection",
            )?;
            let body = matches_body(
                program,
                id,
                data,
                assembly,
                bodies,
                variant == Variant::Counts,
            )?;
            expected += &branch(row, &policy, &names, &args, general, variant)?;
            Ok(Edge {
                operation_id: id.clone(),
                symbol: row.symbol.clone(),
                caller: "dispatch".to_owned(),
                line,
                arguments: actual_args,
                access: row.access.clone(),
                claims: row.claims.clone(),
                validator: Some(validator),
                body_sha256: Some(body),
            })
        })()
        .map_err(|e: super::Violation| e.at(row))?;
        edges.push(edge);
    }
    guard(
        edges.len() == bodies.len(),
        Kind::Coverage,
        "different body set",
    )?;
    if !edges.is_empty() {
        expected += "}}";
        program.check("dispatch", &expected, Kind::Result)?;
    }
    Ok(edges)
}
