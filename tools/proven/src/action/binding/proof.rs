use super::{
    BTreeSet, INSTANCE, Kind, Result, Route, SPEC, Tree, Value, Variant, digest, fail, guard, json,
    source::Program, string,
};

const DECL: &str = "app/specs/G7Declaration.antt";
const GENERIC: &str = "app/specs/Generality.antt";

pub(super) fn bytes(s: &str) -> String {
    if s.is_empty() {
        return "[]".into();
    }
    let digits = s
        .bytes()
        .map(|b| b.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    format!("[ {digits} ]")
}

fn atom(name: &str) -> String {
    match name {
        "bool" => "(G.scalar G.boolean)".into(),
        "string" => "(G.scalar G.string256)".into(),
        "i32" | "u32" | "i64" | "u64" => format!("(G.scalar G.{name})"),
        _ => format!("(G.named {} ty-{name})", bytes(name)),
    }
}

pub(super) fn one(lines: &str, expected: &str) -> Result<()> {
    guard(
        lines.lines().filter(|s| *s == expected).count() == 1,
        Kind::Theorem,
        format!("missing or duplicate theorem edge {expected}"),
    )
}

pub(super) fn concrete(decl: &str, spec: &str, row: &Route, op: &Value) -> Result<()> {
    let id = &row.operation_id;
    let owner = bytes(id);
    let mut parts = vec![];
    for segment in op["segments"]
        .as_array()
        .ok_or_else(|| fail(Kind::Projection, "missing pattern"))?
    {
        if let Some(s) = segment["literal"].as_str() {
            parts.push(format!("G.literal {}", bytes(s)));
        } else {
            let field = string(&segment["parameter"])?;
            parts.push(format!(
                "G.parameter {} {}",
                bytes(field),
                atom(string(&op["path"][field])?)
            ));
        }
    }
    let path = if parts.is_empty() {
        "[]".into()
    } else {
        format!("[ {} ]", parts.join(", "))
    };
    let verb = &row.method;
    let contract = bytes(op["contract"].as_str().unwrap_or_default());
    let mode = match (row.binding["kind"].as_str(), row.access.as_str()) {
        (Some("schema"), _) => "technical",
        (_, "none") => "stateless",
        (_, "read") => "reading",
        (_, "transition") => "writing",
        _ => return Err(fail(Kind::Declaration, "unknown access mode")),
    };
    let sig = format!("  symbol = {owner}; contract = {contract}; mode = G.{mode};");
    let start = format!(
        "declaration key_{id} = record {{\n  operation = {owner}; method = G.{verb}; pattern = {path};\n  signature = record {{\n{sig}\n"
    );
    let target = format!(
        "  target = key_{id}; id = {owner}; verb = G.{verb}; template = {path}; call = signature key_{id};"
    );
    guard(
        decl.matches(&start).count() == 1
            && decl
                .matches(&format!("signature key_{id} = record {{\n{sig}\n"))
                .count()
                == 1
            && decl
                .matches(&format!("entry_{id} = record {{\n{target}\n}}"))
                .count()
                == 1,
        Kind::Theorem,
        "different AnTT declaration, signature or planned call",
    )?;
    one(
        decl,
        &format!("pub bound_{id} : G.Binds catalogue key_{id} entry_{id}"),
    )?;
    one(spec, &format!("g7-local-{id} init = record {{"))?;
    if row.binding["kind"] == "handler" {
        one(
            spec,
            &format!("Step s (Call_{id} c) o = Edge_{id} s c o.effect o.after o.commit"),
        )?;
    }
    Ok(())
}

// The declaration audit checks the segment sequence against the approved
// template. The type map is keyed by name, but capture slots are positional.
fn capture_slots(op: &Value) -> Result<Vec<&str>> {
    let types = op["path"]
        .as_object()
        .ok_or_else(|| fail(Kind::Projection, "invalid path types"))?;
    let mut remaining: BTreeSet<_> = types.keys().map(String::as_str).collect();
    let mut slots = Vec::with_capacity(types.len());
    for segment in op["segments"]
        .as_array()
        .ok_or_else(|| fail(Kind::Projection, "missing path segments"))?
    {
        guard(
            segment.as_object().is_some_and(|s| s.len() == 1),
            Kind::Projection,
            "ambiguous path segment",
        )?;
        if segment["literal"].is_string() {
            continue;
        }
        let name = string(&segment["parameter"])?;
        guard(
            remaining.remove(name) && types[name].is_string(),
            Kind::Projection,
            "untyped or repeated path capture",
        )?;
        slots.push(name);
    }
    guard(remaining.is_empty(), Kind::Projection, "unused path type")?;
    Ok(slots)
}

fn operation(row: &Route, op: &Value, index: usize) -> Result<Value> {
    let id = &row.operation_id;
    let query = op["query"]
        .as_object()
        .ok_or_else(|| fail(Kind::Projection, "invalid query"))?;
    let mut link = json!({
        "index":index, "operationId":id, "symbol":row.symbol, "kind":row.binding["kind"],
        "key":format!("key_{id}"),"entry":format!("entry_{id}"),
        "binding":format!("bound_{id}"),"resolution":format!("resolved key_{id}"),
        "validator":format!("g7-correct D.key_{id}"), "instantiation":format!("g7-local-{id}"),
        "access":row.access, "body":op["body"], "response":op["ok"],
        "errors":op["errors"], "path":capture_slots(op)?, "query":query.keys().collect::<Vec<_>>(),
    });
    match string(&row.binding["kind"])? {
        "handler" => {
            link["command"] = json!(format!("Call_{id}"));
            link["rule"] = json!(format!("Rule_{id}"));
            link["model"] = json!(format!("model_{id}"));
            link["unique"] = json!(format!("model_unique_{id}"));
        }
        "schema" => {
            link["schema"] = json!({"marker":format!("SchemaResult_{id}"), "document":"src/openapi.json","bytes":"TESTED"})
        }
        "constant" => link["literal"] = json!(format!("proven_constant_{id}")),
        _ => return Err(fail(Kind::Authority, "unknown route role")),
    }
    Ok(link)
}

pub(super) fn check(
    tree: &Tree,
    instance: &Value,
    ir: &Value,
    routes: &[Route],
    program: &Program<'_>,
    variant: Variant,
) -> Result<Vec<super::Predecessor>> {
    let decl = tree.read(DECL)?;
    let spec = tree.read(SPEC)?;
    let proofs = tree.read("app/proofs/Lib.antt")?;
    let theorem = tree.read(GENERIC)?;
    guard(
        !theorem.trim().is_empty() && tree.files[GENERIC] != tree.files[DECL],
        Kind::Theorem,
        "missing shared theorem",
    )?;
    let krate = routes
        .first()
        .and_then(|op| op.symbol.split_once("::"))
        .ok_or_else(|| fail(Kind::Coverage, "missing route symbols"))?
        .0;
    let boundary = format!("\nghost {{ use Rattle.{krate}.specs.Generality as g7 }};");
    let (typed, _) = program
        .text
        .split_once(&boundary)
        .ok_or_else(|| fail(Kind::Theorem, "missing checked selector namespace"))?;
    guard(
        instance["declaration"] == digest(decl.as_bytes())
            && instance["typed"] == digest(typed.as_bytes())
            && instance["trace"] == (variant == Variant::Counts)
            && instance["entry"] == "proven_initial"
            && instance["selection"] == "proven_select"
            && instance["dispatch"] == "proven_dispatch"
            && instance["coverage"] == "g7-instantiated",
        Kind::Theorem,
        "stale typed prefix or incomplete instance metadata",
    )
    .map_err(|e| e.file(INSTANCE))?;
    let ids: BTreeSet<_> = routes.iter().map(|r| r.operation_id.as_str()).collect();
    let links = instance["operations"]
        .as_array()
        .ok_or_else(|| fail(Kind::Theorem, "missing instance operations"))?;
    guard(
        links.len() == routes.len(),
        Kind::Coverage,
        "incomplete instance plan",
    )?;
    for (i, (row, link)) in routes.iter().zip(links).enumerate() {
        let op = &ir["operations"][i];
        guard(
            *link == operation(row, op, i)?,
            Kind::Theorem,
            "different concrete proof binding",
        )
        .map_err(|e| e.file(INSTANCE).at(row))?;
        concrete(decl, spec, row, op).map_err(|e| e.at(row))?;
        if ir["format"] == 2 && row.binding["kind"] == "handler" {
            let id = &row.operation_id;
            for expected in [
                format!(
                    "g7-argument-test-{id} a = G.request-test g7-app D.key_{id} (g7-pack-{id} a)"
                ),
                format!("g7-classify-{id} a true = ValidArgs_{id} a"),
                format!("g7-classify-{id} a false = ValidArgs_{id} a → ⊥"),
            ] {
                one(spec, &expected).map_err(|e| e.at(row))?;
            }
            one(proofs, &format!("    specs.g7-argument-law-{id} known.args.a.now _ known.proven_arguments_{id}.ensures.value")).map_err(|e| e.at(row))?;
        }
    }
    for (name, prefix) in [("keys", "key"), ("plan", "entry")] {
        let keys = ids
            .iter()
            .map(|id| format!("{prefix}_{id}"))
            .collect::<Vec<_>>()
            .join(", ");
        one(decl, &format!("{name} = [ {keys} ]"))?;
    }
    one(spec, "pub mod Generality")?;
    one(spec, "pub mod G7Declaration")?;
    one(spec, &format!("use Rattle.{krate}.specs.Generality as G"))?;
    one(
        spec,
        &format!("use Rattle.{krate}.specs.G7Declaration as D"),
    )?;
    one(
        spec,
        "G7Instance init = G.Instance g7-app D.keys (g7-spec init) g7-validator g7-handlers D.plan",
    )?;
    one(
        spec,
        "  G.instantiate g7-app D.keys D.legal (g7-spec init) ok",
    )?;
    one(
        spec,
        "      g7-validator g7-checks g7-handlers (g7-laws init) D.plan D.aligned",
    )?;
    one(spec, "    let certificate = g7-instantiated s ok in")?;
    one(
        proofs,
        "    specs.g7-instantiated _ known.initial.ensures.valid",
    )?;
    one(
        proofs,
        "    specs.g7-certified a.s a.method.now a.segments.now a.input _ _",
    )?;
    one(
        program.function("proven_initial")?.header,
        "    ensures instance { specs.G7Instance result }",
    )?;
    one(
        program.function("proven_dispatch")?.header,
        "    ensures certified { specs.G7Receipt s method.now segments.now input result }",
    )?;
    super::history::check(tree, instance, ir, routes, program, krate)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (Route, Value) {
        let row = Route {
            operation_id: "pair".into(),
            method: "GET".into(),
            template: "/pairs/{z}/{a}".into(),
            access: "read".into(),
            symbol: "pair".into(),
            claims: vec!["PairRead".into()],
            binding: json!({"kind":"handler"}),
        };
        let op = json!({
            "segments":[{"literal":"pairs"},{"parameter":"z"},{"parameter":"a"}],
            "path":{"z":"u32","a":"u32"}, "query":{"zeta":"bool","alpha":"i32"}
        });
        (row, op)
    }

    #[test]
    fn path_slots_follow_capture_order() {
        let (row, op) = pair();
        let link = operation(&row, &op, 0).unwrap();
        assert_eq!(link["path"], json!(["z", "a"]));
        assert_eq!(link["query"], json!(["alpha", "zeta"]));
        assert_ne!(link["path"], json!(["a", "z"]));
    }

    #[test]
    fn reject_drift_between_path_slots_and_types() {
        let (row, op) = pair();
        for path in [
            json!({"z":"u32"}),
            json!({"z":"u32","a":"u32","extra":"u32"}),
            json!({"a":"u32","other":"u32"}),
            json!({"a":null,"z":"u32"}),
        ] {
            let mut changed = op.clone();
            changed["path"] = path;
            assert!(operation(&row, &changed, 0).is_err());
        }
        for segment in [
            json!({"parameter":"z"}),
            json!({"parameter":"a","literal":"a"}),
            json!({"literal":"a"}),
            json!({"field":"a"}),
        ] {
            let mut changed = op.clone();
            changed["segments"][2] = segment;
            assert!(operation(&row, &changed, 0).is_err());
        }
        assert_eq!(
            capture_slots(&json!({"segments":[],"path":{}}))
                .unwrap()
                .len(),
            0
        );
    }
}
