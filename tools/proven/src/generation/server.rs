//! Native edge of the service. State is owned by a single loop. Only the
//! verified dispatcher is authorized to suggest a replacement.
use super::typed::{Generation, joined};
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Variant {
    Production,
    Counts,
    Pressure,
}

impl Project<'_> {
    pub fn server(&self, variant: Variant) -> Checks<Tree> {
        self.extending(variant, &[])
    }

    /// The controller supplies authenticated predecessors in declaration order.
    /// No candidate file determines whether a predecessor check is necessary.
    pub fn extending(&self, variant: Variant, parents: &[Project<'_>]) -> Checks<Tree> {
        let trace = variant == Variant::Counts;
        let typed = |project: &Project, traced: bool| -> Checks<String> {
            let mut initial = Generation::new(project);
            initial.trace = traced;
            initial.typed()?;
            Ok(initial.rt)
        };
        let ancestors = parents
            .iter()
            .map(|p| typed(p, false))
            .collect::<Checks<Vec<_>>>()?;
        let prior = parents
            .iter()
            .zip(&ancestors)
            .map(|(project, typed)| generality::Prior { project, typed })
            .collect::<Vec<_>>();
        let source = typed(self, trace)?;
        let parts = generality::generate(self, &source, trace, &prior)?;
        let mut g = Generation::new(self);
        g.trace = trace;
        g.spec = parts.spec_prefix;
        if self.root.join("specs/Imports.antt").exists() {
            g.append_file("specs/Imports.antt", true)?;
        }
        g.early = parts.early_spec;
        g.typed()?;
        if source != g.rt {
            return Err(bad(
                "Input changed while constructing the application instance",
            ));
        }
        g.spec.push_str(&parts.pre_models);
        if self.handlers().next().is_some() {
            g.append_file("specs/Models.antt", true)?;
        }
        g.spec.push_str(&parts.spec);
        g.rt.push_str(&parts.rt);
        let tests = g.witness_module()?;
        g.rt.push_str("#[cfg(test)]\nmod witnesses;\n\n");
        g.rt.push_str(&wire::wire(self)?);
        if g.trace {
            g.counters()?;
        }
        g.prepare()?;
        g.render()?;
        g.serve(variant);
        let mut tree = g.finish(true)?;
        tree.put("app/src/witnesses.rt", tests)?;
        tree.save("instance.json", &parts.bindings)?;
        tree.put(
            "app/specs/Generality.antt",
            include_bytes!("../../../../framework/specs/Generality.antt").as_slice(),
        )?;
        for (path, data) in parts.files {
            tree.put(&format!("app/{path}"), data)?;
        }
        tree.files
            .get_mut(Path::new("app/proofs/Lib.antt"))
            .ok_or_else(|| bad("Missing proof module"))?
            .extend_from_slice(format!("\n{}", parts.proofs).as_bytes());
        let inv = &self.registry.invariant;
        let mut invariants = parts.invariants;
        writeln!(
            invariants,
            "
abbrev pub main {{𝓁}} : given.main-given {{𝓁, _}}
main = record {{
  serve = λ now. s7.{inv} now.state;
}}"
        )
        .unwrap();
        tree.put("app/proofs/Invariants.antt", invariants)?;
        Ok(tree)
    }
}
fn literal(value: &str) -> String {
    format!(
        "\"{}\"",
        value
            .chars()
            .flat_map(|c| match c {
                '\'' => "'".chars().collect::<Vec<_>>(),
                _ => c.escape_debug().collect(),
            })
            .collect::<String>()
    )
}

// A single include_str! static above MAX_PROVED_ELEMENTS in the pinned
// compiler cannot be proved. The file remains the canonical document.
// Only its Rattle expression changes, with no I/O at request time.
fn schema_body(mut document: &str) -> String {
    // The limit counts static references as well as payload bytes.
    if document.len() <= 8192 {
        return "{ include_str!(\"openapi.json\").to_string() }".into();
    }
    let mut body = String::from("{\n    let mut document = String::new();\n");
    while !document.is_empty() {
        let cut = document.floor_char_boundary(4096);
        let (part, rest) = document.split_at(cut);
        writeln!(body, "    document.push_str({part:?});").unwrap();
        document = rest;
    }
    body.push_str("    document\n}");
    body
}

impl Generation<'_, '_> {
    fn counters(&mut self) -> Checks<()> {
        let keys = self
            .app
            .handlers()
            .map(|(op, _)| op.operation_id.clone())
            .collect::<BTreeSet<_>>();
        let order = &self.app.registry.evidence_order;
        if keys != order.iter().flatten().cloned().collect::<BTreeSet<_>>()
            || order.iter().flatten().count() != keys.len()
        {
            return Err(bad("Trace must enumerate each handler exactly once"));
        }
        let fields = joined(keys.iter().map(|id| format!("pub entries_{id}: u32")));
        let initial = joined(keys.iter().map(|id| format!("entries_{id}: 0")));
        let values = joined(order.iter().map(|id| {
            id.as_ref()
                .map_or_else(|| "0u32".into(), |id| format!("c.entries_{id}"))
        }));
        let format = " {}".repeat(order.len());
        writeln!(
            self.rt,
            "
#[derive(Clone, Copy)]
pub struct EntryCounts {{ {fields} }}

#[total]
fn empty_counts() -> EntryCounts {{ EntryCounts {{ {initial} }} }}

#[total]
fn count_entry(value: &mut u32) {{
    if *value < 4294967295 {{ *value += 1; }}
}}

#[unconfined]
fn emit(operation: &str, c: EntryCounts) {{
    let _ = writeln!(std::io::stderr(), \"PROVEN_TRACE {{}}{format}\", operation, {values});
}}
"
        )
        .unwrap();
        Ok(())
    }

    fn prepare(&mut self) -> Checks<()> {
        let ir = self.app.ir();
        // Keep HTTP implementation types out of the application's model namespace.
        self.rt
            .push_str("use runtime::{http, router};\nuse std::io;\n");
        if self.trace {
            self.rt.push_str("use std::io::Write;\n")
        }
        let flat = ir.profile == manifest::Profile::FlatV1;
        for op in ir.operations.iter().filter(|o| o.technical) {
            let schema = self.app.openapi()?;
            let document = std::str::from_utf8(&schema)
                .map_err(|_| bad("Invalid OpenAPI document encoding"))?;
            writeln!(
                self.rt,
                "\npub fn {}() -> String {}",
                op.operation_id,
                schema_body(document)
            )
            .unwrap();
        }
        self.rt.push_str(
            "\nfn prepare(index: usize, frame: &runtime::core::Frame) -> Result<ProvenInput, runtime::core::Response> {\n",
        );
        writeln!(
            self.rt,
            "    router::admissible(frame, index < {})?;\n    match index {{",
            ir.operations.len()
        )
        .unwrap();
        for (index, op) in ir.operations.iter().enumerate() {
            let id = &op.operation_id;
            let b = &self.app.registry.operations[id];
            writeln!(
                self.rt,
                "        {index} => {{\n            let x = router::inputs(frame, {}, {flat})?;",
                literal(&op.template)
            )
            .unwrap();
            match b.kind {
                Kind::Handler if flat => writeln!(self.rt,
                    "            Ok(ProvenInput::Endpoint(Command::Call_{id}(candidate_{id}(&x))))").unwrap(),
                Kind::Handler => writeln!(self.rt,
                    "            match decode_args_{id}(&x) {{\n                Some(a) => Ok(ProvenInput::Endpoint(Command::Call_{id}(a))),\n                None => Ok(ProvenInput::Invalid),\n            }}").unwrap(),
                Kind::Constant | Kind::Schema => {
                    let tag = if matches!(b.kind,Kind::Schema) {"Schema"} else {"Constant"};
                    let body = if op.method=="POST" {"x.body.closed(&[])"} else {"x.body.is_absent()"};
                    writeln!(self.rt,"            if x.query.closed(&[]) && x.path.closed(&[]) && {body} {{\n                Ok(ProvenInput::{tag}_{id})\n            }} else {{\n                Ok(ProvenInput::Invalid)\n            }}").unwrap();
                }
            }
            self.rt.push_str("        }\n");
        }
        self.rt
            .push_str("        _ => Ok(ProvenInput::Invalid),\n    }\n}\n\n");
        Ok(())
    }

    fn render(&mut self) -> Checks<()> {
        self.rt.push_str("fn render(effect: ProvenReply) -> runtime::core::Response {\n    match effect {\n        ProvenReply::MissingRoute => runtime::core::error(404, \"route_not_found\"),\n        ProvenReply::Mismatch(get, post) => router::mismatch(get, post),\n        ProvenReply::InvalidInput => runtime::core::invalid(),\n");
        for op in &self.app.ir().operations {
            let id = &op.operation_id;
            match self.app.registry.operations[id].kind {
                Kind::Constant => writeln!(
                    self.rt,
                    "        ProvenReply::Returned_{id}(v) => runtime::core::ok(encode_{}(&v)),",
                    op.ok
                        .as_ref()
                        .ok_or_else(|| bad("Missing constant model"))?
                )
                .unwrap(),
                Kind::Schema => writeln!(
                    self.rt,
                    "        ProvenReply::SchemaResult_{id} => runtime::core::ok({id}()),"
                )
                .unwrap(),
                Kind::Handler => {}
            }
        }
        if self.app.handlers().next().is_some() {
            self.rt.push_str(
                "        ProvenReply::ResultOf(Effect::NoCall) => runtime::core::invalid(),\n",
            );
        }
        for (op, b) in self.app.handlers() {
            let id = &op.operation_id;
            let ignored = if self.app.ir().profile == manifest::Profile::GeneralV1 {
                "_, ".into()
            } else {
                "_, ".repeat(arguments(op).len())
            };
            let decision = if b.outcome.is_some() {
                "o.decision"
            } else {
                "o"
            };
            let model = op.ok.as_ref().ok_or_else(|| bad("Missing result type"))?;
            writeln!(self.rt,"        ProvenReply::ResultOf(Effect::Ran_{id}({ignored}o)) => match {decision} {{\n            {}::{}(body) => runtime::core::ok(encode_{model}(&body)),",b.decision,b.success).unwrap();
            for (code, v) in &b.errors {
                let status = op.errors[code];
                writeln!(
                    self.rt,
                    "            {}::{v} => runtime::core::error({status}, {}),",
                    b.decision,
                    literal(code)
                )
                .unwrap();
            }
            self.rt.push_str("        },\n");
        }
        self.rt.push_str("    }\n}\n\n");
        Ok(())
    }

    fn serve(&mut self, variant: Variant) {
        let (pass, missing, record, emit) = if self.trace {
            let mut select = String::from(
                "        let mut counts = empty_counts();\n        let operation = match index {\n",
            );
            for (index, op) in self.app.ir().operations.iter().enumerate() {
                writeln!(
                    select,
                    "            {index} => {},",
                    literal(&op.operation_id)
                )
                .unwrap();
            }
            select.push_str("            _ => \"-\",\n        };\n");
            (
                ", &mut counts",
                "            emit(\"-\", empty_counts());\n",
                select,
                "        emit(operation, counts);\n",
            )
        } else {
            ("", "", String::new(), "")
        };
        let (flag, commit, pressure) = if variant == Variant::Pressure {
            (
                "        let mut written = false;\n",
                "                    written = true;\n",
                "written",
            )
        } else {
            ("", "", "false")
        };
        writeln!(
            self.rt,
            "#[unconfined]
fn main() -> io::Result<()> {{
    let listener = http::listen()?;
    let mut state = proven_initial();
    'serve: loop {{
        let (mut client, _) = listener.accept()?;
        let Some(frame) = http::receive(&mut client) else {{
{missing}            continue;
        }};
        let method = frame.method.as_bytes();
        let segments = router::labels(&frame);
        let (index, _, _) = proven_select(method, segments.as_slice());
{record}{flag}        let response = match prepare(index, &frame) {{
            Err(reply) => reply,
            Ok(input) => {{
                let outcome = proven_dispatch(state, method, segments.as_slice(), input{pass});
                if outcome.commit {{
                    state = outcome.after;
{commit}                }}
                render(outcome.effect)
            }}
        }};
{emit}        http::send(&mut client, &frame, &response, {pressure});
    }}
}}"
        )
        .unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::schema_body;

    #[test]
    fn embedded_document_uses_bounded_utf8_constants() {
        assert_eq!(
            schema_body(&"a".repeat(8192)),
            "{ include_str!(\"openapi.json\").to_string() }"
        );
        for bytes in [8193, 9999, 10_000] {
            assert_eq!(
                schema_body(&"a".repeat(bytes))
                    .matches("document.push_str")
                    .count(),
                3
            );
        }
        let a = "a".repeat(4095);
        let b = format!("🗳{}", "b".repeat(4092));
        let c = format!("{}'\n\"\\", "c".repeat(1806));
        let document = format!("{a}{b}{c}");
        assert_eq!(document.len(), 10_001);
        assert_eq!(
            schema_body(&document),
            format!(
                "{{\n    let mut document = String::new();\n    document.push_str({a:?});\n    document.push_str({b:?});\n    document.push_str({c:?});\n    document\n}}"
            )
        );
        assert_eq!(
            schema_body(&"z".repeat(3 * 4096))
                .matches("document.push_str")
                .count(),
            3
        );
    }
}
