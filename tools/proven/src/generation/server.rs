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
        let mut g = Generation::new(self);
        g.trace = variant == Variant::Counts;
        g.typed()?;
        let mut tests = String::from("use crate::*;\n\n");
        tests.push_str(&g.adapters);
        tests.push_str(&text(self.root, "tests/caller.rt")?);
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
        let name = &self.catalogue.crate_name;
        let inv = &self.registry.invariant;
        tree.put(
            "app/proofs/Invariants.antt",
            format!(
                "from RattleGenerated.Prelude use ThisTarget
mod invariants ⦃this_target : ThisTarget⦄ where

from Rattle.{name}.crate.given use main-given
from Rattle.{name}.specs use {inv}

abbrev pub main {{𝓁}} : main-given {{𝓁, _}}
main = record {{
  serve = λ now. {inv} now.state;
}}
"
            ),
        )?;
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
        self.rt.push_str(
            "use runtime::core::{Response, Frame};\nuse runtime::{http, router};\nuse std::io;\n",
        );
        if self.trace {
            self.rt.push_str("use std::io::Write;\n")
        }
        let flat = ir.profile == manifest::Profile::FlatV1;
        for op in &ir.operations {
            let id = &op.operation_id;
            let b = &self.app.registry.operations[id];
            match b.kind {
                Kind::Constant => {
                    let value = b.value.as_ref().ok_or_else(|| bad("Missing constant"))?;
                    let ty = op.ok.as_deref().ok_or_else(|| bad("Missing model"))?;
                    let data = value
                        .as_object()
                        .ok_or_else(|| bad("Constant must be a closed typed value"))?;
                    let fields = data
                        .iter()
                        .map(|(k, v)| match v {
                            Value::Bool(_) | Value::Number(_) => Ok(format!("{k}: {v}")),
                            Value::String(s) => Ok(format!("{k}: {}.to_string()", literal(s))),
                            _ => Err(bad("Use a typed handler for composite constants")),
                        })
                        .collect::<Checks<Vec<_>>>()?;
                    writeln!(
                        self.rt,
                        "\n#[total]\npub fn {id}() -> {ty} {{ {ty} {{ {} }} }}",
                        fields.join(", ")
                    )
                    .unwrap();
                }
                Kind::Schema => writeln!(
                    self.rt,
                    "\npub fn {id}() -> String {{ include_str!(\"openapi.json\").to_string() }}"
                )
                .unwrap(),
                Kind::Handler => {}
            }
        }
        self.rt.push_str("\nfn prepare(index: usize, frame: &Frame) -> Result<Command, Response> {\n    match index {\n");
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
                Kind::Handler => writeln!(
                    self.rt,
                    "            Ok(Command::Call_{id}(candidate_{id}(&x)))"
                )
                .unwrap(),
                Kind::Constant | Kind::Schema => {
                    let reply = if matches!(b.kind, Kind::Schema) {
                        format!("{id}()")
                    } else {
                        format!("encode_{}(&{id}())", op.ok.as_ref().unwrap())
                    };
                    writeln!(self.rt,"            if !x.query.closed(&[]) || !x.path.closed(&[]) || !x.body.is_absent() {{\n                return Err(runtime::core::invalid());\n            }}\n            Err(runtime::core::ok({reply}))").unwrap();
                }
            }
            self.rt.push_str("        }\n");
        }
        self.rt.push_str(
            "        _ => Err(runtime::core::error(404, \"route_not_found\")),\n    }\n}\n\n",
        );
        Ok(())
    }

    fn render(&mut self) -> Checks<()> {
        self.rt.push_str("fn render(effect: Effect) -> Response {\n    match effect {\n        Effect::NoCall => runtime::core::invalid(),\n");
        for (op, b) in self.app.handlers() {
            let id = &op.operation_id;
            let ignored = "_, ".repeat(arguments(op).len());
            let decision = if b.outcome.is_some() {
                "o.decision"
            } else {
                "o"
            };
            let model = op.ok.as_ref().ok_or_else(|| bad("Missing result type"))?;
            writeln!(self.rt,"        Effect::Ran_{id}({ignored}o) => match {decision} {{\n            {}::{}(body) => runtime::core::ok(encode_{model}(&body)),",b.decision,b.success).unwrap();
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
            self.rt.push_str("        },\n")
        }
        self.rt.push_str("    }\n}\n\n");
        Ok(())
    }

    fn serve(&mut self, variant: Variant) {
        let ir = self.app.ir();
        let routes = joined(
            ir.operations
                .iter()
                .map(|op| format!("({}, {})", literal(&op.method), literal(&op.template))),
        );
        let (pass, missing, record, emit) = if self.trace {
            let mut select = String::from(
                "        let mut counts = empty_counts();\n        let operation = match &selected {\n",
            );
            for (index, op) in ir.operations.iter().enumerate() {
                writeln!(
                    select,
                    "            Ok({index}) => {},",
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
                "                        written = true;\n",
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
    let routes = [{routes}];
    let mut state = initial();
    'serve: loop {{
        let (mut client, _) = listener.accept()?;
        let Some(frame) = http::receive(&mut client) else {{
{missing}            continue;
        }};
        let selected = router::select(&frame, &routes);
{record}{flag}        let response = match selected {{
            Err(reply) => reply,
            Ok(index) => match prepare(index, &frame) {{
                Err(reply) => reply,
                Ok(command) => {{
                    let outcome = dispatch(state, command{pass});
                    if outcome.commit {{
                        state = outcome.after;
{commit}                    }}
                    render(outcome.effect)
                }}
            }},
        }};
{emit}        http::send(&mut client, &frame, &response, {pressure});
    }}
}}"
        )
        .unwrap();
    }
}
