//! Relate emitted Rattle types to the profile's dependent domain.
//! The application supplies the local specification and its model proofs.
//! Everything here is computed from its effective declaration and policy.
use super::*;

pub(super) fn term(v: &str, n: usize, index: usize) -> String {
    if n == 1 {
        v.to_owned()
    } else {
        format!("{v}.{index}")
    }
}

pub(super) fn component(v: &str, index: usize) -> String {
    format!("{v}{}.0", ".1".repeat(index))
}

pub(super) fn product(terms: impl IntoIterator<Item = String>) -> String {
    let v = terms.into_iter().collect::<Vec<_>>();
    match v.as_slice() {
        [] => "Unit".into(),
        _ => v.join(" × "),
    }
}
pub(super) fn tuple(terms: impl IntoIterator<Item = String>) -> String {
    let v = terms.into_iter().collect::<Vec<_>>();
    match v.as_slice() {
        [] => "tt".into(),
        [a] => a.clone(),
        _ => format!("({})", v.join(", ")),
    }
}

pub(super) struct Row<'a> {
    pub project: &'a Project<'a>,
    pub op: &'a Operation,
    pub binding: &'a Binding,
    pub id: &'a str,
    pub state: &'a str,
    pub inv: &'a str,
    pub general: bool,
    pub write: bool,
    pub uses_state: bool,
}
impl<'a> Row<'a> {
    pub fn all(project: &'a Project<'a>) -> impl Iterator<Item = Self> {
        project.ir().operations.iter().map(move |op| Self {
            project,
            op,
            binding: &project.registry.operations[&op.operation_id],
            id: &op.operation_id,
            state: project.ir().state.as_deref().unwrap_or("EmptyState"),
            inv: &project.registry.invariant,
            general: project.ir().profile == Profile::GeneralV1,
            write: op.access == Access::Transition,
            uses_state: op.access != Access::None,
        })
    }
    pub fn candidate(&self) -> String {
        let prefix = if self.general { "Args" } else { "Candidate" };
        format!("{prefix}_{}", self.id)
    }
    pub fn args_count(&self) -> usize {
        if self.general {
            1
        } else {
            arguments(self.op).len()
        }
    }
    pub fn args(&self) -> String {
        (0..self.args_count())
            .map(|i| format!("v{i}"))
            .collect::<Vec<_>>()
            .join(" ")
    }
    pub fn params(&self) -> String {
        if self.general {
            return format!("(v0 : Args_{})", self.id);
        }
        arguments(self.op)
            .iter()
            .enumerate()
            .map(|(i, a)| {
                let ty = if a.source == "body" {
                    a.ty.as_str()
                } else {
                    "ℕ"
                };
                format!("(v{i} : {ty})")
            })
            .collect::<Vec<_>>()
            .join(" ")
    }
    pub fn path_order(&self) -> impl DoubleEndedIterator<Item = &str> {
        self.op.segments.iter().filter_map(|s| match s {
            Segment::Parameter(k) => Some(k.as_str()),
            Segment::Literal(_) => None,
        })
    }
    pub fn pack(&self) -> String {
        format!("(g7-pack-{} {})", self.id, self.args())
    }
    pub fn pack_definition(&self, out: &mut String) {
        let id = self.id;
        let args = arguments(self.op);
        let path = each(self.path_order().map(|n| {
            let pos = args
                .iter()
                .position(|a| a.source == "path" && a.name == n)
                .unwrap();
            format!("v{pos}")
        }));
        let query = each(
            args.iter()
                .enumerate()
                .filter(|(_, a)| a.source == "query")
                .map(|(i, _)| format!("v{i}")),
        );
        let body = self.op.body.as_ref().map_or_else(
            || "tt".into(),
            |name| format!("g7-pack-model-{name} v{}", args.len() - 1),
        );
        writeln!(out,"\nabbrev pub g7-pack-{id} : {} → G.Request g7-app D.key_{id}\ng7-pack-{id} {} = record {{ path = {path}; query = {query}; body = {body} }}",self.params(),self.args()).unwrap();
    }
    pub fn model_args(&self, q: &str) -> String {
        if self.general {
            return format!("(g7-unpack-{} {q})", self.id);
        }
        arguments(self.op)
            .iter()
            .map(|a| match a.source {
                "body" => format!("(g7-unpack-model-{} {q}.body)", a.ty),
                "path" => component(
                    &format!("{q}.path"),
                    self.path_order().position(|k| k == a.name).unwrap(),
                ),
                _ => component(
                    &format!("{q}.query"),
                    self.op.query.keys().position(|k| *k == a.name).unwrap(),
                ),
            })
            .collect::<Vec<_>>()
            .join(" ")
    }
    pub fn bounds(&self, h: &str) -> String {
        if self.general {
            return format!("(g7-unpack-valid-{} x q admit)", self.id);
        }
        arguments(self.op)
            .iter()
            .map(|a| match a.source {
                "body" => tuple(
                    (0..self.project.ir().model[&a.ty].len())
                        .map(|i| component(&format!("{h}.2"), i)),
                ),
                "path" => component(
                    &format!("{h}.0"),
                    self.path_order().position(|k| k == a.name).unwrap(),
                ),
                _ => component(
                    &format!("{h}.1"),
                    self.op.query.keys().position(|k| *k == a.name).unwrap(),
                ),
            })
            .collect::<Vec<_>>()
            .join(" ")
    }
    pub fn with_state(&self) -> &'static str {
        if self.uses_state { "s " } else { "" }
    }
    pub fn with_inv(&self) -> &'static str {
        if self.uses_state { "ok " } else { "" }
    }
    pub fn response(&self) -> &str {
        self.op
            .ok
            .as_deref()
            .expect("checked response on a nontechnical operation")
    }
    fn outcome(&self) -> &str {
        match self.binding.kind {
            Kind::Constant => self.response(),
            Kind::Schema => "Unit",
            Kind::Handler => &self.binding.decision,
        }
    }
    fn pre_models(&self, out: &mut String) {
        let Self { id, state, .. } = *self;
        let b = self.binding;
        let fields = &self.project.ir().model[self.response()];
        let body = if self.general {
            let ty = self.response();
            format!("G.Conforms D.ty-{ty} (g7-pack-model-{ty} v)")
        } else {
            product(fields.iter().map(|(name, shape)| match shape {
                Shape::Name(ty) if ty == "bool" => "Unit".into(),
                Shape::Name(ty) if ty == "u32" => format!("(v.{name} ≤ 4294967295)"),
                Shape::Name(ty) => format!("Valid{ty} v.{name}"),
                _ => unreachable!("nested shape in flat declaration"),
            }))
        };
        writeln!(
            out,
            "\nabbrev pub Reply_{id} : {} → Type 0\nReply_{id} ({} v) = {body}",
            b.decision, b.success
        )
        .unwrap();
        for variant in b.errors.values() {
            writeln!(out, "Reply_{id} {variant} = Unit").unwrap();
        }
        if self.write {
            writeln!(out,"\nabbrev pub Unchanged_{id} : {state} → {state} → {} → Type 0\nUnchanged_{id} s t ({} _) = Unit",b.decision,b.success).unwrap();
            for variant in b.errors.values() {
                writeln!(out, "Unchanged_{id} s t {variant} = t ≡ s").unwrap();
            }
        }
    }
}

fn flat_models(project: &Project, out: &mut String) {
    for (name, fields) in &project.ir().model {
        let pack = each(fields.keys().map(|k| format!("x.{k}")));
        let unpack = fields
            .keys()
            .enumerate()
            .map(|(i, k)| format!("{k} = {};", component("x", i)))
            .collect::<Vec<_>>()
            .join(" ");
        writeln!(out,"\nabbrev pub g7-pack-model-{name} : {name} → G.Value D.ty-{name}\ng7-pack-model-{name} x = {pack}\n\nabbrev pub g7-unpack-model-{name} : G.Value D.ty-{name} → {name}\ng7-unpack-model-{name} x = record {{ {unpack} }}").unwrap();
    }
}

pub(super) fn types(project: &Project, parts: &mut Parts) {
    let name = &project.catalogue.crate_name;
    let state = project.ir().state.as_deref().unwrap_or("EmptyState");
    let handlers = project.handlers().next().is_some();
    let mut imports = vec![
        "ProvenInput",
        "Invalid",
        "ProvenReply",
        "MissingRoute",
        "Mismatch",
        "InvalidInput",
        "ProvenStep",
    ]
    .into_iter()
    .map(String::from)
    .collect::<Vec<_>>();
    let mut modes = String::from("    Invalid,\n");
    let mut results =
        String::from("    MissingRoute,\n    Mismatch(bool, bool),\n    InvalidInput,\n");
    if handlers {
        imports.extend(["Endpoint".to_string(), "ResultOf".to_string()]);
        modes.push_str("    Endpoint(Command),\n");
        results.push_str("    ResultOf(Effect),\n");
    }
    let spec = &mut parts.early_spec;
    writeln!(spec, "\nabbrev pub g7-outcome : D.Key → Type 0").unwrap();
    for row in Row::all(project) {
        let id = row.id;
        writeln!(spec, "g7-outcome D.key_{id} = {}", row.outcome()).unwrap();
        match row.binding.kind {
            Kind::Handler => row.pre_models(&mut parts.pre_models),
            Kind::Constant => {
                writeln!(modes, "    Constant_{id},").unwrap();
                writeln!(results, "    Returned_{id}({}),", row.response()).unwrap();
                imports.extend([format!("Constant_{id}"), format!("Returned_{id}")]);
            }
            Kind::Schema => {
                writeln!(modes, "    Schema_{id},").unwrap();
                writeln!(results, "    SchemaResult_{id},").unwrap();
                imports.extend([format!("Schema_{id}"), format!("SchemaResult_{id}")]);
            }
        }
    }
    writeln!(
        parts.spec_prefix,
        "from Rattle.{name}.types use {}",
        imports.join(", ")
    )
    .unwrap();
    let derive = if project.ir().profile == Profile::FlatV1 {
        "Clone, Copy"
    } else {
        "Drop"
    };
    writeln!(parts.rt,"\n#[derive({derive})]\npub enum ProvenInput {{\n{modes}}}\n\n#[derive({derive})]\npub enum ProvenReply {{\n{results}}}\n\n#[derive({derive})]\npub struct ProvenStep {{ pub after: {state}, pub commit: bool, pub effect: ProvenReply }}").unwrap();
    writeln!(spec,"\nabbrev pub g7-app : G.Application\ng7-app = record {{\n  Key = D.Key; catalogue = D.catalogue; Candidate = ProvenInput;\n  State = {state}; Outcome = g7-outcome;\n}}\n").unwrap();
    if project.ir().profile == Profile::FlatV1 {
        flat_models(project, spec);
        for row in Row::all(project).filter(|r| matches!(r.binding.kind, Kind::Handler)) {
            row.pack_definition(spec);
        }
    }
}
