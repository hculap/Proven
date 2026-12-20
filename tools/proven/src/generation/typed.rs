//! The typed, pure part of a program. No sockets or JSON tokens reach handlers.
use super::*;
mod general;

pub(super) struct Generation<'p, 'a> {
    pub(super) app: &'p Project<'a>,
    pub(super) trace: bool,
    pub(super) adapters: String,
    pub rt: String,
    pub(super) spec: String,
    pub(super) early: String,
    types: BTreeSet<String>,
    bindings: BTreeMap<String, Value>,
    mappings: Vec<Value>,
    pub(super) state: String,
}

struct Slot {
    wire: String,
    ty: String,
    argument: String,
}

fn slots(ir: &Ir, op: &Operation) -> Checks<Vec<Slot>> {
    let mut fields = Vec::new();
    for a in arguments(op) {
        if a.source == "body" {
            for (name, t) in &ir.model[&a.ty] {
                let Shape::Name(ty) = t else {
                    return Err(bad("Flat fields must be named scalars"));
                };
                fields.push(Slot {
                    wire: format!("body_{name}"),
                    ty: ty.clone(),
                    argument: format!("r.{name}"),
                });
            }
        } else {
            fields.push(Slot {
                wire: format!("{}_{}", a.source, a.name),
                ty: a.ty,
                argument: a.name,
            })
        }
    }
    Ok(fields)
}

fn product(values: impl IntoIterator<Item = String>) -> String {
    let xs = values.into_iter().collect::<Vec<_>>();
    if xs.is_empty() {
        "Unit".into()
    } else {
        xs.join(" × ")
    }
}

pub(super) fn joined(items: impl IntoIterator<Item = String>) -> String {
    items.into_iter().collect::<Vec<_>>().join(", ")
}

fn math_type(ir: &Ir, ty: &str) -> String {
    if ir.scalar.contains_key(ty) {
        "ℕ".into()
    } else {
        ty.into()
    }
}
fn rattle_type(ir: &Ir, ty: &str) -> String {
    ir.scalar.get(ty).map(|s| &s.base[..]).unwrap_or(ty).into()
}

impl<'p, 'a> Generation<'p, 'a> {
    pub fn new(app: &'p Project<'a>) -> Self {
        Self {
            app,
            adapters: String::new(),
            trace: false,
            rt: "#![targets(\"x86_64-linux\")]\n\n".into(),
            spec: String::new(),
            early: String::new(),
            state: app
                .ir()
                .state
                .clone()
                .unwrap_or_else(|| "EmptyState".into()),
            types: BTreeSet::new(),
            bindings: BTreeMap::new(),
            mappings: Vec::new(),
        }
    }

    fn import(&mut self, ty: &str) -> Checks<()> {
        if !self.types.insert(ty.into()) {
            return Err(bad(format!("Two bindings introduce {ty}")));
        }
        Ok(())
    }

    pub(super) fn append_file(&mut self, path: &str, logic: bool) -> Checks<()> {
        let data = text(self.app.root, path)?;
        let (target, dst) = if logic {
            ("app/specs/Lib.antt", &mut self.spec)
        } else {
            ("app/src/main.rt", &mut self.rt)
        };
        let start = dst.len();
        dst.push_str(&data);
        let end = dst.len();
        dst.push('\n');
        self.mappings
            .push(json!({"source":Span::from_bytes(path,&data,0..data.len()),
            "generated":Span::from_bytes(target,dst,start..end),"sha256":digest(data.as_bytes())}));
        Ok(())
    }

    pub(super) fn witness_module(&mut self) -> Checks<String> {
        let path = "tests/caller.rt";
        let source = text(self.app.root, path)?;
        let mut tests = String::from("use crate::*;\n\n");
        tests.push_str(&self.adapters);
        let start = tests.len();
        tests.push_str(&source);
        self.mappings.push(json!({
            "source": Span::from_bytes(path, &source, 0..source.len()),
            "generated": Span::from_bytes("app/src/witnesses.rt", &tests, start..tests.len()),
            "sha256": digest(source.as_bytes()),
        }));
        Ok(tests)
    }

    fn models(&mut self) -> Checks<()> {
        let ir = self.app.ir();
        self.import(&self.state.clone())?;
        self.append_file(&format!("state/{}.rt", self.state), false)?;
        let owns_data = ir.profile == manifest::Profile::GeneralV1;
        let derive = if owns_data {
            "Clone, Drop"
        } else {
            "Clone, Copy"
        };
        for (name, labels) in &ir.enums {
            self.import(name)?;
            writeln!(self.rt, "#[derive(Clone, Copy)]\npub enum {name} {{").unwrap();
            for index in 0..labels.len() {
                self.import(&format!("{name}_{index}"))?;
                writeln!(self.rt, "    {name}_{index},").unwrap();
            }
            self.rt.push_str("}\n\n");
        }
        for (name, fields) in &ir.model {
            self.import(name)?;
            writeln!(self.rt, "#[derive({derive})]\npub struct {name} {{").unwrap();
            for (field, shape) in fields {
                writeln!(self.rt, "    pub {field}: {},", wire::field_type(ir, shape)).unwrap();
            }
            self.rt.push_str("}\n\n");
        }
        for (op, b) in self.app.handlers() {
            self.import(&b.decision)?;
            self.import(&b.success)?;
            let ok = op
                .ok
                .as_ref()
                .ok_or_else(|| bad("Handler without a typed response"))?;
            writeln!(
                self.rt,
                "#[derive({derive})]\npub enum {} {{\n    {}({ok}),",
                b.decision, b.success
            )
            .unwrap();
            for v in b.errors.values() {
                self.import(v)?;
                writeln!(self.rt, "    {v},").unwrap();
            }
            self.rt.push_str("}\n\n");
            if let Some(name) = &b.outcome {
                self.import(name)?;
                writeln!(
                    self.rt,
                    "#[derive({derive})]\npub struct {name} {{ pub decision: {}, pub next: {} }}\n",
                    b.decision, self.state
                )
                .unwrap();
            }
        }
        Ok(())
    }

    fn schemas(&mut self) -> Checks<()> {
        for name in [
            "Field",
            "Missing",
            "InvalidField",
            "Number",
            "Command",
            "Effect",
            "Transition",
            "NoCall",
        ] {
            self.import(name)?
        }
        self.rt.push_str(
            "#[derive(Clone, Copy)]\npub enum Field { Missing, InvalidField, Number(u32) }\n\n",
        );
        let ir = self.app.ir();
        let mut command = String::from("#[derive(Clone, Copy)]\npub enum Command {\n");
        let mut effect = String::from("#[derive(Clone, Copy)]\npub enum Effect {\n    NoCall,\n");
        for (op, b) in self.app.handlers() {
            let id = &op.operation_id;
            for x in ["Candidate", "Checked", "Bad", "Accept", "Call", "Ran"] {
                self.import(&format!("{x}_{id}"))?
            }
            writeln!(
                self.rt,
                "#[derive(Clone, Copy)]\npub struct Candidate_{id} {{\n    pub closed: bool,"
            )
            .unwrap();
            for field in slots(ir, op)? {
                writeln!(self.rt, "    pub {}: Field,", field.wire).unwrap()
            }
            let types = arguments(op)
                .iter()
                .map(|a| rattle_type(ir, &a.ty))
                .collect::<Vec<_>>();
            writeln!(self.rt,"}}\n\n#[derive(Clone, Copy)]\npub enum Checked_{id} {{ Bad_{id}, Accept_{id}({}) }}\n",types.join(", ")).unwrap();
            writeln!(command, "    Call_{id}(Candidate_{id}),").unwrap();
            writeln!(
                effect,
                "    Ran_{id}({}, {}),",
                types.join(", "),
                b.result()
            )
            .unwrap();
        }
        writeln!(self.rt,"{command}}}\n\n{effect}}}\n\n#[derive(Clone, Copy)]\npub struct Transition {{ pub after: {}, pub commit: bool, pub effect: Effect }}\n",self.state).unwrap();
        self.imports();
        for (name, ty) in &ir.scalar {
            writeln!(
                self.spec,
                "abbrev pub Valid{name} : ℕ → Type 0\nValid{name} v = ({} ≤ v) × (v ≤ {})\n",
                ty.min, ty.max
            )
            .unwrap();
            writeln!(self.spec,"abbrev pub Admitted{name} : Field → Type 0\nAdmitted{name} Missing = ⊥\nAdmitted{name} InvalidField = ⊥\nAdmitted{name} (Number n) = Valid{name} n\n").unwrap();
        }
        let bodies = self
            .app
            .handlers()
            .filter_map(|(o, _)| o.body.as_ref())
            .collect::<BTreeSet<_>>();
        for name in bodies {
            let tests = slots_for_body(&ir.model[name])?;
            writeln!(
                self.spec,
                "abbrev pub Valid{name} : {name} → Type 0\nValid{name} r = {tests}\n"
            )
            .unwrap();
        }
        self.append_file("specs/Contract.antt", true)?;
        Ok(())
    }

    fn imports(&mut self) {
        writeln!(self.spec,"from Prim.Native.Nat use ℕ, ◌+◌, ◌<◌, ◌≤◌\nfrom std.Logic use inl, inr, ◌⊎◌, ◌≢◌\nfrom std.Path use ◌≡◌, subst, sym, refl\nfrom std.Bool use Bool, false, true\nfrom std.List use List, [], ◌∷◌\nfrom Rattle.{}.types use {}\n",self.app.catalogue.crate_name,joined(self.types.clone())).unwrap();
        self.spec.push_str(&self.early);
    }

    fn handler(&mut self, op: &Operation, b: &Binding) -> Checks<()> {
        let ir = self.app.ir();
        let id = &op.operation_id;
        let args = arguments(op);
        let path = format!("bodies/{id}.rt");
        let mut protected = self.app.catalogue.reserved.clone();
        protected.extend(self.app.catalogue.properties.keys().cloned());
        protected.extend(args.iter().map(|a| a.name.clone()));
        let body = text(self.app.root, &path)?;
        let general = ir.profile == manifest::Profile::GeneralV1;
        if general {
            protected.insert("a".to_string());
        }
        protected.insert("counters".to_string());
        body::check(&path, &body, &protected)?;
        let start = self.rt.len();
        let params = joined(
            args.iter()
                .map(|a| format!("{}: {}", a.name, rattle_type(ir, &a.ty))),
        );
        let instrumentation = if self.trace {
            ", counters: &mut EntryCounts"
        } else {
            ""
        };
        let forwarding = if general {
            let stateful = op.access != Access::None;
            let state = if stateful {
                format!("s: {}, ", self.state)
            } else {
                String::new()
            };
            writeln!(
                self.rt,
                "#[total]\npub fn {id}({state}a: &Args_{id}{instrumentation}) -> {}",
                b.result()
            )
            .unwrap();
            if stateful {
                writeln!(
                    self.rt,
                    "    requires stock {{ specs.{} s }}",
                    self.app.registry.invariant
                )
                .unwrap();
            }
            writeln!(
                self.rt,
                "    requires args {{ specs.ValidArgs_{id} a.now }}"
            )
            .unwrap();
            if stateful { "s, a".into() } else { "a".into() }
        } else {
            writeln!(
            self.rt,
            "#[total]\npub fn {id}(s: {}, {params}{instrumentation}) -> {}\n    requires stock {{ specs.{} s }}",
            self.state,
            b.result(),
            self.app.registry.invariant
        )
        .unwrap();
            for a in &args {
                writeln!(
                    self.rt,
                    "    requires arg_{} {{ specs.Valid{} {} }}",
                    a.name, a.ty, a.name
                )
                .unwrap();
            }
            format!("s, {}", joined(args.iter().map(|a| a.name.clone())))
        };
        let mut clauses = Vec::new();
        for c in &b.clauses {
            let from = self.rt.len();
            writeln!(
                self.rt,
                "    ensures {} {{ specs.{} }}",
                c.id,
                if general {
                    std::iter::once(c.predicate.as_str())
                        .chain(
                            c.args
                                .iter()
                                .map(|x| if x == "a" { "a.now" } else { x.as_str() }),
                        )
                        .collect::<Vec<_>>()
                        .join(" ")
                } else {
                    c.expression()
                }
            )
            .unwrap();
            clauses.push(json!({"clause":c,"generated":self.at(from)}));
        }
        let header = self.at(start);
        if self.trace {
            let signature = self.rt[start..].replace(instrumentation, "");
            writeln!(self.adapters,"{signature}{{\n    let mut counts = empty_counts();\n    super::{id}({forwarding}, &mut counts)\n}}\n").unwrap();
            writeln!(self.rt, "{{\n    count_entry(&mut counters.entries_{id});").unwrap();
        }
        let pre = self.rt.clone();
        self.append_file(&path, false)?;
        body::assembled(&format!("{pre}{body}\n"), &self.rt, "app/src/main.rt")?;
        if self.trace {
            self.rt.push_str("}\n\n");
        }
        self.bindings.insert(id.clone(),json!({"operationId":id,"symbol":op.symbol,"clauses":clauses,"header":header,"body":self.mappings.last(),"binding":b,"access":op.access,"claims":op.claims}));
        Ok(())
    }

    fn at(&self, start: usize) -> Span {
        Span::from_bytes("app/src/main.rt", &self.rt, start..self.rt.len())
    }

    fn validator(&mut self, op: &Operation) -> Checks<()> {
        let id = &op.operation_id;
        let ir = self.app.ir();
        let args = arguments(op);
        let fields = slots(ir, op)?;
        let closed = String::from("(c.closed ≡ true)");
        let ready = product(
            std::iter::once(closed.clone()).chain(
                fields
                    .iter()
                    .map(|f| format!("Admitted{} c.{}", f.ty, f.wire)),
            ),
        );
        let input = product(
            std::iter::once(closed)
                .chain(
                    fields
                        .iter()
                        .map(|f| format!("(c.{} ≡ Number {})", f.wire, f.argument)),
                )
                .chain(args.iter().map(|a| format!("Valid{} {}", a.ty, a.name))),
        );
        let names = args
            .iter()
            .map(|a| a.name.clone())
            .collect::<Vec<_>>()
            .join(" ");
        let types = args
            .iter()
            .map(|a| math_type(ir, &a.ty))
            .collect::<Vec<_>>()
            .join(" → ");
        writeln!(self.spec,"abbrev pub Ready_{id} : Candidate_{id} → Type 0\nReady_{id} c = {ready}\n\nabbrev pub Input_{id} : Candidate_{id} → {types} → Type 0\nInput_{id} c {names} = {input}\n\nabbrev pub Validation_{id} : Candidate_{id} → Checked_{id} → Type 0\nValidation_{id} c (Accept_{id} {names}) = Input_{id} c {names}\nValidation_{id} c Bad_{id} = Ready_{id} c → ⊥\n").unwrap();
        let start = self.rt.len();
        let reject = format!("return Checked_{id}::Bad_{id};");
        writeln!(self.rt,"#[total]\npub fn validate_{id}(c: Candidate_{id}) -> Checked_{id}\n    ensures input {{ specs.Validation_{id} c result }}\n{{\n    if !c.closed {{ {reject} }}").unwrap();
        for f in &fields {
            let scalar = ir
                .scalar
                .get(&f.ty)
                .ok_or_else(|| bad("An unbound input lacks an independent scalar predicate"))?;
            let field = &f.wire;
            writeln!(
                self.rt,
                "    let Field::Number({field}) = c.{field} else {{ {reject} }};"
            )
            .unwrap();
            if scalar.min != 0 {
                writeln!(self.rt, "    if {field} < {} {{ {reject} }}", scalar.min).unwrap()
            }
            if scalar.max != u32::MAX {
                writeln!(self.rt, "    if {field} > {} {{ {reject} }}", scalar.max).unwrap()
            }
        }
        let actual = joined(args.iter().map(|a| {
            if a.source == "body" {
                format!(
                    "{} {{ {} }}",
                    a.ty,
                    joined(ir.model[&a.ty].keys().map(|k| format!("{k}: body_{k}")))
                )
            } else {
                format!("{}_{}", a.source, a.name)
            }
        }));
        writeln!(self.rt, "    Checked_{id}::Accept_{id}({actual})\n}}\n").unwrap();
        self.bindings.get_mut(id).unwrap()["validation"] = json!(Span::from_bytes(
            "app/src/main.rt",
            &self.rt,
            start..self.rt.len()
        ));
        Ok(())
    }

    fn edge(&mut self, op: &Operation, b: &Binding) -> Checks<()> {
        let id = &op.operation_id;
        let s = &self.state;
        let args = arguments(op);
        let names = args
            .iter()
            .map(|a| a.name.clone())
            .collect::<Vec<_>>()
            .join(" ");
        let types = args
            .iter()
            .map(|a| math_type(self.app.ir(), &a.ty))
            .collect::<Vec<_>>()
            .join(" → ");
        let rule = product(
            b.clauses
                .iter()
                .filter(|c| !c.consequence)
                .map(Clause::expression),
        );
        writeln!(self.spec,"abbrev pub Rule_{id} : {s} → {types} → {} → Type 0\nRule_{id} s {names} result = {rule}\n",b.result()).unwrap();
        let same = if b.outcome.is_some() {
            writeln!(
                self.spec,
                "abbrev pub Commit_{id} : {} → Bool → Type 0\nCommit_{id} ({} _) w = w ≡ true",
                b.decision, b.success
            )
            .unwrap();
            for v in b.errors.values() {
                writeln!(self.spec, "Commit_{id} {v} w = w ≡ false").unwrap()
            }
            format!("(t ≡ result.next) × Commit_{id} result.decision w")
        } else {
            "(t ≡ s) × (w ≡ false)".into()
        };
        writeln!(self.spec,"\nabbrev pub Edge_{id} : {s} → Candidate_{id} → Effect → {s} → Bool → Type 0\nEdge_{id} s c NoCall t w = (Ready_{id} c → ⊥) × (t ≡ s) × (w ≡ false)\nEdge_{id} s c (Ran_{id} {names} result) t w = Input_{id} c {names} × Rule_{id} s {names} result × {same}").unwrap();
        for other in self.others(op) {
            writeln!(self.spec, "Edge_{id} s c ({other}) t w = ⊥").unwrap()
        }
        self.spec.push('\n');
        Ok(())
    }

    fn others(&self, op: &Operation) -> Vec<String> {
        self.app
            .handlers()
            .filter(|(o, _)| o.operation_id != op.operation_id)
            .map(|(o, _)| {
                format!(
                    "Ran_{}{}",
                    o.operation_id,
                    " _".repeat(if self.app.ir().profile == manifest::Profile::GeneralV1 {
                        2
                    } else {
                        1 + arguments(o).len()
                    })
                )
            })
            .collect()
    }

    fn dispatcher(&mut self) {
        let s = &self.state;
        let inv = &self.app.registry.invariant;
        writeln!(
            self.spec,
            "abbrev pub Step : {s} → Command → Transition → Type 0"
        )
        .unwrap();
        let instrumentation = if self.trace {
            ", counters: &mut EntryCounts"
        } else {
            ""
        };
        let pass = if self.trace { ", counters" } else { "" };
        let signature = self.rt.len();
        writeln!(self.rt,"#[total]\npub fn dispatch(s: {s}, cmd: Command{instrumentation}) -> Transition\n    requires stock {{ specs.{inv} s }}\n    ensures step {{ specs.Step s cmd result }}\n    ensures valid {{ specs.{inv} result.after }}\n{{\n    match cmd {{").unwrap();
        if self.trace {
            let header = self.rt[signature..]
                .strip_suffix("    match cmd {\n")
                .unwrap()
                .replace(instrumentation, "");
            writeln!(self.adapters,"{header}    let mut counts = empty_counts();\n    super::dispatch(s, cmd, &mut counts)\n}}\n").unwrap();
        }
        for (op, b) in self.app.handlers() {
            let id = &op.operation_id;
            let names = joined(arguments(op).into_iter().map(|a| a.name));
            writeln!(
                self.spec,
                "Step s (Call_{id} c) o = Edge_{id} s c o.effect o.after o.commit"
            )
            .unwrap();
            writeln!(self.rt,"        Command::Call_{id}(c) => match validate_{id}(c) {{\n            Checked_{id}::Bad_{id} => Transition {{ after: s, commit: false, effect: Effect::NoCall }},\n            Checked_{id}::Accept_{id}({names}) => {{").unwrap();
            let start = self.rt.len();
            writeln!(self.rt, "                let o = {id}(s, {names}{pass});").unwrap();
            let call = self.at(start);
            let (after, commit) = if b.outcome.is_some() {
                writeln!(self.rt,"                let commit = match o.decision {{\n                    {}::{}(_) => true,\n                    _ => false,\n                }};",b.decision,b.success).unwrap();
                ("o.next", "commit")
            } else {
                ("s", "false")
            };
            writeln!(self.rt,"                Transition {{ after: {after}, commit: {commit}, effect: Effect::Ran_{id}({names}, o) }}\n            }}\n        }},").unwrap();
            self.bindings.get_mut(id).unwrap()["dispatch"] = json!({"call":call,"arguments":format!("s, {names}"),"after":after,"commit":commit,"edge":format!("Edge_{id}")});
        }
        self.rt.push_str("    }\n}\n\n");
        self.spec.push('\n');
    }

    fn preservation(&mut self) -> Checks<()> {
        let general = self.app.ir().profile == manifest::Profile::GeneralV1;
        if self.app.handlers().any(|(_, b)| b.outcome.is_some()) {
            self.append_file("specs/Preservation.antt", true)?;
        }
        let candidate = if general { "Args" } else { "Candidate" };
        let s = &self.state;
        let inv = &self.app.registry.invariant;
        for (op, b) in self.app.handlers() {
            let id = &op.operation_id;
            let names = if general {
                String::from("a")
            } else {
                arguments(op)
                    .into_iter()
                    .map(|a| a.name)
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            let derive = if b.outcome.is_some() {
                let argument_proof = if general { " step.0.1" } else { "" };
                format!("(preserves_{id} s {names} result valid{argument_proof} step.1)")
            } else {
                "valid".into()
            };
            writeln!(self.spec,"pub preserve_edge_{id} : (s : {s}) (c : {candidate}_{id}) (e : Effect) (t : {s}) (w : Bool) → {inv} s → Edge_{id} s c e t w → {inv} t\npreserve_edge_{id} s c NoCall t w valid step = subst {inv} (sym step.1) valid\npreserve_edge_{id} s c (Ran_{id} {names} result) t w valid step = subst {inv} (sym step.2) {derive}").unwrap();
            for other in self.others(op) {
                writeln!(
                    self.spec,
                    "preserve_edge_{id} s c ({other}) t w valid step = absurd step"
                )
                .unwrap()
            }
            self.spec.push('\n');
        }
        writeln!(self.spec,"pub preserves : (s : {s}) (cmd : Command) (o : Transition) → {inv} s → Step s cmd o → {inv} o.after").unwrap();
        for (op, _) in self.app.handlers() {
            let id = &op.operation_id;
            writeln!(
                self.spec,
                "preserves s (Call_{id} c) o = preserve_edge_{id} s c o.effect o.after o.commit"
            )
            .unwrap();
        }
        writeln!(self.spec,"
abbrev pub Run : {s} → List (Command × Transition) → {s} → Type 0
Run s [] t = t ≡ s
Run s (pair ∷ xs) t = Step s pair.0 pair.1 × Run pair.1.after xs t

abbrev pub History : Type 0
History = (s t : {s}) (xs : List (Command × Transition)) → {inv} s → Run s xs t → {inv} t

pub history : History
history s t [] valid eq = subst {inv} (sym eq) valid
history s t (pair ∷ xs) valid chain = history pair.1.after t xs (preserves s pair.0 pair.1 valid chain.0) chain.1").unwrap();
        Ok(())
    }

    pub fn typed(&mut self) -> Checks<()> {
        self.models()?;
        if self.app.ir().profile == manifest::Profile::GeneralV1 {
            return self.general();
        }
        self.schemas()?;
        for (op, b) in self.app.handlers() {
            self.handler(op, b)?;
            self.validator(op)?;
            self.edge(op, b)?;
        }
        self.dispatcher();
        self.preservation()?;
        self.append_file("specs/Witnesses.antt", true)?;
        Ok(())
    }

    pub fn finish(mut self, linked: bool) -> Checks<Tree> {
        let mut tree = Tree::default();
        for op in &self.app.ir().operations {
            if !self.bindings.contains_key(&op.operation_id) {
                let b = &self.app.registry.operations[&op.operation_id];
                self.bindings.insert(op.operation_id.clone(),json!({"operationId":op.operation_id,"binding":b,"symbol":op.symbol,"access":op.access,"claims":op.claims}));
            }
        }
        // The server appends generated certificates to this module after
        // finish(). Map only the exact application bytes that we import.
        let proof = text(self.app.root, "proofs/Lib.antt")?;
        self.mappings.push(json!({
            "source": Span::from_bytes("proofs/Lib.antt", &proof, 0..proof.len()),
            "generated": Span::from_bytes("app/proofs/Lib.antt", &proof, 0..proof.len()),
            "sha256": digest(proof.as_bytes()),
        }));
        tree.save("ir.json", self.app.ir())?;
        tree.save(
            "sources.json",
            &json!({"declaration":self.app.declaration.sources,"assembly":self.mappings}),
        )?;
        tree.save("bindings.json", &self.bindings)?;
        let schema = self.app.openapi()?;
        tree.put("openapi.json", schema.clone())?;
        tree.put("app/src/openapi.json", schema)?;
        tree.put("app/src/main.rt", self.rt)?;
        tree.put("app/specs/Lib.antt", self.spec)?;
        tree.put("app/proofs/Lib.antt", proof)?;
        let name = &self.app.catalogue.crate_name;
        let extra = if linked { ", \"//runtime\"" } else { "" };
        tree.put("app/BUILD.bazel",format!("load(\"@rattle//bazel:rules.bzl\", \"rattle_binary\", \"rattle_test\")\n\nrattle_binary(\n    name = \"{name}\",\n    deps = [\"@rattle//library/std\"{extra}],\n)\n\nrattle_test(name = \"{name}_test\", crate = \":{name}\", size = \"small\")\n"))?;
        Ok(tree)
    }
}

fn slots_for_body(fields: &Fields) -> Checks<String> {
    let tests = fields
        .iter()
        .map(|(field, shape)| {
            let Shape::Name(ty) = shape else {
                return Err(bad("Fields must have a validation predicate"));
            };
            Ok(format!("Valid{ty} r.{field}"))
        })
        .collect::<Checks<Vec<_>>>()?;
    Ok(product(tests))
}
