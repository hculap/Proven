//! Bind the policy formulas to local offers. In particular a refusal
//! carries its independently specified error variant and never a successor.
use super::{model::Row, *};
use serde_json::Value;

impl Row<'_> {
    pub fn offer(&self, r: &str) -> String {
        if self.write {
            format!("(g7-offer-{} {r}.decision {r}.next)", self.id)
        } else {
            format!("(g7-offer-{} {r})", self.id)
        }
    }
    fn literal(&self, parts: &mut Parts) -> Checks<()> {
        let id = self.id;
        let ty = self.response();
        let data = self
            .binding
            .value
            .as_ref()
            .and_then(Value::as_object)
            .ok_or_else(|| bad(format!("Expected a closed constant model on {id}")))?;
        let fields = &self.project.ir().model[ty];
        if data.keys().any(|k| !fields.contains_key(k)) {
            return Err(bad(format!("Unknown field in constant {id}")));
        }
        let mut logical = String::new();
        let mut executable = String::new();
        for (k, t) in fields {
            let v = data.get(k);
            let (logic, rt) = literal(self.project, t, v)
                .ok_or_else(|| bad(format!("Invalid field {id}.{k} in constant model")))?;
            write!(logical, " {k} = {logic};").unwrap();
            write!(executable, " {k}: {rt},").unwrap();
        }
        writeln!(parts.spec,"\nabbrev pub g7-fixed-{id} : {ty}\ng7-fixed-{id} = record {{{logical} }}\n\npub g7-fixed-valid-{id} : G.Conforms D.ty-{ty} (g7-pack-model-{ty} g7-fixed-{id})\ng7-fixed-valid-{id} = (G.value-exact D.ty-{ty} (g7-pack-model-{ty} g7-fixed-{id})).0 refl").unwrap();
        writeln!(parts.rt,"\n#[total]\nfn proven_constant_{id}() -> {ty}\n    ensures {{ result ≡ specs.g7-fixed-{id} }}\n{{\n    {ty} {{{executable} }}\n}}\n\n#[total]\npub fn {id}() -> {ty}\n    ensures {{ result ≡ specs.g7-fixed-{id} }}\n{{\n    proven_constant_{id}()\n}}").unwrap();
        Ok(())
    }

    fn result(&self, out: &mut String) {
        let Self { id, state, .. } = *self;
        let b = self.binding;
        let (extra, after, next) = if self.write {
            (format!("{state} → "), " t", "t")
        } else {
            (String::new(), "", "tt")
        };
        let decision = &b.decision;
        let success = &b.success;
        writeln!(out,"\nabbrev pub g7-offer-{id} : {decision} → {extra}G.Offer g7-app D.key_{id}\ng7-offer-{id} ({success} v){after} = G.accepted ({success} v) {next}").unwrap();
        for variant in b.errors.values() {
            writeln!(out, "g7-offer-{id} {variant}{after} = G.refused {variant}").unwrap();
        }
        if self.write {
            let inv = self.inv;
            writeln!(out,"\npub g7-safe-{id} : (d : {decision}) (t : {state}) → {inv} t\n    → g7-safe-offer D.key_{id} (g7-offer-{id} d t)\ng7-safe-{id} ({success} v) t safe = safe").unwrap();
            for variant in b.errors.values() {
                writeln!(out, "g7-safe-{id} {variant} t safe = tt").unwrap();
            }
        }
    }

    fn success(&self) -> String {
        match self.binding.kind {
            Kind::Constant => format!("g7-fixed-{}", self.id),
            Kind::Schema => "tt".to_string(),
            Kind::Handler => unreachable!(),
        }
    }
    fn model(&self) -> String {
        format!(
            "model_{} {}{}",
            self.id,
            self.with_state(),
            self.model_args("q")
        )
    }
    fn contract(&self) -> String {
        let id = self.id;
        if !matches!(self.binding.kind, Kind::Handler) {
            return format!("G.accepted {} tt ≡ y", self.success());
        }
        let same = if self.write {
            format!(" × Unchanged_{id} s r.next r.decision")
        } else {
            String::new()
        };
        format!(
            "(r : {}) × Rule_{id} {}{} r × ({} ≡ y){same}",
            self.binding.result(),
            self.with_state(),
            self.model_args("q"),
            self.offer("r")
        )
    }

    fn render(&self, out: &mut String) {
        let id = self.id;
        match self.binding.kind {
            Kind::Schema => writeln!(out, "g7-render D.key_{id} v = G.response tt").unwrap(),
            Kind::Constant => writeln!(
                out,
                "g7-render D.key_{id} v = G.response (g7-pack-model-{} v)",
                self.response()
            )
            .unwrap(),
            Kind::Handler => {
                writeln!(
                    out,
                    "g7-render D.key_{id} ({} v) = G.response (g7-pack-model-{} v)",
                    self.binding.success,
                    self.response()
                )
                .unwrap();
                for (error, variant) in &self.binding.errors {
                    writeln!(
                        out,
                        "g7-render D.key_{id} {variant} = G.fault ({}, {})",
                        bytes(error),
                        self.op.errors[error]
                    )
                    .unwrap();
                }
            }
        }
    }

    fn declared(&self, out: &mut String) {
        let Self { id, state, .. } = *self;
        let b = self.binding;
        let (extra, t) = if self.write {
            (format!("(t : {state}) "), " t")
        } else {
            (String::new(), "")
        };
        let k = format!("D.key_{id}");
        let ty = self.response();
        let fields = &self.project.ir().model[ty];
        let exact = if self.general {
            "valid".to_string()
        } else {
            each((0..fields.len()).map(|i| model::term("valid", fields.len(), i)))
        };
        writeln!(out,"\npub g7-declared-{id} : (init : {state}) (d : {}) {extra}→ Reply_{id} d\n    → G.Declared g7-app (g7-spec init) {k} (g7-offer-{id} d{t})\ng7-declared-{id} init ({} v){t} valid = (g7-pack-model-{ty} v, refl, {exact})",b.decision,b.success).unwrap();
        for (i, (error, variant)) in b.errors.iter().enumerate() {
            writeln!(
                out,
                "g7-declared-{id} init {variant}{t} valid = (({}, {}), refl, ({i}, refl))",
                bytes(error),
                self.op.errors[error]
            )
            .unwrap();
        }
    }

    fn local(&self, out: &mut String) {
        let Self { id, state, .. } = *self;
        writeln!(out,"\npub g7-local-{id} : (init : {state}) → G.Local g7-app (g7-spec init) g7-handlers D.key_{id}\ng7-local-{id} init = record {{").unwrap();
        if matches!(self.binding.kind, Kind::Handler) {
            let parameters = format!("{}{}", self.with_state(), self.model_args("q"));
            let valid = format!("{}{}", self.with_inv(), self.bounds("admit.1"));
            let rule = format!("model_rule_{id} {parameters} {valid}");
            let unchanged = if self.write {
                format!(", model_refusal_{id} {parameters} r {valid} rule")
            } else {
                String::new()
            };
            writeln!(out,"  realizes = λ s ok x q admit.\n      let r = {} in\n      let rule = {rule} in\n      (r, rule, refl{unchanged});",self.model()).unwrap();
            let decision = if self.write {
                "h.0.decision h.0.next"
            } else {
                "h.0"
            };
            writeln!(out,"  typed-reply = λ s ok x q admit y h.\n      subst (G.Declared g7-app (g7-spec init) D.key_{id}) h.2\n        (g7-declared-{id} init {decision} (model_reply_{id} {parameters} h.0 {valid} h.1));").unwrap();
            if self.write {
                let antecedent = if self.general {
                    valid.clone()
                } else {
                    "ok".to_string()
                };
                writeln!(out,"  safe-write = λ s ok x q admit d t h.\n      subst (g7-safe-offer D.key_{id}) h.2\n        (g7-safe-{id} h.0.decision h.0.next (preserves_{id} {parameters} h.0 {antecedent} h.1));").unwrap();
            } else {
                writeln!(out, "  safe-write = λ s ok x q admit d t h. tt;").unwrap();
            }
        } else {
            let reply = if self.op.technical {
                "(tt, refl, tt)".to_string()
            } else {
                format!(
                    "(g7-pack-model-{} g7-fixed-{id}, refl, g7-fixed-valid-{id})",
                    self.response()
                )
            };
            writeln!(out,"  realizes = λ s ok x q admit. refl;\n  typed-reply = λ s ok x q admit y h.\n      subst (G.Declared g7-app (g7-spec init) D.key_{id}) h {reply};\n  safe-write = λ s ok x q admit d t h. tt;").unwrap();
        }
        writeln!(out, "}}").unwrap();
    }
}

fn literal(project: &Project, shape: &Shape, v: Option<&Value>) -> Option<(String, String)> {
    match shape {
        Shape::Optional { optional } => match v {
            None => Some(("g7-none".into(), "None".into())),
            Some(x) => literal(project, optional, Some(x))
                .map(|(a, b)| (format!("g7-some ({a})"), format!("Some({b})"))),
        },
        Shape::List { list: element, max } => {
            let xs = v?.as_array()?;
            if xs.len() > usize::from(*max) {
                return None;
            }
            let pairs = xs
                .iter()
                .map(|x| literal(project, element, Some(x)))
                .collect::<Option<Vec<_>>>()?;
            let a = list(pairs.iter().map(|(t, _)| t.clone()));
            let b = pairs
                .into_iter()
                .map(|(_, t)| t)
                .collect::<Vec<_>>()
                .join(", ");
            Some((a, format!("vec![{b}]")))
        }
        Shape::Name(name) => {
            let v = v?;
            let ir = project.ir();
            if let Some(fields) = ir.model.get(name) {
                let data = v.as_object()?;
                if data.keys().any(|k| !fields.contains_key(k)) {
                    return None;
                }
                let mut a = String::new();
                let mut b = String::new();
                for (k, t) in fields {
                    let (l, r) = literal(project, t, data.get(k))?;
                    write!(a, " {k} = {l};").unwrap();
                    write!(b, " {k}: {r},").unwrap();
                }
                return Some((format!("record {{{a} }}"), format!("{name} {{{b} }}")));
            }
            if let Some(options) = ir.enums.get(name) {
                let index = options
                    .iter()
                    .position(|k| Some(k.as_str()) == v.as_str())?;
                return Some((format!("{name}_{index}"), format!("{name}::{name}_{index}")));
            }
            let a = match name.as_str() {
                "bool" => v.as_bool()?.to_string(),
                "string" => {
                    let s = v.as_str()?;
                    if s.len() > 256 {
                        return None;
                    }
                    return Some((bytes(s), format!("\"{}\".to_string()", s.escape_default())));
                }
                "u64" => v.as_u64()?.to_string(),
                "u32" => u32::try_from(v.as_u64()?).ok()?.to_string(),
                "i32" | "i64" => {
                    let n = v.as_i64()?;
                    if name == "i32" {
                        i32::try_from(n).ok()?;
                    }
                    let value = if n < 0 {
                        format!("g7-negsuc {}", n.unsigned_abs() - 1)
                    } else {
                        format!("g7-pos {n}")
                    };
                    return Some((value, n.to_string()));
                }
                _ => {
                    let range = ir.scalar.get(name)?;
                    let n = u32::try_from(v.as_u64()?).ok()?;
                    if !(range.min..=range.max).contains(&n) {
                        return None;
                    }
                    n.to_string()
                }
            };
            Some((a.clone(), a))
        }
    }
}

pub(super) fn emit(project: &Project, parts: &mut Parts) -> Checks<()> {
    let state = project.ir().state.as_deref().unwrap_or("EmptyState");
    let inv = &project.registry.invariant;
    for row in Row::all(project).filter(|r| matches!(r.binding.kind, Kind::Constant)) {
        row.literal(parts)?;
    }
    let out = &mut parts.spec;
    let handlers = || Row::all(project).filter(|r| matches!(r.binding.kind, Kind::Handler));
    if handlers().any(|r| r.write) {
        writeln!(out,"\nabbrev pub g7-safe-offer : (k : D.Key) → G.Offer g7-app k → Type 0\ng7-safe-offer k (G.refused d) = Unit\ng7-safe-offer k (G.accepted d t) = G.SafeOffer {inv} (G.mode g7-app k) t").unwrap();
    }
    for row in handlers() {
        row.result(out)
    }
    writeln!(out, "\nabbrev pub g7-handlers : G.Handlers g7-app").unwrap();
    for row in Row::all(project) {
        let id = row.id;
        let implementation = if matches!(row.binding.kind, Kind::Handler) {
            format!("let r = {} in {}", row.model(), row.offer("r"))
        } else {
            format!("G.accepted {} tt", row.success())
        };
        writeln!(out, "g7-handlers D.key_{id} s q = {implementation}").unwrap();
    }
    writeln!(out,"\nabbrev pub g7-render : (k : D.Key) → g7-outcome k → G.Rendering (G.Value (D.signature k).success)").unwrap();
    for row in Row::all(project) {
        row.render(out)
    }
    writeln!(out,"\nabbrev pub g7-contract : (k : D.Key) → {state} → G.Request g7-app k → G.Offer g7-app k → Type 0").unwrap();
    for row in Row::all(project) {
        writeln!(
            out,
            "g7-contract D.key_{} s q y = {}",
            row.id,
            row.contract()
        )
        .unwrap();
    }
    writeln!(out,"\nabbrev pub g7-spec : {state} → G.Specification g7-app\ng7-spec init = record {{\n  initial = init; invariant = {inv}; inputs = g7-inputs;\n  contract = g7-contract; render = g7-render;\n}}").unwrap();
    for row in handlers() {
        row.declared(out)
    }
    for row in Row::all(project) {
        row.local(out)
    }
    let proofs = each(Row::all(project).map(|row| format!("g7-local-{} init", row.id)));
    writeln!(out,"\npub g7-laws : (init : {state}) → G.Each (G.Local g7-app (g7-spec init) g7-handlers) D.keys\ng7-laws init = {proofs}\n\nabbrev pub G7Instance : {state} → Type 0\nG7Instance init = G.Instance g7-app D.keys (g7-spec init) g7-validator g7-handlers D.plan\n\npub g7-instantiated : (init : {state}) → {inv} init → G7Instance init\ng7-instantiated init ok =\n  G.instantiate g7-app D.keys D.legal (g7-spec init) ok\n      g7-validator g7-checks g7-handlers (g7-laws init) D.plan D.aligned").unwrap();
    Ok(())
}
