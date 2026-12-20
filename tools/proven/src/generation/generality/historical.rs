//! Replay the authenticated predecessor, including the old command type,
//! independent formulas, models and concrete rows. The larger declaration
//! receives separate copies of every unchanged obligation. The adapter is
//! responsible for authenticating predecessor files and policy revisions.
use super::super::{text, typed::Generation};
use super::{model::Row, *};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

fn unchanged<A: PartialEq>(old: &BTreeMap<String, A>, new: &BTreeMap<String, A>) -> bool {
    old.iter().all(|(k, v)| new.get(k) == Some(v))
}

fn predecessor<'a>(old: &Project, new: &'a Project) -> Checks<&'a str> {
    let a = old.ir();
    let b = new.ir();
    if a.state != b.state
        || a.profile != b.profile
        || a.wire != b.wire
        || a.format != b.format
        || old.catalogue.crate_name != new.catalogue.crate_name
        || old.registry.invariant != new.registry.invariant
        || !unchanged(&a.model, &b.model)
        || !unchanged(&a.scalar, &b.scalar)
        || !unchanged(&a.enums, &b.enums)
        || !unchanged(&old.catalogue.contracts, &new.catalogue.contracts)
        || !old.catalogue.reserved.is_subset(&new.catalogue.reserved)
    {
        return Err(bad(
            "G7 extension changed predecessor state, profile, invariant or a prior definition",
        ));
    }
    let state = a.state.as_deref().unwrap_or("EmptyState");
    let file = format!("state/{state}.rt");
    if text(old.root, &file)? != text(new.root, &file)? {
        return Err(bad(
            "G7 extension requires the same state and initialization",
        ));
    }
    let old_ops = a
        .operations
        .iter()
        .map(|o| o.operation_id.as_str())
        .collect::<BTreeSet<_>>();
    let inserts = b
        .operations
        .iter()
        .filter(|o| !old_ops.contains(o.operation_id.as_str()))
        .collect::<Vec<_>>();
    if inserts.len() != 1 || b.operations.len() != a.operations.len() + 1 {
        return Err(bad(
            "G7 requires one authenticated predecessor for each insertion",
        ));
    }
    let fresh = inserts[0].operation_id.as_str();
    if a.operations
        .iter()
        .ne(b.operations.iter().filter(|o| o.operation_id != fresh))
    {
        return Err(bad("G7 extension changed an existing operation"));
    }
    for id in old_ops {
        let p = &old.registry.operations[id];
        let q = &new.registry.operations[id];
        if std::mem::discriminant(&p.kind) != std::mem::discriminant(&q.kind)
            || p.value != q.value
            || p.decision != q.decision
            || p.success != q.success
            || p.errors != q.errors
            || p.outcome != q.outcome
            || json!(&p.clauses) != json!(&q.clauses)
        {
            return Err(bad(format!("G7 extension changed the binding of {id}")));
        }
    }
    Ok(fresh)
}

fn old_types(project: &Project) -> String {
    let mut out = String::new();
    let handlers = || Row::all(project).filter(|r| matches!(r.binding.kind, Kind::Handler));
    let calls = handlers().next().is_some();
    writeln!(
        out,
        "pub data ProvenKey : Type 0 where\n  NoBinding : ProvenKey"
    )
    .unwrap();
    for row in Row::all(project) {
        writeln!(out, "  At_{} : ProvenKey", row.id).unwrap();
    }
    if calls {
        writeln!(out, "\npub data Command : Type 0 where").unwrap();
        for row in handlers() {
            writeln!(out, "  Call_{} : {} → Command", row.id, row.candidate()).unwrap();
        }
        writeln!(out, "\npub data Effect : Type 0 where\n  NoCall : Effect").unwrap();
        for row in handlers() {
            let args = if row.general {
                format!("Args_{} → ", row.id)
            } else {
                arguments(row.op)
                    .iter()
                    .map(|a| {
                        if a.source == "body" {
                            format!("{} → ", a.ty)
                        } else {
                            "ℕ → ".into()
                        }
                    })
                    .collect::<String>()
            };
            writeln!(
                out,
                "  Ran_{} : {args}{} → Effect",
                row.id,
                row.binding.result()
            )
            .unwrap();
        }
        let state = project.ir().state.as_deref().unwrap_or("EmptyState");
        writeln!(out,"\npub record Transition : Type 0 where\n  pub after : {state}\n  pub commit : Bool\n  pub effect : Effect").unwrap();
    }
    writeln!(
        out,
        "\npub data ProvenInput : Type 0 where\n  Invalid : ProvenInput"
    )
    .unwrap();
    if calls {
        writeln!(out, "  Endpoint : Command → ProvenInput").unwrap();
    }
    for row in Row::all(project) {
        match row.binding.kind {
            Kind::Constant => writeln!(out, "  Constant_{} : ProvenInput", row.id).unwrap(),
            Kind::Schema => writeln!(out, "  Schema_{} : ProvenInput", row.id).unwrap(),
            Kind::Handler => {}
        }
    }
    out
}

fn replay(prior: &Prior, i: usize) -> Checks<(String, String)> {
    let old = prior.project;
    let emitted = definitions(old)?;
    let module = format!("G7Prior{i}Declaration");
    let crate_name = &old.catalogue.crate_name;
    let mut g = Generation::new(old);
    // Frozen predecessors always refer to the uninstrumented publication.
    if old.root.join("specs/Imports.antt").exists() {
        g.append_file("specs/Imports.antt", true)?;
    }
    g.typed()?;
    if prior.typed != g.rt {
        return Err(bad("G7 predecessor typed source identity changed"));
    }
    let mut out = String::new();
    let mut retained = String::new();
    let types = format!("from Rattle.{crate_name}.types use ");
    let old_declaration = format!("use Rattle.{crate_name}.specs.G7Declaration as D");
    for line in emitted.spec_prefix.lines() {
        if line.starts_with("pub mod ") || line.starts_with(&types) {
            continue;
        }
        if line == old_declaration {
            writeln!(out, "use Rattle.{crate_name}.specs.{module} as D").unwrap();
        } else {
            writeln!(out, "{line}").unwrap();
        }
    }
    let mut excluded = BTreeSet::from([
        "Command".into(),
        "NoCall".into(),
        "Effect".into(),
        "Transition".into(),
    ]);
    for (op, _) in old.handlers() {
        excluded.insert(format!("Call_{}", op.operation_id));
        excluded.insert(format!("Ran_{}", op.operation_id));
    }
    let mut imports = true;
    for line in g.spec.lines() {
        if imports && line.starts_with(&types) {
            let imports = line[types.len()..]
                .split(", ")
                .filter(|n| !excluded.contains(*n))
                .collect::<Vec<_>>();
            if !imports.is_empty() {
                writeln!(out, "{types}{}", imports.join(", ")).unwrap();
            }
            continue;
        }
        if imports
            && (line.starts_with("from ")
                || line.starts_with("use ")
                || line.starts_with("--")
                || line.trim().is_empty())
        {
            writeln!(out, "{line}").unwrap();
            continue;
        }
        imports = false;
        writeln!(retained, "{line}").unwrap();
    }
    out.push_str(&old_types(old));
    out.push_str(&emitted.early_spec);
    out.push_str(&retained);
    out.push_str(&emitted.pre_models);
    if old.handlers().next().is_some() {
        out.push_str(&text(old.root, "specs/Models.antt")?);
        out.push('\n');
    }
    out.push_str(&emitted.spec);
    Ok((emitted.files["specs/G7Declaration.antt"].clone(), out))
}

struct Insert<'a> {
    i: usize,
    old: &'a Project<'a>,
    target: &'a Project<'a>,
    fresh: &'a str,
    before: Vec<&'a str>,
    after: Vec<&'a str>,
}

impl<'a> Insert<'a> {
    fn old_ids(&self) -> impl Iterator<Item = &'a str> + '_ {
        self.before.iter().chain(&self.after).copied()
    }
    fn new_ids(&self) -> impl Iterator<Item = &'a str> + '_ {
        self.before
            .iter()
            .copied()
            .chain([self.fresh])
            .chain(self.after.iter().copied())
    }
    fn tag(row: &Row, prefix: &str) -> String {
        match row.binding.kind {
            Kind::Constant => format!("{prefix}Constant_{}", row.id),
            Kind::Schema => format!("{prefix}Schema_{}", row.id),
            Kind::Handler => format!("({prefix}Endpoint ({prefix}Call_{} c))", row.id),
        }
    }
    fn embedding(&self, out: &mut String) {
        let i = self.i;
        let old = format!("P{i}.");
        writeln!(out, "\nabbrev pub g7-key-{i} : O{i}.Key → D.Key").unwrap();
        for id in self.old_ids() {
            writeln!(out, "g7-key-{i} O{i}.key_{id} = D.key_{id}").unwrap()
        }
        writeln!(out, "\nabbrev pub g7-key-back-{i} : D.Key → O{i}.Key").unwrap();
        for op in &self.target.ir().operations {
            let id = &op.operation_id;
            let source = if self.old_ids().any(|k| k == id) {
                id.as_str()
            } else {
                self.old_ids().next().unwrap()
            };
            writeln!(out, "g7-key-back-{i} D.key_{id} = O{i}.key_{source}").unwrap()
        }
        writeln!(
            out,
            "\npub g7-key-round-{i} : (k : O{i}.Key) → g7-key-back-{i} (g7-key-{i} k) ≡ k"
        )
        .unwrap();
        for id in self.old_ids() {
            writeln!(out, "g7-key-round-{i} O{i}.key_{id} = refl").unwrap()
        }
        writeln!(out,"\nabbrev pub g7-candidate-{i} : P{i}.ProvenInput → ProvenInput\ng7-candidate-{i} P{i}.Invalid = Invalid").unwrap();
        for row in Row::all(self.old) {
            writeln!(
                out,
                "g7-candidate-{i} {} = {}",
                Self::tag(&row, &old),
                Self::tag(&row, "")
            )
            .unwrap();
        }
        writeln!(out,"\nabbrev pub g7-candidate-back-{i} : ProvenInput → P{i}.ProvenInput\ng7-candidate-back-{i} Invalid = P{i}.Invalid").unwrap();
        for row in Row::all(self.target) {
            let backward = if self.old_ids().any(|k| k == row.id) {
                Self::tag(&row, &old)
            } else {
                format!("P{i}.Invalid")
            };
            writeln!(
                out,
                "g7-candidate-back-{i} {} = {backward}",
                Self::tag(&row, "")
            )
            .unwrap();
        }
        writeln!(out,"\npub g7-candidate-round-{i} : (c : P{i}.ProvenInput) → g7-candidate-back-{i} (g7-candidate-{i} c) ≡ c\ng7-candidate-round-{i} P{i}.Invalid = refl").unwrap();
        for row in Row::all(self.old) {
            writeln!(
                out,
                "g7-candidate-round-{i} {} = refl",
                Self::tag(&row, &old)
            )
            .unwrap();
        }
        writeln!(out,"\nabbrev pub g7-result-{i} : (k : O{i}.Key) → P{i}.g7-outcome k → g7-outcome (g7-key-{i} k)").unwrap();
        for id in self.old_ids() {
            writeln!(out, "g7-result-{i} O{i}.key_{id} y = y").unwrap()
        }
        writeln!(
            out,
            "\npub g7-results-{i} : (k : O{i}.Key) → G.Injective (g7-result-{i} k)"
        )
        .unwrap();
        for id in self.old_ids() {
            writeln!(out, "g7-results-{i} O{i}.key_{id} x y e = e").unwrap()
        }
        writeln!(out,"\nabbrev pub g7-headers-{i} : (k : O{i}.Key) → O{i}.signature k ≡ D.signature (g7-key-{i} k)").unwrap();
        for id in self.old_ids() {
            writeln!(out, "g7-headers-{i} O{i}.key_{id} = refl").unwrap()
        }
        writeln!(
            out,
            r#"
abbrev pub g7-embed-{i} : G.Embedding P{i}.g7-app g7-app
g7-embed-{i} = record {{
  state = refl;
  key = g7-key-{i};
  keys = λ x y eq. sym (g7-key-round-{i} x) ∙ g7-ap g7-key-back-{i} eq ∙ g7-key-round-{i} y;
  fields = g7-candidate-{i};
  candidates = λ x y eq.
      sym (g7-candidate-round-{i} x) ∙ g7-ap g7-candidate-back-{i} eq ∙ g7-candidate-round-{i} y;
  result = g7-result-{i}; outcomes = g7-results-{i}; headers = g7-headers-{i};
}}"#
        )
        .unwrap();
    }

    fn equalities(&self, out: &mut String) {
        let i = self.i;
        let old = format!("P{i}.");
        let app = "g7-app";
        let state = self.target.ir().state.as_deref().unwrap_or("EmptyState");
        for id in self.old_ids() {
            writeln!(
                out,
                r#"
abbrev pub g7-direct-{i}-{id} : G.Request P{i}.{app} O{i}.key_{id} → G.Request {app} D.key_{id}
g7-direct-{i}-{id} q = record {{ path = q.path; query = q.query; body = q.body }}

pub g7-same-request-{i}-{id} : (q : G.Request P{i}.{app} O{i}.key_{id})
    → G.lift-request g7-embed-{i} O{i}.key_{id} q ≡ g7-direct-{i}-{id} q
g7-same-request-{i}-{id} q = λ j. record {{
  path = g7-plain G.Value {{x = (O{i}.signature O{i}.key_{id}).path-fields}} q.path j;
  query = g7-plain G.Value {{x = (O{i}.signature O{i}.key_{id}).query}} q.query j;
  body = g7-plain G.Body {{x = (O{i}.signature O{i}.key_{id}).body}} q.body j;
}}"#
            )
            .unwrap();
        }
        writeln!(out,"\npub g7-projections-{i} : (k : O{i}.Key) (cs : G.Captures) (c : P{i}.ProvenInput)\n    → G.on-option (G.lift-request g7-embed-{i} k) (P{i}.g7-project k cs c)\n      ≡ g7-project (g7-key-{i} k) cs (g7-candidate-{i} c)").unwrap();
        for row in Row::all(self.old) {
            let id = row.id;
            let name = format!("g7-projections-{i} O{i}.key_{id} cs");
            writeln!(out, "{name} P{i}.Invalid = refl").unwrap();
            for candidate in Row::all(self.old) {
                let tag = Self::tag(&candidate, &old);
                if candidate.id == id && matches!(row.binding.kind, Kind::Handler) {
                    writeln!(out,"{name} {tag} =\n  let flag = P{i}.g7-ready-{id} cs c in\n  let left = λ (b : Bool). G.on-option (G.lift-request g7-embed-{i} O{i}.key_{id}) (P{i}.g7-extract b (P{i}.g7-raw-{id} c)) in\n  let right = λ (b : Bool). g7-extract b (g7-raw-{id} c) in\n  elim (G.flags flag)\n    [ inl a ↦ g7-ap left a ∙ g7-ap g7-some (g7-same-request-{i}-{id} (P{i}.g7-raw-{id} c)) ∙ sym (g7-ap right a)\n    | inr b ↦ g7-ap left b ∙ sym (g7-ap right b) ]").unwrap();
                } else {
                    writeln!(out, "{name} {tag} = refl").unwrap()
                }
            }
        }
        writeln!(out,"\npub g7-permits-{i} : (k : O{i}.Key) (q : G.Request P{i}.{app} k)\n    → G.Typed P{i}.{app} k q ↔ G.Typed {app} (g7-key-{i} k) (G.lift-request g7-embed-{i} k q)").unwrap();
        for id in self.old_ids() {
            writeln!(out, "g7-permits-{i} O{i}.key_{id} q =\n  (g7-back (G.Typed g7-app D.key_{id}) (g7-same-request-{i}-{id} q),\n   subst (G.Typed g7-app D.key_{id}) (g7-same-request-{i}-{id} q))").unwrap()
        }
        for id in self.old_ids() {
            writeln!(out,"\npub g7-lift-identity-{i}-{id} : (r : G.Offer P{i}.{app} O{i}.key_{id})\n    → G.lift-offer g7-embed-{i} O{i}.key_{id} r ≡ r\ng7-lift-identity-{i}-{id} (G.refused v) = refl\ng7-lift-identity-{i}-{id} (G.accepted v t) = refl").unwrap();
        }
        writeln!(out,"\npub g7-formulas-{i} : (k : O{i}.Key) (s : {state}) (q : G.Request P{i}.{app} k) (r : G.Offer P{i}.{app} k)\n    → P{i}.g7-contract k s q r ↔ g7-contract (g7-key-{i} k) s (G.lift-request g7-embed-{i} k q) (G.lift-offer g7-embed-{i} k r)").unwrap();
        for id in self.old_ids() {
            writeln!(out,"g7-formulas-{i} O{i}.key_{id} s q r =\n  let same = g7-lift-identity-{i}-{id} r in\n  let rule = g7-contract D.key_{id} s (G.lift-request g7-embed-{i} O{i}.key_{id} q) in\n  let move = λ (v : G.Request g7-app D.key_{id}). g7-contract D.key_{id} s v r in\n  (λ h. g7-back rule same (g7-back move (g7-same-request-{i}-{id} q) h),\n   λ h. subst move (g7-same-request-{i}-{id} q) (subst rule same h))").unwrap();
        }
        writeln!(out,"\npub g7-outputs-{i} : (k : O{i}.Key) (y : P{i}.g7-outcome k)\n    → G.lift-render g7-embed-{i} k (P{i}.g7-render k y) ≡ g7-render (g7-key-{i} k) (g7-result-{i} k y)").unwrap();
        for row in Row::all(self.old) {
            let id = row.id;
            let response = if row.op.technical {
                "refl".to_string()
            } else {
                format!(
                    "g7-ap G.response (g7-plain G.Value {{x = (O{i}.signature O{i}.key_{id}).success}} (g7-pack-model-{} v))",
                    row.response()
                )
            };
            if matches!(row.binding.kind, Kind::Handler) {
                writeln!(
                    out,
                    "g7-outputs-{i} O{i}.key_{id} ({} v) = {response}",
                    row.binding.success
                )
                .unwrap();
                for variant in row.binding.errors.values() {
                    writeln!(out, "g7-outputs-{i} O{i}.key_{id} {variant} = refl").unwrap();
                }
            } else {
                writeln!(out, "g7-outputs-{i} O{i}.key_{id} v = {response}").unwrap();
            }
        }
        writeln!(out,"\npub g7-bodies-{i} : (k : O{i}.Key) (s : {state}) (q : G.Request P{i}.{app} k)\n    → G.lift-offer g7-embed-{i} k (P{i}.g7-handlers k (G.view (G.mode P{i}.{app} k) s) q)\n      ≡ g7-handlers (g7-key-{i} k) (G.view (G.mode {app} (g7-key-{i} k)) s) (G.lift-request g7-embed-{i} k q)").unwrap();
        for id in self.old_ids() {
            writeln!(out,"g7-bodies-{i} O{i}.key_{id} s q =\n  g7-lift-identity-{i}-{id} (P{i}.g7-handlers O{i}.key_{id} (G.view (G.mode P{i}.{app} O{i}.key_{id}) s) q)\n    ∙ sym (g7-ap (g7-handlers D.key_{id} (G.view (G.mode g7-app D.key_{id}) s)) (g7-same-request-{i}-{id} q))").unwrap();
        }
    }

    fn revision(&self, out: &mut String) {
        let i = self.i;
        let inv = &self.target.registry.invariant;
        let state = self.target.ir().state.as_deref().unwrap_or("EmptyState");
        let ids = self.old_ids().collect::<Vec<_>>();
        let key_list = list(ids.iter().map(|id| format!("D.key_{id}")));
        let index = |k: &str| {
            self.target
                .ir()
                .operations
                .iter()
                .position(|o| o.operation_id == k)
                .unwrap()
        };
        let mut wf = "D.globals".to_string();
        for (j, id) in ids.iter().enumerate().rev() {
            let compatible = each(
                ids[j + 1..]
                    .iter()
                    .map(|k| format!("D.compatible-{}-{}", index(id), index(k))),
            );
            wf = format!("(D.resolved D.key_{id}, {compatible}, {wf})");
        }
        let plan = list(ids.iter().map(|id| format!("D.entry_{id}")));
        let checks = each(ids.iter().map(|id| format!("g7-correct D.key_{id}")));
        let laws = each(ids.iter().map(|id| format!("g7-local-{id} s")));
        let bounds = each(ids.iter().map(|id| format!("D.bound_{id}")));
        writeln!(
            out,
            r#"
abbrev pub g7-frozen-{i} : (s : {state}) → {inv} s → G.Revision P{i}.g7-app O{i}.keys
g7-frozen-{i} s ok = record {{
  spec = P{i}.g7-spec s; validate = P{i}.g7-validator; handlers = P{i}.g7-handlers;
  plan = O{i}.plan; grammar = O{i}.legal; initial = ok;
  checks = P{i}.g7-checks; laws = P{i}.g7-laws s; bindings = O{i}.aligned;
}}

abbrev pub g7-base-{i} : (s : {state}) → {inv} s → G.Revision g7-app {key_list}
g7-base-{i} s ok = record {{
  spec = g7-spec s; validate = g7-validator; handlers = g7-handlers;
  plan = {plan}; grammar = {wf}; initial = ok;
  checks = {checks}; laws = {laws}; bindings = {bounds};
}}"#
        )
        .unwrap();
    }
    fn proof(&self, out: &mut String) {
        let i = self.i;
        let inv = &self.target.registry.invariant;
        let state = self.target.ir().state.as_deref().unwrap_or("EmptyState");
        let known = |old: Vec<&str>, new: Vec<&str>| {
            each(
                old.into_iter()
                    .map(|key| format!("({}, refl)", new.iter().position(|k| *k == key).unwrap())),
            )
        };
        let names = |p: &Project| {
            let mut xs = p
                .ir()
                .model
                .keys()
                .chain(p.ir().scalar.keys())
                .chain(p.ir().enums.keys())
                .cloned()
                .collect::<Vec<_>>();
            xs.sort_unstable();
            xs
        };
        let old_names = names(self.old);
        let all_names = names(self.target);
        let types = known(
            old_names.iter().map(String::as_str).collect(),
            all_names.iter().map(String::as_str).collect(),
        );
        let clauses = known(
            self.old
                .catalogue
                .contracts
                .keys()
                .map(String::as_str)
                .collect(),
            self.target
                .catalogue
                .contracts
                .keys()
                .map(String::as_str)
                .collect(),
        );
        let reserved = known(
            self.old
                .catalogue
                .reserved
                .iter()
                .map(String::as_str)
                .collect(),
            self.target
                .catalogue
                .reserved
                .iter()
                .map(String::as_str)
                .collect(),
        );
        let rows = each(self.old_ids().map(|_| "refl".to_string()));
        let front = list(self.before.iter().map(|k| format!("D.key_{k}")));
        let back = list(self.after.iter().map(|k| format!("D.key_{k}")));
        let fresh = self.fresh;
        let index = |k: &str| {
            self.target
                .ir()
                .operations
                .iter()
                .position(|o| o.operation_id == k)
                .unwrap()
        };
        let added = index(fresh);
        let apart = each(self.old_ids().map(|k| {
            let j = index(k);
            if j < added {
                format!(
                    "G.compatible-sym D.catalogue D.key_{k} D.key_{fresh} D.compatible-{j}-{added}"
                )
            } else {
                format!("D.compatible-{added}-{j}")
            }
        }));
        let plan = list(self.new_ids().map(|k| format!("D.entry_{k}")));
        let aligned = each(self.new_ids().map(|k| format!("D.bound_{k}")));
        let previous = list(self.old_ids().map(|k| format!("D.key_{k}")));
        writeln!(
            out,
            r#"
pub g7-agreement-{i} : (s : {state}) (ok : {inv} s)
    → G.Agreement g7-embed-{i} (g7-frozen-{i} s ok) (g7-base-{i} s ok)
g7-agreement-{i} s ok = record {{
  version = refl; types = {types}; clauses = {clauses}; reserved = {reserved};
  keys = refl; rows = {rows}; initial = refl;
  invariant = λ t. (λ h. h, λ h. h);
  projects = λ k pos. g7-projections-{i} k;
  permits = λ k pos cs c. g7-permits-{i} k;
  formulas = λ k pos. g7-formulas-{i} k;
  outputs = λ k pos. g7-outputs-{i} k;
  bodies = λ k pos. g7-bodies-{i} k;
}}

abbrev pub G7Change-{i} : {state} → Type 0
G7Change-{i} s = (ok : {inv} s) →
  G.Historical g7-embed-{i} (g7-frozen-{i} s ok)
    {front} {back} D.key_{fresh} (g7-base-{i} s ok)
    g7-validator g7-handlers {plan}

pub g7-historical-{i} : (s : {state}) → G7Change-{i} s
g7-historical-{i} s ok =
  G.historical g7-embed-{i} (g7-frozen-{i} s ok)
    {front} {back} D.key_{fresh} (g7-base-{i} s ok)
    (g7-agreement-{i} s ok) (D.resolved D.key_{fresh}, {apart})
    g7-validator g7-handlers (G.unchanged g7-app {previous} g7-validator g7-handlers)
    (g7-correct D.key_{fresh}) (g7-local-{fresh} s) {plan} {aligned}"#
        )
        .unwrap();
    }
}

pub(super) fn emit(
    project: &Project,
    prior: &[Prior<'_>],
    parts: &mut Parts,
) -> Checks<Vec<Value>> {
    if prior.is_empty() {
        return Ok(Vec::new());
    }
    let mut imports = String::new();
    let mut aliases = String::new();
    let mut records = Vec::new();
    let name = &project.catalogue.crate_name;
    let state = project.ir().state.as_deref().unwrap_or("EmptyState");
    for (i, p) in prior.iter().enumerate() {
        let next = prior.get(i + 1).map_or(project, |q| q.project);
        let fresh = predecessor(p.project, next)?;
        let (declaration, bindings) = replay(p, i)?;
        let old = p
            .project
            .ir()
            .operations
            .iter()
            .map(|o| o.operation_id.as_str())
            .collect::<Vec<_>>();
        let split = old.partition_point(|k| *k < fresh);
        let insertion = Insert {
            i,
            old: p.project,
            target: project,
            fresh,
            before: old[..split].to_vec(),
            after: old[split..].to_vec(),
        };
        records.push(json!({
            "index":i,"inserted":fresh,"before":insertion.before,"after":insertion.after,
            "typed":digest(p.typed.as_bytes()),"operations":old,
            "declaration":digest(declaration.as_bytes()),"bindings":digest(bindings.as_bytes()),
            "proof":format!("g7-historical-{i}"),
        }));
        writeln!(imports, "pub mod G7Prior{i}Declaration\npub mod G7Prior{i}").unwrap();
        writeln!(aliases,"use Rattle.{name}.specs.G7Prior{i}Declaration as O{i}\nuse Rattle.{name}.specs.G7Prior{i} as P{i}").unwrap();
        parts
            .files
            .insert(format!("specs/G7Prior{i}Declaration.antt"), declaration);
        parts
            .files
            .insert(format!("specs/G7Prior{i}.antt"), bindings);
        insertion.embedding(&mut parts.spec);
        insertion.equalities(&mut parts.spec);
        insertion.revision(&mut parts.spec);
        insertion.proof(&mut parts.spec);
    }
    parts.spec_prefix = parts.spec_prefix.replacen(
        "pub mod G7Declaration\n",
        &format!("pub mod G7Declaration\n{imports}{aliases}from std.Logic use ◌↔◌\nfrom std.Path use subst_refl as g7-plain\n"),
        1,
    );
    let links = model::product((0..prior.len()).map(|i| format!("G7Change-{i} s")));
    let proofs = model::tuple((0..prior.len()).map(|i| format!("g7-historical-{i} s")));
    writeln!(parts.spec,"\nabbrev pub G7Changes : {state} → Type 0\nG7Changes s = {links}\n\npub g7-changes : (s : {state}) → G7Changes s\ng7-changes s = {proofs}").unwrap();
    Ok(records)
}
