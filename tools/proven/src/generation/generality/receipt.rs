//! Translate every concrete result branch to its exact G7 observation.
//! Pattern coverage is generated for all operation tags, including
//! pre-domain rejection and the schema operation.
use super::{model::Row, *};
fn effect(project: &Project, out: &mut String) {
    let state = project.ir().state.as_deref().unwrap_or("EmptyState");
    writeln!(out, "\nabbrev pub G7State : Type 0\nG7State = {state}\n").unwrap();
    out.push_str(
        r#"abbrev pub g7-effect : ProvenReply → G.Observation g7-app → Type 0
g7-effect MissingRoute y = y ≡ G.stop g7-app G.missing
g7-effect (Mismatch get post) y =
    (methods : List G.Bytes) × (G.nonempty methods ≡ true)
    × (get ≡ G.is-member G.GET methods) × (post ≡ G.is-member G.POST methods)
    × (y ≡ G.stop g7-app (G.mismatch methods))
g7-effect InvalidInput y = (k : D.Key) × (y ≡ G.stop g7-app (G.invalid k))
"#,
    );
    if project.handlers().next().is_some() {
        writeln!(
            out,
            "g7-effect (ResultOf NoCall) y = (k : D.Key) × (y ≡ G.stop g7-app (G.invalid k))"
        )
        .unwrap();
    }
    for row in Row::all(project) {
        let id = row.id;
        let (tag, q, offer) = match row.binding.kind {
            Kind::Constant => (
                format!("(Returned_{id} v)"),
                "record { path = tt; query = tt; body = tt }".into(),
                "(G.accepted v tt)".into(),
            ),
            Kind::Schema => (
                format!("SchemaResult_{id}"),
                "record { path = tt; query = tt; body = tt }".into(),
                "(G.accepted tt tt)".into(),
            ),
            Kind::Handler => (
                format!("(ResultOf (Ran_{id} {} r))", row.args()),
                row.pack(),
                row.offer("r"),
            ),
        };
        writeln!(
            out,
            "g7-effect {tag} y =\n    y ≡ G.finish g7-app D.key_{id} ({q}) {offer}"
        )
        .unwrap();
    }
    out.push('\n');
    out.push_str(include_str!("receipt.antt"));
}

impl Row<'_> {
    fn commits(&self, out: &mut String) {
        let Self { id, state, .. } = *self;
        let decision = &self.binding.decision;
        let ok = &self.binding.success;
        writeln!(out,"\npub g7-commit-{id} : (s : {state}) (q : G.Request g7-app D.key_{id}) (d : {decision}) (n t : {state}) (w : Bool)\n    → Unchanged_{id} s n d → t ≡ n → Commit_{id} d w\n    → g7-trace s t w (G.finish g7-app D.key_{id} q (g7-offer-{id} d n))\ng7-commit-{id} s q ({ok} v) n t w stable after commit =\n  (after, λ i. g7-cond (commit i) [ after i ] [])").unwrap();
        for error in self.binding.errors.values() {
            writeln!(out,"g7-commit-{id} s q {error} n t w stable after commit =\n  g7-frozen s t w (G.finish g7-app D.key_{id} q (g7-offer-{id} {error} n))\n      (after ∙ stable) commit refl").unwrap();
        }
    }

    fn result_args(&self) -> String {
        if self.general {
            return "edge.0.1".into();
        }
        let mut start = 1 + self.op.path.len() + self.op.query.len();
        if let Some(b) = &self.op.body {
            start += self.project.ir().model[b].len()
        }
        (start..start + self.args_count())
            .map(|i| format!("edge.0.{i}"))
            .collect::<Vec<_>>()
            .join(" ")
    }
    fn value_link(&self, out: &mut String) {
        let Self { id, state, inv, .. } = *self;
        let candidate = self.candidate();
        let k = format!("D.key_{id}");
        let args = self.args();
        let pack = self.pack();
        let use_case = format!("g7-validator {k} cs (Endpoint (Call_{id} c))");
        let o = "(record { after = t; commit = w; effect = ResultOf e })";
        writeln!(out,"\npub g7-edge-law-{id} : (s : {state}) (cs : G.Captures) (c : {candidate}) (e : Effect) (t : {state}) (w : Bool)\n    → {inv} s → {} ≡ true → Edge_{id} s c e t w\n    → g7-return s {o} (g7-run-checked s {k} ({use_case}))",self.source("cs","c")).unwrap();
        writeln!(out,"g7-edge-law-{id} s cs c NoCall t w ok supplied edge =\n  g7-back (g7-return s {})\n    (g7-ap (g7-run-checked s {k}) (g7-rejected-{id} cs c edge.0))\n    (({k}, refl), g7-frozen s t w (G.stop g7-app (G.invalid {k})) edge.1 edge.2 refl)",o.replace("ResultOf e","ResultOf NoCall")).unwrap();
        let parameters = format!(
            "{}{} r {}{} edge.1",
            self.with_state(),
            args,
            self.with_inv(),
            self.result_args()
        );
        let target = o.replace("ResultOf e", &format!("ResultOf (Ran_{id} {args} r)"));
        let actual = format!("G.finish g7-app {k} {pack} {}", self.offer("r"));
        let applied = if self.write {
            format!(
                "g7-commit-{id} s {pack} r.decision r.next t w\n        (model_refusal_{id} {parameters}) edge.2 edge.3"
            )
        } else {
            format!(
                "g7-frozen s t w ({actual}) edge.2 edge.3\n        (G.read-only g7-app {k} (λ impossible. g7-impossible (g7-ap g7-writing impossible)) {pack} {})",
                self.offer("r")
            )
        };
        let same = if self.general {
            format!(
                "unique ∙ g7-ap (model_{id} {}) (sym (g7-restored-{id} v0))",
                self.with_state()
            )
        } else {
            "unique".to_string()
        };
        writeln!(out,"g7-edge-law-{id} s cs c (Ran_{id} {args} r) t w ok supplied edge =\n  let input = g7-accepted-{id} cs c {args} supplied edge.0 in\n  let unique = model_unique_{id} {parameters} in\n  let same = {same} in\n  let accepted = g7-ap (g7-run-checked s {k}) input in\n  let result = g7-ap (λ z. G.finish g7-app {k} {pack} {}) (sym same) in\n  g7-back (g7-return s {target}) (accepted ∙ result)\n    (refl, {applied})",self.offer("z")).unwrap();
        for other in
            Row::all(self.project).filter(|r| matches!(r.binding.kind, Kind::Handler) && r.id != id)
        {
            writeln!(
                out,
                "g7-edge-law-{id} s cs c (Ran_{} {} _) t w ok supplied edge = absurd edge",
                other.id,
                "_ ".repeat(other.args_count())
            )
            .unwrap();
        }
    }

    fn correct(&self, out: &mut String) {
        let Self { id, state, inv, .. } = *self;
        let k = format!("D.key_{id}");
        let cs = format!("(G.collect D.entry_{id}.template p)");
        let ty = self.candidate();
        let source = self.source("cs", "c");
        writeln!(out,"\npub g7-call-{id} : (s : {state}) (cs : G.Captures) (c : {ty}) (e : ProvenReply) (t : {state}) (w : Bool)\n    → {inv} s → {source} ≡ true → g7-edge-{id} s c e t w\n    → g7-return s (record {{ after = t; commit = w; effect = e }})\n        (g7-run-checked s {k} (g7-validator {k} cs (Endpoint (Call_{id} c))))\ng7-call-{id} s cs c (ResultOf y) t w ok supplied edge = g7-edge-law-{id} s cs c y t w ok supplied edge").unwrap();
        for tag in self.nonresults() {
            writeln!(
                out,
                "g7-call-{id} s cs c {tag} t w ok supplied bad = absurd bad"
            )
            .unwrap();
        }
        let source = self.source(&cs, "c");
        writeln!(out,"\npub g7-tested-{id} : (s : {state}) (p : G.Segments) (c : {ty}) (o : ProvenStep)\n    → {inv} s → g7-applied-{id} s p (Endpoint (Call_{id} c)) o\n    → g7-return s o (g7-turn s p {k} (Endpoint (Call_{id} c)))\ng7-tested-{id} s p c o ok edge =").unwrap();
        let call = format!("g7-call-{id} s {cs} c o.effect o.after o.commit ok");
        if self.op.path.is_empty() {
            writeln!(out, "  {call} refl edge").unwrap();
        } else {
            writeln!(out,"  let branch = λ (flag : Bool). g7-cond flag (g7-edge-{id} s c o.effect o.after o.commit) (o ≡ g7-stop s InvalidInput) in\n  elim (G.flags {source})\n    [ inl passed ↦ {call} passed (subst branch passed edge)\n    | inr failed ↦\n        let no-input = g7-exclude {k} {cs} (Endpoint (Call_{id} c))\n          (λ q h. g7-impossible (sym failed ∙ (g7-required-{id} {cs} c q h).0)) in\n        g7-back (g7-return s o) (g7-ap (g7-run-checked s {k}) no-input)\n          (g7-stopped s o {k} (subst branch failed edge)) ]").unwrap();
        }
    }
    fn nonresults(&self) -> Vec<String> {
        let mut tags = vec![
            "MissingRoute".to_string(),
            "(Mismatch _ _)".into(),
            "InvalidInput".into(),
        ];
        for row in Row::all(self.project) {
            match row.binding.kind {
                Kind::Constant => tags.push(format!("(Returned_{} _)", row.id)),
                Kind::Schema => tags.push(format!("SchemaResult_{}", row.id)),
                Kind::Handler => {}
            }
        }
        tags
    }
}

impl Row<'_> {
    fn tag(&self) -> String {
        match self.binding.kind {
            Kind::Constant => format!("Constant_{}", self.id),
            Kind::Schema => format!("Schema_{}", self.id),
            Kind::Handler => format!("(Endpoint (Call_{} c))", self.id),
        }
    }

    fn bind(&self, out: &mut String) {
        let Self { id, state, inv, .. } = *self;
        let k = format!("D.key_{id}");
        writeln!(out,"\npub g7-route-{id} : (s : {state}) (p : G.Segments) (c : ProvenInput) (o : ProvenStep)\n    → {inv} s → g7-applied-{id} s p c o → g7-return s o (g7-turn s p {k} c)").unwrap();
        writeln!(
            out,
            "g7-route-{id} s p Invalid o ok e = g7-stopped s o {k} e"
        )
        .unwrap();
        for row in Row::all(self.project) {
            let tag = row.tag();
            let proof = if row.id != id {
                format!("g7-stopped s o {k} e")
            } else if matches!(row.binding.kind, Kind::Handler) {
                format!("g7-tested-{id} s p c o ok e")
            } else {
                format!(
                    "g7-back (λ y. g7-return s y (g7-turn s p {k} {tag})) e (refl, (refl, refl))"
                )
            };
            writeln!(out, "g7-route-{id} s p {tag} o ok e = {proof}").unwrap();
        }
    }
}

pub(super) fn emit(project: &Project, parts: &mut Parts, changes: bool) {
    let extra = if changes {
        "\n  pub extensions : G7Changes s"
    } else {
        ""
    };
    let proofs = if changes {
        " extensions = g7-changes s;"
    } else {
        ""
    };
    let out = &mut parts.spec;
    let inv = &project.registry.invariant;
    effect(project, out);
    for row in Row::all(project) {
        if matches!(row.binding.kind, Kind::Handler) {
            if row.write {
                row.commits(out);
            }
            row.value_link(out);
            row.correct(out);
        }
        row.bind(out);
    }
    writeln!(out,"\nabbrev pub g7-from : G7State → G.Bytes → G.Segments → ProvenInput → G7Option (G.Binding D.Key) → G.Observation g7-app\ng7-from s m p c pick =\n  G.execute g7-app g7-handlers s (G.decide g7-app g7-validator (g7-command m p c) (G.allow D.plan p) pick)\n\npub g7-handoff : (s : G7State) (m : G.Bytes) (p : G.Segments) (c : ProvenInput) (o : ProvenStep)\n    → (k : ProvenKey) (get post : Bool) → {inv} s\n    → D.Scan g7-slot (k, get, post) (G.select D.plan m p) (G.allow D.plan p)\n    → g7-applied s p k get post c o → g7-return s o (g7-from s m p c (g7-slot k))\ng7-handoff s m p c o NoBinding get post ok scan e =\n  g7-unbound s (G.allow D.plan p) get post scan.get scan.post scan.available o e").unwrap();
    for row in Row::all(project) {
        let id = row.id;
        writeln!(
            out,
            "g7-handoff s m p c o At_{id} get post ok scan e = g7-route-{id} s p c o ok e"
        )
        .unwrap();
    }
    writeln!(out,r#"
pub record G7Receipt (s : G7State) (m : G.Bytes) (p : G.Segments)
    (c : ProvenInput) (o : ProvenStep) : Type 0 where
  pub instance : G7Instance s{extra}
  pub selected : D.Scan g7-slot (g7-scan-0 m p) (G.select D.plan m p) (G.allow D.plan p)
  pub exact : g7-return s o (g7-meaning s m p c)
  pub follows : G.Step g7-app (g7-spec s) D.keys s (g7-command m p c) (g7-meaning s m p c)
  pub safe : {inv} o.after

pub g7-certified : (s : G7State) (m : G.Bytes) (p : G.Segments) (c : ProvenInput)
    (o : ProvenStep) (v : G7Scan)
    → {inv} s → v ≡ g7-scan-0 m p
    → g7-applied s p v.0 v.1 v.2 c o → G7Receipt s m p c o
g7-certified s m p c o v ok found applied =
    let certificate = g7-instantiated s ok in
    let selected = g7-scan-exact m p in
    let scan = g7-back (λ z. D.Scan g7-slot z (G.select D.plan m p) (G.allow D.plan p)) found selected in
    let h = g7-handoff s m p c o v.0 v.1 v.2 ok scan applied in
    let exact = subst (λ pick. g7-return s o (g7-from s m p c pick)) scan.selection h in
    let rule = certificate.composition.refines-step s ok (g7-command m p c) in
    record {{
      instance = certificate;{proofs} selected = selected; exact = exact; follows = rule;
      safe = g7-back {inv} exact.1.0
        (certificate.composition.preserves-step s ok (g7-command m p c) (g7-meaning s m p c) rule);
    }}"#).unwrap();
}
