//! For each key the independent projection is a partial map from the
//! original candidate, followed by a typed bounds test. The negative
//! direction rules out over-rejecting a candidate satisfying the contract.
use super::{
    model::{Row, component, tuple},
    *,
};

const SOURCE: &str = r#"
abbrev pub g7-present : Field → Bool
g7-present (Number n) = true
g7-present _ = false

abbrev pub g7-number : Field → ℕ
g7-number (Number n) = n
g7-number _ = 0
"#;

const CHECKS: &str = r#"
abbrev pub g7-inputs : G.InputSpec g7-app
g7-inputs = record {
  project = g7-project;
  permits = λ k cs c q. G.Typed g7-app k q;
  bounds = λ k cs c q projected ok. ok;
}

abbrev pub g7-validator : G.Validator g7-app
g7-validator k cs c = G.filter-request (G.request-test g7-app k) (g7-project k cs c)

pub g7-correct : (k : D.Key) → G.CorrectValidator g7-inputs g7-validator k
g7-correct k cs c q =
    G.filter-exact (G.request-test g7-app k) (G.Typed g7-app k)
        (G.request-exact g7-app k) (g7-project k cs c) q

pub g7-exclude : (k : D.Key) (cs : G.Captures) (c : ProvenInput)
    → ((q : G.Request g7-app k) → G.Valid g7-inputs k cs c q → ⊥)
    → g7-validator k cs c ≡ g7-none
g7-exclude k cs c bad = elim (G.option-cases (g7-validator k cs c))
    [ inl absent ↦ absent
    | inr witness ↦ absurd (bad witness.0 ((g7-correct k cs c witness.0).0 witness.1)) ]
"#;

pub(super) fn emit(project: &Project, parts: &mut Parts) {
    let out = &mut parts.spec;
    parts.spec_prefix.push_str("from std.Option use some-injective as g7-inj, none-ne-some as g7-absent\nfrom std.Path use subst⁻¹ as g7-back, ap as g7-ap, ◌∙◌\nfrom std.Bool use and-eq-true_iff as g7-and, false≢true as g7-impossible\n");
    out.push('\n');
    out.push_str(include_str!("inputs.antt"));
    let flat = project.ir().profile == Profile::FlatV1;
    if flat && project.handlers().next().is_some() {
        out.push_str(SOURCE);
        for n in project.ir().scalar.keys() {
            writeln!(out,"\npub g7-admitted-{n} : (x : Field) → g7-present x ≡ true → Valid{n} (g7-number x) → Admitted{n} x\ng7-admitted-{n} Missing present ok = absurd (g7-impossible present)\ng7-admitted-{n} InvalidField present ok = absurd (g7-impossible present)\ng7-admitted-{n} (Number n) present ok = ok").unwrap();
        }
    }
    for row in Row::all(project) {
        if matches!(row.binding.kind, Kind::Handler) {
            row.partial(out);
        }
    }
    writeln!(out, "\nabbrev pub g7-project : G.Validator g7-app").unwrap();
    for row in Row::all(project) {
        let id = row.id;
        let (tag, value) = match row.binding.kind {
            Kind::Constant => (
                format!("Constant_{id}"),
                "g7-some (record { path = tt; query = tt; body = tt })".into(),
            ),
            Kind::Schema => (
                format!("Schema_{id}"),
                "g7-some (record { path = tt; query = tt; body = tt })".into(),
            ),
            Kind::Handler => (
                format!("(Endpoint (Call_{id} c))"),
                format!("g7-extract (g7-ready-{id} cs c) (g7-raw-{id} c)"),
            ),
        };
        writeln!(
            out,
            "g7-project D.key_{id} cs {tag} = {value}\ng7-project D.key_{id} cs _ = g7-none"
        )
        .unwrap();
    }
    out.push_str(CHECKS);
    let checks = each(Row::all(project).map(|row| format!("g7-correct D.key_{}", row.id)));
    writeln!(out,"\npub g7-checks : G.Each (G.CorrectValidator g7-inputs g7-validator) D.keys\ng7-checks = {checks}").unwrap();
    for row in Row::all(project).filter(|r| matches!(r.binding.kind, Kind::Handler)) {
        row.validate(out);
    }
}

struct Read {
    slot: String,
    ty: String,
    member: String,
}

impl Row<'_> {
    fn fields(&self) -> Vec<Read> {
        let mut fields = Vec::new();
        for a in &arguments(self.op) {
            if a.source == "body" {
                for (j, (name, ty)) in self.project.ir().model[&a.ty].iter().enumerate() {
                    let Shape::Name(ty) = ty else {
                        unreachable!("nested flat schema")
                    };
                    fields.push(Read {
                        slot: format!("body_{name}"),
                        ty: ty.clone(),
                        member: component("ok.2", j),
                    });
                }
            } else {
                let member = if a.source == "path" {
                    component("ok.0", self.path_order().position(|k| k == a.name).unwrap())
                } else {
                    component(
                        "ok.1",
                        self.op.query.keys().position(|k| *k == a.name).unwrap(),
                    )
                };
                fields.push(Read {
                    slot: format!("{}_{}", a.source, a.name),
                    ty: a.ty.clone(),
                    member,
                });
            }
        }
        fields
    }

    fn reads(&self, index: Option<&str>) -> String {
        let mut at = 1;
        let mut read = |slot: &str| {
            let x = if let Some(h) = index {
                format!("(g7-number ({h}.{at} i))")
            } else {
                format!("(g7-number c.{slot})")
            };
            at += 1;
            x
        };
        arguments(self.op)
            .iter()
            .map(|a| {
                if a.source == "body" {
                    let fields = self.project.ir().model[&a.ty]
                        .keys()
                        .map(|k| format!("{k} = {};", read(&format!("body_{k}"))))
                        .collect::<Vec<_>>()
                        .join(" ");
                    format!("(record {{ {fields} }})")
                } else {
                    read(&format!("{}_{}", a.source, a.name))
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn partial(&self, out: &mut String) {
        let id = self.id;
        let ty = self.candidate();
        let source = self.source("cs", "c");
        let (raw, ready) = if self.general {
            ("c".into(), source)
        } else {
            let mut test = "true".to_string();
            for f in self.fields().into_iter().rev() {
                test = format!("(g7-present c.{} && {test})", f.slot);
            }
            (
                self.reads(None),
                format!("{source} && (c.closed && {test})"),
            )
        };
        writeln!(out,"\nabbrev pub g7-ready-{id} : G.Captures → {ty} → Bool\ng7-ready-{id} cs c = {ready}\n\nabbrev pub g7-raw-{id} : {ty} → G.Request g7-app D.key_{id}\ng7-raw-{id} c = g7-pack-{id} {raw}").unwrap();
    }

    fn to_typed(&self) -> String {
        let args = arguments(self.op);
        let start = 1 + self.fields().len();
        let path = each(self.path_order().map(|name| {
            let pos = args
                .iter()
                .position(|a| a.source == "path" && a.name == name)
                .unwrap();
            format!("h.{}", start + pos)
        }));
        let query = each(
            args.iter()
                .enumerate()
                .filter(|(_, a)| a.source == "query")
                .map(|(i, _)| format!("h.{}", start + i)),
        );
        let body = self.op.body.as_ref().map_or_else(
            || "tt".into(),
            |name| {
                let index = start + args.len() - 1;
                let fields = &self.project.ir().model[name];
                each((0..fields.len()).map(|i| model::term(&format!("h.{index}"), fields.len(), i)))
            },
        );
        format!("({path}, {query}, {body})")
    }

    fn image(&self, out: &mut String) {
        let id = self.id;
        let key = format!("D.key_{id}");
        writeln!(out,"\npub g7-projected-{id} : (cs : G.Captures) (c : ProvenInput) (q : G.Request g7-app {key})\n    → g7-project {key} cs c ≡ g7-some q → (a : Args_{id}) × (g7-pack-{id} a ≡ q)\ng7-projected-{id} cs Invalid q e = absurd (g7-absent q e)").unwrap();
        for other in Row::all(self.project) {
            let pat = match other.binding.kind {
                Kind::Constant => format!("Constant_{}", other.id),
                Kind::Schema => format!("Schema_{}", other.id),
                Kind::Handler => format!("(Endpoint (Call_{} c))", other.id),
            };
            let proof = if other.id == id {
                format!("(c, (g7-open (g7-ready-{id} cs c) (g7-raw-{id} c) q e).1)")
            } else {
                "absurd (g7-absent q e)".to_string()
            };
            writeln!(out, "g7-projected-{id} cs {pat} q e = {proof}").unwrap();
        }
        writeln!(out,"\npub g7-unpack-valid-{id} : (x : G.Command g7-app) (q : G.Request g7-app {key})\n    → G.Admits g7-app g7-inputs {key} x q → ValidArgs_{id} (g7-unpack-{id} q)\ng7-unpack-valid-{id} x q h =\n  let captured = g7-projected-{id} (G.slots g7-app {key} x) x.fields q h.0 in\n  let back = g7-ap g7-unpack-{id} (sym captured.1) ∙ g7-restored-{id} captured.0 in\n  g7-back (G.Typed g7-app {key}) (g7-ap g7-pack-{id} back ∙ captured.1) h.1").unwrap();
    }

    fn validate(&self, out: &mut String) {
        if self.general {
            self.image(out)
        }
        let id = self.id;
        let ty = self.candidate();
        let candidate = format!("(Endpoint (Call_{id} c))");
        let source = self.source("cs", "c");
        let valid = format!("G.Valid g7-inputs D.key_{id} cs {candidate} q");
        let projected = format!("g7-open (g7-ready-{id} cs c) (g7-raw-{id} c) q accepted.0");
        let (ready, proof, source_proof, flags, equals, typed) = if self.general {
            (
                format!("ValidArgs_{id} c"),
                "ok".into(),
                "seen".to_string(),
                "supplied".to_string(),
                format!("(g7-ap g7-pack-{id} (sym h.0))"),
                "h.1".to_string(),
            )
        } else {
            let mut flags = "refl".to_string();
            let fields = self.fields();
            for j in (0..fields.len()).rev() {
                let k = j + 1;
                flags = format!("(g7-yes (g7-ap g7-present h.{k}) {flags})")
            }
            let checks = fields.iter().enumerate().map(|(j, f)| {
                format!(
                    "g7-admitted-{} c.{} {} {}",
                    f.ty,
                    f.slot,
                    component("seen.1.1", j),
                    f.member
                )
            });
            let proof = tuple(std::iter::once("seen.1.0".into()).chain(checks));
            let levels = std::iter::once(source.clone())
                .chain(std::iter::once("c.closed".to_string()))
                .chain(fields.iter().map(|f| format!("(g7-present c.{})", f.slot)))
                .collect::<Vec<_>>();
            let mut split = "tt".to_string();
            let mut suffix = "true".to_string();
            for (j, f) in levels.iter().enumerate().rev() {
                let h = if j == 0 {
                    "opened.0".to_string()
                } else {
                    format!("flag{}.1", j - 1)
                };
                split = format!(
                    "let flag{j} = g7-flags {f} {suffix} {h} in\n      (flag{j}.0, {split})"
                );
                suffix = format!("({f} && {suffix})");
            }
            writeln!(out,"\nabbrev pub g7-fields-{id} : G.Captures → {ty} → Type 0\ng7-fields-{id} cs c = {}",levels.iter().rev().fold("Unit".to_string(),|tail,t|format!("({t} ≡ true) × ({tail})"))).unwrap();
            writeln!(out,"\npub g7-origin-{id} : (cs : G.Captures) (c : {ty}) (q : G.Request g7-app D.key_{id})\n    → {valid} → g7-fields-{id} cs c\ng7-origin-{id} cs c q accepted =\n  let opened = {projected} in\n  {split}").unwrap();
            (
                format!("Ready_{id} c"),
                proof,
                "seen.0".to_string(),
                format!("(g7-yes supplied (g7-yes h.0 {flags}))"),
                format!("(λ i. g7-pack-{id} {})", self.reads(Some("h"))),
                self.to_typed(),
            )
        };
        let observed = if self.general {
            "opened.0".to_string()
        } else {
            format!("g7-origin-{id} cs c q accepted")
        };
        writeln!(out,"\npub g7-required-{id} : (cs : G.Captures) (c : {ty}) (q : G.Request g7-app D.key_{id})\n    → {valid} → ({source} ≡ true) × {ready}\ng7-required-{id} cs c q accepted =\n  let opened = {projected} in\n  let ok = g7-back (G.Typed g7-app D.key_{id}) opened.1 accepted.1 in\n  let seen = {observed} in\n  ({source_proof}, {proof})").unwrap();
        let args = self.args();
        let pack = self.pack();
        let input = if self.general {
            format!("(v0 ≡ c) × ValidArgs_{id} v0")
        } else {
            format!("Input_{id} c {args}")
        };
        writeln!(out,"\npub g7-accepted-{id} : (cs : G.Captures) (c : {ty}) {}\n    → {source} ≡ true → {input}\n    → g7-validator D.key_{id} cs {candidate} ≡ g7-some {pack}\ng7-accepted-{id} cs c {args} supplied h =\n  (g7-correct D.key_{id} cs {candidate} {pack}).1\n    (g7-close (g7-ready-{id} cs c) (g7-raw-{id} c) {pack}\n        {flags} {equals}, {typed})",self.params()).unwrap();
        writeln!(out,"\npub g7-rejected-{id} : (cs : G.Captures) (c : {ty})\n    → ({ready} → ⊥) → g7-validator D.key_{id} cs {candidate} ≡ g7-none\ng7-rejected-{id} cs c bad =\n  g7-exclude D.key_{id} cs {candidate} (λ q accepted. bad (g7-required-{id} cs c q accepted).1)").unwrap();
    }
}
