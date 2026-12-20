//! Check the ordered extension chain independently of the generator. Work
//! backwards from the current declared keys. At each step remove exactly
//! one new key, require the frozen tree for all remaining keys and check
//! that the relevant Historical term reaches the actual entry proof.
use super::{
    BTreeSet, Deserialize, INSTANCE, Kind, Receipt, Result, Route, SPEC, Serialize, Tree, Value,
    fail, guard, is_digest, json,
    proof::{concrete, one},
    source::Program,
};

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Predecessor {
    pub index: usize,
    pub typed: String,
    pub declaration: String,
    pub bindings: String,
    pub operations: Vec<String>,
    pub inserted: String,
    pub before: Vec<String>,
    pub after: Vec<String>,
    pub proof: String,
}

impl Receipt {
    /// Compare to independently audited frozen projects, oldest first.
    /// The caller authenticates each project and its generated tree
    /// separately. Pass the original production snapshots even when the
    /// new tree is instrumented. No candidate may supply its own history.
    pub fn check_history(&self, frozen: &[&Receipt]) -> Result<()> {
        guard(
            frozen.len() == self.predecessors.len(),
            Kind::Evidence,
            "incomplete predecessor authorization",
        )?;
        for (stage, old) in self.predecessors.iter().zip(frozen) {
            guard(
                self.target == old.target
                    && stage.typed == old.typed_sha256
                    && old.app_sources.get("app/specs/G7Declaration.antt")
                        == Some(&stage.declaration)
                    && old
                        .operations
                        .iter()
                        .map(|edge| &edge.operation_id)
                        .eq(&stage.operations),
                Kind::Evidence,
                format!("different frozen project at step {}", stage.index),
            )?;
            for edge in &old.operations {
                let key = &edge.operation_id;
                guard(
                    self.projections
                        .get(key)
                        .is_some_and(|sum| old.projections.get(key) == Some(sum))
                        && self.operations.iter().any(|e| {
                            &e.operation_id == key
                                && e.symbol == edge.symbol
                                && e.body_sha256 == edge.body_sha256
                        }),
                    Kind::Evidence,
                    format!("different existing operation {key} at step {}", stage.index),
                )?;
            }
        }
        Ok(())
    }
}

fn sequence(items: &[String], prefix: &str) -> String {
    if items.is_empty() {
        return "[]".into();
    }
    let entries: Vec<_> = items.iter().map(|s| format!("{prefix}_{s}")).collect();
    format!("[ {} ]", entries.join(", "))
}

fn declared_stage(spec: &str, invariant: &str, p: &Predecessor, next: &[String]) -> Result<()> {
    let i = p.index;
    let new = &p.inserted;
    let before = sequence(&p.before, "D.key");
    let after = sequence(&p.after, "D.key");
    let keys = sequence(&p.operations, "D.key");
    let plan = sequence(next, "D.entry");
    let split = format!("    {before} {after} D.key_{new} (g7-base-{i} s ok)");
    let bound = next.iter().rev().fold(String::from("tt"), |rest, k| {
        format!("(D.bound_{k}, {rest})")
    });
    let frozen = format!(
        "g7-frozen-{i} s ok = record {{
  spec = P{i}.g7-spec s; validate = P{i}.g7-validator; handlers = P{i}.g7-handlers;
  plan = O{i}.plan; grammar = O{i}.legal; initial = ok;
  checks = P{i}.g7-checks; laws = P{i}.g7-laws s; bindings = O{i}.aligned;
}}"
    );
    let terms = format!(
        "G7Change-{i} s = (ok : {invariant} s) →
  G.Historical g7-embed-{i} (g7-frozen-{i} s ok)
{split}
    g7-validator g7-handlers {plan}"
    );
    let launch = format!(
        "g7-historical-{i} s ok =
  G.historical g7-embed-{i} (g7-frozen-{i} s ok)
{split}
    (g7-agreement-{i} s ok) (D.resolved D.key_{new}, "
    );
    let result = format!(
        "    g7-validator g7-handlers (G.unchanged g7-app {keys} g7-validator g7-handlers)
    (g7-correct D.key_{new}) (g7-local-{new} s) {plan} {bound}"
    );
    for expected in [frozen, terms, launch, result] {
        guard(
            spec.matches(&expected).count() == 1,
            Kind::Theorem,
            format!("missing or changed historical application {i}"),
        )?;
    }
    for proof in ["projections", "permits", "formulas", "outputs", "bodies"] {
        let field = if proof == "projections" {
            "projects"
        } else {
            proof
        };
        let args = if proof == "permits" { " cs c" } else { "" };
        one(
            spec,
            &format!("  {field} = λ k pos{args}. g7-{proof}-{i} k;"),
        )?;
    }
    Ok(())
}

pub(super) fn check(
    tree: &Tree,
    instance: &Value,
    ir: &Value,
    routes: &[Route],
    program: &Program<'_>,
    krate: &str,
) -> Result<Vec<Predecessor>> {
    let stages: Vec<Predecessor> = serde_json::from_value(instance["predecessors"].clone())
        .map_err(|e| fail(Kind::Theorem, e).file(INSTANCE))?;
    let spec = tree.read(SPEC)?;
    let invariant = program
        .function("proven_initial")?
        .header
        .lines()
        .find_map(|s| {
            s.strip_prefix("    ensures valid { specs.")?
                .strip_suffix(" result }")
        })
        .filter(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'))
        .ok_or_else(|| fail(Kind::Theorem, "missing entry invariant"))?;
    let specification = format!("  initial = init; invariant = {invariant}; inputs = g7-inputs;");
    one(spec, &specification)?;
    one(
        program.function("initial")?.header,
        &format!("    ensures valid {{ specs.{invariant} result }}"),
    )?;
    let required = if stages.is_empty() {
        json!(["U01", "U02", "U03"])
    } else {
        json!(["U01", "U02", "U03", "U04"])
    };
    let files: BTreeSet<_> = tree
        .files
        .keys()
        .filter(|s| s.starts_with("app/specs/G7Prior"))
        .cloned()
        .collect();
    let expected = (0..stages.len())
        .flat_map(|i| {
            [
                format!("app/specs/G7Prior{i}Declaration.antt"),
                format!("app/specs/G7Prior{i}.antt"),
            ]
        })
        .collect();
    guard(
        instance["shared"] == required
            && files == expected
            && spec
                .lines()
                .filter(|s| s.starts_with("g7-historical-") && s.ends_with(" s ok ="))
                .count()
                == stages.len(),
        Kind::Theorem,
        "different theorem set or unaccounted historical module",
    )?;
    if stages.is_empty() {
        guard(
            !spec.contains("G7Changes") && !spec.contains("G7Prior"),
            Kind::Theorem,
            "unaccounted extension obligations",
        )?;
        return Ok(stages);
    }

    let mut keys: Vec<_> = routes.iter().map(|op| op.operation_id.clone()).collect();
    for (i, p) in stages.iter().enumerate().rev() {
        let Some(at) = keys.iter().position(|k| k == &p.inserted) else {
            return Err(fail(
                Kind::Theorem,
                format!("unknown inserted key at step {i}"),
            ));
        };
        let old_decl = format!("app/specs/G7Prior{i}Declaration.antt");
        let old_spec = format!("app/specs/G7Prior{i}.antt");
        guard(
            p.index == i
                && is_digest(&p.typed)
                && p.proof == format!("g7-historical-{i}")
                && p.before == keys[..at]
                && p.after == keys[at + 1..]
                && p.operations.iter().eq(p.before.iter().chain(&p.after))
                && tree.files.get(&old_decl) == Some(&p.declaration)
                && tree.files.get(&old_spec) == Some(&p.bindings),
            Kind::Theorem,
            format!("different predecessor or insertion order at step {i}"),
        )
        .map_err(|e| e.file(INSTANCE))?;
        let decl = tree.read(&old_decl)?;
        let prior = tree.read(&old_spec)?;
        one(prior, &specification)?;
        for (suffix, alias) in [("Declaration", "O"), ("", "P")] {
            one(spec, &format!("pub mod G7Prior{i}{suffix}"))?;
            one(
                spec,
                &format!("use Rattle.{krate}.specs.G7Prior{i}{suffix} as {alias}{i}"),
            )?;
        }
        one(
            prior,
            &format!("use Rattle.{krate}.specs.G7Prior{i}Declaration as D"),
        )?;
        one(prior, &format!("use Rattle.{krate}.specs.Generality as G"))?;
        one(decl, &format!("keys = {}", sequence(&p.operations, "key")))?;
        one(
            decl,
            &format!("plan = {}", sequence(&p.operations, "entry")),
        )?;
        for id in &p.operations {
            let j = routes
                .binary_search_by(|row| row.operation_id.cmp(id))
                .map_err(|_| fail(Kind::Theorem, "missing old key"))?;
            let row = &routes[j];
            concrete(decl, prior, row, &ir["operations"][j]).map_err(|e| e.at(row))?;
            one(spec, &format!("g7-key-{i} O{i}.key_{id} = D.key_{id}"))?;
        }
        declared_stage(spec, invariant, p, &keys).map_err(|e| e.file(SPEC))?;
        keys.remove(at);
    }

    let clauses: Vec<_> = stages
        .iter()
        .map(|p| format!("G7Change-{} s", p.index))
        .collect();
    let witnesses: Vec<_> = stages.iter().map(|p| format!("{} s", p.proof)).collect();
    let term = if witnesses.len() == 1 {
        witnesses[0].clone()
    } else {
        format!("({})", witnesses.join(", "))
    };
    one(spec, &format!("G7Changes s = {}", clauses.join(" × ")))?;
    one(spec, &format!("g7-changes s = {term}"))?;
    one(spec, "  pub extensions : G7Changes s")?;
    one(
        spec,
        "      instance = certificate; extensions = g7-changes s; selected = selected; exact = exact; follows = rule;",
    )?;
    one(
        tree.read("app/proofs/Lib.antt")?,
        "proven_initial-returns-clause-extensions known = specs.g7-changes _",
    )?;
    one(
        program.function("proven_initial")?.header,
        "    ensures extensions { specs.G7Changes result }",
    )?;
    Ok(stages)
}
