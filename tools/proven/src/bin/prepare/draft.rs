//! Diagnostic projections for a fresh project only. These calculated artifacts
//! are never independent oracles or reviewed contracts. The operator and host
//! both prohibit full assessment and execution with a development grant.
use super::*;
use package::{Payload, generated, store};
use proven::generation::{Kind as BindingKind, Project, Tree};

pub(super) fn rule(scope: &Scope) -> ReviewRule {
    let id = &scope.id;
    ReviewRule {
        project: scope.project.clone(),
        profile: scope.profile.clone(),
        baseline: format!("examples/{id}"),
        publication: String::new(),
        reference: format!("references/{id}.json"),
        tests: format!("checks/{id}.json"),
        claims: format!("claims/{id}.json"),
        mutations: format!("mutations/{id}.json"),
        writable: vec![],
        required: vec![],
        operator: None,
        b15: false,
        parents: vec![],
        added: vec![],
        approved_edits: vec![],
    }
}

fn generated_text(tree: &Tree, path: &str) -> Check<String> {
    String::from_utf8(generated(tree, path)?).map_err(|e| deny("GENERATION_UTF8", e))
}

fn locate(body: &str, start: &str) -> Check<String> {
    let mut places = body.match_indices(start);
    let at = places.next().ok_or_else(|| deny("DRAFT_CLAUSE", start))?.0;
    require(places.next().is_none(), "DRAFT_AMBIGUITY", start)?;
    Ok(body[at..]
        .split("\n\n")
        .next()
        .unwrap_or("")
        .trim_end()
        .to_owned())
}

fn catalog(
    extra: &mut Payload,
    scope: &Scope,
    project: &Project<'_>,
    tree: &Tree,
) -> Check<Catalogue> {
    let mut properties = Vec::new();
    let mut assumption_names = BTreeSet::new();
    let main = generated_text(tree, "app/src/main.rt")?;
    let spec = generated_text(tree, "app/specs/Lib.antt")?;
    let bindings: Value = data(&generated(tree, "bindings.json")?)?;
    for op in &project.ir().operations {
        let id = &op.operation_id;
        let binding = &project.registry.operations[id];
        assumption_names.extend(binding.assumptions.iter().cloned());
        for (i, key) in op.claims.iter().enumerate() {
            let (clause, fragment) = match binding.kind {
                BindingKind::Constant => {
                    let needle = format!("abbrev pub g7-fixed-{id} :");
                    ("result".to_owned(), locate(&spec, &needle)?)
                }
                BindingKind::Handler => {
                    let matches = binding
                        .clauses
                        .iter()
                        .enumerate()
                        .filter(|(_, term)| term.properties.contains(key))
                        .collect::<Vec<_>>();
                    let [(index, term)] = matches.as_slice() else {
                        return Err(deny(
                            "DRAFT_CLAUSE",
                            format!(
                                "Each draft property must identify one concrete clause. Check {id}.{key}"
                            ),
                        ));
                    };
                    let at = &bindings[id]["clauses"][*index]["generated"];
                    let line = at["line"]
                        .as_u64()
                        .and_then(|n| n.checked_sub(1))
                        .and_then(|n| usize::try_from(n).ok());
                    let statement = line
                        .and_then(|n| main.lines().nth(n))
                        .ok_or_else(|| deny("DRAFT_LINE", key))?
                        .trim();
                    require(
                        statement.starts_with(&format!(
                            "ensures {} {{ specs.{} ",
                            term.id, term.predicate
                        )),
                        "DRAFT_BINDING",
                        key,
                    )?;
                    (term.id.clone(), statement.to_owned())
                }
                BindingKind::Schema => {
                    return Err(deny(
                        "DRAFT_SCHEMA",
                        "The technical resource has no business property",
                    ));
                }
            };
            let source = format!("clauses/{}-{id}-{i}.txt", scope.id);
            require(
                extra
                    .insert(source.clone(), format!("{fragment}\n").into_bytes())
                    .is_none(),
                "DRAFT_DUPLICATE",
                &source,
            )?;
            properties.push(Claim{
                operation_id:id.clone(),property_id:key.clone(),symbol:op.symbol.clone(),clause,
                scope:"Diagnostic candidate projection without independent review".into(),
                source,anchor:fragment,
                explanation:"Proposed clause located in this exact generated program. No verification decision.".into(),
                proof:if matches!(binding.kind,BindingKind::Handler){"proofs/Lib.antt"}else{"automatic"}.into(),
                assumptions:binding.assumptions.clone(),tests:binding.tests.clone(),
            });
        }
    }
    let assumptions = assumption_names
        .into_iter()
        .map(|id| Assumption {
            id,
            owner: "Pending independent review".into(),
            scope: "Candidate assumption identifier only".into(),
            rationale: "The development presenter has no authority to adopt a project assumption."
                .into(),
            control: "Require a reviewed project package before full verification.".into(),
            revision: scope.intent_sha256.clone(),
        })
        .collect();
    Ok(Catalogue{
        properties,assumptions,limitations:vec![
        "Unreviewed project. Development diagnostics only. No full verification, execution, deployment or strict assessment is authorized.".into(),
        "OpenAPI and clauses are generated from this snapshot. No independent expectation, coverage or proof is asserted.".into(),
        "Test and assumption identifiers are author proposals. No test has been credited.".into(),
        ]
    })
}

pub(super) fn derive(
    extra: &mut Payload,
    scope: &Scope,
    rule: &ReviewRule,
    project: &Project<'_>,
    tree: &Tree,
    app: &Map,
    root: &Path,
) -> Check<()> {
    require(
        scope.kind == Kind::Development
            && extra.is_empty()
            && rule.required.is_empty()
            && !rule.b15
            && rule.operator.is_none(),
        "DRAFT_SCOPE",
        "Draft policy cannot act as an accepted baseline",
    )?;
    for path in app.keys() {
        let body = get(root, app, path)?;
        let name = format!("{}/{path}", rule.baseline);
        require(extra.insert(name, body).is_none(), "DRAFT_FILE", path)?;
    }
    let claims = catalog(extra, scope, project, tree)?;
    store(extra, &rule.claims, &claims)?;
    store(extra, &scope.rules, rule)?;
    store(extra, &rule.tests, &json!({"cases":[]}))?;
    store(extra, &rule.mutations, &json!({"cases":[]}))?;
    require(
        extra
            .insert(rule.reference.clone(), generated(tree, "openapi.json")?)
            .is_none(),
        "DRAFT_SCHEMA",
        "Duplicate schema path",
    )
}
