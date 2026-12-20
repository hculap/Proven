//! Isolated sensitivity trials. Only a pinned failing theorem with its
//! precise goal and independently supplied witness can earn a semantic kill.
use super::*;
use build::{Activity, Checked, Driver};
use store::ResultRow;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Kind {
    Semantic,
    Guard,
    Binding,
    Syntax,
    Unchanged,
    Infrastructure,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Goal {
    function: String,
    declaration: String,
    clause: String,
    goal: String,
    offset: usize,
    statement: String,
    witness: Value,
    facts: Vec<String>,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Edit {
    path: String,
    before: String,
    after: String,
    operation_id: String,
    property_id: String,
    goal: Option<Goal>,
    column: Option<usize>,
    message: Option<String>,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Case {
    id: String,
    kind: Kind,
    edit: Option<Edit>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Roster {
    cases: Vec<Case>,
}

fn roster(ctx: &Context) -> Checks<Vec<Case>> {
    let suite: Roster = data(&ctx.plan.bundle, &ctx.rules.mutations)?;
    let mut ids = BTreeSet::new();
    let mut count = 0;
    for case in &suite.cases {
        require(
            safe_name(&case.id)
                && ids.insert(&case.id)
                && case.edit.is_none()
                    == matches!(case.kind, Kind::Unchanged | Kind::Infrastructure),
            "MUTATION_SCOPE",
            "Invalid mutation name or edit",
        )?;
        if case.kind == Kind::Unchanged {
            count += 1;
        }
        if let Some(e) = &case.edit {
            relative(&e.path)?;
            require(
                e.path.starts_with("app/src/")
                    && e.path.ends_with(".rt")
                    && !e.before.is_empty()
                    && e.before != e.after
                    && !e.before.contains(['\n', '\r'])
                    && !e.after.contains(['\n', '\r'])
                    && !e.operation_id.is_empty()
                    && !e.property_id.is_empty()
                    && (case.kind == Kind::Semantic) == e.goal.is_some(),
                "MUTATION_EDIT",
                format!("Malformed approved change {}", case.id),
            )?;
        }
    }
    require(
        count == 1 && suite.cases.len() > 1,
        "MUTATION_ROSTER",
        "Require one unmodified control and actual changes",
    )?;
    if ctx.rules.b15 {
        for expected in [
            Kind::Guard,
            Kind::Binding,
            Kind::Semantic,
            Kind::Infrastructure,
            Kind::Syntax,
        ] {
            require(
                suite.cases.iter().any(|c| c.kind == expected),
                "MUTATION_ROSTER",
                format!("Missing {expected:?} trial"),
            )?;
        }
    }
    Ok(suite.cases)
}

fn expected(kind: Kind) -> &'static str {
    match kind {
        Kind::Semantic => "KILLED",
        Kind::Guard | Kind::Binding => "REJECTED",
        Kind::Syntax => "INVALID",
        Kind::Infrastructure => "ERROR",
        Kind::Unchanged => "PASSED",
    }
}

fn line_at(text: &str, before: &str) -> Checks<usize> {
    let found = text
        .split('\n')
        .enumerate()
        .filter(|(_, s)| *s == before)
        .map(|(i, _)| i + 1)
        .collect::<Vec<_>>();
    let [line] = found.as_slice() else {
        return Err(deny(
            "MUTATION_SITE",
            "Absent or ambiguous approved edit site",
        ));
    };
    Ok(*line)
}
fn rewrite(text: &str, edit: &Edit) -> Checks<(usize, String, String)> {
    let line = line_at(text, &edit.before)?;
    let mut lines = text.split('\n').collect::<Vec<_>>();
    lines[line - 1] = &edit.after;
    let patch = format!(
        "--- a/{0}\n+++ b/{0}\n@@ -{1},1 +{1},1 @@\n-{2}\n+{3}\n",
        edit.path, line, edit.before, edit.after
    );
    Ok((line, lines.join("\n"), patch))
}

// Rattle prints the named fields of a constructed response in the order
// of the *type declaration*. A reviewed goal may originate in a separate
// caller with a different declaration order. Render exactly once, from
// protected inputs before starting the compiler. Do not normalize its log.
fn render_response(
    statement: &str,
    tag: &str,
    model: &str,
    fields: &BTreeSet<&str>,
    source: &str,
) -> Checks<String> {
    let start = format!("{tag} {{ ");
    let Some((head, raw)) = statement.split_once(&start) else {
        return Ok(statement.to_owned());
    };
    let malformed = || deny("MUTATION_RENDER", "Ambiguous named response or declaration");
    let (record, tail) = raw.split_once("; }").ok_or_else(malformed)?;
    require(
        !record.contains(['{', '}', '\n']) && !tail.contains(&start),
        "MUTATION_RENDER",
        "Expected one flat response constructor",
    )?;
    let mut values = BTreeMap::new();
    for pair in record.split("; ") {
        let (key, value) = pair.split_once(" = ").ok_or_else(malformed)?;
        if !fields.contains(key) || value.is_empty() || values.insert(key, pair).is_some() {
            return Err(malformed());
        }
    }
    let header = format!("pub struct {model} {{");
    let line = line_at(source, &header)?;
    let body = source.lines().skip(line);
    let mut ordered = vec![];
    for field in body {
        if field == "}" {
            require(
                values.is_empty() && ordered.len() == fields.len(),
                "MUTATION_RENDER",
                "Declaration, response model and named expected fields disagree",
            )?;
            return Ok(format!("{head}{start}{}; }}{tail}", ordered.join("; ")));
        }
        let name = field
            .strip_prefix("    pub ")
            .and_then(|s| s.split_once(": "))
            .map(|pair| pair.0)
            .ok_or_else(malformed)?;
        ordered.push(values.remove(name).ok_or_else(malformed)?);
    }
    Err(malformed())
}

fn rendered_statement(
    ctx: &Context,
    run: &Run,
    edit: &Edit,
    source: &str,
) -> Checks<Option<String>> {
    let Some(goal) = &edit.goal else {
        return Ok(None);
    };
    let binding = ctx
        .routes(&ctx.baseline)?
        .into_iter()
        .find(|r| r.operation_id == edit.operation_id)
        .ok_or_else(|| deny("MUTATION_RENDER", "Missing operation"))?
        .binding;
    let (Some(kind), Some(variant)) = (binding["decision"].as_str(), binding["success"].as_str())
    else {
        return Ok(Some(goal.statement.clone()));
    };
    let raw = read(&run.directory, "generated/ir.json")?;
    require(
        run.state.generated.get("ir.json") == Some(&digest(&raw)),
        "MUTATION_RENDER",
        "Changed intermediate representation for the expected goal",
    )?;
    let ir: Value = serde_json::from_slice(&raw).map_err(tool)?;
    let operation = ir["operations"]
        .as_array()
        .and_then(|ops| ops.iter().find(|op| op["operationId"] == edit.operation_id));
    let name = operation
        .and_then(|op| op["ok"].as_str())
        .ok_or_else(|| deny("MUTATION_RENDER", "Unknown response type"))?;
    let fields = ir["model"][name]
        .as_object()
        .ok_or_else(|| deny("MUTATION_RENDER", "Missing response fields"))?
        .keys()
        .map(String::as_str)
        .collect();
    render_response(
        &goal.statement,
        &format!("{kind}-make-{variant}"),
        name,
        &fields,
        source,
    )
    .map(Some)
}

fn diagnostic<'a>(
    ctx: &Context,
    edit: &'a Edit,
    text: &str,
    line: usize,
    rendered: Option<&'a str>,
) -> Checks<action::ExpectedDiagnostic<'a>> {
    if let Some(g) = &edit.goal {
        let declaration = line_at(text, &g.declaration)?;
        let c = ctx
            .catalogue()?
            .properties
            .into_iter()
            .find(|c| c.operation_id == edit.operation_id && c.property_id == edit.property_id)
            .ok_or_else(|| deny("MUTATION_PROPERTY", "Missing frozen operation and property"))?;
        require(
            c.clause == g.clause
                && c.symbol.rsplit("::").next() == Some(&g.function)
                && !g.witness.is_null()
                && !g.facts.is_empty()
                && g.facts.iter().all(|f| !f.trim().is_empty()),
            "MUTATION_PROPERTY",
            "Unbound clause, symbol, witness or evidence",
        )?;
        Ok(action::ExpectedDiagnostic::Goal {
            function: &g.function,
            line: declaration,
            column: 1,
            clause: &g.clause,
            goal: &g.goal,
            goal_line: line
                .checked_add(g.offset)
                .ok_or_else(|| deny("MUTATION_SITE", "Invalid line offset"))?,
            statement: rendered
                .ok_or_else(|| deny("MUTATION_RENDER", "Missing reviewed statement"))?,
        })
    } else {
        Ok(action::ExpectedDiagnostic::Syntax {
            column: edit.column.ok_or_else(|| tool("Missing syntax column"))?,
            message: edit
                .message
                .as_deref()
                .ok_or_else(|| tool("Missing syntax message"))?,
        })
    }
}

fn edited(
    driver: &Driver<'_>,
    run: &mut Run,
    case: &Case,
    edit: &Edit,
    rel: &str,
    source: &Path,
) -> Checks<ResultRow> {
    let ctx = driver.ctx;
    let text = String::from_utf8(read(source, &edit.path)?).map_err(tool)?;
    let (line, changed, diff) = rewrite(&text, edit)?;
    let patch = format!("{rel}/change.diff");
    write(&run.directory, &patch, diff.as_bytes())?;
    put(source, &edit.path, changed.as_bytes())?;
    let mut expected_files = run.state.generated.clone();
    expected_files.insert(edit.path.clone(), digest(changed.as_bytes()));
    require(
        snapshot(source, &[])? == expected_files,
        "MUTATION_DRIFT",
        "More than one reviewed line changed",
    )?;
    let mut status = "SURVIVED";
    let mut goal = None;
    let mut links = vec![patch.clone()];
    let mut witness = None;
    let reason;
    if matches!(case.kind, Kind::Binding | Kind::Guard) {
        let required = if case.kind == Kind::Binding {
            "BINDING_CALLEE"
        } else {
            "BINDING_GUARD"
        };
        let verdict = ctx.verify_binding(source, &run.state.generated, Variant::Production);
        let path = format!("{rel}/audit.json");
        match verdict {
            Err(errors) => {
                json(&run.directory, &path, &errors)?;
                require(
                    errors.len() == 1 && errors[0].code == required,
                    "MUTATION_ATTRIBUTION",
                    format!("Expected {required} for {}, observed {errors:?}", case.id),
                )?;
                status = "REJECTED";
                reason = errors[0].message.clone();
            }
            Ok(record) => {
                json(&run.directory, &path, &record)?;
                reason = "The changed binding passed the independent audit.".into();
            }
        }
        links.push(path);
    } else {
        let original: engine::Inputs = data(&run.directory, "build/link/inputs.json")?;
        let rendered = rendered_statement(ctx, run, edit, &text)?;
        if let Some(g) = &edit.goal {
            let path = format!("{rel}/projection.json");
            json(
                &run.directory,
                &path,
                &json!({
                    "reviewed":g.statement,"emitted":rendered,"irSha256":run.state.generated["ir.json"],
                    "sourceSha256":digest(text.as_bytes()),"operationId":edit.operation_id,"propertyId":edit.property_id
                }),
            )?;
            links.push(path);
        }
        let expected = [diagnostic(ctx, edit, &text, line, rendered.as_deref())?];
        let job = Activity::Mutant {
            original: &original,
            operation: &edit.operation_id,
            property: &edit.property_id,
            edit: action::PlannedEdit {
                path: &edit.path,
                line,
                before: &edit.before,
                after: &edit.after,
            },
            expected: &expected,
        };
        let result = driver.drive(run, rel, source, job)?.full()?;
        match result {
            engine::Run::Built { .. } => reason = "The edited program passed verification.".into(),
            engine::Run::Rejected { rejection, .. } => {
                require(
                    rejection.operation_id == edit.operation_id
                        && rejection.property_id == edit.property_id
                        && rejection.sources.get(&edit.path) == expected_files.get(&edit.path),
                    "MUTATION_ATTRIBUTION",
                    "Wrong mutation evidence",
                )?;
                if let Some(g) = &edit.goal {
                    // Attribute each witness to every audited compiler diagnostic.
                    // A matching fragment anywhere else in the build is insufficient.
                    require(
                        rejection.class == action::FailureClass::Eligible
                            && rejection.goal.as_ref() == Some(&g.goal)
                            && rejection.statement.as_ref() == rendered.as_ref()
                            && !rejection.diagnostics.is_empty()
                            && rejection.diagnostics.values().all(|block| {
                                g.facts.iter().all(|fact| {
                                    block
                                        .lines()
                                        .filter(|line| {
                                            line.trim_start().strip_prefix("-- ")
                                                == Some(fact.as_str())
                                        })
                                        .count()
                                        == 1
                                })
                            }),
                        "MUTATION_ATTRIBUTION",
                        "The rejected goal, statement or witness does not match the reviewed change",
                    )?;
                    status = "KILLED";
                    goal = rejection.goal;
                    witness = Some(&g.witness);
                    reason = format!(
                        "The authenticated theorem failed on {} after successful type checking.",
                        g.clause
                    );
                } else {
                    require(
                        rejection.class == action::FailureClass::Invalid
                            && rejection.goal.is_none(),
                        "MUTATION_ATTRIBUTION",
                        "Syntax failure misclassified",
                    )?;
                    status = "INVALID";
                    reason = "The approved syntax control failed during parsing.".into();
                }
            }
        }
        links.extend([
            format!("{rel}/link/engine.json"),
            format!("{rel}/link/program/launch.log"),
        ]);
    }
    require(
        snapshot(source, &[])? == expected_files,
        "MUTATION_DRIFT",
        "Mutant changed during trial",
    )?;
    run.row(&case.id,status==expected(case.kind),true,links,reason,json!({"kind":case.kind,"status":status,"goal":goal,
        "diff":patch,"propertyId":edit.property_id,"operationId":edit.operation_id,"witness":witness,"source":sha(&expected_files)?}))
}

fn deadline_observation(
    directory: &Path,
    path: &str,
    observed: Vec<Diagnostic>,
) -> Checks<Vec<Diagnostic>> {
    // Admission can fail before the compiler starts. Only an observed build
    // deadline has a corresponding rejection record to inspect.
    if !matches!(observed.as_slice(), [d] if d.phase == "build" && d.code == "TIMEOUT" && d.exit == 6)
    {
        return Err(observed);
    }
    let record: Value = data(directory, path)?;
    if record["timeout"] != true {
        return Err(observed);
    }
    Ok(observed)
}

fn trial(driver: &Driver<'_>, run: &mut Run, checked: &Checked, case: &Case) -> Checks<ResultRow> {
    let ctx = driver.ctx;
    let rel = format!("mutations/{}", case.id);
    let receipt = ctx.authorize(
        driver.request,
        &rel,
        run.id(),
        Some(&run.state.generated),
        driver.control,
    )?;
    let grant = run.record(ctx, &receipt)?;
    let root = mkdirs(&run.directory, &rel)?;
    let source = root.join("generated");
    copy(
        &run.directory.join("generated"),
        &source,
        &run.state.generated,
    )?;
    if let Some(edit) = &case.edit {
        return edited(driver, run, case, edit, &rel, &source);
    }
    let mut links = vec![grant];
    let (detail, reason) = if case.kind == Kind::Unchanged {
        let engine::Run::Built { program, .. } = driver
            .drive(run, &rel, &source, Activity::Program)?
            .full()?
        else {
            return Err(tool("Unchanged control did not build"));
        };
        let (replay, receipt) = ctx.replay(run, &rel, &source, Variant::Production)?;
        let path = source
            .parent()
            .ok_or_else(|| tool("Invalid control root"))?
            .join("link/products")
            .join(ctx.program_name()?);
        let inputs = run.state.generated.clone();
        let approved = ctx.proof_evidence(run, &rel, replay, &receipt, &path, &inputs)?;
        require(
            checked.program.archived_sha256 == program.archived_sha256
                && model::hash(&program)? == model::hash(&approved.program)?,
            "CONTROL_DRIFT",
            "Unmodified program or receipt differs",
        )?;
        links.push(driver.attest(run, &approved, "unchanged-control", &inputs)?);
        links.push(format!("{rel}/link/engine.json"));
        (
            json!({"kind":case.kind,"status":"PASSED","controlSha256":program.archived_sha256}),
            "A separately built unchanged copy passed with the same executable identity.",
        )
    } else {
        let result = driver.drive(run, &rel, &source, Activity::DeadlineControl);
        let Err(observed) = result else {
            return Err(testing::failure(
                "The deliberate deadline did not interrupt the build",
            ));
        };
        let path = format!("{rel}/rejection.json");
        let observed = deadline_observation(&run.directory, &path, observed)?;
        require(
            !root.join("link/products").exists(),
            "UNEXPECTED_PUBLICATION",
            "The interrupted build produced a deliverable",
        )?;
        links.push(path);
        (
            json!({"kind":case.kind,"status":"ERROR","deadlineSeconds":8,"observation":observed}),
            "An intentionally interrupted isolated build produced an infrastructure error and no publication.",
        )
    };
    run.row(&case.id, true, true, links, reason.into(), detail)
}

pub fn verify(ctx: &Context, run: &Run) -> Checks<()> {
    let cases = roster(ctx)?;
    require(
        cases.len() == run.state.mutations.len(),
        "MUTATION_COVERAGE",
        "Missing or extra trials",
    )?;
    for case in cases {
        let row = run
            .state
            .mutations
            .get(&case.id)
            .ok_or_else(|| deny("MUTATION_COVERAGE", &case.id))?;
        require(
            row.passed
                && row.complete
                && row.detail["kind"] == json!(case.kind)
                && row.detail["status"] == expected(case.kind),
            "MUTATION_CLASS",
            format!("Unexpected result for {}", case.id),
        )?;
        if let Some(edit) = &case.edit
            && let Some(g) = &edit.goal
        {
            require(
                row.detail["goal"] == g.goal
                    && row.detail["witness"] == g.witness
                    && row.detail["propertyId"] == edit.property_id,
                "MUTATION_SCOPE",
                "Unrelated property or witness",
            )?;
        }
    }
    Ok(())
}

pub fn exercise(driver: &Driver<'_>, run: &mut Run, checked: &Checked) -> Checks<()> {
    let ctx = driver.ctx;
    require(
        run.state.verified_tests
            && run.state.subset.is_none()
            && run.state.mutations.is_empty()
            && run.state.diagnostics.is_empty()
            && !run.state.tests.is_empty()
            && run.state.tests.values().all(|r| r.passed && r.complete),
        "BASELINE_REQUIRED",
        "Need the unmodified passing build and complete tests of this run",
    )?;
    let schedule = testing::roster(ctx)?;
    let test = schedule
        .iter()
        .find(|c| c.kind == "mutation")
        .ok_or_else(|| deny("MUTATION_ROSTER", "Missing test role"))?;
    let mut errors = Vec::new();
    for case in roster(ctx)? {
        driver.control.check()?;
        let row = match trial(driver, run, checked, &case) {
            Ok(row) => row,
            Err(mut observed) => {
                let path = format!("mutations/{}/error.json", case.id);
                json(&run.directory, &path, &observed)?;
                let invalid = observed
                    .iter()
                    .any(|d| d.code == "MUTATION_SITE" || d.code == "MUTATION_EDIT");
                let status = if invalid { "INVALID" } else { "ERROR" };
                let reason = observed
                    .iter()
                    .map(|d| d.message.as_str())
                    .collect::<Vec<_>>()
                    .join("\n");
                let stop = observed.iter().any(|d| {
                    matches!(
                        d.code.as_str(),
                        "INPUT_DRIFT"
                            | "GRANT_DRIFT"
                            | "MCP_SCOPE"
                            | "CANCELLED"
                            | "CHECKER_REJECTED"
                    )
                });
                if stop {
                    return Err(observed);
                }
                errors.append(&mut observed);
                run.row(
                    &case.id,
                    false,
                    false,
                    vec![path],
                    reason,
                    json!({"kind":case.kind,"status":status}),
                )?
            }
        };
        if !row.passed {
            let mut issue = Diagnostic::error(
                5,
                "mutation",
                &format!(
                    "MUTATION_{}",
                    row.detail["status"].as_str().unwrap_or("ERROR")
                ),
                format!("{}: {}", row.id, row.reason),
                "Inspect this isolated trial without changing any protected expectation.",
            );
            issue.log_ref = row.evidence.first().cloned();
            issue.goal = row.detail["goal"].as_str().map(str::to_owned);
            errors.push(issue);
        }
        run.state.mutations.insert(case.id, row);
        run.remeasure(ctx)?;
    }
    let path = "mutations/observations.json";
    json(&run.directory, path, &run.state.mutations)?;
    let result=run.row(&test.id,errors.is_empty(),true,vec![path.into()],
        if errors.is_empty(){"Every required trial had the reviewed classification."}else{"One or more trials failed."}.into(),
        json!({"mutationsSha256":one(&run.directory,path)?,"baseline":checked.program.archived_sha256}))?;
    run.state.tests.insert(test.id.clone(), result);
    if !errors.is_empty() {
        return Err(errors);
    }
    verify(ctx, run)?;
    run.state.verified_mutations = true;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn deadline_cannot_mask_an_early_refusal() {
        let mut denied = Diagnostic::error(
            6,
            "acceptance",
            "CHECKER_REJECTED",
            "lost checker result",
            "obtain fresh evidence",
        );
        denied.facts.push("request 77".into());
        let root = std::env::temp_dir();
        let absent = format!("trial-{}/rejection.json", unique().unwrap());
        let result = deadline_observation(&root, &absent, vec![denied]);
        let actual = result.unwrap_err();
        assert_eq!(actual[0].code, "CHECKER_REJECTED");
        assert_eq!(actual[0].exit, 6);
        assert_eq!(actual[0].facts, ["request 77"]);
    }

    #[test]
    fn deadline_requires_one_build_timeout_and_its_receipt() {
        let root = std::env::temp_dir().join(unique().unwrap());
        fresh(&root).unwrap();
        let timeout = Diagnostic::error(6, "build", "TIMEOUT", "interrupted", "see log");
        let path = "rejection.json";
        assert!(deadline_observation(&root, path, vec![timeout.clone()]).is_err());
        json(&root, path, &json!({"timeout":false})).unwrap();
        assert!(deadline_observation(&root, path, vec![timeout.clone()]).is_err());
        let path = "deadline.json";
        json(&root, path, &json!({"timeout":true})).unwrap();
        let early = Diagnostic::error(6, "acceptance", "CHECKER_REJECTED", "missing", "retry");
        for mut invalid in [timeout.clone(), early.clone()] {
            invalid.phase = "acceptance".into();
            let original = vec![invalid];
            assert_eq!(
                deadline_observation(&root, path, original.clone()),
                Err(original)
            );
        }
        let mixed = vec![early, timeout.clone()];
        assert_eq!(deadline_observation(&root, path, mixed.clone()), Err(mixed));
        let sole = vec![timeout];
        assert_eq!(deadline_observation(&root, path, sole.clone()), Ok(sole));
        fs::remove_dir_all(&root).unwrap();
    }
    #[test]
    fn named_results_follow_the_published_type_without_changing_terms() {
        let source = "pub struct Answer {\n    pub a: u32,\n    pub z: u32,\n}\n";
        let project = |term: &str| {
            render_response(term, "Tag", "Answer", &BTreeSet::from(["a", "z"]), source)
        };
        assert_eq!(
            project("f Tag { z = k.v; a = x; }; ok").unwrap(),
            "f Tag { a = x; z = k.v; }; ok"
        );
        assert_ne!(
            project("f Tag { z = x; a = k.v; }; ok").unwrap(),
            "f Tag { a = x; z = k.v; }; ok"
        );
        for bad in [
            "Tag { a = x; }",
            "Tag { a = x; a = x; }",
            "Tag { a = x; b = y; }",
            "Tag { a = x; z = q; } Tag { z = u; a = x; }",
        ] {
            assert!(project(bad).is_err());
        }
    }
    #[test]
    fn exact_line_and_no_ambiguous_edits() {
        assert_eq!(line_at("aaa\n  b\nc\n", "  b").unwrap(), 2);
        for bad in ["a\n  b\n  b\n", "b\n", "a\n  b \n"] {
            assert!(line_at(bad, "  b").is_err());
        }
    }
}
