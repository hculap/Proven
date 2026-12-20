//! Attribute compiler locations via the sealed assembly map. The original
//! compiler wording and each stable goal ID are retained even on a partial
//! or truncated diagnostic. Never infer a property from a message keyword.
use super::*;
use engine::DevKind;
use proven::diagnostic::Span;

fn map_source(generated: &Span, rows: &[Value]) -> Option<Span> {
    for row in rows {
        let g: Span = serde_json::from_value(row.get("generated")?.clone()).ok()?;
        if g.path != generated.path || generated.line < g.line || generated.line >= g.end_line {
            continue;
        }
        let mut s: Span = serde_json::from_value(row.get("source")?.clone()).ok()?;
        if s.end_line.checked_sub(s.line)? != g.end_line.checked_sub(g.line)? {
            return Some(s);
        }
        s.end_line = s.line + generated.end_line.min(g.end_line) - g.line;
        s.line += generated.line - g.line;
        s.column = generated.column;
        s.end_column = generated.end_column;
        return Some(s);
    }
    None
}

fn locate(original: &engine::DevDiagnostic, goal: Option<&engine::DevGoal>) -> Option<Span> {
    let s = original.generated_span.as_ref()?;
    if let Some(line) = goal.and_then(|g| g.line) {
        return Some(Span {
            path: s.path.clone(),
            line,
            column: 1,
            end_line: line + 1,
            end_column: 1,
        });
    }
    Some(Span {
        path: s.path.clone(),
        line: s.line,
        column: s.column,
        end_line: s.end_line,
        end_column: s.end_column,
    })
}

fn match_clause<'a>(
    item: &engine::DevDiagnostic,
    id: Option<&str>,
    rows: &'a [model::Claim],
) -> Vec<&'a model::Claim> {
    rows.iter()
        .filter(|claim| {
            let function = claim.symbol.rsplit("::").next().unwrap_or(&claim.symbol);
            let tag = format!("{function}-ensures-{}", claim.clause);
            let separator = format!("-clause-{}", claim.clause);
            let matching = item
                .function
                .as_deref()
                .is_some_and(|f| f == function || f == claim.symbol);
            (matching && id.is_some_and(|g| g.ends_with(&separator)))
                || (id.is_none()
                    && item
                        .message
                        .split([' ', '.', '{', '}', '`', '(', ')'])
                        .any(|s| s == tag))
        })
        .collect()
}

pub fn project(
    ctx: &Context,
    run: &Run,
    rel: &str,
    items: &[engine::DevDiagnostic],
) -> Checks<Vec<Diagnostic>> {
    let source: Value = data(&run.directory, "sources.json")?;
    let bindings: Value = data(&run.directory, "bindings.json")?;
    let assembly = source["assembly"]
        .as_array()
        .ok_or_else(|| deny("SOURCE_MAP", "Missing assembly locations"))?;
    let registry = ctx.catalogue()?;
    let mut result = Vec::new();
    for original in items {
        let (exit, phase, code, hint) = match original.kind {
            DevKind::InvalidPrefix => (
                2,
                "arguments",
                "INVALID_PREFIX",
                "Use a valid case-sensitive verifier prefix.",
            ),
            DevKind::NoMatchingFunction => (
                2,
                "arguments",
                "UNKNOWN_PREFIX",
                "Choose a bound function or omit the filter.",
            ),
            DevKind::Syntax => (
                2,
                "syntax",
                "SYNTAX",
                "Correct the syntax at the indicated source location.",
            ),
            DevKind::OpenGoal => (
                4,
                "proof",
                "OPEN_GOAL",
                "Inspect the facts and the expected clause. Repair the permitted body or proof without changing the domain.",
            ),
            DevKind::RejectedProof => (
                4,
                "proof",
                "REJECTED_PROOF",
                "Check the proof term against the frozen clause, imports and record shape.",
            ),
            DevKind::Unrecognized => (
                6,
                "tool",
                "UNKNOWN_DIAGNOSTIC",
                "Inspect the unrecognized compiler block and the pinned renderer.",
            ),
            DevKind::Incomplete => (
                6,
                "tool",
                "INCOMPLETE_DIAGNOSTICS",
                "Consult every recheck attempt and re-run with precise filters.",
            ),
            DevKind::ToolFailure => (
                6,
                "tool",
                "VERIFIER_ERROR",
                "Inspect the tool invocation, input lock and logs before retrying.",
            ),
        };
        let log = original
            .log_ref
            .as_ref()
            .map(|p| format!("{rel}/link/{}", p.display()));
        if let Some(entry) = &log {
            checked_file(&run.directory, entry)?;
        }
        for index in 0..original.goals.len().max(1) {
            let goal = original.goals.get(index);
            let mut d = Diagnostic::error(exit, phase, code, &original.message, hint);
            d.goal = goal.map(|g| g.id.clone());
            d.generated_span = locate(original, goal);
            d.source_span = d
                .generated_span
                .as_ref()
                .and_then(|s| map_source(s, assembly));
            d.permitted_edits.extend(ctx.rules.writable.iter().cloned());
            d.log_ref = log.clone();
            if !original.details.is_empty() {
                d.facts.push(original.details.clone())
            }
            if let Some(g) = goal {
                d.facts.push(g.statement.clone());
            }
            let claims = match_clause(original, d.goal.as_deref(), &registry.properties);
            if claims.len() == 1 {
                let c = claims[0];
                d.operation_id = Some(c.operation_id.clone());
                d.property_id = Some(c.property_id.clone());
                let contract = c.formula(ctx)?;
                d.expected_clause = Some(contract.formula);
                d.protected_dependencies = contract.dependencies;
                if d.source_span.is_none() {
                    d.source_span =
                        serde_json::from_value(bindings[&c.operation_id]["body"]["source"].clone())
                            .ok();
                }
            } else if let Some(name) = &original.function {
                let matched = bindings.as_object().and_then(|o| {
                    o.iter().find(|(_, b)| {
                        b["symbol"]
                            .as_str()
                            .is_some_and(|sym| sym.rsplit("::").next() == Some(name))
                    })
                });
                if let Some((op, row)) = matched {
                    d.operation_id = Some(op.clone());
                    let clause = row["clauses"].as_array().and_then(|rows| {
                        rows.iter().find(|c| {
                            let Some(id) = c["clause"]["id"].as_str() else {
                                return false;
                            };
                            d.goal
                                .as_deref()
                                .is_some_and(|g| g.ends_with(&format!("-clause-{id}")))
                        })
                    });
                    if let Some(record) = clause {
                        let ids = record["clause"]["properties"].as_array();
                        if let Some([property]) = ids.map(Vec::as_slice) {
                            d.property_id = property.as_str().map(str::to_string);
                        }
                        d.expected_clause = Some(record["clause"].to_string());
                    }
                }
            }
            if d.protected_dependencies.is_empty() {
                d.protected_dependencies = ctx
                    .checked
                    .keys()
                    .filter(|n| !ctx.rules.writable.contains(*n))
                    .cloned()
                    .collect();
            }
            result.push(d);
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_half_open_assembly_intervals() {
        let rows = [
            json!({"generated":{"path":"app/src/main.rt","line":75,"column":1,"endLine":95,"endColumn":1},
                "source":{"path":"bodies/operate.rt","line":1,"column":1,"endLine":21,"endColumn":1}}),
        ];
        let mut pos = Span {
            path: "app/src/main.rt".into(),
            line: 77,
            column: 5,
            end_line: 77,
            end_column: 8,
        };
        let s = map_source(&pos, &rows).unwrap();
        assert_eq!(
            (s.path.as_str(), s.line, s.column, s.end_line, s.end_column),
            ("bodies/operate.rt", 3, 5, 3, 8)
        );
        pos.line = 95;
        assert!(map_source(&pos, &rows).is_none());
    }
}
