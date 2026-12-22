//! Attribute compiler locations via the sealed assembly map. The original
//! compiler wording and each stable goal ID are retained even on a partial
//! or truncated diagnostic. Never infer a property from a message keyword.
use super::*;
use engine::DevKind;
use proven::diagnostic::Span;

pub(super) fn map_source(generated: &Span, rows: &[Value]) -> Option<Span> {
    let start = (generated.line, generated.column);
    let end = (generated.end_line, generated.end_column);
    if end < start {
        return None;
    }
    for row in rows {
        let g: Span = serde_json::from_value(row.get("generated")?.clone()).ok()?;
        let range = (g.line, g.column)..(g.end_line, g.end_column);
        if g.path != generated.path || !range.contains(&start) {
            continue;
        }
        let mut s: Span = serde_json::from_value(row.get("source")?.clone()).ok()?;
        if s.end_line.checked_sub(s.line)? != g.end_line.checked_sub(g.line)? {
            return Some(s);
        }
        // Compiler goals may cover a whole line. Clip them to the imported
        // range even if the last line has no trailing newline.
        let project = |(line, column)| {
            let offset = line - g.line;
            let column = if offset == 0 {
                s.column + (column - g.column)
            } else {
                column
            };
            (s.line + offset, column)
        };
        let from = project(start);
        (s.end_line, s.end_column) = project(end.min(range.end));
        (s.line, s.column) = from;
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
    fn witness_locations_exclude_injected_adapters() {
        let root = Path::new("../../examples/inventory");
        let project = Project::load(root, root).unwrap();
        let caller = fs::read_to_string(root.join("tests/caller.rt")).unwrap();
        for variant in [Variant::Production, Variant::Counts, Variant::Pressure] {
            let server = project.server(variant).unwrap();
            let path = "app/src/witnesses.rt";
            let text = std::str::from_utf8(&server.files[Path::new(path)]).unwrap();
            let start = text.strip_suffix(&caller).unwrap().len();
            let map: Value =
                serde_json::from_slice(&server.files[Path::new("sources.json")]).unwrap();
            let rows = map["assembly"].as_array().unwrap();
            let witness = rows
                .iter()
                .filter(|row| row["generated"]["path"] == path)
                .collect::<Vec<_>>();
            assert_eq!(witness.len(), 1);
            assert_eq!(witness[0]["sha256"], digest(caller.as_bytes()));
            let from = caller.find("fn ").unwrap();
            let at = Span::from_bytes(path, text, start + from..start + from + 2);
            let mapped = map_source(&at, rows).unwrap();
            assert_eq!(
                mapped,
                Span::from_bytes("tests/caller.rt", &caller, from..from + 2)
            );
            assert!(map_source(&Span::from_bytes(path, text, 0..3), rows).is_none());
        }
    }

    #[test]
    fn application_proof_excludes_generated_certificates() {
        let root = Path::new("../../examples/hello");
        let source = fs::read_to_string(root.join("proofs/Lib.antt")).unwrap();
        let project = Project::load(root, root).unwrap();
        let server = project.server(Variant::Production).unwrap();
        let generated = &server.files[Path::new("app/proofs/Lib.antt")];
        assert!(generated.starts_with(source.as_bytes()) && generated.len() > source.len());
        let map: Value = serde_json::from_slice(&server.files[Path::new("sources.json")]).unwrap();
        let rows = map["assembly"].as_array().unwrap();
        let imports = rows
            .iter()
            .filter(|row| row["source"]["path"] == "proofs/Lib.antt")
            .collect::<Vec<_>>();
        assert_eq!(imports.len(), 1);
        assert_eq!(imports[0]["sha256"], digest(source.as_bytes()));
        let mut point = Span::from_bytes(
            "app/proofs/Lib.antt",
            &source,
            source.rfind("known =").unwrap()..source.len(),
        );
        let mut expected = point.clone();
        expected.path = "proofs/Lib.antt".into();
        assert_eq!(map_source(&point, rows), Some(expected));
        point.line = source.lines().count() + 1;
        point.end_line = point.line + 1;
        point.column = 1;
        assert_eq!(map_source(&point, rows), None);
    }

    #[test]
    fn unterminated_proof_line_maps_through_its_final_character() {
        let input = "pub example : α\nexample = ?";
        let name = "app/proofs/Lib.antt";
        let source = Span::from_bytes("proofs/Lib.antt", input, 0..input.len());
        let span = Span::from_bytes(name, input, 0..input.len());
        let rows = [json!({"generated":span, "source":source})];
        let mut point = Span::from_bytes(name, input, input.find('?').unwrap()..input.len());
        point.end_line += 1;
        point.end_column = 1;
        let actual = map_source(&point, &rows).unwrap();
        assert_eq!(
            (
                actual.line,
                actual.column,
                actual.end_line,
                actual.end_column
            ),
            (2, 11, 2, 12)
        );
        point.column += 1;
        assert_eq!(map_source(&point, &rows), None);
    }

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
