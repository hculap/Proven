//! Human view over exactly the validated Appendix C object. No markup
//! supplied by a project, a diagnostic or an action log is evaluated.
use super::*;
use std::fmt::Write as _;

fn escape(s: &str) -> String {
    let mut result = String::new();
    for c in s.chars() {
        match c {
            '&' => result.push_str("&amp;"),
            '<' => result.push_str("&lt;"),
            '>' => result.push_str("&gt;"),
            '|' => result.push_str("&#124;"),
            '`' => result.push_str("&#96;"),
            '[' => result.push_str("&#91;"),
            ']' => result.push_str("&#93;"),
            '*' => result.push_str("&#42;"),
            '#' => result.push_str("&#35;"),
            '~' => result.push_str("&#126;"),
            '@' => result.push_str("&#64;"),
            ':' => result.push_str("&#58;"),
            '-' if result.is_empty() => result.push_str("&#45;"),
            '+' if result.is_empty() => result.push_str("&#43;"),
            '\\' => result.push_str("&#92;"),
            c if c.is_control() || matches!(c,'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}') => {
                result.extend(c.escape_debug())
            }
            _ => result.push(c),
        }
    }
    result
}

fn show<T: Serialize>(v: T) -> String {
    match serde_json::to_value(v).expect("typed report value") {
        serde_json::Value::String(s) => escape(&s),
        serde_json::Value::Null => "Unavailable".into(),
        serde_json::Value::Array(a) if a.is_empty() => "—".into(),
        serde_json::Value::Array(a) if a.iter().all(|v| v.is_string()) => {
            a.iter().map(show).collect::<Vec<_>>().join(", ")
        }
        other => escape(&other.to_string()),
    }
}

fn link(path: &str) -> String {
    let mut url = String::new();
    for c in path.bytes() {
        if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'/') {
            url.push(c as char);
        } else {
            let _ = write!(url, "%{c:02X}");
        }
    }
    format!("[{}](./{})", escape(path), url)
}

fn references(paths: &[String]) -> String {
    if paths.is_empty() {
        "—".into()
    } else {
        paths.iter().map(|s| link(s)).collect::<Vec<_>>().join(", ")
    }
}

fn optional_link(path: &Option<String>) -> String {
    path.as_deref()
        .map(link)
        .unwrap_or_else(|| "Unavailable".into())
}

fn row(out: &mut String, cells: &[String]) {
    let _ = writeln!(out, "| {} |", cells.join(" | "));
}

fn table(out: &mut String, title: &str, headers: &str) {
    let _ = writeln!(out, "\n## {title}\n\n| {headers} |");
    row(out, &vec!["---".to_owned(); headers.split('|').count()]);
}

fn identifier(out: &mut String, r: &Report) {
    let info = &r.run;
    let c = &r.checks;
    let _ = writeln!(
        out,
        "# Proven guarantee report\n\n**{}** · {} · {}\n\n{}",
        show(info.status),
        escape(&info.profile),
        show(info.scope),
        escape(&info.reason)
    );
    table(out, "Run", "Field | Observation");
    for (name, value) in [
        ("Run ID", show(&info.run_id)),
        ("Schema version", show(info.schema_version)),
        ("Invocation", show(&info.invocation_id)),
        ("Revision", show(&info.commit)),
        ("Transport", show(info.transport)),
        ("Target", show(&info.target)),
        ("Original PRD outcome", show(c.original)),
        ("Expanded public outcome", show(c.expanded)),
        ("Input SHA-256", show(&r.inputs.sha256)),
        ("After SHA-256", show(&r.inputs.after_sha256)),
        ("Decision receipt", optional_link(&c.checker_receipt)),
    ] {
        row(out, &[name.into(), value]);
    }
    out.push_str("\n[Full report](./report.json) · [Input maps](./inputs.json) · [Diagnostics](./diagnostics.jsonl)\n");
    if let Some(b) = &c.bridge {
        let _ = writeln!(
            out,
            "\nTransport exception  {} · {} · {}",
            escape(&b.reason),
            link(&b.native_failure),
            link(&b.clean_repeat_failure)
        );
    }
    if !info.linked_runs.is_empty() {
        table(
            out,
            "Related runs",
            "Role | Run ID | Report SHA-256 | Evidence",
        );
        for item in &info.linked_runs {
            row(
                out,
                &[
                    show(item.kind),
                    show(&item.run_id),
                    show(&item.report_sha256),
                    link(&item.evidence),
                ],
            );
        }
    }
    out.push_str("\n## Boundaries\n");
    for line in &c.limitations {
        let _ = writeln!(out, "\n- {}", escape(line));
    }
    out.push_str("\nA type or safety verdict covers its stated scope. A passing test records an observation. An open proof does not establish a counterexample.\n");
}

fn claims(out: &mut String, r: &Report) {
    let c = &r.checks;
    table(
        out,
        "Operations",
        "ID | Method | Template | Symbol | Access | Model | Calls | Claims | Assumptions | Tests",
    );
    for op in &r.operations {
        row(
            out,
            &[
                show(&op.operation_id),
                show(op.method),
                show(&op.template),
                show(&op.symbol),
                show(op.access),
                show(&op.model_ref),
                show(&op.call_sites),
                show(&op.properties),
                show(&op.assumptions),
                show(&op.tests),
            ],
        );
    }
    table(
        out,
        "Guarantees",
        "Property | Proof | Test | Operation | Scope | Required | Clause | Reason | Evidence",
    );
    for p in &r.properties {
        row(
            out,
            &[
                show(&p.property_id),
                show(p.proof_status),
                show(p.test_status),
                show(&p.operation_id),
                show(&p.scope),
                show(p.required),
                show(&p.clause),
                show(&p.reason),
                references(&p.evidence),
            ],
        );
    }
    table(
        out,
        "Claim bindings",
        "Property | Operation | Symbol | Formula | Clause SHA-256 | Dependencies | Action | Proof | Assumptions",
    );
    for p in &r.properties {
        let proof = if p.automatic {
            "Automatic".into()
        } else {
            show(&p.proof_file)
        };
        row(
            out,
            &[
                show(&p.property_id),
                show(&p.operation_id),
                show(&p.symbol),
                show(&p.formula_source),
                show(&p.clause_sha256),
                show(&p.dependencies),
                show(&p.action_id),
                proof,
                show(&p.assumptions),
            ],
        );
    }
    if r.properties
        .iter()
        .any(|p| p.operator_semantics.is_some() || p.dialect.is_some() || p.checked_body.is_some())
    {
        table(
            out,
            "Machine operations",
            "Property | Dialect | Semantics | Checked body",
        );
        for p in r.properties.iter().filter(|p| {
            p.operator_semantics.is_some() || p.dialect.is_some() || p.checked_body.is_some()
        }) {
            row(
                out,
                &[
                    show(&p.property_id),
                    show(&p.dialect),
                    show(&p.operator_semantics),
                    show(&p.checked_body),
                ],
            );
        }
    }
    table(out, "Required sets", "Category | IDs");
    for (label, values) in [
        ("Required", &c.required),
        ("Present", &c.present),
        ("Missing", &c.missing),
        ("Unexpected", &c.unexpected),
        ("Expected tests", &c.required_tests),
        ("Expected mutations", &c.required_mutations),
    ] {
        row(out, &[label.into(), show(values)]);
    }
}

fn checks(out: &mut String, r: &Report) {
    let c = &r.checks;
    table(
        out,
        "Tests",
        "ID | Status | Application SHA-256 | Instrumented SHA-256 | Reason | Evidence",
    );
    for t in &c.tests {
        row(
            out,
            &[
                show(&t.id),
                show(t.status),
                show(&t.executed_sha256),
                show(&t.probe_sha256),
                show(&t.reason),
                references(&t.evidence),
            ],
        );
    }
    table(
        out,
        "Mutations and controls",
        "ID | Kind | Status | Property | Goal | Witness | Diff | Reason | Evidence",
    );
    for m in &c.mutations {
        row(
            out,
            &[
                show(&m.id),
                show(m.kind),
                show(m.status),
                show(&m.property_id),
                show(&m.goal),
                show(&m.witness),
                optional_link(&m.diff),
                show(&m.reason),
                references(&m.evidence),
            ],
        );
    }
    table(
        out,
        "Assumptions",
        "ID | Owner | Revision | Scope | Control | Rationale",
    );
    for a in &c.assumptions {
        row(
            out,
            &[
                show(&a.id),
                show(&a.owner),
                show(&a.revision),
                show(&a.scope),
                show(&a.control),
                show(&a.rationale),
            ],
        );
    }
    for (title, rows) in [
        ("Release gates", &c.gates),
        ("Additional requirements", &c.additions),
    ] {
        table(out, title, "ID | Status | Reason | Evidence");
        for (id, g) in rows {
            row(
                out,
                &[
                    show(id),
                    show(g.status),
                    show(&g.reason),
                    references(&g.evidence),
                ],
            );
        }
    }
    table(
        out,
        "Specification and distribution reviews",
        "ID | Status | Kind | Reviewer or operator | Revision | Run | Command | Evidence | Gap",
    );
    for review in &c.reviews {
        row(
            out,
            &[
                show(&review.id),
                show(review.status),
                show(review.kind),
                show(&review.reviewer),
                show(&review.revision),
                show(&review.run_id),
                show(&review.command),
                references(&review.evidence),
                show(&review.gap),
            ],
        );
    }
}

fn build(out: &mut String, r: &Report) {
    let b = &r.build;
    let tools = &r.run.toolchain;
    table(out, "Build", "Field | Observation");
    for (key, value) in [
        ("Type verdict", show(b.type_status)),
        ("Safety verdict", show(b.safety_status)),
        ("Reason", show(&b.reason)),
        ("Labels", show(&b.labels)),
        ("Exit", show(b.exit)),
        ("Verdict SHA-256", show(&b.verdict_sha256)),
        ("Published SHA-256", show(&b.published_sha256)),
        ("Executed SHA-256", show(&b.executed_sha256)),
        ("Declared axioms", show(&b.axioms)),
        ("Exclusions", show(&b.exclusions)),
        ("Evidence", references(&b.evidence)),
    ] {
        row(out, &[key.into(), value]);
    }
    table(
        out,
        "Executed actions",
        "Action | Target | Mnemonic | Exit | Inputs SHA-256 | Outputs | Log",
    );
    for a in &b.actions {
        row(
            out,
            &[
                show(&a.id),
                show(&a.target),
                show(&a.mnemonic),
                show(a.exit),
                show(&a.inputs_sha256),
                show(&a.outputs),
                link(&a.log_ref),
            ],
        );
    }
    table(out, "Toolchain", "Tool | Version or identity");
    for (key, value) in [
        ("Rattle", &tools.rattle),
        ("AnTT", &tools.antt),
        ("Bazel", &tools.bazel),
        ("Generator", &tools.generator),
        ("Image", &tools.image),
    ] {
        row(
            out,
            &[
                key.into(),
                if value.is_empty() {
                    "Unavailable".into()
                } else {
                    show(value)
                },
            ],
        );
    }
    for (key, value) in tools.versions.iter().chain(&tools.digests) {
        row(out, &[show(key), show(value)]);
    }
    let t = &r.run.timings;
    table(out, "Measurements", "Measure | Observation");
    for (key, value) in [
        ("Bootstrap ms", t.bootstrap_ms),
        ("Full proof ms", t.full_proof_ms),
        ("Single-function recheck ms", t.recheck_ms),
        ("Elapsed ms", t.elapsed_ms),
        ("Queue ms", t.queue_ms),
        ("Peak KiB", t.peak_kib),
    ] {
        row(out, &[key.into(), show(value)]);
    }
}

fn causes(out: &mut String, r: &Report) {
    out.push_str("\n## Diagnostics\n");
    for (i, d) in r.diagnostics.iter().enumerate() {
        let _ = writeln!(
            out,
            "\n### {i} · {} · {} · {} · exit {}\n\n{}\n\n{}",
            escape(&d.phase),
            escape(&d.severity),
            escape(&d.code),
            d.exit,
            escape(&d.message),
            escape(&d.suggested_action)
        );
        out.push_str("\n| Field | Observation |\n| --- | --- |\n");
        for (name, value) in [
            ("Operation", show(&d.operation_id)),
            ("Property", show(&d.property_id)),
            ("Goal", show(&d.goal)),
            ("Source", show(&d.source_span)),
            ("Generated", show(&d.generated_span)),
            ("Expected clause", show(&d.expected_clause)),
            ("Facts", show(&d.facts)),
            ("Permitted edits", show(&d.permitted_edits)),
            ("Protected dependencies", show(&d.protected_dependencies)),
            ("Raw log", optional_link(&d.log_ref)),
        ] {
            row(out, &[name.into(), value]);
        }
    }
    if let Some(raw) = &r.checks.inline_log {
        let _ = writeln!(out, "\n### Captured diagnostic log\n\n{}", escape(raw));
    }
}

pub(super) fn write(r: &Report) -> String {
    let mut out = String::new();
    identifier(&mut out, r);
    if !r.diagnostics.is_empty() || r.checks.inline_log.is_some() {
        causes(&mut out, r);
    }
    claims(&mut out, r);
    checks(&mut out, r);
    build(&mut out, r);
    out
}
