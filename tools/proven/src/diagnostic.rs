//! Structured diagnostics shared by the command line, reports and MCP.
//! Locations count Unicode scalar values. Ranges are half-open and one-based.
use serde::{Deserialize, Serialize};
use std::ops::Range;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Span {
    pub path: String,
    pub line: usize,
    pub column: usize,
    pub end_line: usize,
    pub end_column: usize,
}

impl Span {
    pub fn from_bytes(path: &str, input: &str, range: Range<usize>) -> Self {
        let pos = |at: usize| {
            let at = input.floor_char_boundary(at.min(input.len()));
            let prefix = &input[..at];
            let line = prefix.bytes().filter(|b| *b == b'\n').count() + 1;
            let col = prefix.rsplit('\n').next().unwrap_or("").chars().count() + 1;
            (line, col)
        };
        let (line, column) = pos(range.start);
        let (end_line, end_column) = pos(range.end.max(range.start));
        Self {
            path: path.into(),
            line,
            column,
            end_line,
            end_column,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Diagnostic {
    pub phase: String,
    pub code: String,
    pub severity: String,
    pub operation_id: Option<String>,
    pub property_id: Option<String>,
    pub goal: Option<String>,
    pub source_span: Option<Span>,
    pub generated_span: Option<Span>,
    pub facts: Vec<String>,
    pub message: String,
    pub log_ref: Option<String>,
    pub suggested_action: String,
    pub expected_clause: Option<String>,
    pub permitted_edits: Vec<String>,
    pub protected_dependencies: Vec<String>,
    pub exit: u8,
}

impl Diagnostic {
    pub fn error(
        exit: u8,
        phase: &str,
        code: &str,
        message: impl Into<String>,
        action: impl Into<String>,
    ) -> Self {
        Self {
            phase: phase.into(),
            code: code.into(),
            severity: "error".into(),
            operation_id: None,
            property_id: None,
            goal: None,
            source_span: None,
            generated_span: None,
            facts: Vec::new(),
            message: message.into(),
            log_ref: None,
            suggested_action: action.into(),
            expected_clause: None,
            permitted_edits: Vec::new(),
            protected_dependencies: Vec::new(),
            exit,
        }
    }

    pub fn source(mut self, span: Span) -> Self {
        self.source_span = Some(span);
        self
    }

    pub fn policy(code: &str, message: impl Into<String>) -> Self {
        Self::error(
            3,
            "policy",
            code,
            message,
            "Restore the reviewed inputs. Request separate domain-owner and verification reviews for a change in meaning.",
        )
    }
}

pub fn exit_code(issues: &[Diagnostic]) -> u8 {
    if issues.iter().any(|d| !matches!(d.exit, 0 | 2..=6)) {
        return 6;
    }
    [6, 3, 2, 4, 5]
        .into_iter()
        .find(|code| issues.iter().any(|d| d.exit == *code))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn locations_and_priority() {
        let text = "aβ\nδε";
        let s = Span::from_bytes("input", text, 1..6);
        assert_eq!((s.line, s.column, s.end_line, s.end_column), (1, 2, 2, 2));
        let errors =
            [2, 4, 5, 3, 6].map(|n| Diagnostic::error(n, "phase", "code", "reason", "repair"));
        assert_eq!(exit_code(&errors[..0]), 0);
        assert_eq!(exit_code(&errors[..3]), 2);
        assert_eq!(exit_code(&errors[..4]), 3);
        assert_eq!(exit_code(&errors), 6);
        assert_eq!(exit_code(&errors[1..3]), 4);
    }
}
