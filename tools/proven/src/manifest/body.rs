//! Fail-closed lexical boundary for an application-supplied expression block.
//! The pinned Rattle frontend checks grammar, types and postconditions separately.
use super::{Diagnostic, Span};
use std::collections::BTreeSet;
use std::ops::Range;

#[derive(Clone, Debug)]
struct Token<'a> {
    text: &'a str,
    bytes: Range<usize>,
}

fn invalid(path: &str, text: &str, at: Range<usize>, why: impl Into<String>) -> Diagnostic {
    Diagnostic::policy("BODY_BOUNDARY", why).source(Span::from_bytes(path, text, at))
}

fn tokens<'a>(path: &str, text: &'a str) -> Result<Vec<Token<'a>>, Vec<Diagnostic>> {
    let b = text.as_bytes();
    let mut at = 0;
    let mut out = Vec::new();
    let scan_error =
        |i: usize, why: &str| vec![invalid(path, text, i..(i + 1).min(text.len()), why)];
    while at < b.len() {
        let start = at;
        let rest = &b[at..];
        if b[at].is_ascii_whitespace() {
            at += 1;
            continue;
        }
        if rest.starts_with(b"//") {
            at += rest.iter().position(|c| *c == b'\n').unwrap_or(rest.len());
            continue;
        }
        if rest.starts_with(b"/*") {
            at += 2;
            let mut depth = 1usize;
            while at < b.len() && depth != 0 {
                if b[at..].starts_with(b"/*") {
                    depth += 1;
                    at += 2
                } else if b[at..].starts_with(b"*/") {
                    depth -= 1;
                    at += 2
                } else {
                    at += 1
                }
            }
            if depth != 0 {
                return Err(scan_error(start, "Unclosed block comment"));
            }
            continue;
        }
        let marker = if rest.starts_with(b"br") {
            Some(2)
        } else if b[at] == b'r' {
            Some(1)
        } else {
            None
        };
        let raw = marker.and_then(|m| {
            let count = rest[m..].iter().take_while(|c| **c == b'#').count();
            (rest.get(m + count) == Some(&b'"')).then_some((m, count))
        });
        if let Some((m, count)) = raw {
            if count > 255 {
                return Err(scan_error(start, "Excessive raw-string delimiter"));
            }
            at += m + count + 1;
            let end = &rest[m..m + count];
            loop {
                if at == b.len() {
                    return Err(scan_error(start, "Unclosed raw string"));
                }
                if b[at] == b'"' && b[at + 1..].starts_with(end) {
                    at += 1 + count;
                    break;
                }
                at += 1
            }
        } else if matches!(b[at], b'"' | b'\'')
            || (b[at] == b'b' && matches!(b.get(at + 1), Some(b'"' | b'\'')))
        {
            if b[at] == b'b' {
                at += 1
            }
            let quote = b[at];
            at += 1;
            loop {
                if at >= b.len() {
                    return Err(scan_error(start, "Unclosed literal"));
                }
                if b[at] == quote {
                    at += 1;
                    break;
                }
                if b[at] == b'\\' {
                    at += 1
                }
                at += 1
            }
        } else if b[at].is_ascii_alphanumeric() || b[at] == b'_' {
            while at < b.len() && (b[at].is_ascii_alphanumeric() || b[at] == b'_') {
                at += 1
            }
        } else if [
            b"!=".as_slice(),
            b"==",
            b"=>",
            b"<=",
            b">=",
            b"&&",
            b"||",
            b"::",
            b"..",
        ]
        .iter()
        .any(|s| rest.starts_with(s))
        {
            at += 2;
        } else if b"{}()[].,:;+-*/%=!<>&?^".contains(&b[at]) {
            at += 1;
        } else {
            return Err(scan_error(
                start,
                "Unsupported punctuation, attribute or identifier escape",
            ));
        }
        out.push(Token {
            text: &text[start..at],
            bytes: start..at,
        });
    }
    Ok(out)
}

fn forbidden(word: &str) -> bool {
    matches!(
        word,
        "fn" | "struct"
            | "enum"
            | "impl"
            | "trait"
            | "mod"
            | "type"
            | "const"
            | "static"
            | "union"
            | "use"
            | "extern"
            | "pub"
            | "unsafe"
            | "asm"
            | "global_asm"
            | "macro"
            | "macro_rules"
            | "ghost"
            | "requires"
            | "ensures"
            | "unproved"
            | "assuming"
            | "unconfined"
            | "axiom"
            | "include"
            | "include_str"
            | "include_bytes"
            | "crate"
            | "super"
            | "self"
            | "loop"
            | "while"
            | "for"
            | "async"
            | "await"
            | "move"
            | "dyn"
            | "returning"
            | "transmute"
    )
}

/// `protected` is the union of formal arguments, registered operations
/// and other policy-reserved bindings from the *trusted* context.
pub fn check(path: &str, text: &str, protected: &BTreeSet<String>) -> Result<(), Vec<Diagnostic>> {
    let t = tokens(path, text)?;
    if t.first().map(|x| x.text) != Some("{") {
        return Err(vec![invalid(path, text, 0..1, "Supply exactly one block")]);
    }
    let mut stack = vec![];
    let mut errors = vec![];
    let mut pattern = false;
    for (i, tok) in t.iter().enumerate() {
        let word = tok.text;
        let issue = |why: &str| invalid(path, text, tok.bytes.clone(), why);
        if stack.is_empty() && i != 0 {
            errors.push(issue("Token following the outer block"));
            break;
        }
        if forbidden(word) {
            errors.push(issue("Declarations, imports, effects and contract syntax are forbidden in a handler body"));
        }
        if word == "!"
            && i != 0
            && (t[i - 1]
                .text
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && !matches!(t[i - 1].text, "if" | "else" | "return" | "match"))
        {
            errors.push(issue("Macro invocation is forbidden"));
        }
        if word == "||"
            && (i == 0 || matches!(t[i - 1].text, "=" | "(" | "," | "{" | "return" | "=>"))
        {
            errors.push(issue("Closures are outside the handler language"));
        }
        if word == "let" {
            pattern = true
        }
        if matches!(word, "=" | ";" | "=>") {
            pattern = false
        }
        if (protected.contains(word)
            || matches!(
                word,
                "specs"
                    | "types"
                    | "result"
                    | "proofs"
                    | "runtime"
                    | "dispatch"
                    | "initial"
                    | "validate"
                    | "s"
                    | "r"
            ))
            && (pattern || is_match_binding(&t, i))
        {
            errors.push(issue(
                "The binding shadows a protected name or a formal argument",
            ));
        }
        match word {
            "{" => stack.push("}"),
            "(" => stack.push(")"),
            "[" => stack.push("]"),
            ")" | "]" | "}" if stack.pop() != Some(word) => {
                errors.push(issue("Unbalanced block delimiter"));
                break;
            }
            _ => {}
        }
    }
    if !stack.is_empty() {
        errors.push(invalid(
            path,
            text,
            text.len()..text.len(),
            "Unclosed block or delimiter",
        ))
    }
    if let Some(last) = t.last()
        && !text[last.bytes.end..].trim().is_empty()
    {
        errors.push(invalid(
            path,
            text,
            last.bytes.end..text.len(),
            "Only whitespace can follow the final brace",
        ))
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn is_match_binding(t: &[Token<'_>], idx: usize) -> bool {
    // Reject a protected name in a match-arm pattern, even under a
    // constructor, tuple, or record. Stop at an earlier expression edge.
    for x in t.iter().skip(idx + 1) {
        match x.text {
            "=>" => return true,
            "{" | ";" | "=" | "." | "::" | "+" | "-" | "==" | "!=" | "<" | ">" => return false,
            _ => {}
        }
    }
    false
}

pub fn assembled(expected: &str, actual: &str, path: &str) -> Result<(), Vec<Diagnostic>> {
    if actual == expected {
        return Ok(());
    }
    let mismatch = expected
        .bytes()
        .zip(actual.bytes())
        .take_while(|(a, b)| a == b)
        .count();
    Err(vec![
        Diagnostic::policy(
            "ASSEMBLY_CONTEXT",
            "The assembled bytes differ from the protected header, checked block or trailer.",
        )
        .source(Span::from_bytes(path, actual, mismatch..mismatch + 1)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn boundaries() {
        for value in [
            "{ 2 }",
            "{ /* } */ !false }",
            "{ let v = b'}'; v }",
            "{ if !flag { 1 } else { 2 } }",
        ] {
            check("f", value, &BTreeSet::new()).unwrap();
        }
        for value in [
            "{ /*}*/ } //",
            "{ let (s, name) = thing; 0 }",
            "{ use test; 1 }",
            "{ match x { P(r) => r } }",
            "{ call /* brace */ ! (x) }",
            "{ r#x }",
        ] {
            assert!(check("f", value, &BTreeSet::new()).is_err(), "{value}");
        }
    }
}
