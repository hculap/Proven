//! Parse the reviewed generated Rattle subset into delimited token trees.
//! Skip comments and keep literals atomic, including raw strings and labels.
//! Structural checks complement, and never replace, exact byte approval.
use super::{BTreeMap, Kind, MAIN, Result, Value, fail, guard};

#[derive(Clone, Copy)]
struct Token<'a> {
    text: &'a str,
    byte: usize,
    line: usize,
    pair: usize,
}

fn quoted(source: &str, delimiter: char) -> Result<usize> {
    let mut escape = false;
    for (i, c) in source.char_indices().skip(1) {
        if escape {
            escape = false;
        } else if c == '\\' {
            escape = true;
        } else if c == delimiter {
            return Ok(i + 1);
        }
    }
    Err(fail(Kind::Source, "unterminated literal"))
}

fn raw(source: &str) -> Option<Result<usize>> {
    let following = source
        .strip_prefix("br")
        .or_else(|| source.strip_prefix('r'))?;
    let hashes = following.len() - following.trim_start_matches('#').len();
    let content = following[hashes..].strip_prefix('"')?;
    let stop = format!("\"{}", "#".repeat(hashes));
    Some(
        content
            .find(&stop)
            .map(|i| source.len() - content.len() + i + stop.len())
            .ok_or_else(|| fail(Kind::Source, "unterminated raw string")),
    )
}

fn comment(s: &str) -> Result<usize> {
    let (mut depth, mut i) = (1, 2);
    while i < s.len() {
        let rest = &s.as_bytes()[i..];
        if rest.starts_with(b"/*") {
            depth += 1;
            i += 2;
        } else if rest.starts_with(b"*/") {
            depth -= 1;
            i += 2;
            if depth == 0 {
                return Ok(i);
            }
        } else {
            i += 1;
        }
    }
    Err(fail(Kind::Source, "unterminated comment"))
}

fn lex(text: &str) -> Result<Vec<Token<'_>>> {
    let mut tokens: Vec<Token<'_>> = vec![];
    let mut nesting = Vec::new();
    let (mut byte, mut line) = (0, 1);
    while let Some(c) = text[byte..].chars().next() {
        let s = &text[byte..];
        let ignored = c.is_whitespace() || s.starts_with("//") || s.starts_with("/*");
        let len = if s.starts_with("//") {
            s.find('\n').unwrap_or(s.len())
        } else if s.starts_with("/*") {
            comment(s)?
        } else if let Some(size) = raw(s) {
            size?
        } else if c == '"' {
            quoted(s, '"')?
        } else if c == '\'' && (s.starts_with("'\\") || s.chars().nth(2) == Some('\'')) {
            quoted(s, '\'')?
        } else if c.is_ascii_alphanumeric() || c == '_' {
            s.bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count()
        } else {
            c.len_utf8()
        };
        let word = &s[..len];
        if !ignored {
            let index = tokens.len();
            let mut pair = index;
            match word {
                "(" | "[" | "{" => nesting.push((c, index)),
                ")" | "]" | "}" => {
                    let (left, start) = nesting
                        .pop()
                        .ok_or_else(|| fail(Kind::Source, "unmatched delimiter"))?;
                    guard(
                        matches!((left, c), ('(', ')') | ('[', ']') | ('{', '}')),
                        Kind::Source,
                        "wrong closing delimiter",
                    )?;
                    tokens[start].pair = index;
                    pair = start;
                }
                _ => {}
            }
            tokens.push(Token {
                text: word,
                byte,
                line,
                pair,
            });
        }
        byte += len;
        line += word.bytes().filter(|b| *b == b'\n').count();
    }
    guard(nesting.is_empty(), Kind::Source, "incomplete Rattle syntax")?;
    Ok(tokens)
}

pub(super) fn same(a: &str, b: &str) -> Result<bool> {
    Ok(lex(a)?
        .iter()
        .map(|t| t.text)
        .eq(lex(b)?.iter().map(|t| t.text)))
}

#[derive(Clone, Copy)]
pub(super) struct Function<'a> {
    pub start: usize,
    pub opening: usize,
    pub last: usize,
    pub body: &'a str,
    pub header: &'a str,
}

pub(super) struct Program<'a> {
    pub text: &'a str,
    tokens: Vec<Token<'a>>,
    functions: BTreeMap<&'a str, Function<'a>>,
    starts: Vec<usize>,
}

impl<'a> Program<'a> {
    pub fn parse(text: &'a str) -> Result<Self> {
        let tokens = lex(text)?;
        let mut functions = BTreeMap::new();
        let mut starts = vec![0];
        starts.extend(text.match_indices('\n').map(|(i, _)| i + 1));
        let mut i = 0;
        while i < tokens.len() {
            let start = tokens[i];
            if start.text != "fn" {
                i = start.pair.max(i) + 1;
                continue;
            }
            let name = tokens
                .get(i + 1)
                .ok_or_else(|| fail(Kind::Source, "missing function name"))?;
            i += 2;
            let mut clause = false;
            let (opening, close) = loop {
                let t = tokens
                    .get(i)
                    .ok_or_else(|| fail(Kind::Source, "missing function body"))?;
                match t.text {
                    "fn" | ";" => return Err(fail(Kind::Source, "invalid function header")),
                    "requires" | "ensures" | "panics_only_if" => clause = true,
                    "{" if !clause => break (t, tokens[t.pair]),
                    "{" => clause = false,
                    _ => {}
                }
                i = t.pair.max(i) + 1;
            };
            let f = Function {
                start: start.line,
                opening: opening.line,
                last: close.line,
                body: &text[opening.byte..=close.byte],
                header: &text[start.byte..opening.byte],
            };
            guard(
                functions.insert(name.text, f).is_none(),
                Kind::Source,
                "duplicate function",
            )?;
            i = opening.pair + 1;
        }
        Ok(Self {
            text,
            tokens,
            functions,
            starts,
        })
    }

    pub fn function(&self, name: &str) -> Result<Function<'a>> {
        self.functions
            .get(name)
            .copied()
            .ok_or_else(|| fail(Kind::Coverage, format!("missing function {name}")))
    }

    pub fn check(&self, name: &str, body: &str, kind: Kind) -> Result<()> {
        let f = self.function(name)?;
        guard(
            same(f.body, body)?,
            kind,
            format!("unexpected {name} implementation"),
        )
        .map_err(|e| e.line(f.opening))
    }

    pub fn range(&self, start: usize, end: usize) -> Result<&'a str> {
        guard(
            start > 0 && end > start && end <= self.starts.len(),
            Kind::Source,
            "invalid line interval",
        )?;
        Ok(&self.text[self.starts[start - 1]..self.starts[end - 1]])
    }

    pub fn region(&self, span: &Value) -> Result<(usize, usize, &'a str)> {
        let (start, end) = interval(span, MAIN)?;
        Ok((start, end, self.range(start, end)?))
    }

    pub fn calls(&self, symbol: &str) -> Vec<usize> {
        let mut lines = vec![];
        for (i, t) in self.tokens.iter().enumerate() {
            if t.text == symbol
                && self.tokens.get(i + 1).is_some_and(|t| t.text == "(")
                && (i == 0 || !matches!(self.tokens[i - 1].text, "fn" | "."))
            {
                lines.push(t.line);
            }
        }
        lines
    }
}

pub(super) fn interval(span: &Value, path: &str) -> Result<(usize, usize)> {
    let number = |name| {
        span.get(name)
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| fail(Kind::Source, "missing span bound"))
    };
    let (start, end) = (number("line")?, number("endLine")?);
    guard(
        start > 0
            && end > start
            && span["path"] == path
            && span["column"] == 1
            && span["endColumn"] == 1,
        Kind::Source,
        "wrong or partial source span",
    )?;
    Ok((start, end))
}

pub(super) fn direct_call(text: &str, name: &str, args: &str) -> Result<()> {
    let t = lex(text)?;
    let tokens: Vec<_> = t.iter().map(|x| x.text).collect();
    guard(
        tokens.starts_with(&["let", "o", "=", name, "("])
            && t[4].pair + 2 == t.len()
            && tokens.last() == Some(&";"),
        Kind::Callee,
        format!("expected one direct call of {name}"),
    )?;
    guard(
        same(&text[t[4].byte..=t[t[4].pair].byte], &format!("({args})"))?,
        Kind::Arguments,
        format!("expected unchanged arguments ({args})"),
    )
}
