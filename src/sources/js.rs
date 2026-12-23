//! Finds `tools.name({...})` calls in the JavaScript that Codex writes.
//!
//! Text inside strings and comments is skipped, so code that merely mentions a
//! call, such as a patch to a script, isn't mistaken for one.

const MAX_NESTED: usize = 8;

pub struct Call {
    pub name: String,
    /// Everything between the brackets.
    pub args: String,
    /// Fields of the argument object. None if the value isn't plain quoted text.
    pub fields: Vec<(String, Option<String>)>,
}

impl Call {
    pub fn field(&self, name: &str) -> Option<&str> {
        let (_, value) = self.fields.iter().find(|(k, _)| k == name)?;
        value.as_deref()
    }
}

pub fn calls(code: &str) -> Vec<Call> {
    let c: Vec<char> = code.chars().collect();
    let mut found = vec![];
    // Where the calls we are inside of end.
    let mut inside: Vec<usize> = vec![];
    let mut i = 0;
    while i < c.len() {
        while inside.last().is_some_and(|end| i >= *end) {
            inside.pop();
        }
        if let Some(end) = skip(&c, i) {
            i = end;
        } else if is_name(c[i]) {
            let start = i;
            while i < c.len() && is_name(c[i]) {
                i += 1;
            }
            let member = start > 0 && c[start - 1] == '.';
            if !member
                && c[start..i].iter().collect::<String>() == "tools"
                && let Some((name, open)) = called(&c, i)
            {
                let end = closing(&c, open);
                found.push(Call {
                    name,
                    args: c[open + 1..end].iter().collect(),
                    fields: fields(&c[open + 1..end]),
                });
                // Carry on inside the brackets, because calls can be nested. The limit
                // keeps hostile code from taking time that grows with its square.
                i = if inside.len() < MAX_NESTED {
                    open + 1
                } else {
                    end
                };
                inside.push(end);
            }
        } else {
            i += 1;
        }
    }
    found
}

fn is_name(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '$'
}

fn space(c: &[char], mut i: usize) -> usize {
    while i < c.len() && c[i].is_whitespace() {
        i += 1;
    }
    i
}

/// After `tools`: `.name(` or `["name"](`. Returns the name and where `(` is.
fn called(c: &[char], i: usize) -> Option<(String, usize)> {
    let mut i = space(c, i);
    if c.get(i) == Some(&'?') {
        i += 1;
    }
    let (name, after) = if c.get(i) == Some(&'.') {
        let start = space(c, i + 1);
        let mut end = start;
        while end < c.len() && is_name(c[end]) {
            end += 1;
        }
        (c[start..end].iter().collect(), end)
    } else {
        let (name, end) = (c.get(i) == Some(&'[')).then(|| literal(c, space(c, i + 1)))??;
        let end = space(c, end);
        (c.get(end) == Some(&']')).then_some((name, end + 1))?
    };
    let open = space(c, after);
    (c.get(open) == Some(&'(')).then_some((name, open))
}

/// If a string or comment starts at `i`, where it ends.
fn skip(c: &[char], i: usize) -> Option<usize> {
    let end_of = |from: usize, end: &[char]| {
        c[from..]
            .windows(end.len())
            .position(|w| w == end)
            .map_or(c.len(), |at| from + at + end.len())
    };
    match (c[i], c.get(i + 1)) {
        ('/', Some('/')) => Some(end_of(i, &['\n'])),
        ('/', Some('*')) => Some(end_of(i + 2, &['*', '/'])),
        (quote @ ('"' | '\'' | '`'), _) => {
            let mut i = i + 1;
            while i < c.len() {
                match c[i] {
                    '\\' => i += 1,
                    q if q == quote => return Some(i + 1),
                    // Only `...` can span lines. Stopping here recovers from a stray quote.
                    '\n' if quote != '`' => return Some(i),
                    _ => {}
                }
                i += 1;
            }
            Some(c.len())
        }
        _ => None,
    }
}

/// Where the bracket opened at `open` is closed.
fn closing(c: &[char], open: usize) -> usize {
    let mut depth = 0;
    let mut i = open;
    while i < c.len() {
        if let Some(end) = skip(c, i) {
            i = end;
            continue;
        }
        match c[i] {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                depth -= 1;
                if depth == 0 {
                    return i;
                }
            }
            _ => {}
        }
        i += 1;
    }
    c.len()
}

fn fields(c: &[char]) -> Vec<(String, Option<String>)> {
    let mut found = vec![];
    let start = space(c, 0);
    if c.get(start) != Some(&'{') {
        return found;
    }
    let end = closing(c, start);
    let mut i = start + 1;
    while i < end {
        i = space(c, i);
        let key = match literal(c, i) {
            Some((key, after)) => {
                i = after;
                key
            }
            None => {
                let from = i;
                while i < end && is_name(c[i]) {
                    i += 1;
                }
                c[from..i].iter().collect()
            }
        };
        i = space(c, i);
        let mut value = None;
        if c.get(i) == Some(&':') {
            i = space(c, i + 1);
            if let Some((text, after)) = literal(c, i) {
                // `"a" + b` is not plain text.
                if after >= end || matches!(c[space(c, after)], ',' | '}') {
                    value = Some(text);
                }
            }
        }
        if !key.is_empty() {
            found.push((key, value));
        }
        // On to the next field.
        while i < end && c[i] != ',' {
            i = match (skip(c, i), c[i]) {
                (Some(after), _) => after,
                (None, '(' | '[' | '{') => closing(c, i) + 1,
                _ => i + 1,
            };
        }
        i += 1;
    }
    found
}

fn put(out: &mut Vec<u16>, c: char) {
    out.extend_from_slice(c.encode_utf16(&mut [0; 2]));
}

/// The text of a quoted string at `i`, and where it ends.
fn literal(c: &[char], i: usize) -> Option<(String, usize)> {
    let quote = *c.get(i).filter(|q| matches!(q, '"' | '\'' | '`'))?;
    // UTF-16, because that is what \u means in JavaScript.
    let mut out: Vec<u16> = vec![];
    let mut i = i + 1;
    loop {
        let ch = *c.get(i)?;
        i += 1;
        match ch {
            q if q == quote => return Some((String::from_utf16_lossy(&out), i)),
            '\n' if quote != '`' => return None,
            '$' if quote == '`' && c.get(i) == Some(&'{') => return None,
            '\\' => {
                let escaped = *c.get(i)?;
                i += 1;
                match escaped {
                    'n' => put(&mut out, '\n'),
                    't' => put(&mut out, '\t'),
                    'r' => put(&mut out, '\r'),
                    'b' => put(&mut out, '\u{8}'),
                    'f' => put(&mut out, '\u{c}'),
                    'v' => put(&mut out, '\u{b}'),
                    '0' => put(&mut out, '\0'),
                    '\n' => {}
                    'u' if c.get(i) == Some(&'{') => {
                        let end = i + c[i..].iter().position(|c| *c == '}')?;
                        let hex: String = c[i + 1..end].iter().collect();
                        put(
                            &mut out,
                            char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?,
                        );
                        i = end + 1;
                    }
                    'u' | 'x' => {
                        let len = if escaped == 'u' { 4 } else { 2 };
                        let hex: String = c.get(i..i + len)?.iter().collect();
                        let unit = u16::from_str_radix(&hex, 16).ok()?;
                        out.push(unit);
                        i += len;
                    }
                    other => put(&mut out, other),
                }
            }
            other => put(&mut out, other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn commands(code: &str) -> Vec<Option<String>> {
        calls(code)
            .iter()
            .map(|c| c.field("cmd").map(str::to_owned))
            .collect()
    }

    #[test]
    fn finds_calls_and_their_text() {
        let code = r#"const r = await tools.exec_command({cmd:"echo \"a\"\nls \u0041", workdir: 'C:\\x', n: 5});
            const [a, b] = await Promise.all([tools["exec_command"]({"cmd": `pwd`}), tools . exec_command({ yield_time_ms: 1, cmd: 'two' })]);"#;
        assert_eq!(
            commands(code),
            [
                Some("echo \"a\"\nls A".into()),
                Some("pwd".into()),
                Some("two".into())
            ]
        );
        assert_eq!(calls(code)[0].field("workdir"), Some("C:\\x"));
    }

    #[test]
    fn built_commands_are_not_guessed() {
        for code in [
            "tools.exec_command({cmd: x})",
            "tools.exec_command({cmd})",
            "tools.exec_command({cmd: 'a' + b})",
            "tools.exec_command({cmd: `a ${b}`})",
            "tools.exec_command(options)",
        ] {
            assert_eq!(commands(code), [None], "{code}");
        }
    }

    #[test]
    fn mentions_are_not_calls() {
        for code in [
            r#"const patch = "tools.exec_command({cmd:'rm'})""#,
            "// tools.exec_command({cmd:'rm'})\n",
            "/* tools.exec_command({cmd:'rm'}) */",
            "`\ntools.exec_command({cmd:'rm'})\n`",
            "my.tools.exec_command({cmd:'rm'})",
            "mytools.exec_command({cmd:'rm'})",
        ] {
            assert!(calls(code).is_empty(), "{code}");
        }
        // A stray quote in a pattern must not hide the next line.
        assert_eq!(
            commands("s.replace(/\"/g, '')\ntools.exec_command({cmd:'ls'})"),
            [Some("ls".into())]
        );
    }

    #[test]
    fn hostile_input_ends() {
        for code in [
            "tools",
            "tools.",
            "tools.a(",
            "tools[",
            "tools.a({",
            "tools.a({\"",
            "tools.a({b:'\\u12",
            "/*",
            "`",
            "tools.a({,,,})",
        ] {
            calls(code);
        }
        calls(&"tools.a({".repeat(200_000));
    }
}
