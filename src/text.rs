//! Makes untrusted log text safe to print.

/// Control characters can rewrite the screen, title or clipboard. Invisible and
/// direction-changing characters can make text read differently from what it is.
fn is_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00AD}' | '\u{061C}' | '\u{180E}' | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}' | '\u{E0000}'..='\u{E007F}')
}

/// "1 alert", "2 alerts", "2 processes".
pub fn count(n: impl TryInto<u64>, word: &str) -> String {
    let n = n.try_into().unwrap_or(u64::MAX);
    let end = match n {
        1 => "",
        _ if word.ends_with('s') => "es",
        _ => "s",
    };
    format!("{n} {word}{end}")
}

/// One safe line of at most `max` characters.
pub fn one_line(text: &str, max: usize) -> String {
    let mut out = String::new();
    for (n, c) in text.chars().enumerate() {
        if n == max {
            out.push('…');
            break;
        }
        out.push(match c {
            '\n' | '\r' | '\t' => ' ',
            c if is_unsafe(c) => '\u{FFFD}',
            c => c,
        });
    }
    out
}

/// At most `max` characters of text that may have several lines.
pub fn lines(text: &str, max: usize) -> String {
    let safe = |c| {
        if is_unsafe(c) && c != '\n' && c != '\t' {
            '\u{FFFD}'
        } else {
            c
        }
    };
    text.replace("\r\n", "\n")
        .chars()
        .take(max)
        .map(safe)
        .collect()
}

/// Escapes what JSON itself allows but a terminal could act on. In compact JSON
/// such characters only occur inside strings, so the result is still valid.
pub fn safe_json(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if is_unsafe(c) {
            for unit in c.encode_utf16(&mut [0; 2]) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_text_is_harmless() {
        let bad = "a\u{1b}]52;c;aGk=\u{7}b\u{9b}2Jc\u{202e}d\u{e0041}\ne";
        let line = one_line(bad, 100);
        assert!(!line.chars().any(is_unsafe), "{line:?}");
        assert_eq!(one_line("abcdef", 3), "abc…");

        let json = serde_json::to_string(bad).unwrap();
        let safe = safe_json(&json);
        assert!(!safe.chars().any(is_unsafe));
        assert_eq!(serde_json::from_str::<String>(&safe).unwrap(), bad);
    }
}
