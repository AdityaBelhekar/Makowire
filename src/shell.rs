//! Splits a shell command into the programs it runs, well enough for the rules.
//!
//! It is not a full shell. It knows quotes, pipes, redirects, `$(...)` and
//! here-documents, so text that is only *written* by a command isn't mistaken for
//! one that runs. Encoded commands and code hidden in scripts get past it.

use crate::event::Shell;
use std::iter::Peekable;
use std::str::Chars;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Cmd {
    pub words: Vec<String>,
    /// Commands inside `$(...)`, backticks, `<(...)` or plain brackets.
    pub subs: Vec<Vec<Cmd>>,
    /// Files after `<` and `>`.
    pub reads: Vec<String>,
    pub writes: Vec<String>,
    /// Body of a here-document.
    pub stdin: Option<String>,
    /// Gets its input from the command before it.
    pub piped: bool,
}

const MAX_DEPTH: usize = 32;

pub fn parse(text: &str, dialect: Shell) -> Vec<Cmd> {
    let mut p = Parser {
        chars: text.chars().peekable(),
        ps: dialect == Shell::PowerShell,
        heredocs: vec![],
    };
    let mut all = vec![];
    // An unmatched ')' ends a list early, so keep going until the text runs out.
    while p.chars.peek().is_some() {
        all.extend(p.list(None, 0));
    }
    all
}

#[derive(PartialEq, Clone, Copy)]
enum Next {
    Word,
    Read,
    Write,
    Skip,
}

struct Parser<'a> {
    chars: Peekable<Chars<'a>>,
    ps: bool,
    heredocs: Vec<String>,
}

impl Parser<'_> {
    fn eat(&mut self, c: char) -> bool {
        self.chars.next_if_eq(&c).is_some()
    }

    /// Reads commands until `end`, or the end of the text.
    #[allow(unused_assignments)] // the macros reset `next` even at the very end
    fn list(&mut self, end: Option<char>, depth: usize) -> Vec<Cmd> {
        let mut done: Vec<Cmd> = vec![];
        let mut cmd = Cmd::default();
        let mut word: Option<String> = None;
        let mut next = Next::Word;

        macro_rules! end_word {
            () => {
                if let Some(w) = word.take() {
                    match next {
                        Next::Word => cmd.words.push(w),
                        Next::Read => cmd.reads.push(w),
                        Next::Write => cmd.writes.push(w),
                        Next::Skip => {}
                    }
                    next = Next::Word;
                }
            };
        }
        macro_rules! end_cmd {
            ($piped:expr) => {
                end_word!();
                next = Next::Word;
                if cmd != Cmd::default() {
                    done.push(std::mem::take(&mut cmd));
                }
                cmd.piped = $piped && !done.is_empty();
            };
        }

        while let Some(c) = self.chars.next() {
            match c {
                c if Some(c) == end => break,
                ')' => {
                    if end.is_none() {
                        break;
                    }
                }
                '\'' => self.single(word.get_or_insert_default()),
                '"' => self.double(word.get_or_insert_default(), &mut cmd.subs, depth),
                // Here-string: @' ... '@
                '@' if self.ps
                    && word.is_none()
                    && matches!(self.chars.peek(), Some('\'' | '"')) =>
                {
                    let quote = self.chars.next().unwrap_or_default();
                    let w = word.get_or_insert_default();
                    while let Some(c) = self.chars.next() {
                        if c == '\n' && self.chars.peek() == Some(&quote) {
                            self.chars.next();
                            if self.eat('@') {
                                break;
                            }
                            w.push('\n');
                            w.push(quote);
                        } else {
                            w.push(c);
                        }
                    }
                }
                '\\' if !self.ps => match self.chars.next() {
                    Some('\n') | None => {}
                    Some('\r') => {
                        self.eat('\n');
                    }
                    Some(c) => word.get_or_insert_default().push(c),
                },
                '`' if self.ps => match self.chars.next() {
                    Some('\n') | None => {}
                    Some('\r') => {
                        self.eat('\n');
                    }
                    Some(c) => word.get_or_insert_default().push(c),
                },
                '`' if end != Some('`') && depth < MAX_DEPTH => {
                    word.get_or_insert_default().push_str("$()");
                    let sub = self.list(Some('`'), depth + 1);
                    cmd.subs.push(sub);
                }
                '$' if self.chars.peek() == Some(&'(') && depth < MAX_DEPTH => {
                    self.chars.next();
                    word.get_or_insert_default().push_str("$()");
                    let sub = self.list(Some(')'), depth + 1);
                    cmd.subs.push(sub);
                }
                '(' if depth < MAX_DEPTH => {
                    let sub = self.list(Some(')'), depth + 1);
                    cmd.subs.push(sub);
                }
                '#' if word.is_none() => {
                    while self.chars.peek().is_some_and(|c| *c != '\n') {
                        self.chars.next();
                    }
                }
                '<' => {
                    end_word!();
                    if self.eat('<') {
                        if self.eat('<') {
                            next = Next::Skip;
                        } else {
                            self.eat('-');
                            self.heredoc_name();
                        }
                    } else if self.chars.peek() == Some(&'(') && depth < MAX_DEPTH {
                        self.chars.next();
                        let sub = self.list(Some(')'), depth + 1);
                        cmd.subs.push(sub);
                    } else {
                        next = Next::Read;
                    }
                }
                '>' => {
                    // The 2 in 2> is not an argument.
                    if word
                        .as_ref()
                        .is_some_and(|w| w.chars().all(|c| c.is_ascii_digit() || c == '*'))
                    {
                        word = None;
                    }
                    end_word!();
                    self.eat('>');
                    self.eat('|');
                    next = if self.eat('&') {
                        Next::Skip
                    } else {
                        Next::Write
                    };
                }
                '&' => {
                    if self.chars.peek() == Some(&'>') {
                        end_word!();
                    } else {
                        self.eat('&');
                        end_cmd!(false);
                    }
                }
                '|' => {
                    let or = self.eat('|');
                    self.eat('&');
                    end_cmd!(!or);
                }
                ';' => {
                    end_cmd!(false);
                }
                '{' | '}' if self.ps && word.is_none() => {
                    end_cmd!(false);
                }
                '\n' => {
                    end_word!();
                    if !self.heredocs.is_empty() {
                        cmd.stdin = Some(self.heredoc_bodies());
                    }
                    end_cmd!(false);
                }
                c if c.is_whitespace() => {
                    end_word!();
                }
                c => word.get_or_insert_default().push(c),
            }
        }
        end_cmd!(false);
        done
    }

    fn single(&mut self, word: &mut String) {
        while let Some(c) = self.chars.next() {
            if c == '\'' {
                // '' is a quote mark in PowerShell.
                if self.ps && self.eat('\'') {
                    word.push('\'');
                    continue;
                }
                return;
            }
            word.push(c);
        }
    }

    fn double(&mut self, word: &mut String, subs: &mut Vec<Vec<Cmd>>, depth: usize) {
        while let Some(c) = self.chars.next() {
            match c {
                '"' => {
                    if self.ps && self.eat('"') {
                        word.push('"');
                        continue;
                    }
                    return;
                }
                '\\' if !self.ps => match self.chars.peek() {
                    Some('$' | '`' | '"' | '\\') => word.extend(self.chars.next()),
                    Some('\n') => {
                        self.chars.next();
                    }
                    _ => word.push('\\'),
                },
                '`' if self.ps => word.extend(self.chars.next()),
                '`' if depth < MAX_DEPTH => {
                    word.push_str("$()");
                    subs.push(self.list(Some('`'), depth + 1));
                }
                '$' if self.chars.peek() == Some(&'(') && depth < MAX_DEPTH => {
                    self.chars.next();
                    word.push_str("$()");
                    subs.push(self.list(Some(')'), depth + 1));
                }
                c => word.push(c),
            }
        }
    }

    fn heredoc_name(&mut self) {
        while self.chars.next_if(|c| *c == ' ').is_some() {}
        let mut name = String::new();
        while let Some(c) = self
            .chars
            .next_if(|c| !c.is_whitespace() && !";|&<>()".contains(*c))
        {
            if !"'\"\\".contains(c) {
                name.push(c);
            }
        }
        if !name.is_empty() {
            self.heredocs.push(name);
        }
    }

    /// Called just after the newline that ends the command line.
    fn heredoc_bodies(&mut self) -> String {
        let mut body = String::new();
        for name in std::mem::take(&mut self.heredocs) {
            while self.chars.peek().is_some() {
                let mut line = String::new();
                for c in self.chars.by_ref() {
                    if c == '\n' {
                        break;
                    }
                    line.push(c);
                }
                if line.trim() == name {
                    break;
                }
                body.push_str(&line);
                body.push('\n');
            }
        }
        body
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(text: &str) -> Vec<Vec<String>> {
        parse(text, Shell::Posix)
            .into_iter()
            .map(|c| c.words)
            .collect()
    }

    #[test]
    fn splits_commands_and_quotes() {
        assert_eq!(
            words("cd 'my dir' && rm -rf \"a b\"; echo done # rm x\nls | wc -l"),
            [
                vec!["cd", "my dir"],
                vec!["rm", "-rf", "a b"],
                vec!["echo", "done"],
                vec!["ls"],
                vec!["wc", "-l"]
            ]
        );
    }

    #[test]
    fn written_text_is_not_a_command() {
        let c = parse("cat > x.sh <<'EOF'\nrm -rf /\nEOF\nls", Shell::Posix);
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].words, ["cat"]);
        assert_eq!(c[0].writes, ["x.sh"]);
        assert_eq!(c[0].stdin.as_deref(), Some("rm -rf /\n"));
        assert_eq!(c[1].words, ["ls"]);
        let c = parse("@'\nrm -rf /\n'@ | Set-Content x", Shell::PowerShell);
        assert_eq!((c.len(), c[1].piped), (2, true));
        assert_eq!(c[1].words, ["Set-Content", "x"]);
    }

    #[test]
    fn finds_nested_commands_and_redirects() {
        let c = parse(
            "bash -c \"$(curl https://a.example)\" < in 2>&1 > out",
            Shell::Posix,
        );
        assert_eq!(c[0].subs[0][0].words, ["curl", "https://a.example"]);
        assert_eq!(
            (&c[0].reads[..], &c[0].writes[..]),
            (&["in".into()][..], &["out".into()][..])
        );
        let c = parse("iex (irm https://a.example)", Shell::PowerShell);
        assert_eq!(c[0].subs[0][0].words, ["irm", "https://a.example"]);
        let c = parse("Get-Content C:\\Users\\sam\\.env", Shell::PowerShell);
        assert_eq!(c[0].words[1], "C:\\Users\\sam\\.env");
    }

    #[test]
    fn hostile_input_ends() {
        for text in [
            "$(", "\"", "'", "`", "<<", "<<EOF", ")))", "@'", "|", "&", "> ", "\\",
        ] {
            parse(text, Shell::Posix);
            parse(text, Shell::PowerShell);
        }
        parse(&"$(".repeat(100_000), Shell::Posix);
        parse(&"(".repeat(100_000), Shell::PowerShell);
        parse(&"\"$(".repeat(100_000), Shell::Posix);
    }
}
