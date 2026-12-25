//! Finds which files a small script opens, writes and deletes, without running it.
//!
//! Made for code given to `python -c`, `node -e` and the like. Text in quotes is data: it
//! only counts if it reaches a call such as `open(...)`, directly or through a variable.
//!
//! Known limits: a variable counts with every value it ever gets, and functions share their
//! variables. So it can see too much, but not much too little. Not followed: commands started
//! from the script (`os.system`), classes, and text that is put together at run time.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;

/// Stands for a part of a path that only the running script knows.
pub const UNKNOWN: char = '\0';

/// How much work one script may take. Far more than any real one needs.
const WORK: usize = 1_000_000;
const DEEP: usize = 40;
/// No path is this long.
const LONG: usize = 2_000;
/// How many texts are made of others at once. `s = s[:i] + new + s[i:]`, often repeated when
/// a page is edited, has far more. Then the parts have to do.
const MANY: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    Read,
    Write,
    Delete,
    /// The text is run as code.
    Run,
}

/// What the script does with which path, or with which code for `Act::Run`.
pub fn acts(program: &str, code: &str) -> Vec<(Act, String)> {
    let language = match program {
        "python" | "python3" | "py" => Language::Python,
        "node" | "deno" | "bun" => Language::Js,
        _ => Language::Other,
    };
    let mut tokens = vec![];
    tokenize(code, language, &mut tokens, 0);
    let (close, parent) = pair_up(&tokens);
    let mut s = Script {
        language,
        tokens,
        close,
        parent,
        vars: HashMap::new(),
        functions: HashMap::new(),
        aliases: HashMap::new(),
        found: None,
        work: WORK,
    };
    // A function can be used before what it needs is known, so look twice before judging.
    s.pass();
    s.pass();
    s.found = Some(vec![]);
    s.pass();
    if s.work == 0 {
        return s.everything();
    }
    s.found.unwrap_or_default()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Language {
    Python,
    Js,
    Other,
}

// ---- Words -----------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Text(Rc<str>),
    Name(String),
    Op(&'static str),
    /// The end of a line, or `;`.
    End,
}
use Token::{End, Name, Op, Text};

const OPS: &[&str] = &[
    "=>", ":=", "+=", "==", "!=", "<=", ">=", "->", "::", "?.", "&&", "||", "??", "**", "//", "(",
    ")", "[", "]", "{", "}", ".", ",", ":", "+", "/", "=", "?",
];

fn tokenize(code: &str, language: Language, out: &mut Vec<Token>, depth: usize) {
    let (python, js) = (language == Language::Python, language == Language::Js);
    let bytes = code.as_bytes();
    let line_end = |from: usize| code[from..].find('\n').map_or(code.len(), |n| from + n);
    let mut i = 0;
    while let Some(c) = code[i..].chars().next() {
        let rest = &code[i..];
        if c == '\n' || c == ';' {
            out.push(End);
            i += 1;
        } else if c.is_whitespace() {
            i += c.len_utf8();
        } else if c == '\\' {
            // A line that goes on below.
            i += if rest.starts_with("\\\n") { 2 } else { 1 };
        } else if c == '#' && !js || rest.starts_with("//") && !python {
            i = line_end(i);
        } else if rest.starts_with("/*") && !python {
            i = rest.find("*/").map_or(code.len(), |n| i + n + 2);
        } else if c == '/' && js && begins_regex(out.last()) && regex_len(rest).is_some() {
            i += regex_len(rest).unwrap_or(1);
            out.push(Op("other"));
        } else if matches!(c, '"' | '\'' | '`') {
            i = quoted(code, i, "", language, out, depth);
        } else if c.is_alphanumeric() || c == '_' || c == '$' {
            let len = rest
                .find(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))
                .unwrap_or(rest.len());
            let word = &rest[..len];
            // f'...', r'...' and so on
            let prefix = python && len <= 2 && word.bytes().all(|b| b"rbfuRBFU".contains(&b));
            if prefix && matches!(bytes.get(i + len), Some(b'"' | b'\'')) {
                i = quoted(code, i + len, word, language, out, depth);
            } else {
                out.push(Name(word.to_owned()));
                i += len;
            }
        } else if let Some(op) = OPS.iter().find(|op| rest.starts_with(**op)) {
            // Other ways to write the dot in `a.b`.
            out.push(Op(match *op {
                "->" | "::" | "?." => ".",
                op => op,
            }));
            i += op.len();
        } else {
            out.push(Op("other"));
            i += c.len_utf8();
        }
    }
}

/// `/` begins a pattern where a value is expected, and divides after one.
fn begins_regex(before: Option<&Token>) -> bool {
    match before {
        None | Some(End) => true,
        Some(Op(op)) => !matches!(*op, ")" | "]" | "}"),
        Some(Name(n)) => matches!(&n[..], "return" | "typeof" | "case" | "in" | "of"),
        Some(Text(_)) => false,
    }
}

fn regex_len(rest: &str) -> Option<usize> {
    let (mut escaped, mut class) = (false, false);
    // The limit keeps `/[/[/[...` from taking a long look at each `/`.
    for (i, c) in rest.char_indices().skip(1).take(500) {
        match c {
            '\n' => return None,
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '[' => class = true,
            ']' => class = false,
            '/' if !class => return Some(i + 1),
            _ => {}
        }
    }
    None
}

/// Reads the text in quotes that begins at `at`. Returns where it ends.
fn quoted(
    code: &str,
    at: usize,
    prefix: &str,
    language: Language,
    out: &mut Vec<Token>,
    depth: usize,
) -> usize {
    let quote = &code[at..at + 1];
    let triple = quote.repeat(3);
    let long = language == Language::Python && code[at..].starts_with(&triple);
    let end = if long { &triple[..] } else { quote };
    // Without its end, such text stops with the line. The rest is code again.
    let one_line = !long && quote != "`" && language != Language::Other;
    let from = at + end.len();
    let (mut to, mut next) = (code.len(), code.len());
    let mut skip = false;
    for (i, c) in code[from..].char_indices() {
        let i = from + i;
        if skip {
            skip = false;
        } else if c == '\\' {
            skip = true;
        } else if code[i..].starts_with(end) {
            (to, next) = (i, i + end.len());
            break;
        } else if c == '\n' && one_line {
            (to, next) = (i, i);
            break;
        }
    }
    let text = &code[from..to];
    let hole = match language {
        Language::Python if prefix.contains(['f', 'F']) => "{",
        Language::Js if quote == "`" => "${",
        _ => "",
    };
    if hole.is_empty() || !text.contains(hole) {
        out.push(Text(text.into()));
        return next;
    }
    // f"{home}/.env" is the same as ("" + (home) + "/.env")
    out.push(Op("("));
    let (mut plain, mut i) = (String::new(), 0);
    while let Some(c) = text[i..].chars().next() {
        let rest = &text[i..];
        if hole == "{" && (rest.starts_with("{{") || rest.starts_with("}}")) {
            plain.push(c);
            i += 2;
        } else if let Some(inner) = rest.strip_prefix(hole) {
            let (code_len, len) = hole_len(inner, hole == "{");
            out.extend([Text(std::mem::take(&mut plain).into()), Op("+"), Op("(")]);
            if depth < DEEP {
                tokenize(&inner[..code_len], language, out, depth + 1);
            }
            out.extend([Op(")"), Op("+")]);
            i += hole.len() + len;
        } else {
            plain.push(c);
            i += c.len_utf8();
        }
    }
    out.extend([Text(plain.into()), Op(")")]);
    next
}

/// How long the code in `{code:format}` is, and all of it with the bracket.
fn hole_len(inner: &str, python: bool) -> (usize, usize) {
    let (mut level, mut code) = (0, None);
    for (i, c) in inner.char_indices() {
        match c {
            '}' if level == 0 => return (code.unwrap_or(i), i + 1),
            '(' | '[' | '{' => level += 1,
            ')' | ']' | '}' => level -= 1,
            ':' | '!' if python && level == 0 && !inner[i..].starts_with("!=") => {
                code = code.or(Some(i));
            }
            _ => {}
        }
    }
    (code.unwrap_or(inner.len()), inner.len())
}

/// For each bracket where it closes, and for each token which bracket it is in.
fn pair_up(tokens: &[Token]) -> (Vec<usize>, Vec<Option<usize>>) {
    let mut close = vec![tokens.len(); tokens.len()];
    let mut parent = vec![None; tokens.len()];
    let mut open: Vec<usize> = vec![];
    for (i, t) in tokens.iter().enumerate() {
        if let Op(op @ (")" | "]" | "}")) = t {
            let begins = match *op {
                ")" => "(",
                "]" => "[",
                _ => "{",
            };
            if open.last().is_some_and(|o| tokens[*o] == Op(begins)) {
                close[open.pop().unwrap_or(i)] = i;
            }
        }
        parent[i] = open.last().copied();
        if matches!(t, Op("(" | "[" | "{")) {
            open.push(i);
        }
    }
    (close, parent)
}

// ---- Values ----------------------------------------------------------------

/// Everything that something can be, as far as the script says.
type Values = Vec<Value>;

#[derive(Debug, Clone)]
enum Value {
    One(Rc<str>),
    List(Rc<Vec<Values>>),
    /// An entry of a dictionary.
    Pair(Rc<(Values, Values)>),
}
use Value::{List, One, Pair};

fn one(text: &str) -> Values {
    vec![One(text.into())]
}

fn unknown() -> Values {
    one("\0")
}

/// Each value once. Long texts and lists are only compared by where they are.
fn once(mut values: Values) -> Values {
    let mut seen = HashSet::new();
    values.retain(|v| {
        seen.insert(match v {
            One(text) if text.len() < LONG => Ok(text.clone()),
            One(text) => Err(text.as_ptr().addr()),
            List(list) => Err(Rc::as_ptr(list).addr()),
            Pair(pair) => Err(Rc::as_ptr(pair).addr()),
        })
    });
    values
}

/// What a loop over it gets, one after the other.
fn items(values: &Values) -> Vec<Values> {
    let each = |v: &Value| match v {
        List(list) => list.to_vec(),
        v => vec![vec![v.clone()]],
    };
    values.iter().flat_map(each).collect()
}

/// What the `k`th of `n` names gets from one item: `for path, text in [...]`.
fn part(item: &Values, k: usize, n: usize) -> Values {
    let get = |v: &Value| match v {
        List(list) if n > 1 && list.len() == n => list[k].clone(),
        Pair(pair) if n == 2 && k == 1 => pair.1.clone(),
        Pair(pair) if n <= 2 => pair.0.clone(),
        v => vec![v.clone()],
    };
    item.iter().flat_map(get).collect()
}

/// A function that is passed on or given a name.
enum Function {
    /// Its parameters. One can take a value apart: `([name, text]) => ...`
    Own(Vec<Vec<String>>),
    Known(String),
}

type Range = (usize, usize);

struct Script {
    language: Language,
    tokens: Vec<Token>,
    close: Vec<usize>,
    parent: Vec<Option<usize>>,
    /// The values of each name, by the place that gave them.
    vars: HashMap<String, BTreeMap<usize, Values>>,
    functions: HashMap<String, Vec<Vec<String>>>,
    /// `r = fs.readFileSync`
    aliases: HashMap<String, String>,
    /// Not noted while names are still being collected.
    found: Option<Vec<(Act, String)>>,
    work: usize,
}

fn reads_file(name: &str) -> bool {
    matches!(
        name,
        "open" | "opensync" | "fopen" | "createreadstream" | "load_dotenv" | "connect"
    ) || name.starts_with("read")
        && !["readdir", "readlink", "readline"]
            .iter()
            .any(|n| name.starts_with(n))
}

fn writes_file(name: &str) -> bool {
    matches!(
        name,
        "write_text" | "write_bytes" | "writetextfile" | "createwritestream"
    ) || name.starts_with("writefile")
        || name.starts_with("appendfile")
}

fn copies_file(name: &str) -> bool {
    matches!(
        name,
        "copy" | "copy2" | "copyfile" | "copytree" | "copyfilesync" | "cpsync"
    )
}

fn deletes_folder(name: &str) -> bool {
    matches!(name, "rmtree" | "rmsync" | "rm" | "rm_rf" | "rmdirsync")
}

fn runs_text(name: &str) -> bool {
    matches!(
        name,
        "exec"
            | "eval"
            | "Function"
            | "builtins.exec"
            | "builtins.eval"
            | "vm.runInThisContext"
            | "vm.runInNewContext"
            | "vm.runInContext"
    )
}

/// `'w'` and the like in `open(path, 'w')`.
fn is_write_mode(text: &str) -> bool {
    text.len() <= 4
        && text.contains(['w', 'a', 'x', '+'])
        && text.chars().all(|c| "rwaxbt+".contains(c))
}

impl Script {
    /// Notes how much was done. False once it is too much.
    fn work(&mut self, much: usize) -> bool {
        self.work = self.work.saturating_sub(much);
        self.work > 0
    }

    fn is(&self, i: usize, op: &str) -> bool {
        matches!(self.tokens.get(i), Some(Op(o)) if *o == op)
    }

    fn name(&self, i: usize) -> Option<&str> {
        match self.tokens.get(i) {
            Some(Name(n)) => Some(n),
            _ => None,
        }
    }

    fn note(&mut self, act: Act, values: &Values) {
        if self.found.is_none() {
            return;
        }
        for text in self.texts(values) {
            if let Some(found) = &mut self.found {
                found.push((act, text.to_string()));
            }
        }
    }

    /// For a script made to keep Makowire busy: all of its texts count, as if opened.
    fn everything(&self) -> Vec<(Act, String)> {
        let calls = |test: fn(&str) -> bool| {
            let mut names = self.tokens.iter().filter_map(|t| match t {
                Name(n) => Some(n.to_lowercase()),
                _ => None,
            });
            names.any(|n| test(&n))
        };
        let kinds = [
            (Act::Read, calls(reads_file)),
            (Act::Write, calls(writes_file) || calls(reads_file)),
            (Act::Delete, calls(deletes_folder)),
        ];
        let texts = self.tokens.iter().filter_map(|t| match t {
            Text(t) => Some(t.to_string()),
            _ => None,
        });
        let kinds = kinds.iter().filter(|(_, used)| *used);
        texts
            .flat_map(|t| kinds.clone().map(move |(act, _)| (*act, t.clone())))
            .collect()
    }

    // ---- one look at the whole script

    fn pass(&mut self) {
        let mut inside = String::new(); // the last function that was defined
        for i in 0..self.tokens.len() {
            if !self.work(1) {
                return;
            }
            let before = i.checked_sub(1).map(|b| self.tokens[b].clone());
            if before == Some(Op(".")) {
                continue;
            }
            match self.tokens[i].clone() {
                Name(word) => match &word[..] {
                    "def" | "function" => {
                        if let Some(name) = self.name(i + 1).map(str::to_owned)
                            && self.is(i + 2, "(")
                        {
                            let own = self.parameters(i + 2);
                            self.functions.insert(name.clone(), own);
                            inside = name + "()";
                        }
                    }
                    "return" => {
                        let end = self.end_of_value(i + 1);
                        let value = self.value(i + 1, end, 0);
                        self.set(&inside.clone(), i, value);
                    }
                    "for" => self.repeat(i),
                    _ => {
                        // from fs import open as o, {readFileSync: r}
                        if (self.name(i + 1) == Some("as") || self.is(i + 1, ":"))
                            && let Some(new) = self.name(i + 2).map(str::to_owned)
                            && is_known(&word)
                        {
                            self.aliases.insert(new, word.clone());
                        }
                        if before != Some(Op(",")) || self.language == Language::Js {
                            self.assign(i);
                        }
                        self.term(i, self.tokens.len(), 0);
                    }
                },
                Text(_) => {
                    self.term(i, self.tokens.len(), 0);
                }
                // ('a' / b).read_text(), but not every bracket: what is in it comes anyway.
                Op("(" | "[") if self.is(self.close[i] + 1, ".") => {
                    self.term(i, self.tokens.len(), 0);
                }
                _ => {}
            }
        }
    }

    fn set(&mut self, name: &str, place: usize, values: Values) {
        let known = self.vars.entry(name.to_owned()).or_default();
        known.insert(place, values);
    }

    fn get(&mut self, name: &str) -> Option<Values> {
        let known = self.vars.get(name)?;
        let all: Values = known.values().flatten().cloned().collect();
        self.work(all.len());
        Some(once(all))
    }

    /// `a = ...`, `a, b = ...`, `a: str = ...`, `a += ...`
    fn assign(&mut self, i: usize) {
        let (mut names, mut j) = (vec![], i);
        loop {
            let Some(name) = self.name(j) else { return };
            let mut name = name.to_owned();
            j += 1;
            while self.is(j, ".")
                && let Some(more) = self.name(j + 1)
            {
                name = format!("{name}.{more}");
                j += 2;
            }
            names.push(name);
            if self.language == Language::Js || !self.is(j, ",") || !self.work(1) {
                break;
            }
            j += 1;
        }
        if self.is(j, ":") {
            j = (j + 1..j + 8).find(|k| self.is(*k, "=")).unwrap_or(j);
        }
        let adds = self.is(j, "+=");
        // f(a='x') names a parameter.
        let in_call = self.parent[i].is_some_and(|p| !self.is(p, "{"));
        if !(adds || self.is(j, ":=") || self.is(j, "=") && !in_call) {
            return;
        }
        let (from, to) = (j + 1, self.end_of_value(j + 1));
        if let [name] = &names[..] {
            match self.function((from, to)) {
                Some(Function::Own(own)) => {
                    self.functions.insert(name.clone(), own);
                }
                Some(Function::Known(known)) => {
                    self.aliases.insert(name.clone(), known);
                }
                None => {}
            }
        }
        let parts = self.split(from, to);
        let mut value = match &parts[..] {
            [_, _, ..] if self.language != Language::Js => self.list(&parts, 0),
            _ => self.value(from, to, 0),
        };
        if adds && let Some(places) = self.vars.get(&names[0]) {
            let before = places.iter().filter(|(place, _)| **place != i);
            let before: Values = before.flat_map(|(_, v)| v.clone()).collect();
            value = self.glue(before, value, "");
        }
        for (k, name) in names.iter().enumerate() {
            let value = match names.len() {
                1 => value.clone(),
                n => part(&value, k, n),
            };
            self.set(name, i, value);
        }
    }

    /// `for a, b in list:`, `for (const a of list)`, and the end of `[... for a in list]`
    fn repeat(&mut self, i: usize) {
        let js = self.language == Language::Js;
        let last = (i + 24).min(self.tokens.len());
        let is_in = |t: &Token| matches!(t, Name(n) if n == "in" || n == "of");
        let Some(at) = self.tokens[i..last].iter().position(is_in) else {
            return;
        };
        let names = self.tokens[i + 1..i + at].iter().filter_map(|t| match t {
            Name(n) if !matches!(&n[..], "const" | "let" | "var" | "await") => Some(n.clone()),
            _ => None,
        });
        let mut names: Vec<_> = names.collect();
        let from = i + at + 1;
        let mut to = from;
        while to < self.tokens.len()
            && !matches!(&self.tokens[to], Op(")" | "]" | "}" | ":") | End)
            && (js || !matches!(self.name(to), Some("if" | "for" | "async")))
            && self.work(1)
        {
            to = self.after(to);
        }
        // Its number is not from the list.
        if self.name(from) == Some("enumerate") && names.len() > 1 {
            names.remove(0);
        }
        let values = self.value(from, to, 0);
        self.give(&names, i, &items(&values));
    }

    /// Each name gets its part of every item.
    fn give(&mut self, names: &[String], place: usize, items: &[Values]) {
        for (k, name) in names.iter().enumerate() {
            let parts = items.iter().flat_map(|item| part(item, k, names.len()));
            let parts: Values = parts.collect();
            if self.work(parts.len() + 1) {
                self.set(name, place, parts);
            }
        }
    }

    // ---- finding the way

    /// The next token on the same level.
    fn after(&self, i: usize) -> usize {
        match &self.tokens[i] {
            Op("(" | "[" | "{") => self.close[i] + 1,
            _ => i + 1,
        }
    }

    fn end_of_value(&mut self, from: usize) -> usize {
        let mut i = from;
        while i < self.tokens.len() && self.work(1) {
            let ends = match self.tokens[i] {
                Op(")" | "]" | "}") => true,
                Op(",") => self.language == Language::Js,
                // `a =` and the value below, or `.then()` on a line of its own
                End => i > from && !self.is(i + 1, "."),
                _ => false,
            };
            if ends {
                return i;
            }
            i = self.after(i);
        }
        i.min(self.tokens.len())
    }

    /// The parts between the commas.
    fn split(&mut self, from: usize, to: usize) -> Vec<Range> {
        let (mut parts, mut begin, mut i) = (vec![], from, from);
        while i < to && self.work(1) {
            if self.is(i, ",") {
                parts.push((begin, i));
                begin = i + 1;
            }
            i = self.after(i);
        }
        parts.push((begin, to));
        parts.retain(|(from, to)| self.tokens[*from..*to].iter().any(|t| *t != End));
        parts
    }

    fn inside(&mut self, open: usize) -> Vec<Range> {
        let from = (open + 1).min(self.close[open]);
        self.split(from, self.close[open])
    }

    /// The names a function takes. What they are by default is noted.
    fn parameters(&mut self, open: usize) -> Vec<Vec<String>> {
        let mut all = vec![];
        for (from, to) in self.inside(open) {
            let equals = (from..to).find(|i| self.is(*i, "="));
            if let (Some(name), Some(equals)) = (self.name(from).map(str::to_owned), equals) {
                let value = self.value(equals + 1, to, 0);
                self.set(&name, from, value);
            }
            all.push(self.names((from, equals.unwrap_or(to))));
        }
        all
    }

    /// `path`, `path: str`, or `[name, text]`
    fn names(&self, (from, to): Range) -> Vec<String> {
        let first = (from..to).find(|i| self.tokens[*i] != End).unwrap_or(from);
        let several = self.is(first, "[") || self.is(first, "{");
        let names = self.tokens[first..to].iter().filter_map(|t| match t {
            Name(n) => Some(n.clone()),
            _ => None,
        });
        names.take(if several { 20 } else { 1 }).collect()
    }

    /// If this is a function and not a value.
    fn function(&mut self, (from, to): Range) -> Option<Function> {
        let from = (from..to).find(|i| {
            self.tokens[*i] != End && !matches!(self.name(*i), Some("async" | "function"))
        })?;
        if self.name(from) == Some("lambda") {
            let end = (from..to).find(|i| self.is(*i, ":"))?;
            let own = self.split(from + 1, end);
            return Some(Function::Own(own.iter().map(|r| self.names(*r)).collect()));
        }
        let declared = from > 0 && self.name(from - 1) == Some("function");
        if self.is(from, "(") && (declared || self.is(self.close[from] + 1, "=>")) {
            return Some(Function::Own(self.parameters(from)));
        }
        let name = self.name(from)?;
        if self.is(from + 1, "=>") {
            return Some(Function::Own(vec![vec![name.to_owned()]]));
        }
        // fs.readFileSync, without calling it
        let dotted = (from..to).all(|i| match &self.tokens[i] {
            Name(_) => (i - from) % 2 == 0,
            Op(".") => (i - from) % 2 == 1,
            _ => false,
        });
        let last = self.name(to - 1).filter(|_| dotted)?.to_owned();
        let last = self.aliases.get(&last).cloned().unwrap_or(last);
        if let Some(own) = self.functions.get(&last) {
            return Some(Function::Own(own.clone()));
        }
        is_known(&last).then_some(Function::Known(last))
    }

    // ---- working out values

    /// All texts in it, each once.
    fn texts(&mut self, values: &Values) -> Vec<Rc<str>> {
        let (mut texts, mut left) = (vec![], values.clone());
        // A list can be in itself, by way of others.
        let mut seen = HashSet::new();
        while let Some(value) = left.pop()
            && self.work(1)
        {
            match value {
                One(text) => texts.push(One(text)),
                List(list) if seen.insert(Rc::as_ptr(&list).addr()) => {
                    left.extend(list.iter().flatten().cloned());
                }
                Pair(pair) if seen.insert(Rc::as_ptr(&pair).addr()) => {
                    left.extend(pair.1.iter().cloned());
                }
                _ => {}
            }
        }
        let text = |v| match v {
            One(text) => Some(text),
            _ => None,
        };
        once(texts).into_iter().filter_map(text).collect()
    }

    /// Puts texts together. `between` is "/" for parts of a path, otherwise "".
    fn glue(&mut self, a: Values, b: Values, between: &str) -> Values {
        let together = |a: Values, b: Values| once(a.into_iter().chain(b).collect());
        if a.len() * b.len() > MANY || a.iter().chain(&b).any(|v| matches!(v, List(_))) {
            self.work(a.len() + b.len());
            return together(a, b);
        }
        let (parts, a, b) = ((a.clone(), b.clone()), self.texts(&a), self.texts(&b));
        let longest = |t: &[Rc<str>]| t.iter().map(|t| t.len()).max().unwrap_or(0);
        if a.len() * b.len() > MANY || longest(&a) + longest(&b) >= LONG {
            return together(parts.0, parts.1);
        }
        let mut all = vec![];
        for a in &a {
            for b in &b {
                if !self.work(1 + (a.len() + b.len()) / 64) {
                    return all;
                }
                // Joining with a whole path leaves only that one.
                let whole = b.starts_with(['/', '\\', '~']) || b.get(1..2) == Some(":");
                let whole = whole && between == "/" && self.language != Language::Js;
                all.push(One(if whole {
                    b.clone()
                } else {
                    format!("{a}{between}{b}").into()
                }));
            }
        }
        all
    }

    fn list(&mut self, parts: &[Range], depth: usize) -> Values {
        let mut list = vec![];
        for (from, to) in parts {
            let mut i = *from;
            while i < *to && !self.is(i, ":") && self.name(i) != Some("lambda") && self.work(1) {
                i = self.after(i);
            }
            list.push(if i < *to && self.is(i, ":") {
                let key = self.value(*from, i, depth + 1);
                let value = self.value(i + 1, *to, depth + 1);
                vec![Pair(Rc::new((key, value)))]
            } else {
                self.value(*from, *to, depth + 1)
            });
        }
        vec![List(Rc::new(list))]
    }

    /// What the code between these places can be. `a if b else c` is each of them.
    fn value(&mut self, from: usize, to: usize, depth: usize) -> Values {
        let (mut all, mut now): (Values, Option<Values>) = (vec![], None);
        let (mut between, mut i) = ("", from);
        while i < to && self.work(1) {
            match &self.tokens[i] {
                End | Op("+" | ".") => i += 1,
                Op("/") => (between, i) = ("/", i + 1),
                // What comes after it is about the names, which are known by now.
                Name(n) if n == "for" || n == "lambda" => break,
                Name(n) if matches!(&n[..], "await" | "new" | "async" | "not" | "my") => i += 1,
                Name(n) if !matches!(&n[..], "if" | "else" | "and" | "or" | "in" | "is") => {
                    now = Some(self.next(now, &mut i, to, between, depth));
                    between = "";
                }
                Text(_) | Op("(" | "[" | "{") => {
                    now = Some(self.next(now, &mut i, to, between, depth));
                    between = "";
                }
                _ => {
                    all.extend(now.take().into_iter().flatten());
                    (between, i) = ("", i + 1);
                }
            }
        }
        all.extend(now.into_iter().flatten());
        all
    }

    fn next(
        &mut self,
        now: Option<Values>,
        i: &mut usize,
        to: usize,
        between: &str,
        depth: usize,
    ) -> Values {
        let (value, after) = self.term(*i, to, depth);
        *i = after.max(*i + 1);
        match now {
            Some(now) => self.glue(now, value, between),
            None => value,
        }
    }

    /// One name, text or bracket, with every `.x`, `(...)` and `[...]` after it.
    fn term(&mut self, i: usize, to: usize, depth: usize) -> (Values, usize) {
        if depth > DEEP {
            self.work = 0;
        }
        if !self.work(1) {
            return (unknown(), to);
        }
        let (mut name, mut known, mut j) = (String::new(), None, i + 1);
        match self.tokens[i].clone() {
            Text(text) => known = Some(vec![One(text)]),
            Name(n) => {
                known = self.get(&n);
                if self.is(j, "(") {
                    known = Some(self.call("", &n, None, j, depth));
                    j = self.close[j] + 1;
                }
                name = n;
            }
            Op(open) => {
                let parts = self.inside(i);
                j = self.close[i] + 1;
                known = Some(match parts[..] {
                    [] if open == "(" => unknown(),
                    [(from, to)] if open == "(" => self.value(from, to, depth + 1),
                    _ => self.list(&parts, depth),
                });
            }
            End => {}
        }
        while j < to && self.work(1) {
            if self.tokens[j] == End && self.is(j + 1, ".") {
                j += 1;
            } else if self.is(j, ".")
                && let Some(next) = self.name(j + 1).map(str::to_owned)
            {
                let whole = format!("{name}.{next}");
                if self.is(j + 2, "(") {
                    known = Some(self.call(&name, &next, known, j + 2, depth));
                    j = self.close[j + 2] + 1;
                } else {
                    // Something of a value we know, such as `path.parent`, isn't known.
                    known = self.get(&whole).or(known.map(|_| unknown()));
                    j += 2;
                }
                name = whole;
            } else if self.is(j, "[") {
                known = Some(match known {
                    Some(v) => self.texts(&v).into_iter().map(One).collect(),
                    None => unknown(),
                });
                j = self.close[j] + 1;
            } else {
                break;
            }
        }
        (known.unwrap_or_else(unknown), j)
    }

    /// `on.name(...)`, where `known` is what `on` can be. Returns what comes back.
    fn call(
        &mut self,
        on: &str,
        name: &str,
        known: Option<Values>,
        open: usize,
        depth: usize,
    ) -> Values {
        let name = self.aliases.get(name).cloned().unwrap_or(name.to_owned());
        let lower = name.to_lowercase();
        let (mut args, mut named, mut passed) = (vec![], vec![], vec![]);
        for (from, to) in self.inside(open) {
            let from = (from..to).find(|i| self.tokens[*i] != End).unwrap_or(from);
            if let Some(key) = self.name(from).map(str::to_owned)
                && self.is(from + 1, "=")
            {
                named.push((key, self.value(from + 2, to, depth + 1)));
            } else if let Some(function) = self.function((from, to)) {
                passed.push((from, function));
            } else {
                args.push(self.value(from, to, depth + 1));
            }
        }

        // ['a', 'b'].forEach(f => ...) and map(open, ['a', 'b'])
        if !passed.is_empty() {
            let all: Vec<Values> = known.iter().chain(&args).flat_map(items).collect();
            for (place, function) in passed {
                match function {
                    Function::Own(own) => {
                        for (k, names) in own.iter().enumerate() {
                            self.give(names, place + k, &all);
                        }
                    }
                    Function::Known(known) => {
                        let all = all.iter().flatten().cloned().collect();
                        self.files(&known.to_lowercase(), None, &[all], &[]);
                    }
                }
            }
        }

        if let Some(own) = self.functions.get(&name).cloned() {
            let own = match own.first() {
                Some(first) if first == &["self"] => &own[1..],
                _ => &own[..],
            };
            for (k, (names, value)) in own.iter().zip(&args).enumerate() {
                self.give(names, open + k, std::slice::from_ref(value));
            }
            for (key, value) in named {
                self.set(&key, open, value);
            }
            return self.get(&format!("{name}()")).unwrap_or_else(unknown);
        }

        let whole = match on {
            "" => name.clone(),
            on => format!("{on}.{name}"),
        };
        if runs_text(&whole)
            && let Some(code) = args.first()
        {
            let code = self.texts(code);
            let code = code.iter().map(|t| One(unescape(t).into())).collect();
            self.note(Act::Run, &code);
            return unknown();
        }
        if self.files(&lower, known.as_ref(), &args, &named) {
            return unknown();
        }

        let all = || -> Values { known.iter().chain(&args).flatten().cloned().collect() };
        match &lower[..] {
            "home" | "homedir" => one("~"),
            "cwd" | "getcwd" => one("."),
            "get" | "getenv" | "env" | "pop" => match &known {
                Some(v) => self.texts(v).into_iter().map(One).collect(),
                None => unknown(),
            },
            "append" | "push" | "add" | "extend" => {
                self.set(on, open, vec![List(Rc::new(args))]);
                unknown()
            }
            // '/'.join(list) and list.join('/')
            "join" if known.is_some() => {
                let all = all();
                let list = all.iter().find(|v| matches!(v, List(_))).cloned();
                self.path(items(&list.into_iter().collect()))
            }
            "join" | "joinpath" | "resolve" | "path" | "purepath" | "posixpath" | "windowspath" => {
                self.path(known.into_iter().chain(args).collect())
            }
            // Its own text stays, but what it is changed with is no path.
            "replace" | "replaceall" | "format" | "strip" | "encode" | "decode" | "sub" => {
                known.unwrap_or_else(unknown)
            }
            "split" => {
                let texts = self.texts(&known.unwrap_or_default());
                let words = texts
                    .iter()
                    .flat_map(|t| t.split(|c: char| c.is_whitespace() || c == ','));
                vec![List(Rc::new(words.map(one).collect()))]
            }
            "items" | "entries" | "values" => {
                let entry = |item: Values| -> Values {
                    let each = item.into_iter().flat_map(|v| match v {
                        Pair(p) if lower == "values" => p.1.clone(),
                        Pair(p) => vec![List(Rc::new(vec![p.0.clone(), p.1.clone()]))],
                        v => vec![v],
                    });
                    each.collect()
                };
                vec![List(Rc::new(
                    items(&all()).into_iter().map(entry).collect(),
                ))]
            }
            // str(path), expanduser(path), sorted(list): most give back what they get.
            _ => match known {
                Some(known) => known,
                None => all(),
            },
        }
    }

    fn path(&mut self, parts: Vec<Values>) -> Values {
        let mut parts = parts.into_iter();
        let first = parts.next().unwrap_or_else(unknown);
        parts.fold(first, |path, part| self.glue(path, part, "/"))
    }

    /// Notes the files if this call opens, writes, copies or deletes any.
    fn files(
        &mut self,
        name: &str,
        on: Option<&Values>,
        args: &[Values],
        named: &[(String, Values)],
    ) -> bool {
        let first = args.first().cloned().unwrap_or_default();
        if reads_file(name) {
            // Path(x).open() or open(x), and open(F, '<', x) in Perl
            let mut path: Values = on.into_iter().flatten().cloned().collect();
            path.extend(match self.language {
                Language::Other => args.iter().flatten().cloned().collect(),
                _ => first,
            });
            let file = named.iter().filter(|(key, _)| key == "file");
            path.extend(file.flat_map(|(_, v)| v.clone()));
            self.note(Act::Read, &path);
            let skip = usize::from(on.is_none());
            let modes = args.iter().skip(skip);
            let modes = modes.chain(
                named
                    .iter()
                    .filter(|(key, _)| key == "mode")
                    .map(|(_, v)| v),
            );
            let modes = modes.flatten().cloned().collect();
            if name.ends_with("open") || name == "opensync" {
                let modes = self.texts(&modes);
                if modes.iter().any(|m| is_write_mode(m)) {
                    self.note(Act::Write, &path);
                }
            }
        } else if name.starts_with("write_") {
            self.note(Act::Write, on.unwrap_or(&first));
        } else if writes_file(name) {
            self.note(Act::Write, &first);
        } else if copies_file(name) && args.len() > 1 {
            self.note(Act::Read, &first);
            self.note(Act::Write, &args[1]);
        } else if deletes_folder(name) {
            self.note(Act::Delete, &first);
        } else {
            return false;
        }
        true
    }
}

fn is_known(name: &str) -> bool {
    let name = name.to_lowercase();
    reads_file(&name) || writes_file(&name) || copies_file(&name) || deletes_folder(&name)
}

/// As the script would see it, so that quotes and lines are right when it is run.
fn unescape(text: &str) -> String {
    let (mut out, mut chars) = (String::new(), text.chars());
    while let Some(c) = chars.next() {
        match (c, c == '\\') {
            (_, true) => match chars.next() {
                Some('n') => out.push('\n'),
                Some(c @ ('\\' | '\'' | '"' | '`')) => out.push(c),
                Some(c) => out.extend(['\\', c]),
                None => {}
            },
            (c, _) => out.push(c),
        }
    }
    out
}
