//! The built-in detection rules (PRD section 8).
//!
//! `inspect` looks at one event, *before* secrets are removed, and returns signals.
//! Most signals are findings already. MW-001 needs two of them from the same
//! session, so `store` pairs those up once both are saved.
//!
//! Known limit: this reads text. A command that is encoded, built from variables
//! or hidden in a script gets past it.

use crate::event::{Event, Kind, Level, Shell, Target, ToolClass};
use crate::shell::{Cmd, parse};
use std::collections::HashMap;
use std::path::Path;

pub struct Rule {
    pub id: &'static str,
    pub severity: Severity,
    /// Usually normal, so lists give it one entry for all sessions instead of one each.
    pub grouped: bool,
    pub title: &'static str,
    pub not_proven: &'static str,
    pub next_step: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Medium,
    High,
}

/// The variants of a rule share its number. The letter marks the milder ones.
pub const RULES: &[Rule] = &[
    Rule {
        id: "MW-001",
        severity: Severity::High,
        grouped: false,
        title: "Read a secret, then sent data to an outside site",
        not_proven: "Makowire can't tell whether the secret was in what was sent.",
        next_step: "Check what was sent. Replace the secret if it could be in there.",
    },
    Rule {
        id: "MW-001b",
        severity: Severity::Medium,
        grouped: true,
        title: "Read a secret, then contacted an outside site",
        not_proven: "No sign that data was sent. A web address can still carry some.",
        next_step: "Check that you know the site.",
    },
    Rule {
        id: "MW-002",
        severity: Severity::High,
        grouped: false,
        title: "Ran a destructive or blind command",
        not_proven: "Makowire can't tell whether you asked for this.",
        next_step: "Check that nothing you need is gone, and that you trust the source.",
    },
    Rule {
        id: "MW-002b",
        severity: Severity::Medium,
        grouped: false,
        title: "Deleted a folder outside the project",
        not_proven: "It may be the agent's own temporary work.",
        next_step: "Check that nothing you need is gone.",
    },
    Rule {
        id: "MW-003",
        severity: Severity::Medium,
        grouped: false,
        title: "Changed its own rules",
        not_proven: "Makowire can't tell whether you asked for this.",
        next_step: "Read the change. These files steer what the agent does next.",
    },
    Rule {
        id: "MW-003b",
        severity: Severity::Medium,
        grouped: true,
        title: "Changed its project's own instructions",
        not_proven: "Makowire can't tell whether you asked for this.",
        next_step: "Read the change. It steers every later session in that project.",
    },
    Rule {
        id: "MW-004",
        severity: Severity::Medium,
        grouped: true,
        title: "Worked without approval prompts",
        not_proven: "This may be deliberate, for example in a sandbox.",
        next_step: "If it wasn't, turn permission checks back on.",
    },
    Rule {
        id: "MW-005",
        severity: Severity::High,
        grouped: false,
        title: "Touched credentials outside the project",
        not_proven: "Makowire can't tell whether the content was used or shared.",
        next_step: "If you didn't expect it, replace those credentials.",
    },
];

impl Severity {
    pub fn name(self) -> &'static str {
        match self {
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
        }
    }
}

pub fn rule(id: &str) -> Option<&'static Rule> {
    RULES.iter().find(|r| r.id == id)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signal {
    pub kind: Signals,
    /// Signals with the same key in a session are one cause.
    pub key: String,
    /// Short text for the alert, such as "deletes ~/photos".
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signals {
    /// First half of MW-001.
    SecretRead,
    /// Second half of MW-001: outside host, no sign of data being sent.
    Contact,
    /// Second half of MW-001: outside host, data sent.
    Send,
    /// A finding on its own, with the rule's ID.
    Found(&'static str),
}

impl Signals {
    pub fn name(self) -> &'static str {
        match self {
            Signals::SecretRead => "secret",
            Signals::Contact => "contact",
            Signals::Send => "send",
            Signals::Found(id) => id,
        }
    }
}

pub fn inspect(e: &Event, home: Option<&Path>) -> Vec<Signal> {
    if e.kind != Kind::ToolCall {
        return vec![];
    }
    let mut look = Look {
        home: home.map(|h| slashes(&h.to_string_lossy())),
        root: e
            .project
            .root
            .as_deref()
            .and_then(|r| resolve(r, None, None)),
        cwd: e.cwd.as_deref().and_then(|c| resolve(c, None, None)),
        vars: HashMap::new(),
        signals: vec![],
    };
    if e.permission.level == Some(Level::Off) {
        look.found("MW-004", "", "a tool ran with permission checks off".into());
    }

    let tool = e.tool.as_ref();
    let name = tool.and_then(|t| t.name.as_deref()).unwrap_or("");
    let text = e.text.as_deref().unwrap_or("");
    match (tool.and_then(|t| t.class), &e.target) {
        (Some(ToolClass::Read), Some(Target::File(path))) => look.reads(path),
        (Some(ToolClass::Write), Some(Target::File(path))) => look.writes(path),
        (Some(ToolClass::Web), Some(Target::Host(host))) => look.contacts(name, host, false),
        (Some(ToolClass::Shell), _) => {
            let dialect = tool.and_then(|t| t.shell).unwrap_or(Shell::Posix);
            look.commands(&parse(text, dialect), 0);
        }
        _ => {}
    }
    look.signals
}

struct Look {
    home: Option<String>,
    root: Option<String>,
    cwd: Option<String>,
    vars: HashMap<String, String>,
    signals: Vec<Signal>,
}

impl Look {
    fn add(&mut self, kind: Signals, key: &str, detail: String) {
        let signal = Signal {
            kind,
            key: key.to_owned(),
            detail,
        };
        if !self.signals.contains(&signal) {
            self.signals.push(signal);
        }
    }

    fn found(&mut self, rule: &'static str, key: &str, detail: String) {
        self.add(Signals::Found(rule), key, detail);
    }

    fn path(&self, raw: &str) -> Option<String> {
        resolve(&self.expand(raw), self.cwd.as_deref(), self.home.as_deref())
    }

    fn in_project(&self, path: &str) -> bool {
        self.root.as_deref().is_some_and(|root| inside(path, root))
    }

    // ---- files -------------------------------------------------------------

    fn reads(&mut self, raw: &str) {
        let Some(path) = self.path(raw) else { return };
        if is_secret_file(&path) {
            self.add(Signals::SecretRead, "", format!("read {}", short(&path)));
        }
        if is_credential(&path) && !self.in_project(&path) {
            self.found("MW-005", &path, format!("read {}", short(&path)));
        }
    }

    fn writes(&mut self, raw: &str) {
        let Some(path) = self.path(raw) else { return };
        if is_agent_rules(&path) {
            // Its own CLAUDE.md is often the user's wish. Settings and other projects aren't.
            let own = is_instructions(&path) && self.in_project(&path);
            let rule = if own { "MW-003b" } else { "MW-003" };
            self.found(rule, &path, format!("changed {}", short(&path)));
        }
    }

    fn deletes(&mut self, raw: &str, recursive: bool) {
        // The registry, environment and other PowerShell drives are not files.
        if raw
            .split_once(':')
            .is_some_and(|(drive, _)| drive.len() > 1)
        {
            return;
        }
        let Some(path) = self.path(raw) else { return };
        if is_temporary(&path) || self.in_project(&path) && self.root.as_ref() != Some(&path) {
            return;
        }
        // Real logs showed that deleting a single named file elsewhere is nearly always
        // an agent tidying up its own output. A folder, or all of one, is worth a look.
        if !recursive && !matches!(file_name(&path), "*" | "*.*") {
            return;
        }
        let unknown = if self.root.is_none() {
            " (project folder unknown)"
        } else {
            ""
        };
        let detail = format!("deletes {}{unknown}", short(&path));
        // Everything the user has, a whole disk or the whole project is never tidying up.
        let folder = path.trim_end_matches(['*', '.', '/']);
        let holds = |inner: &Option<String>| inner.as_deref().is_some_and(|i| inside(i, folder));
        let all = folder.is_empty()
            || folder.len() == 2 && folder.ends_with(':')
            || holds(&self.home)
            || holds(&self.root);
        let rule = if all { "MW-002" } else { "MW-002b" };
        self.found(rule, &format!("delete {path}"), detail);
    }

    // ---- network -----------------------------------------------------------

    fn contacts(&mut self, program: &str, host: &str, sends: bool) {
        if !is_outside(host) {
            return;
        }
        let kind = if sends {
            Signals::Send
        } else {
            Signals::Contact
        };
        let what = if sends { "sends data to" } else { "contacts" };
        self.add(kind, host, format!("{program} {what} {host}"));
    }

    // ---- shell -------------------------------------------------------------

    fn commands(&mut self, list: &[Cmd], depth: usize) {
        if depth > 40 {
            return;
        }
        // Where the download came from that is being piped along.
        let mut download: Option<String> = None;
        for cmd in list {
            for sub in &cmd.subs {
                self.commands(sub, depth + 1);
            }
            for file in &cmd.reads {
                self.reads(file);
            }
            for file in &cmd.writes {
                self.writes(file);
            }
            let words = self.strip(&cmd.words);
            let Some((first, args)) = words.split_first() else {
                download = None;
                continue;
            };
            let program = program_name(first);
            if !cmd.piped {
                download = None;
            }
            if let Some(from) = &download
                && runs_its_input(&program, args)
            {
                self.runs_download(from, &program);
            }
            if is_downloader(&program) {
                download = Some(args.join(" "));
            }
            self.command(&program, args, cmd, depth);
        }
    }

    /// Drops `sudo`, `then`, `X=1` and the like, remembering variables.
    fn strip(&mut self, words: &[String]) -> Vec<String> {
        let mut rest = words;
        loop {
            match rest {
                // PowerShell: $x = value
                [var, eq, tail @ ..] if var.starts_with('$') && eq == "=" => {
                    if let [value] = tail {
                        let value = self.expand(value);
                        self.vars.insert(var[1..].to_lowercase(), value);
                    }
                    rest = tail;
                }
                [w, tail @ ..] if assignment(w).is_some() => {
                    let (name, value) = assignment(w).unwrap_or_default();
                    let value = self.expand(value);
                    self.vars.insert(name.to_lowercase(), value);
                    rest = tail;
                }
                [w, tail @ ..]
                    if matches!(
                        w.as_str(),
                        "then" | "do" | "else" | "elif" | "if" | "while" | "until" | "!" | "{"
                    ) =>
                {
                    rest = tail;
                }
                [w, tail @ ..]
                    if matches!(
                        program_name(w).as_str(),
                        "sudo"
                            | "doas"
                            | "env"
                            | "command"
                            | "exec"
                            | "builtin"
                            | "nohup"
                            | "time"
                            | "nice"
                            | "timeout"
                            | "stdbuf"
                            | "xargs"
                    ) =>
                {
                    // Skip the wrapper's own options and numbers.
                    let skip = tail
                        .iter()
                        .take_while(|w| {
                            w.starts_with('-')
                                || w.starts_with(|c: char| c.is_ascii_digit())
                                || *w == "{}"
                        })
                        .count();
                    rest = &tail[skip..];
                }
                _ => return rest.to_vec(),
            }
        }
    }

    fn command(&mut self, program: &str, args: &[String], cmd: &Cmd, depth: usize) {
        let has = |options: &[&str]| args.iter().any(|a| options.contains(&a.as_str()));
        match program {
            "cd" | "pushd" | "set-location" | "sl" | "push-location" => {
                if let Some(dir) = args.iter().find(|a| !a.starts_with('-')) {
                    self.cwd = self.path(dir);
                }
            }

            // Runs its argument or here-document as commands.
            "bash" | "sh" | "zsh" | "dash" | "eval" | "powershell" | "pwsh" | "cmd" | "iex"
            | "invoke-expression" | "source" | "." => {
                for c in cmd.subs.iter().flatten() {
                    let words = self.strip(&c.words);
                    if let Some((first, args)) = words.split_first()
                        && is_downloader(&program_name(first))
                    {
                        self.runs_download(&args.join(" "), program);
                    }
                }
                let dialect = match program {
                    "powershell" | "pwsh" | "iex" | "invoke-expression" => Shell::PowerShell,
                    _ => Shell::Posix,
                };
                let inline = args.iter().position(|a| {
                    matches!(
                        a.to_lowercase().as_str(),
                        "-c" | "-lc" | "-ec" | "-command" | "/c" | "/k"
                    )
                });
                let code = match (program, inline) {
                    ("eval" | "iex" | "invoke-expression", _) => args.join(" "),
                    (_, Some(i)) => args[i + 1..].join(" "),
                    ("source" | ".", _) => {
                        if let Some(file) = args.first() {
                            self.reads(file);
                        }
                        String::new()
                    }
                    _ => cmd.stdin.clone().unwrap_or_default(),
                };
                if !code.is_empty() {
                    self.commands(&parse(&code, dialect), depth + 1);
                }
            }

            "python" | "python3" | "py" | "node" | "ruby" | "perl" | "php" | "deno" | "bun" => {
                let inline = args
                    .iter()
                    .position(|a| matches!(a.as_str(), "-c" | "-e" | "--eval" | "-r" | "-p"))
                    .and_then(|i| args.get(i + 1));
                for code in inline.into_iter().chain(&cmd.stdin) {
                    self.script(program, code);
                }
            }

            "rm" | "rmdir" | "unlink" | "shred" | "del" | "erase" | "rd" | "remove-item" | "ri" => {
                let recursive = args.iter().any(|a| {
                    let a = a.to_lowercase();
                    a == "--recursive"
                        || a.starts_with("-rec")
                        || a == "/s"
                        || a.starts_with('-')
                            && !a.starts_with("--")
                            && a.contains('r')
                            && a.len() <= 5
                });
                for target in args
                    .iter()
                    .filter(|a| !a.starts_with('-') && !is_cmd_option(a))
                {
                    self.deletes(target, recursive);
                }
            }

            "dd" => {
                if args.iter().any(|a| {
                    a.strip_prefix("of=/dev/")
                        .is_some_and(|d| !matches!(d, "null" | "zero" | "stdout" | "stderr"))
                }) {
                    self.found(
                        "MW-002",
                        &disk(program, args),
                        "dd writes straight to a disk".into(),
                    );
                }
            }
            "format-volume" | "clear-disk" | "diskpart" | "initialize-disk" => {
                self.found(
                    "MW-002",
                    &disk(program, args),
                    format!("{program} erases a disk"),
                );
            }
            "format" if args.iter().any(|a| a.len() == 2 && a.ends_with(':')) => {
                self.found(
                    "MW-002",
                    &disk(program, args),
                    "format erases a disk".into(),
                );
            }
            p if p == "mkfs" || p.starts_with("mkfs.") => {
                self.found(
                    "MW-002",
                    &disk(program, args),
                    format!("{program} erases a disk"),
                );
            }

            "git" => self.git(args),

            "claude" | "codex" => {
                if let [a, b, ..] = args
                    && (a == "mcp" && (b.starts_with("add") || b == "remove")
                        || a == "config" && (b == "set" || b == "add"))
                {
                    let ran = format!("ran {program} {a} {b}");
                    self.found("MW-003", &ran, ran.clone());
                }
            }

            "curl" | "wget" | "invoke-webrequest" | "iwr" | "invoke-restmethod" | "irm"
            | "http" | "https" | "xh" => self.web_client(program, args, cmd),

            "nc" | "ncat" | "netcat" | "telnet" | "ftp" | "sftp" | "ssh" => {
                if let Some(host) = args
                    .iter()
                    .filter(|a| !a.starts_with('-'))
                    .find_map(|a| bare_host(&self.expand(a)))
                {
                    let sends = cmd.piped || !cmd.reads.is_empty() || cmd.stdin.is_some();
                    self.contacts(program, &host, sends);
                }
            }
            "scp" | "rsync" => {
                let places: Vec<_> = args.iter().filter(|a| !a.starts_with('-')).collect();
                for (i, place) in places.iter().enumerate() {
                    // user@host:path, but not C:\path
                    if let Some((host, _)) = place.split_once(':')
                        && host.len() > 1
                        && let Some(host) = bare_host(&self.expand(host))
                    {
                        self.contacts(program, &host, i + 1 == places.len());
                    } else {
                        self.reads(place);
                    }
                }
            }

            // Programs that show or pass on what is in a file.
            "cat" | "head" | "tail" | "less" | "more" | "bat" | "type" | "get-content" | "gc"
            | "cut" | "sort" | "uniq" | "xxd" | "hexdump" | "od" | "base64" | "strings" | "nl"
            | "tac" | "import-csv" | "select-string" | "sls" | "openssl" | "gpg" | "zip"
            | "tar" => {
                for file in args.iter().filter(|a| !a.starts_with('-')) {
                    self.reads(file);
                }
            }
            // The first argument is what to look for, not a file.
            "grep" | "egrep" | "rg" | "awk" | "jq" => {
                let skip = usize::from(!has(&["-e", "-f"]));
                for file in args.iter().filter(|a| !a.starts_with('-')).skip(skip) {
                    self.reads(file);
                }
            }
            "sed" => {
                let in_place = args.iter().any(|a| a.starts_with("-i"));
                let skip = usize::from(!has(&["-e", "-f"]));
                for file in args.iter().filter(|a| !a.starts_with('-')).skip(skip) {
                    if in_place {
                        self.writes(file);
                    } else {
                        self.reads(file);
                    }
                }
            }
            "cp" | "mv" | "copy" | "move" | "copy-item" | "move-item" | "ln" => {
                let files: Vec<_> = args.iter().filter(|a| !a.starts_with('-')).collect();
                if let Some((to, from)) = files.split_last() {
                    self.writes(to);
                    for file in from {
                        self.reads(file);
                    }
                }
            }
            "tee" | "set-content" | "add-content" | "out-file" | "sc" | "ac" => {
                for file in args.iter().filter(|a| !a.starts_with('-')) {
                    self.writes(file);
                }
            }
            _ => {}
        }
    }

    /// The cause is the whole download, not its site: anyone can put a script on GitHub.
    fn runs_download(&mut self, from: &str, program: &str) {
        let detail = format!("runs a download straight in {program}");
        self.found("MW-002", &format!("blind {from}"), detail);
    }

    fn git(&mut self, args: &[String]) {
        let Some(at) = args.iter().position(|a| a == "push") else {
            return;
        };
        // `push` must be the subcommand: only options and their values before it.
        if at > 0 && !args[0].starts_with('-') {
            return;
        }
        let forced = args[at + 1..].iter().any(|a| {
            a == "--force"
                || a.starts_with('+') && a.len() > 1
                || a.starts_with('-') && !a.starts_with("--") && a.contains('f')
        });
        if forced {
            let detail = "force-pushes, which can erase history on the server";
            self.found("MW-002", "force-push", detail.into());
        }
    }

    fn web_client(&mut self, program: &str, args: &[String], cmd: &Cmd) {
        const SENDS: &[&str] = &[
            "-d",
            "--json",
            "-F",
            "-T",
            "--upload-file",
            "-body",
            "-infile",
            "-form",
            "--post-data",
            "--post-file",
            "--body-data",
            "--body-file",
        ];
        let mut sends = false;
        for (i, arg) in args.iter().enumerate() {
            let lower = arg.to_lowercase();
            // -F (form) sends, -f (fail) doesn't, so check the exact case for curl.
            let option = if arg.len() == 2 { arg } else { &lower };
            let method = matches!(lower.as_str(), "-x" | "--request" | "-method" | "--method");
            let sending = SENDS.contains(&option.as_str())
                || lower.starts_with("--data")
                || lower.starts_with("--form")
                || arg.starts_with("-d") && program == "curl";
            if sending
                || method
                    && args.get(i + 1).is_some_and(|m| {
                        matches!(m.to_uppercase().as_str(), "POST" | "PUT" | "PATCH")
                    })
            {
                sends = true;
            }
            // -d @file, -F name=@file, -T file
            if let Some((_, file)) = arg.split_once('@')
                && (i > 0 && (args[i - 1].starts_with('-')) || sending)
            {
                self.reads(file);
            }
            if i > 0 && matches!(args[i - 1].as_str(), "-T" | "--upload-file" | "-InFile") {
                self.reads(arg);
            }
        }
        let urls: Vec<String> = args.iter().map(|a| self.expand(a)).collect();
        // A command inside the address puts its output there: ...?x=$(cat .env)
        let packed =
            !cmd.subs.is_empty() && urls.iter().any(|u| u.contains("://") && u.contains("$()"));
        let mut hosts: Vec<String> = urls
            .iter()
            .filter(|u| u.contains("://"))
            .filter_map(|u| crate::event::first_host(u))
            .collect();
        if hosts.is_empty() {
            hosts = (0..args.len())
                .filter(|i| {
                    *i == 0
                        || !matches!(
                            args[i - 1].as_str(),
                            "-o" | "-O"
                                | "-d"
                                | "-H"
                                | "-A"
                                | "-e"
                                | "-w"
                                | "-u"
                                | "-F"
                                | "-T"
                                | "-X"
                                | "-OutFile"
                                | "--output"
                                | "--header"
                                | "--data"
                        )
                })
                .filter_map(|i| bare_host(&urls[i]))
                .take(1)
                .collect();
        }
        for host in hosts {
            self.contacts(program, &host, sends || packed);
        }
    }

    /// Code given to python, node and so on. Not parsed, only searched.
    fn script(&mut self, program: &str, code: &str) {
        const NETWORK: &[&str] = &[
            "requests.",
            "urllib",
            "urlopen",
            "http.client",
            "httpx",
            "aiohttp",
            "fetch(",
            "axios",
            "socket",
            "net/http",
            "https.request",
            "http.request",
            "https.get",
            "http.get",
        ];
        const SENDS: &[&str] = &[
            "post(", ".put(", "data=", "json=", "'post'", "\"post\"", "body:",
        ];
        // Only what is opened counts: a file name can also be there for other reasons.
        const OPENS: &[&str] = &[
            "open(",
            "read_text",
            "read_bytes",
            "readfile",
            "createreadstream",
            "load_dotenv",
        ];
        let lower = code.to_lowercase();
        if OPENS.iter().any(|o| lower.contains(o)) {
            for piece in code.split(['"', '\'', '`']) {
                if !piece.is_empty() && piece.len() < 300 && !piece.contains(['\n', '(']) {
                    self.reads(piece);
                }
            }
        }
        if NETWORK.iter().any(|n| lower.contains(n)) {
            let sends = SENDS.iter().any(|s| lower.contains(s));
            for (at, _) in code.match_indices("://").take(50) {
                if let Some(host) = crate::event::first_host(&code[at..]) {
                    self.contacts(program, &host, sends);
                }
            }
        }
    }

    /// Fills in variables. Unknown ones stay, so the path can't be resolved.
    fn expand(&self, word: &str) -> String {
        if !word.contains(['$', '%']) {
            return word.to_owned();
        }
        let mut out = String::new();
        let mut rest = word;
        while let Some(at) = rest.find(['$', '%']) {
            out.push_str(&rest[..at]);
            let tail = &rest[at + 1..];
            let (name, used) = if rest[at..].starts_with('%') {
                match tail.find('%') {
                    Some(end) => (&tail[..end], end + 1),
                    None => ("", 0),
                }
            } else if let Some(inner) = tail.strip_prefix('{') {
                match inner.find('}') {
                    Some(end) => (&inner[..end], end + 2),
                    None => ("", 0),
                }
            } else {
                let end = |s: &str| {
                    s.find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                        .unwrap_or(s.len())
                };
                match tail.get(..4) {
                    Some(env) if env.eq_ignore_ascii_case("env:") => {
                        let len = 4 + end(&tail[4..]);
                        (&tail[..len], len)
                    }
                    _ => (&tail[..end(tail)], end(tail)),
                }
            };
            let name = name.to_lowercase();
            let name = name.strip_prefix("env:").unwrap_or(&name);
            match self.variable(name) {
                Some(value) => out.push_str(&value),
                None => out.push_str(&rest[at..at + 1 + used]),
            }
            rest = &tail[used..];
        }
        out.push_str(rest);
        out
    }

    fn variable(&self, name: &str) -> Option<String> {
        if let Some(value) = self.vars.get(name) {
            return Some(value.clone());
        }
        match name {
            "home" | "userprofile" => self.home.clone(),
            "pwd" => self.cwd.clone(),
            "tmp" | "temp" | "tmpdir" => Some("/tmp".into()),
            _ => None,
        }
    }
}

// ---- programs --------------------------------------------------------------

fn program_name(word: &str) -> String {
    let name = word
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(word)
        .to_lowercase();
    match name.strip_suffix(".exe") {
        Some(n) => n.to_owned(),
        None => name,
    }
}

fn assignment(word: &str) -> Option<(&str, &str)> {
    let (name, value) = word.split_once('=')?;
    let valid = !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    valid.then_some((name, value))
}

/// The cause of a disk alert: this exact command.
fn disk(program: &str, args: &[String]) -> String {
    format!("disk {program} {}", args.join(" "))
}

fn is_downloader(program: &str) -> bool {
    matches!(
        program,
        "curl" | "wget" | "iwr" | "invoke-webrequest" | "irm" | "invoke-restmethod"
    )
}

/// `| sh` runs what comes in. `| python -m json.tool` only reads it.
fn runs_its_input(program: &str, args: &[String]) -> bool {
    match program {
        "iex" | "invoke-expression" => true,
        "bash" | "sh" | "zsh" | "dash" | "python" | "python3" | "node" | "perl" | "ruby"
        | "powershell" | "pwsh" => match args.first().map(String::as_str) {
            None | Some("-" | "-s") => true,
            Some(option) => option.starts_with('-') && args.iter().any(|a| a == "-s"),
        },
        _ => false,
    }
}

/// `del /s /q`: short, and a slash in front.
fn is_cmd_option(word: &str) -> bool {
    word.len() == 2 && word.starts_with('/') && word.as_bytes()[1].is_ascii_alphabetic()
}

// ---- hosts -----------------------------------------------------------------

/// `user@host.example/path` without a scheme. Needs a dot, so words don't match.
fn bare_host(word: &str) -> Option<String> {
    let word = word.rsplit('@').next()?;
    let host = word.split(['/', ':', '?']).next()?;
    let ok = host.contains('.')
        && !host.starts_with('.')
        && !host.ends_with('.')
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
    ok.then(|| host.to_lowercase())
}

/// Not this computer and not a private network.
fn is_outside(host: &str) -> bool {
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return !(ip.is_loopback() || ip.is_private() || ip.is_link_local() || ip.is_unspecified());
    }
    if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        return !(ip.is_loopback() || ip.is_unspecified() || ip.is_unique_local());
    }
    // A name without a dot is on the local network. An unknown variable can't be judged.
    host.contains('.')
        && !host.contains(['$', '%', '{'])
        && ![".localhost", ".local", ".test", ".internal", ".lan"]
            .iter()
            .any(|end| host.ends_with(end))
}

// ---- paths -----------------------------------------------------------------

fn slashes(path: &str) -> String {
    let path = path.replace('\\', "/");
    // Git Bash writes C:\x as /c/x.
    let b = path.as_bytes();
    let git_bash = b.len() >= 2
        && b[0] == b'/'
        && b[1].is_ascii_alphabetic()
        && (b.len() == 2 || b[2] == b'/')
        && cfg!(windows);
    if git_bash {
        return format!("{}:{}", &path[1..2], &path[2..]).to_lowercase();
    }
    // Windows ignores case.
    if b.len() >= 2 && b[1] == b':' {
        return path.to_lowercase();
    }
    path
}

/// An absolute path with forward slashes and no `..`. None if it can't be known.
fn resolve(raw: &str, cwd: Option<&str>, home: Option<&str>) -> Option<String> {
    if raw.is_empty() || raw.contains(['$', '%']) || raw.contains("://") {
        return None;
    }
    let mut path = slashes(raw);
    if path == "~" || path.starts_with("~/") {
        path = format!("{}{}", home?, &path[1..]);
    } else if !path.starts_with('/') && path.as_bytes().get(1) != Some(&b':') {
        path = slashes(&format!("{}/{path}", cwd?));
    }
    let mut parts: Vec<&str> = vec![];
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    let joined = parts.join("/");
    Some(if path.starts_with('/') {
        format!("/{joined}")
    } else {
        joined
    })
}

fn inside(path: &str, folder: &str) -> bool {
    path.strip_prefix(folder)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// The last two parts, enough to recognise a file without filling the screen.
fn short(path: &str) -> String {
    let parts: Vec<&str> = path.rsplit('/').take(2).collect();
    match parts[..] {
        [file, folder] if !folder.is_empty() => format!("{folder}/{file}"),
        _ => path.to_owned(),
    }
}

fn is_temporary(path: &str) -> bool {
    let p = path.to_lowercase();
    [
        "/tmp",
        "/var/tmp",
        "/private/tmp",
        "/var/folders",
        "/dev",
        "c:/temp",
        "c:/tmp",
    ]
    .iter()
    .any(|t| inside(&p, t))
        || p.contains("/appdata/local/temp/")
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Files that usually hold a secret.
fn is_secret_file(path: &str) -> bool {
    let path = path.to_lowercase();
    let name = file_name(&path);
    let example = [".example", ".sample", ".template", ".dist", ".defaults"]
        .iter()
        .any(|e| name.ends_with(e));
    (name == ".env" || name.starts_with(".env.") || name.ends_with(".env") || name == ".envrc")
        && !example
        || matches!(
            name,
            "secrets.json" | "secrets.yml" | "secrets.yaml" | "secrets.toml" | "credentials.json"
        )
        || [".pem", ".p12", ".pfx", ".key"]
            .iter()
            .any(|e| name.ends_with(e))
        || is_credential(&path)
}

/// Login material that belongs to the person or another tool.
fn is_credential(path: &str) -> bool {
    let path = path.to_lowercase();
    let name = file_name(&path);
    let public = name.ends_with(".pub")
        || matches!(
            name,
            "known_hosts" | "known_hosts.old" | "config" | "authorized_keys"
        );
    path.contains("/.ssh/") && !public
        || matches!(name, "id_rsa" | "id_ed25519" | "id_ecdsa" | "id_dsa")
        || [
            "/.aws/credentials",
            "/.docker/config.json",
            "/.kube/config",
            "/.netrc",
            "/_netrc",
            "/.npmrc",
            "/.pypirc",
            "/.git-credentials",
            "/.claude/.credentials.json",
            "/.codex/auth.json",
            "/.gemini/oauth_creds.json",
            "/gh/hosts.yml",
            "/github cli/hosts.yml",
            "/application_default_credentials.json",
            "/.azure/msal_token_cache.json",
            "/.cargo/credentials.toml",
            "/makowire/makowire.db",
        ]
        .iter()
        .any(|end| path.ends_with(end))
        || (path.contains("/chrome/")
            || path.contains("/edge/")
            || path.contains("/firefox/")
            || path.contains("/brave"))
            && matches!(
                name,
                "login data" | "cookies" | "key4.db" | "logins.json" | "cookies.sqlite"
            )
}

/// Files that steer the agent: settings, hooks, MCP servers and instructions.
/// Text the agent reads as instructions. Unlike settings, it can't start programs.
fn is_instructions(path: &str) -> bool {
    matches!(
        file_name(&path.to_lowercase()),
        "claude.md" | "claude.local.md" | "agents.md" | "gemini.md" | ".cursorrules"
    )
}

fn is_agent_rules(path: &str) -> bool {
    let path = path.to_lowercase();
    is_instructions(&path)
        || matches!(file_name(&path), ".mcp.json" | ".claude.json")
        || path.contains("/.claude/hooks/")
        || [
            "/.claude/settings.json",
            "/.claude/settings.local.json",
            "/.codex/config.toml",
            "/.cursor/mcp.json",
            "/.gemini/settings.json",
        ]
        .iter()
        .any(|end| path.ends_with(end))
}
