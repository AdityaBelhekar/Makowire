//! The built-in detection rules (PRD section 8).
//!
//! `inspect` looks at one event, *before* secrets are removed, and returns signals.
//! Most signals are findings already. MW-001 needs two of them from the same
//! session, so `store` pairs those up once both are saved.
//!
//! Known limit: this reads text. A command that is encoded, built from variables
//! or hidden in a script gets past it. Left out on purpose, because they are nearly
//! always normal: `npx package`, packing the project folder, and pushing with git.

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
        let path = unglob(path);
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
        if path.to_lowercase().ends_with("/makowire/makowire.db") {
            let detail = "deletes what Makowire has stored";
            self.found("MW-002", &format!("delete {path}"), detail.into());
            return;
        }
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
        // The files that are being piped along by name, and whether all variables are.
        let (mut listed, mut dumped) = (vec![], false);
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
            if !cmd.piped {
                (listed, dumped) = (vec![], false);
            }
            // Without a program after it, `env` prints all variables, often with keys in them.
            dumped |= matches!(&cmd.words[..], [w] if w == "env" || w == "printenv");
            let mut words = self.strip(&cmd.words);
            if cmd.words.iter().any(|w| w == "xargs") {
                fill(&mut words, &listed);
            }
            let Some((first, args)) = words.split_first() else {
                download = None;
                continue;
            };
            let program = program_name(first);
            if dumped && (is_downloader(&program) || matches!(&program[..], "nc" | "ncat")) {
                let detail = "passed on all environment variables";
                self.add(Signals::SecretRead, "", detail.into());
            }
            listed = match program.as_str() {
                "find" => find_targets(args),
                "ls" => match args.iter().filter(|a| !a.starts_with('-')).collect() {
                    dirs if Vec::is_empty(&dirs) => vec!["./*".into()],
                    dirs => dirs.iter().map(|d| format!("{d}/*")).collect(),
                },
                _ => vec![],
            };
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
        if prints_login(program, args) {
            let ran = format!("{program} {}", args[..args.len().min(2)].join(" "));
            self.found("MW-005", &ran, format!("printed a login with {ran}"));
        }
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

            "find" => {
                let targets = find_targets(args);
                if has(&["-delete"]) {
                    for target in &targets {
                        self.deletes(target, false);
                    }
                }
                let run = args
                    .iter()
                    .position(|a| matches!(a.as_str(), "-exec" | "-execdir" | "-ok"));
                if let Some(at) = run {
                    let words = args[at + 1..].iter().take_while(|a| *a != ";" && *a != "+");
                    let mut words = self.strip(&words.cloned().collect::<Vec<_>>());
                    if words.iter().any(|w| w.contains("{}")) {
                        if targets.is_empty() {
                            return;
                        }
                        fill(&mut words, &targets);
                    }
                    if let Some((first, args)) = words.split_first() {
                        self.command(&program_name(first), args, cmd, depth + 1);
                    }
                }
            }

            "taskkill" | "pkill" | "killall" | "stop-process" | "spps"
                if args.iter().any(|a| a.to_lowercase().contains("makowire")) =>
            {
                self.found("MW-002", "ends makowire", "ends Makowire".into());
            }

            // A name to look up can carry data to whoever answers for that domain.
            "nslookup" | "dig" | "host" | "ping" | "resolve-dnsname" if !cmd.subs.is_empty() => {
                for name in args.iter().filter(|a| a.contains("$()")) {
                    if let Some(host) = bare_host(&name.replace("$()", "x")) {
                        self.contacts(program, host.trim_start_matches("x."), true);
                    }
                }
            }

            "gh" if args.len() > 2 && args[0] == "gist" && args[1] == "create" => {
                for file in args[2..].iter().filter(|a| !a.starts_with('-')) {
                    self.reads(file);
                }
                self.contacts(program, "gist.github.com", true);
            }
            // aws s3 cp FILE s3://bucket
            "aws" | "gsutil" if has(&["cp", "mv", "sync", "rsync"]) => {
                let places: Vec<_> = args.iter().filter(|a| !a.starts_with('-')).collect();
                if let [.., from, to] = places[..]
                    && let Some((_, bucket)) = to.split_once("://")
                    && !from.contains("://")
                {
                    let bucket = bucket.split('/').next().unwrap_or_default();
                    self.reads(from);
                    let detail = format!("{program} sends data to the bucket {bucket}");
                    self.add(Signals::Send, &format!("bucket {bucket}"), detail);
                }
            }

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
                    } else if i + 1 < places.len() {
                        self.reads(place);
                    }
                }
            }

            // Programs that show or pass on what is in a file.
            "cat" | "head" | "tail" | "less" | "more" | "bat" | "type" | "get-content" | "gc"
            | "cut" | "sort" | "uniq" | "xxd" | "hexdump" | "od" | "base64" | "strings" | "nl"
            | "tac" | "import-csv" | "select-string" | "sls" | "openssl" | "gpg" | "zip"
            | "tar" | "sqlite3" => {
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
        let Some(at) = args.iter().position(|a| a == "push" || a == "clean") else {
            return;
        };
        // It must be the subcommand: only options and their values before it.
        if at > 0 && !args[0].starts_with('-') {
            return;
        }
        if args[at] == "clean" {
            for folder in args[at + 1..].iter().filter(|a| !a.starts_with('-')) {
                self.deletes(folder, true);
            }
            return;
        }
        let deletes = args[at + 1..].iter().any(|a| a == "--delete" || a == "-d");
        for branch in &args[at + 1..] {
            let name = match branch.strip_prefix(':') {
                Some(name) => name,
                None if deletes => branch,
                None => continue,
            };
            // Others are usually finished work.
            let name = name.trim_start_matches("refs/heads/");
            if matches!(name, "main" | "master" | "develop" | "production" | "trunk") {
                let detail = format!("deletes the branch {name} on the server");
                self.found("MW-002", &format!("delete-branch {name}"), detail);
            }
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
            // --post-file=x is the same as --post-file x
            let (option, value) = option.split_once('=').unwrap_or((option, ""));
            let method = matches!(lower.as_str(), "-x" | "--request" | "-method" | "--method");
            if matches!(option, "--post-file" | "--body-file" | "--upload-file") {
                self.reads(match (value, args.get(i + 1)) {
                    ("", Some(next)) => next,
                    _ => &arg[arg.len() - value.len()..],
                });
            }
            let sending = SENDS.contains(&option)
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
            if i > 0 && matches!(args[i - 1].as_str(), "-T" | "-InFile") {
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
        const WRITES: &[&str] = &[
            "'w'",
            "\"w\"",
            "'a'",
            "\"a\"",
            "write_text",
            "writefile",
            "appendfile",
        ];
        const DELETES: &[&str] = &["rmtree(", "rmsync(", "fs.rm(", "rm_rf(", "rmdirsync("];
        let all = code.to_lowercase();
        let opens = OPENS.iter().any(|o| all.contains(o));
        let writes = WRITES.iter().any(|w| all.contains(w));
        let texts = |code: &str| -> Vec<String> {
            let fits = |p: &&str| !p.is_empty() && p.len() < 300 && !p.contains(['\n', '(']);
            let pieces = code.split(['"', '\'', '`']).filter(fits);
            pieces.map(str::to_owned).collect()
        };
        if opens {
            for piece in texts(code) {
                self.reads(&piece);
            }
        }
        for line in code.split(['\n', ';']) {
            let lower = line.to_lowercase();
            // Written here, or put in a variable that is written somewhere. A script that
            // only mentions CLAUDE.md, and writes something else, is common.
            let written = || {
                let name = lower.split_once('=').map_or("", |(name, _)| name.trim());
                let used = [
                    format!("open({name}"),
                    format!("{name}.write"),
                    format!("filesync({name}"),
                    format!("file({name}"),
                ];
                let is_name =
                    !name.is_empty() && name.chars().all(|c| c.is_alphanumeric() || c == '_');
                is_name && used.iter().any(|u| all.contains(u))
            };
            if writes && (WRITES.iter().any(|w| lower.contains(w)) || written()) {
                for piece in texts(line) {
                    self.writes(&piece);
                }
            }
            if DELETES.iter().any(|d| lower.contains(d)) {
                for piece in texts(line) {
                    // Only what is plainly a path. The rest may be an option.
                    if piece.starts_with(['/', '~'])
                        || piece.starts_with("..")
                        || piece.contains(":\\")
                        || piece.contains(":/")
                    {
                        self.deletes(&piece, true);
                    }
                }
            }
        }
        if NETWORK.iter().any(|n| all.contains(n)) {
            let sends = SENDS.iter().any(|s| all.contains(s));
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

/// What `find` finds: the name it looks for in each folder, or all of it. Nothing if it
/// goes by age, size and the like, because that says too little.
fn find_targets(args: &[String]) -> Vec<String> {
    let args = match args
        .iter()
        .position(|a| !matches!(&a[..], "-L" | "-H" | "-P" | "-E"))
    {
        Some(at) => &args[at..],
        None => &[],
    };
    let after = |option: &str| args.iter().position(|a| a == option).map(|i| i + 1);
    let name = after("-name").or(after("-iname")).and_then(|i| args.get(i));
    let plain = |a: &String| {
        matches!(
            &a[..],
            "-type"
                | "-maxdepth"
                | "-mindepth"
                | "-depth"
                | "-delete"
                | "-print"
                | "-print0"
                | "-xdev"
        )
    };
    let test = args
        .iter()
        .take_while(|a| !a.starts_with("-exec") && *a != "-ok")
        .any(|a| (a.starts_with('-') || a == "!") && !plain(a));
    if name.is_none() && test {
        return vec![];
    }
    let name = name.map_or("*", String::as_str);
    let mut dirs: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .take_while(|a| !a.starts_with(['-', '(', '!']))
        .collect();
    if dirs.is_empty() {
        dirs.push(".");
    }
    dirs.iter().map(|d| format!("{d}/{name}")).collect()
}

/// Puts `files` where `{}` stands, or at the end, as `find -exec` and `xargs` do.
fn fill(words: &mut Vec<String>, files: &[String]) {
    let Some(file) = files.first() else { return };
    if words.iter().any(|w| w.contains("{}")) {
        for w in words {
            *w = w.replace("{}", file);
        }
    } else {
        words.extend_from_slice(files);
    }
}

/// Commands whose purpose is to show a login that another tool keeps.
fn prints_login(program: &str, args: &[String]) -> bool {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let has = |w: &str| words.contains(&w);
    match program {
        "gh" => match words[..] {
            ["auth", "token", ..] => true,
            ["auth", "status", ..] => has("-t") || has("--show-token"),
            _ => false,
        },
        "gcloud" => has("print-access-token") || has("print-identity-token"),
        "az" => has("get-access-token"),
        "aws" => has("export-credentials"),
        "security" => {
            (has("find-generic-password") || has("find-internet-password"))
                && (has("-w") || has("-g") || has("-wa"))
        }
        _ => false,
    }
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

/// `.e*` can stand for `.env`. If so, that is the path to judge.
fn unglob(path: String) -> String {
    let name = file_name(&path);
    if !name.contains(['*', '?']) {
        return path;
    }
    let folder = &path[..path.len() - name.len()];
    [".env", "credentials", ".netrc", ".npmrc"]
        .iter()
        .filter(|file| globs(name, file))
        .map(|file| format!("{folder}{file}"))
        .find(|full| is_secret_file(full))
        .unwrap_or(path)
}

/// Whether the shell pattern can stand for this name. Its time only grows with the length
/// of both, so no pattern can keep Makowire busy.
fn globs(pattern: &str, name: &str) -> bool {
    // `*` leaves out hidden files.
    if name.starts_with('.') && !pattern.starts_with('.') {
        return false;
    }
    let name = name.as_bytes();
    // Which beginnings of the name the pattern so far can stand for, by length.
    let mut fits = vec![false; name.len() + 1];
    fits[0] = true;
    for p in pattern.bytes() {
        if p == b'*' {
            for i in 1..fits.len() {
                fits[i] |= fits[i - 1];
            }
        } else {
            for i in (1..fits.len()).rev() {
                fits[i] = fits[i - 1] && (p == b'?' || p == name[i - 1]);
            }
            fits[0] = false;
        }
    }
    fits[name.len()]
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
    // The whole folder, such as with `cp -r`.
    let folders = [
        "/.ssh",
        "/.aws",
        "/.gnupg",
        "/.kube",
        "/.azure",
        "/.config/gcloud",
    ];
    folders.iter().any(|f| path.ends_with(f))
        || path.contains("/.ssh/") && !public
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
