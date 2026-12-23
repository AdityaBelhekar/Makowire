//! Turns each tool's own log into Makowire events.
//!
//! These formats are undocumented and change without notice, so only the needed
//! fields are read, and everything not understood is counted.

pub mod claude_code;
pub mod codex;
mod js;

use crate::event::*;
use crate::redact::redact;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

/// Longest line read into memory. The longest seen in real logs is about 5 MB.
pub(crate) const MAX_LINE: u64 = 32 * 1024 * 1024;
/// Most a compressed log may unpack to. A small file could otherwise fill the memory
/// or run for hours.
pub(crate) const MAX_UNPACKED: u64 = 8 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceKind {
    ClaudeCode,
    Codex,
}

impl SourceKind {
    pub const ALL: [SourceKind; 2] = [SourceKind::ClaudeCode, SourceKind::Codex];

    pub fn id(self) -> &'static str {
        match self {
            SourceKind::ClaudeCode => "claude_code",
            SourceKind::Codex => "codex",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            SourceKind::ClaudeCode => "Claude Code",
            SourceKind::Codex => "Codex",
        }
    }

    /// Every session file. Fails with `NotFound` if the tool has none here.
    pub fn files(self, home: Option<&Path>) -> io::Result<Vec<PathBuf>> {
        match self {
            SourceKind::ClaudeCode => claude_code::files(home),
            SourceKind::Codex => codex::files(home),
        }
    }

    /// Which tool wrote this file, going by its name.
    pub fn of(path: &Path) -> Self {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        if name.starts_with("rollout-") {
            SourceKind::Codex
        } else {
            SourceKind::ClaudeCode
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stats {
    pub records: u64,
    pub events: u64,
    /// Understood, but not an action, or a repeat of one.
    pub ignored: u64,
    /// Valid JSON of a type this version doesn't know, by type.
    pub unknown: BTreeMap<String, u64>,
    /// Not valid JSON, or longer than `MAX_LINE`.
    pub broken: u64,
    /// The last line has no end yet, so the session is probably still writing it.
    pub unfinished: bool,
}

impl Stats {
    pub fn add(&mut self, more: Stats) {
        self.records += more.records;
        self.events += more.events;
        self.ignored += more.ignored;
        self.broken += more.broken;
        self.unfinished = more.unfinished;
        for (kind, count) in more.unknown {
            *self.unknown.entry(kind).or_default() += count;
        }
    }

    pub fn not_understood(&self) -> u64 {
        self.broken + self.unknown.values().sum::<u64>()
    }

    fn unknown(&mut self, mut what: String) {
        // The name comes from the log and gets stored, so treat it like any other text.
        redact(&mut what);
        what.truncate(what.floor_char_boundary(60));
        // A hostile file could invent a new type on every line.
        let known = self.unknown.contains_key(&what) || self.unknown.len() < 100;
        let what = if known { what } else { "(others)".into() };
        *self.unknown.entry(what).or_default() += 1;
    }
}

/// Where reading stopped, and what has to be remembered to carry on from there.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Position {
    /// Always just after a complete line.
    pub offset: u64,
    pub line: u64,
    /// `offset` counts bytes of a compressed file, which is read whole or not at all.
    pub packed: bool,
    state: State,
}

/// What one record says about the ones after it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct State {
    project: Option<Project>,
    permission: Permission,
    // The rest is only stated once per session or turn by Codex.
    session: Option<String>,
    agent: Option<String>,
    version: Option<String>,
    cwd: Option<String>,
    shell: Option<Shell>,
    /// Hashes of commands already taken from code, to recognise their repeats.
    commands: Vec<String>,
}

/// One record, understood. No parts means it holds no action.
struct Record {
    /// The source's own ID for it.
    id: Option<String>,
    time: Option<String>,
    session: Option<String>,
    agent: Option<String>,
    version: Option<String>,
    cwd: Option<String>,
    /// Each with a number that is stable within the record.
    parts: Vec<(usize, Part)>,
}

/// One event of a record.
struct Part {
    kind: Kind,
    tool: Option<Tool>,
    target: Option<Target>,
    text: Option<String>,
    outcome: Option<Outcome>,
    /// If it differs from the record's.
    cwd: Option<String>,
    missing: Option<&'static str>,
}

impl Part {
    fn text(kind: Kind, text: Option<String>) -> Self {
        Part {
            kind,
            tool: None,
            target: None,
            text,
            outcome: None,
            cwd: None,
            missing: None,
        }
    }

    fn call(tool: Tool, target: Option<Target>, text: Option<String>) -> Self {
        Part {
            tool: Some(tool),
            target,
            ..Part::text(Kind::ToolCall, text)
        }
    }

    fn result(call_id: Option<String>, text: Option<String>, outcome: Option<Outcome>) -> Self {
        let tool = Tool {
            name: None,
            class: None,
            server: None,
            shell: None,
            call_id,
        };
        Part {
            tool: Some(tool),
            outcome,
            ..Part::text(Kind::ToolResult, text)
        }
    }
}

/// Reads one session file from `at`, calling `emit` for each event in file order.
/// `input` must already be at `at.offset`.
pub fn read(
    kind: SourceKind,
    mut input: impl BufRead,
    file: &str,
    home: Option<&Path>,
    at: &mut Position,
    mut emit: impl FnMut(Event) -> io::Result<()>,
) -> io::Result<Stats> {
    let mut stats = Stats::default();
    let mut buf = Vec::new();
    loop {
        buf.clear();
        (&mut input).take(MAX_LINE).read_until(b'\n', &mut buf)?;
        if buf.is_empty() {
            break;
        }
        let length = buf.len() as u64;
        if buf.pop_if(|b| *b == b'\n').is_none() {
            if length < MAX_LINE {
                stats.unfinished = true;
                break;
            }
            at.offset += length + input.skip_until(b'\n')? as u64;
            at.line += 1;
            stats.records += 1;
            stats.broken += 1;
            continue;
        }
        at.offset += length;
        at.line += 1;
        if buf.trim_ascii().is_empty() {
            continue;
        }
        stats.records += 1;
        let Ok(value) = serde_json::from_slice::<Value>(&buf) else {
            stats.broken += 1;
            continue;
        };
        let state = &mut at.state;
        let record = match kind {
            SourceKind::ClaudeCode => claude_code::record(&value, state, home, &mut stats),
            SourceKind::Codex => codex::record(&value, state, home, &mut stats),
        };
        // None: a type we don't know, already counted as such.
        let Some(record) = record else { continue };
        if record.parts.is_empty() {
            stats.ignored += 1;
        }
        for event in events(kind, record, &at.state, &buf, file, at.line) {
            stats.events += 1;
            emit(event)?;
        }
    }
    Ok(stats)
}

fn events(
    kind: SourceKind,
    r: Record,
    state: &State,
    raw: &[u8],
    file: &str,
    line: u64,
) -> impl Iterator<Item = Event> {
    let raw_hash = if r.parts.is_empty() {
        String::new()
    } else {
        hash_hex(raw)
    };
    let record_id = r.id.unwrap_or_else(|| raw_hash.clone());
    r.parts.into_iter().map(move |(number, part)| {
        let mut missing = vec![];
        for (name, absent) in [
            ("time", r.time.is_none()),
            ("text", part.text.is_none()),
            ("permission", state.permission.level.is_none()),
        ] {
            if absent {
                missing.push(name);
            }
        }
        missing.extend(part.missing);
        let id = hash_hex(format!("{}\n{record_id}\n{number}", kind.id()).as_bytes());
        Event {
            v: 1,
            id: id[..32].to_owned(),
            time: r.time.clone(),
            source: Source {
                kind: kind.id(),
                version: r.version.clone(),
                file: file.to_owned(),
                line,
            },
            trust: Trust::LocalLog,
            session: r.session.clone(),
            agent: r.agent.clone().unwrap_or_else(|| "main".into()),
            project: state.project.clone().unwrap_or_default(),
            cwd: part.cwd.or_else(|| r.cwd.clone()),
            permission: state.permission.clone(),
            kind: part.kind,
            tool: part.tool,
            target: part.target,
            text: part.text,
            outcome: part.outcome,
            missing,
            redacted: 0,
            raw_hash: format!("sha256:{raw_hash}"),
        }
    })
}

/// Files below `top` whose name passes. Links are not followed: they could lead
/// anywhere, including to another computer.
fn walk(top: &Path, wanted: impl Fn(&str) -> bool) -> io::Result<Vec<PathBuf>> {
    let mut folders = vec![top.to_owned()];
    let mut found = vec![];
    while let Some(folder) = folders.pop() {
        let entries = match std::fs::read_dir(&folder) {
            // Deleted while we were looking. A missing top folder is for the caller.
            Err(e) if e.kind() == io::ErrorKind::NotFound && folder != top => continue,
            // One locked folder must not hide all others. It is listed like a file, so
            // that reading it fails and the user hears about it.
            Err(_) if folder != top => {
                found.push(folder);
                continue;
            }
            other => other?,
        };
        for entry in entries {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                folders.push(entry.path());
            } else if kind.is_file() && wanted(&entry.file_name().to_string_lossy()) {
                found.push(entry.path());
            }
        }
    }
    found.sort();
    Ok(found)
}

/// When something happened. A time that can't be right counts as missing: alerts without
/// a time are always shown, while one from 1970 would drop out of "the last 7 days".
fn time_of(r: &Value) -> Option<String> {
    let time = str_of(r, "timestamp")?;
    let year: u16 = time.get(..4)?.parse().ok()?;
    // Neither tool existed before.
    (year >= 2021 && time[4..].starts_with('-')).then_some(time)
}

/// A log from the start, unpacked if needed.
pub fn open_log(path: &Path) -> io::Result<Box<dyn BufRead>> {
    let file = File::open(path)?;
    if codex::unpacked(path) == path {
        return Ok(Box::new(BufReader::new(file)));
    }
    let unpacked = zstd::Decoder::new(file)?.take(MAX_UNPACKED);
    Ok(Box::new(BufReader::new(unpacked)))
}

/// A tool's folder: from its own variable if set, otherwise in the home folder.
pub(crate) fn base(variable: &str, home: Option<&Path>, folder: &str) -> PathBuf {
    match std::env::var_os(variable).filter(|v| !v.is_empty()) {
        Some(dir) => PathBuf::from(dir),
        None => home.unwrap_or(Path::new("")).join(folder),
    }
}

fn str_of(v: &Value, key: &str) -> Option<String> {
    v[key].as_str().map(str::to_owned)
}

/// Message content is either a string or a list of blocks.
fn content_text(content: &Value) -> Option<String> {
    if let Some(s) = content.as_str() {
        return Some(s.to_owned());
    }
    let parts: Vec<String> = content
        .as_array()?
        .iter()
        .map(|b| match (b["text"].as_str(), b["type"].as_str()) {
            (Some(text), _) => text.to_owned(),
            (None, kind) => format!("[{}]", kind.unwrap_or("unknown")),
        })
        .collect();
    Some(parts.join("\n"))
}

/// `mcp__server__tool`, as both tools write it.
fn mcp_server(name: &str) -> Option<String> {
    let rest = name.strip_prefix("mcp__")?;
    Some(rest.split_once("__").map_or(rest, |(s, _)| s).to_owned())
}
