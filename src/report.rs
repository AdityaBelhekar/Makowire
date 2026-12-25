//! A report on one alert or session, to hand to someone else (PRD section 7.1).
//!
//! All log text goes into Markdown code spans, where nothing in it can act as a link,
//! a heading or HTML.

use crate::event::hash_hex;
use crate::sources::{MAX_LINE, SourceKind, open_log};
use crate::store::{Action, Alert, Result, Store};
use crate::text::{count, one_line};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::io::{self, BufRead, Read};
use std::path::Path;
use std::time::UNIX_EPOCH;

/// How many events to show before and after each one an alert is based on.
const AROUND: usize = 10;

/// Whether an event can still be checked against the log it came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Original {
    Verified,
    Changed,
    Gone,
    Unreadable,
}

impl Original {
    fn name(self) -> &'static str {
        match self {
            Original::Verified => "Verified",
            Original::Changed => "CHANGED",
            Original::Gone => "Original gone",
            Original::Unreadable => "Could not be checked",
        }
    }
}

pub struct Report {
    made: String,
    /// None: about the whole session.
    alert: Option<String>,
    session: Option<String>,
    alerts: Vec<Alert>,
    /// In order, each with how many events were left out before it.
    events: Vec<(usize, Value, Original)>,
    left_out_after: usize,
    actions: Vec<Action>,
}

impl Report {
    /// `id` is the start of an alert's or a session's ID.
    pub fn new(store: &Store, id: &str) -> Result<Self> {
        if id.len() < 4 {
            return Err("give at least 4 characters of the ID".into());
        }
        let mut found = store.find(id)?;
        let (is_alert, full) = match (found.pop(), found.is_empty()) {
            (None, _) => return Err("no alert or session has that ID. See: mako scan".into()),
            (Some(one), true) => one,
            _ => return Err("more than one alert or session matches. Give more of the ID".into()),
        };
        let mut alerts = store.alerts(None, None)?;
        if is_alert {
            alerts.retain(|a| a.id == full);
        } else {
            alerts.retain(|a| a.session.as_deref() == Some(&full));
        }
        let session = match alerts.first() {
            Some(a) if is_alert => a.session.clone(),
            _ => Some(full.clone()),
        };

        let ids = store.session_events(session.as_deref())?;
        let evidence: BTreeSet<&str> = alerts
            .iter()
            .flat_map(|a| a.events.iter().map(|e| e.event.as_str()))
            .collect();
        let mut show = vec![!is_alert; ids.len()];
        for (n, id) in ids.iter().enumerate() {
            if is_alert && evidence.contains(id.as_str()) {
                let end = (n + AROUND + 1).min(ids.len());
                show[n.saturating_sub(AROUND)..end].fill(true);
            }
        }
        let (mut events, mut left_out) = (vec![], 0);
        for (id, show) in ids.iter().zip(show) {
            match store.event(id)? {
                Some(event) if show => events.push((std::mem::take(&mut left_out), event)),
                _ => left_out += 1,
            }
        }
        let originals = check(events.iter().map(|(_, e)| e));
        Ok(Report {
            made: store.now("+0 days")?,
            alert: is_alert.then_some(full),
            actions: store.actions(session.as_deref().unwrap_or_default())?,
            session,
            alerts,
            events: events
                .into_iter()
                .zip(originals)
                .map(|((n, e), o)| (n, e, o))
                .collect(),
            left_out_after: left_out,
        })
    }

    fn original(&self, event: &str) -> Option<(&Value, Original)> {
        let (_, e, o) = self.events.iter().find(|(_, e, _)| e["id"] == event)?;
        Some((e, *o))
    }

    fn counts(&self) -> BTreeMap<Original, usize> {
        let mut counts = BTreeMap::new();
        for (_, _, o) in &self.events {
            *counts.entry(*o).or_default() += 1;
        }
        counts
    }

    /// The files the events came from, and when each was last written, if it exists.
    fn files(&self) -> BTreeMap<(&str, &str), Option<u64>> {
        let mut files = BTreeMap::new();
        for (_, e, _) in &self.events {
            let source = &e["source"];
            let file = source["file"].as_str().unwrap_or_default();
            let key = (source["kind"].as_str().unwrap_or_default(), file);
            files.entry(key).or_insert_with(|| {
                let written = candidates(file)
                    .iter()
                    .find_map(|f| std::fs::metadata(f).ok()?.modified().ok())?;
                Some(written.duration_since(UNIX_EPOCH).ok()?.as_secs())
            });
        }
        files
    }

    /// How often each thing was not in the log.
    fn missing(&self) -> BTreeMap<&str, usize> {
        let mut missing = BTreeMap::new();
        for (_, e, _) in &self.events {
            for name in e["missing"].as_array().into_iter().flatten() {
                *missing.entry(name.as_str().unwrap_or("?")).or_default() += 1;
            }
        }
        missing
    }

    pub fn json(&self) -> Result<Value> {
        let alerts: Vec<Value> = self
            .alerts
            .iter()
            .map(|a| {
                let mut v = a.to_json()?;
                for e in v["events"].as_array_mut().into_iter().flatten() {
                    let found = e["event"].as_str().and_then(|id| self.original(id));
                    if let Some((event, original)) = found {
                        e["original"] = json!(original);
                        e["raw_hash"] = event["raw_hash"].clone();
                    }
                }
                Ok(v)
            })
            .collect::<Result<_>>()?;
        let events: Vec<Value> = self
            .events
            .iter()
            .map(|(left_out, e, o)| json!({"left_out_before": left_out, "original": o, "event": e}))
            .collect();
        let files: Vec<Value> = self
            .files()
            .into_iter()
            .map(|((source, file), written)| {
                json!({"source": source, "file": file, "exists": written.is_some()})
            })
            .collect();
        Ok(json!({
            "v": 1, "made": self.made, "alert": self.alert, "session": self.session,
            "alerts": alerts, "events": events, "left_out_after": self.left_out_after,
            "files": files, "actions": self.actions, "missing": self.missing(),
            "limits": LIMITS,
        }))
    }

    pub fn markdown(&self, store: &Store) -> Result<String> {
        let mut out = String::new();
        let o = &mut out;
        let when = |v: &Value| store.local(v.as_str().unwrap_or_default());
        let about = match &self.alert {
            Some(id) => format!("alert {}", &id[..8]),
            None => "one session".into(),
        };
        writeln!(o, "# Makowire report: {about}\n")?;
        writeln!(o, "- Made: {}", store.local(&self.made)?)?;
        if let Some((_, first, _)) = self.events.first() {
            let kind = first["source"]["kind"].as_str().unwrap_or_default();
            let tool = SourceKind::ALL.into_iter().find(|k| k.id() == kind);
            let version = first["source"]["version"].as_str().unwrap_or("unknown");
            let tool = tool.map_or("unknown", SourceKind::name);
            writeln!(o, "- Tool: {tool}, version {}", code(version, 40))?;
            let project = first["project"]["name"].as_str().unwrap_or("unknown");
            writeln!(o, "- Project: {}", code(project, 100))?;
        }
        let session = self.session.as_deref().unwrap_or("not recorded");
        writeln!(o, "- Session: {}", code(session, 60))?;
        let levels: BTreeSet<&str> = self
            .events
            .iter()
            .map(|(_, e, _)| match e["permission"]["level"].as_str() {
                Some("ask") => "a person approves",
                Some("auto") => "approved by the tool, or limited by a sandbox",
                Some("off") => "OFF",
                _ => "not recorded",
            })
            .collect();
        let levels: Vec<_> = levels.into_iter().collect();
        writeln!(o, "- Permission checks: {}", levels.join("; "))?;
        writeln!(o, "- Times are in this computer's time zone.")?;

        writeln!(o, "\n## Alerts\n")?;
        if self.alerts.is_empty() {
            writeln!(o, "None. That does not mean nothing went wrong.")?;
        }
        for a in &self.alerts {
            let Some(rule) = a.rule() else { continue };
            writeln!(o, "### {}: {}\n", rule.severity.name(), a.title())?;
            writeln!(o, "- Rule {}, alert {}", rule.id, &a.id[..8])?;
            for cause in &a.new {
                writeln!(o, "- Not silenced, unlike the rest: {}", code(cause, 300))?;
            }
            if a.silenced {
                writeln!(
                    o,
                    "- Silenced: someone marked this as normal in this project"
                )?;
            }
            if a.count > 1 {
                writeln!(
                    o,
                    "- Happened {} times. The first and the newest are shown.",
                    a.count
                )?;
            }
            for e in &a.events {
                let time = store.local(e.time.as_deref().unwrap_or_default())?;
                writeln!(o, "- {time}: {}", code(&e.detail, 300))?;
                let Some((event, original)) = self.original(&e.event) else {
                    continue;
                };
                let hash = event["raw_hash"].as_str().unwrap_or_default();
                let file = event["source"]["file"].as_str().unwrap_or_default();
                writeln!(
                    o,
                    "  - **{}**: line {} of {}",
                    original.name(),
                    event["source"]["line"],
                    code(file, 400)
                )?;
                writeln!(o, "  - Hash of the original line: {}", code(hash, 80))?;
            }
            writeln!(o, "- Not proven: {}", rule.not_proven)?;
            writeln!(o, "- Next: {}\n", a.next_step())?;
        }

        writeln!(o, "\n## What happened, in order\n")?;
        let evidence: BTreeSet<&str> = self
            .alerts
            .iter()
            .flat_map(|a| a.events.iter().map(|e| e.event.as_str()))
            .collect();
        for (left_out, e, original) in &self.events {
            if *left_out > 0 {
                writeln!(o, "- ({} not shown)", count(*left_out, "event"))?;
            }
            let (what, detail) = describe(e);
            let agent = match e["agent"].as_str() {
                Some("main") | None => String::new(),
                Some(agent) => format!(", sub-agent {}", code(agent, 12)),
            };
            let mark = if evidence.contains(e["id"].as_str().unwrap_or_default()) {
                " **<- alert**"
            } else {
                ""
            };
            let warning = match original {
                Original::Verified => String::new(),
                other => format!(" ({})", other.name()),
            };
            let time = when(&e["time"])?;
            writeln!(
                o,
                "- {time} {}{agent}: {}{mark}{warning}",
                code(&what, 60),
                code(&detail, 200)
            )?;
        }
        if self.left_out_after > 0 {
            writeln!(o, "- ({} not shown)", count(self.left_out_after, "event"))?;
        }

        writeln!(o, "\n## Can this still be checked?\n")?;
        writeln!(
            o,
            "Each event was compared with the line it came from, just now.\n"
        )?;
        for (original, n) in self.counts() {
            let means = match original {
                Original::Verified => "the original line is there and matches its hash.",
                Original::Changed => {
                    "WARNING: the file is there, but this line is missing or different."
                }
                Original::Gone => {
                    "the file no longer exists. This rests on Makowire's copy alone. The hash proves something only if someone else kept the file."
                }
                Original::Unreadable => "the file is there but could not be read.",
            };
            let events = count(n, "event");
            writeln!(o, "- **{}** ({events}): {means}", original.name())?;
        }
        writeln!(
            o,
            "\nIf this is serious, copy these files somewhere safe now. They can hold secrets.\n"
        )?;
        for ((source, file), written) in self.files() {
            let until = match written {
                None => "already gone".to_owned(),
                Some(at) if source == SourceKind::ClaudeCode.id() => {
                    let day = store.local_day(at + 30 * 86_400)?;
                    format!(
                        "Claude Code may delete it from about {day}, unless its settings say otherwise"
                    )
                }
                Some(_) => "it isn't known when it will be deleted".to_owned(),
            };
            writeln!(o, "- {}: {until}", code(file, 400))?;
        }

        writeln!(o, "\n## What was done about it\n")?;
        if self.actions.is_empty() {
            writeln!(o, "Nothing through Makowire.")?;
        }
        for a in &self.actions {
            let reason = match &a.reason {
                Some(r) => format!(". Reason given: {}", code(r, 300)),
                None => String::new(),
            };
            writeln!(
                o,
                "- {}: {} on {}. Result: {}{reason}",
                store.local(&a.time)?,
                a.action,
                count(a.processes.len(), "process"),
                code(&a.result, 200)
            )?;
        }

        writeln!(o, "\n## What this report can't show\n")?;
        for limit in LIMITS {
            writeln!(o, "- {limit}")?;
        }
        for (name, n) in self.missing() {
            writeln!(
                o,
                "- Not in the log: {} for {n} of {} events.",
                code(name, 40),
                self.events.len()
            )?;
        }
        let secrets: u64 = self
            .events
            .iter()
            .filter_map(|(_, e, _)| e["redacted"].as_u64())
            .sum();
        writeln!(o, "- {secrets} secrets were removed from the events above.")?;
        Ok(out)
    }
}

const LIMITS: [&str; 4] = [
    "It comes from log files on this computer. An agent, or anyone using this account, could have edited them before Makowire read them.",
    "Makowire's own copy can be edited by the same account too. It is useful, but not proof.",
    "Actions the tool never wrote to its log are not here.",
    "Only known kinds of secrets are removed. Read it before you share it.",
];

/// Text from a log, as Markdown that shows it exactly and does nothing else.
fn code(text: &str, max: usize) -> String {
    let text = one_line(text, max);
    let text = text.trim();
    if text.is_empty() {
        return "(empty)".into();
    }
    let longest = text.split(|c| c != '`').map(str::len).max().unwrap_or(0);
    let fence = "`".repeat(longest + 1);
    let space = if longest > 0 { " " } else { "" };
    format!("{fence}{space}{text}{space}{fence}")
}

/// What an event is and what it acted on, for a list.
pub fn describe(e: &Value) -> (String, String) {
    let mut what = e["tool"]["name"]
        .as_str()
        .or(e["kind"].as_str())
        .unwrap_or("unknown")
        .to_owned();
    if let Some(outcome) = e["outcome"].as_str() {
        what = format!("{what} {outcome}");
    }
    let detail = match e["target"]["type"].as_str() {
        Some("file") => &e["target"]["value"],
        _ => &e["text"],
    };
    (what, detail.as_str().unwrap_or("(not recorded)").to_owned())
}

/// Where a log can be now: Codex compresses a file after its session.
fn candidates(file: &str) -> [String; 2] {
    let other = match file.strip_suffix(".zst") {
        Some(plain) => plain.to_owned(),
        None => format!("{file}.zst"),
    };
    [file.to_owned(), other]
}

/// By line number: which events came from it, and the hash it must have.
type Lines<'a> = BTreeMap<u64, Vec<(usize, &'a str)>>;

/// Looks up each event's original line again. Reads each file once.
fn check<'a>(events: impl Iterator<Item = &'a Value>) -> Vec<Original> {
    let mut files: BTreeMap<&str, Lines> = BTreeMap::new();
    let mut result = vec![];
    for (n, e) in events.enumerate() {
        result.push(Original::Changed);
        let file = e["source"]["file"].as_str().unwrap_or_default();
        let line = e["source"]["line"].as_u64().unwrap_or(0);
        let hash = e["raw_hash"].as_str().unwrap_or_default();
        let lines = files.entry(file).or_default();
        lines.entry(line).or_default().push((n, hash));
    }
    for (file, lines) in files {
        let candidates = candidates(file);
        let path = candidates.iter().find(|f| Path::new(f).exists());
        let state = match path.map(|path| check_file(Path::new(path), &lines, &mut result)) {
            None => Original::Gone,
            Some(Ok(())) => continue,
            Some(Err(e)) if e.kind() == io::ErrorKind::NotFound => Original::Gone,
            Some(Err(_)) => Original::Unreadable,
        };
        for (n, _) in lines.values().flatten() {
            if result[*n] != Original::Verified {
                result[*n] = state;
            }
        }
    }
    result
}

fn check_file(path: &Path, lines: &Lines, result: &mut [Original]) -> io::Result<()> {
    let mut input = open_log(path)?;
    let mut buf = vec![];
    let mut at = 0;
    for (line, events) in lines {
        while at + 1 < *line {
            if input.skip_until(b'\n')? == 0 {
                return Ok(());
            }
            at += 1;
        }
        buf.clear();
        (&mut input).take(MAX_LINE).read_until(b'\n', &mut buf)?;
        if buf.pop_if(|b| *b == b'\n').is_none() {
            input.skip_until(b'\n')?;
        }
        at += 1;
        let hash = format!("sha256:{}", hash_hex(&buf));
        for (n, expected) in events {
            if hash == *expected {
                result[*n] = Original::Verified;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::code;

    #[test]
    fn log_text_stays_text() {
        assert_eq!(
            code("[x](http://evil)<b>|#", 100),
            "`[x](http://evil)<b>|#`"
        );
        assert_eq!(code("a `b` ``` c", 100), "```` a `b` ``` c ````");
        assert_eq!(code("`", 100), "`` ` ``");
        assert_eq!(code("a\n\n# b", 100), "`a  # b`");
        assert_eq!(code(" \n", 100), "(empty)");
    }
}
