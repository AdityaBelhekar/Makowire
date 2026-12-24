//! Suspend, resume and stop a running session (PRD section 6.7).
//!
//! Only a person's command may lead here. Nothing in this file is called because of
//! something in a log.

use crate::event::project;
use crate::process::{self, Act, Proc, State};
use crate::sources::base;
use serde_json::Value;
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::thread::sleep;
use std::time::Duration;

/// A session that says it is running.
#[derive(Debug, Clone)]
pub struct Session {
    pub id: String,
    pub project: Option<String>,
    pub cwd: String,
    /// What it says it is doing, such as "busy".
    pub status: String,
    /// Its process, or why that isn't certain.
    pub process: Result<Proc, &'static str>,
}

/// Claude Code sessions with a live process. Codex keeps nothing that links a
/// session to its process.
pub fn sessions(home: Option<&Path>) -> io::Result<Vec<Session>> {
    let folder = base("CLAUDE_CONFIG_DIR", home, ".claude").join("sessions");
    let entries = match fs::read_dir(folder) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
        other => other?,
    };
    let running = process::list()?;
    let mut found = vec![];
    for entry in entries {
        let entry = entry?;
        // Files with other names hold an access token. Those are never opened.
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(pid) = name
            .strip_suffix(".json")
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        if !entry.file_type()?.is_file() || !running.iter().any(|p| p.pid == pid) {
            continue;
        }
        // It may be deleted or half written right now. Real ones have less than 1 KB, and
        // this happens every second, so a huge one must not fill the memory.
        let mut text = vec![];
        let file = fs::File::open(entry.path());
        if file
            .and_then(|f| f.take(1 << 20).read_to_end(&mut text))
            .is_err()
        {
            continue;
        }
        let Ok(v) = serde_json::from_slice::<Value>(&text) else {
            continue;
        };
        let (Some(id), Some(p)) = (
            v["sessionId"].as_str(),
            running.iter().find(|p| p.pid == pid),
        ) else {
            continue;
        };
        let cwd = v["cwd"].as_str().unwrap_or_default();
        found.push(Session {
            id: id.to_owned(),
            project: project(cwd, home).name,
            cwd: cwd.to_owned(),
            status: v["status"].as_str().unwrap_or("running").to_owned(),
            process: matches(&v, p).map(|()| p.clone()),
        });
    }
    // An ID that another program got after the session ended is no session.
    found.retain(|s| s.process != Err(REUSED));
    found.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(found)
}

const REUSED: &str = "its process ID now belongs to another program";

fn matches(v: &Value, p: &Proc) -> Result<(), &'static str> {
    if v["pid"].as_u64() != Some(p.pid.into()) {
        return Err("its file names two different processes");
    }
    // Such as a session inside WSL or a container that shares this home folder.
    let system = match std::env::consts::OS {
        "windows" => "win32",
        "macos" => "darwin",
        other => other,
    };
    if let Some(domain) = v["pidDomain"].as_str()
        && domain.split(':').next() != Some(system)
    {
        return Err("it runs in another system");
    }
    if cfg!(windows) {
        return match v["procStart"].as_str().and_then(|t| t.parse::<u64>().ok()) {
            Some(start) if start == p.start => Ok(()),
            Some(_) => Err(REUSED),
            None => Err("Claude Code didn't record when its process started"),
        };
    }
    // The session notes the time just after its process starts. Any process that got
    // the ID later must have started after that.
    let (Ok(now), Ok(clock)) = (process::now(), process::clock()) else {
        return Err("this computer doesn't say what time it is");
    };
    let noted = |ms: u64| now.saturating_sub(clock.saturating_sub(ms / 1000));
    match v["startedAt"].as_u64() {
        Some(ms) if p.start <= noted(ms) + 2 => Ok(()),
        Some(_) => Err(REUSED),
        None => Err("Claude Code didn't record when its process started"),
    }
}

/// Whether a process has a name that Claude Code runs under. Any program can fake a
/// session file, so the person should hear about it if this one doesn't.
pub fn is_claude(p: &Proc) -> bool {
    let name = p.name.trim_end_matches(".exe");
    // Linux can show the name of the file, which is a version such as 2.1.355.
    let version = |c: char| c.is_ascii_digit() || c == '.';
    ["claude", "node", "bun"].contains(&name) || !name.is_empty() && name.chars().all(version)
}

/// What an action did. `failed` says why, for each process it didn't work on.
#[derive(Debug, Default)]
pub struct Report {
    pub done: Vec<Proc>,
    pub failed: Vec<(Proc, String)>,
}

/// Freezes `roots` and everything they started. `save` gets the full list before any
/// process on it is touched, so a crash can't leave a frozen process unrecorded.
pub fn suspend<E: From<io::Error>>(
    roots: &[Proc],
    mut save: impl FnMut(&[Proc]) -> Result<(), E>,
) -> Result<Report, E> {
    let mut known = roots.to_vec();
    let mut tried: Vec<Proc> = vec![];
    let mut report = Report::default();
    // Parents come first, and a frozen parent starts nothing new. So this ends once a
    // look finds nobody new. The limit is for a program that multiplies faster.
    for _ in 0..50 {
        known = process::family(&known, &process::list()?);
        let states = process::states(&known)?;
        let new: Vec<Proc> = known
            .iter()
            .zip(states)
            .filter(|(p, s)| *s == State::Running && !tried.iter().any(|t| t.is(p)))
            .map(|(p, _)| p.clone())
            .collect();
        if new.is_empty() {
            break;
        }
        save(&known)?;
        for p in new {
            // Once only: Windows counts, and would then need as many resumes.
            if let Err(e) = process::act(&p, Act::Freeze) {
                report.failed.push((p.clone(), e.to_string()));
            }
            tried.push(p);
        }
    }
    check(&known, State::Frozen, "it is still running", &mut report)?;
    Ok(report)
}

/// Lets frozen processes continue, children first, so that parents find them ready.
pub fn resume(procs: &[Proc]) -> io::Result<Report> {
    let mut report = Report::default();
    let states = process::states(procs)?;
    let frozen: Vec<Proc> = procs
        .iter()
        .zip(states)
        .filter(|(_, s)| *s == State::Frozen)
        .map(|(p, _)| p.clone())
        .collect();
    for p in frozen.iter().rev() {
        if let Err(e) = process::act(p, Act::Continue) {
            report.failed.push((p.clone(), e.to_string()));
        }
    }
    check(
        &frozen,
        State::Running,
        "it is still frozen, so something else froze it too",
        &mut report,
    )?;
    Ok(report)
}

/// Ends `roots` and everything they started. Freezing first means nothing can start
/// a replacement in between.
pub fn stop<E: From<io::Error>>(
    roots: &[Proc],
    mut save: impl FnMut(&[Proc]) -> Result<(), E>,
) -> Result<Report, E> {
    let mut all = roots.to_vec();
    suspend(roots, |known| {
        all = known.to_vec();
        save(known)
    })?;
    all = process::family(&all, &process::list()?);
    save(&all)?;
    let mut report = Report::default();
    let states = process::states(&all)?;
    all = all
        .into_iter()
        .zip(states)
        .filter(|(_, s)| *s != State::Gone)
        .map(|(p, _)| p)
        .collect();
    for p in &all {
        if let Err(e) = process::act(p, Act::End) {
            report.failed.push((p.clone(), e.to_string()));
        }
    }
    check(&all, State::Gone, "it is still there", &mut report)?;
    Ok(report)
}

/// Looks at what really happened, instead of trusting that the action worked.
fn check(procs: &[Proc], want: State, why: &str, report: &mut Report) -> io::Result<()> {
    let ok = |s: State| s == want || (s == State::Gone && want != State::Frozen);
    let mut states = process::states(procs)?;
    // The system may need a moment, most of all to end a process.
    for _ in 0..50 {
        if states.iter().all(|s| ok(*s) || *s == State::Gone) {
            break;
        }
        sleep(Duration::from_millis(100));
        states = process::states(procs)?;
    }
    for (p, state) in procs.iter().zip(states) {
        if state == want {
            // It worked after all, such as when two tries overlapped.
            report.failed.retain(|(f, _)| !f.is(p));
            report.done.push(p.clone());
        } else if state == State::Gone {
            report.failed.retain(|(f, _)| !f.is(p));
        } else if !report.failed.iter().any(|(f, _)| f.is(p)) {
            report.failed.push((p.clone(), why.to_owned()));
        }
    }
    Ok(())
}
