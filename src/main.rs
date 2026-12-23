use clap::{Parser, Subcommand};
use makowire::feedback::{self, Answer, Feedback};
use makowire::process::{self, Proc, State};
use makowire::redact::redact_event;
use makowire::report::{Report, describe};
use makowire::respond::{self, Session};
use makowire::rules::Severity;
use makowire::sources::{self, Position, SourceKind, open_log};
use makowire::store::{Action, Alert, Result, Store, default_dir};
use makowire::text::{count, one_line, safe_json};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{self, BufWriter, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::{Duration, Instant, SystemTime};

/// Shows what AI tools and agents did on this computer, and flags what looks wrong.
#[derive(Parser)]
#[command(
    version,
    bin_name = "mako",
    after_help = "Without a command, it shows running sessions, recent alerts and source health."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Print alerts. Exit code: 0 none, 1 alerts, 2 failed
    Scan {
        /// How far back to look: 24h, 30d or all
        #[arg(long, default_value = "7d", value_parser = since)]
        since: Since,
        /// Only this project
        #[arg(long)]
        project: Option<String>,
        /// Print JSON for other programs
        #[arg(long)]
        json: bool,
    },
    /// Print alerts as they happen, until you press Ctrl+C
    Watch {
        /// Print every event, not only alerts
        #[arg(long)]
        events: bool,
    },
    /// Print a report on one alert or session, as Markdown
    Report {
        /// The start of an alert's or session's ID
        id: String,
        /// Print JSON for other programs
        #[arg(long)]
        json: bool,
        /// Save it as a new file. Better than ">", which can garble text in PowerShell
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Show what Makowire can and can't see here
    Sources {
        /// Print JSON for other programs
        #[arg(long)]
        json: bool,
    },
    /// Print one session file as events
    Events {
        file: String,
        #[arg(long)]
        json: bool,
    },
    /// Freeze a session and everything it started. Undo with resume
    Suspend {
        /// The start of the session's ID, as `mako` shows it
        id: String,
        /// Why, for the record
        #[arg(long)]
        reason: Option<String>,
    },
    /// Let a suspended session continue
    Resume { id: String },
    /// End a session and everything it started. Can't be undone
    Stop {
        id: String,
        /// Why, for the record
        #[arg(long)]
        reason: Option<String>,
    },
    /// Mark an alert's cause as normal in its project, or list what is
    Silence {
        /// The start of an alert's ID. Leave it out to list what is silenced
        id: Option<String>,
        /// Show these alerts again. Takes an ID from the list, or an alert's
        #[arg(long, requires = "id")]
        undo: bool,
    },
    /// Erase everything Makowire has stored. Can't be undone
    Purge,
    /// Show a scan of made-up sessions, without touching your own data
    Demo,
    /// Rate your alerts, and save a file of counts to share
    Feedback,
}

/// As SQLite writes it, such as "-7 days". None means everything.
#[derive(Clone)]
struct Since(Option<String>);

fn since(text: &str) -> std::result::Result<Since, String> {
    if text == "all" {
        return Ok(Since(None));
    }
    let bad = || "use hours or days, such as 24h or 30d, or all".to_owned();
    let unit = match text.chars().last() {
        Some('h') => "hours",
        Some('d') => "days",
        _ => return Err(bad()),
    };
    let count: u16 = text[..text.len() - 1].parse().map_err(|_| bad())?;
    Ok(Since(Some(format!("-{count} {unit}"))))
}

fn main() -> ExitCode {
    let command = Cli::parse().command;
    let overview_only = command.is_none();
    let result = match command {
        None => overview(),
        Some(command) => run(command),
    };
    // Every run says so, whatever it was for. Only the overview shows it by itself.
    if !overview_only && let Err(e) = remind() {
        eprintln!(
            "mako: can't check for suspended sessions: {}",
            one_line(&e.to_string(), 300)
        );
    }
    match result {
        Ok(code) => ExitCode::from(code),
        // The reader of a pipe, such as `head`, closed it. Not an error.
        Err(e)
            if e.downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe) =>
        {
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("mako: {}", one_line(&e.to_string(), 300));
            if is_damaged(e.as_ref()) {
                explain_damage();
            }
            ExitCode::from(2)
        }
    }
}

fn is_damaged(e: &(dyn std::error::Error + 'static)) -> bool {
    use rusqlite::ErrorCode::{DatabaseCorrupt, NotADatabase};
    let code = e
        .downcast_ref::<rusqlite::Error>()
        .and_then(rusqlite::Error::sqlite_error_code);
    matches!(code, Some(DatabaseCorrupt | NotADatabase))
}

/// Makowire doesn't replace the file by itself, because it may hold the only record of
/// a suspended session.
fn explain_damage() {
    let Ok(dir) = default_dir() else { return };
    let file = one_line(&dir.join("makowire.db").display().to_string(), 300);
    eprintln!();
    eprintln!("Makowire's own database is damaged. The logs of your AI tools are not in it.");
    eprintln!("  1. Rename this file, so that Makowire starts a new one:");
    eprintln!("     {file}");
    eprintln!("  2. Read the logs that still exist again:   mako scan --since all");
    eprintln!("Lost with it: silenced causes, events of deleted logs, and the record of");
    eprintln!("suspended sessions. Makowire can't resume a session without that record.");
}

fn run(command: Command) -> Result<u8> {
    match command {
        Command::Scan {
            since,
            project,
            json,
        } => scan(since, project.as_deref(), json),
        Command::Watch { events } => watch(events),
        Command::Report { id, json, out } => report(&id, json, out.as_deref()),
        Command::Sources { json } => sources(json),
        Command::Events { file, json } => events(&file, json),
        Command::Suspend { id, reason } => contain(&id, reason.as_deref(), false),
        Command::Stop { id, reason } => contain(&id, reason.as_deref(), true),
        Command::Resume { id } => resume(&id),
        Command::Silence { id: None, .. } => silenced(),
        Command::Silence { id: Some(id), undo } => silence(&id, undo),
        Command::Purge => purge(),
        Command::Demo => demo(),
        Command::Feedback => feedback(),
    }
}

/// What is running, what looked wrong lately, and whether the logs could be read.
fn overview() -> Result<u8> {
    let listed = running();
    // Sessions come first and at once: reading the logs can take a while, or fail.
    let recent = recent();
    // Not `println!`, which panics when a pipe such as `| head` is closed.
    let hint = "Freeze a session: mako suspend <id>    All commands: mako --help";
    writeln!(io::stdout(), "{hint}")?;
    remind()?;
    listed?;
    recent
}

/// The alerts of the last 7 days in short, and the health of each source.
fn recent() -> Result<u8> {
    let Caught {
        store,
        found,
        failed,
    } = catch_up()?;
    let mut alerts = store.alerts(Some(&store.now("-7 days")?), None)?;
    let all = alerts.len();
    alerts.retain(|a| !a.silenced);
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "Last 7 days: {}, {} silenced.",
        tally(&alerts),
        all - alerts.len()
    )?;
    let (habit, single): (Vec<_>, Vec<_>) = alerts.iter().partition(|a| in_group(a));
    for a in single.iter().take(5) {
        let Some(rule) = a.rule() else { continue };
        let project = one_line(a.project.as_deref().unwrap_or("(unknown)"), 14);
        let mark = mark(rule.severity);
        writeln!(out, "{mark} {}  {project:15}  {}", &a.id[..8], rule.title)?;
    }
    if single.len() > 5 {
        writeln!(out, "     and {} more", single.len() - 5)?;
    }
    for rule in makowire::rules::RULES {
        let sessions = habit.iter().filter(|a| a.rule == rule.id).count();
        if sessions > 0 {
            let mark = mark(rule.severity);
            let sessions = count(sessions, "session");
            writeln!(out, "{mark} {}: {sessions}", rule.title)?;
        }
    }
    if !alerts.is_empty() {
        writeln!(out, "     Details: mako scan   or   mako report <id>")?;
    }
    writeln!(out)?;

    writeln!(out, "Sources:")?;
    for kind in SourceKind::ALL {
        if !found.contains(&kind) {
            writeln!(out, "  {:13} not found", kind.name())?;
            continue;
        }
        let h = store.health(kind)?;
        let last = match &h.last_event {
            Some(time) => store.local(time)?,
            None => "none".into(),
        };
        let failed = failed.iter().filter(|(k, _)| *k == kind).count();
        writeln!(
            out,
            "  {:13} last event {}\n  {:13} {} not understood, {} unreadable",
            kind.name(),
            one_line(&last, 30),
            "",
            count(h.stats.not_understood(), "record"),
            count(failed, "file")
        )?;
    }
    writeln!(out, "  Details, and what can't be seen: mako sources")?;
    writeln!(out)?;
    out.flush()?;
    Ok(if failed.is_empty() { 0 } else { 2 })
}

/// Shares one entry with others. Not if it came back after being silenced: then it has
/// something new to say.
fn in_group(a: &Alert) -> bool {
    a.new.is_empty() && a.rule().is_some_and(|r| r.grouped)
}

fn mark(severity: Severity) -> &'static str {
    match severity {
        Severity::High => "[!!]",
        Severity::Medium => "[! ]",
    }
}

fn tally(alerts: &[Alert]) -> String {
    let with = |s| {
        let same = |a: &&Alert| a.rule().is_some_and(|r| r.severity == s);
        alerts.iter().filter(same).count()
    };
    let (high, medium) = (with(Severity::High), with(Severity::Medium));
    let alerts = count(alerts.len(), "alert");
    format!("{alerts}: {high} high, {medium} medium")
}

/// Lists the running sessions, with the IDs the other commands take.
fn running() -> Result<()> {
    let sessions = respond::sessions(std::env::home_dir().as_deref())?;
    let mut out = io::stdout().lock();
    if sessions.is_empty() {
        writeln!(out, "No running Claude Code sessions.")?;
    } else {
        writeln!(out, "Running Claude Code sessions:")?;
        writeln!(out)?;
    }
    for s in &sessions {
        let state = match &s.process {
            Err(why) => format!("can't be suspended: {why}"),
            Ok(p) if process::states(std::slice::from_ref(p))? == [State::Frozen] => {
                "SUSPENDED".into()
            }
            Ok(_) => one_line(&s.status, 20),
        };
        writeln!(out, "  {}  {:30}  {state}", short(&s.id), label(s))?;
    }
    writeln!(out)?;
    writeln!(
        out,
        "Codex doesn't record which process a session uses, so its sessions"
    )?;
    writeln!(out, "can't be listed or suspended.")?;
    writeln!(out)?;
    out.flush()?;
    Ok(())
}

fn short(id: &str) -> String {
    one_line(id, 8).trim_end_matches('…').to_owned()
}

fn label(s: &Session) -> String {
    one_line(s.project.as_deref().unwrap_or("(project unknown)"), 30)
}

/// What the logged processes of an action are doing now: how many are frozen, and how
/// many are running. The real state counts, not what Makowire did last.
fn state_now(a: &Action) -> Result<(Vec<Proc>, usize)> {
    let states = process::states(&a.processes)?;
    let with = |want| {
        let pairs = a.processes.iter().zip(&states);
        pairs
            .filter(move |(_, s)| **s == want)
            .map(|(p, _)| p.clone())
    };
    Ok((with(State::Frozen).collect(), with(State::Running).count()))
}

/// Says which sessions are still frozen, also after a crash halfway through.
fn remind() -> Result<()> {
    let dir = default_dir()?;
    if !dir.join("makowire.db").exists() {
        return Ok(());
    }
    let store = Store::open(&dir)?;
    for a in store.last_actions()? {
        let (frozen, running) = state_now(&a)?;
        let (id, project) = (short(&a.session), one_line(&a.project, 30));
        let since = store.local(&a.time)?;
        if !frozen.is_empty() {
            let part = if running > 0 {
                format!(", but {running} of its processes are running")
            } else {
                String::new()
            };
            eprintln!();
            eprintln!("[!!] SUSPENDED  {project}, session {id}, since {since}{part}");
            eprintln!("     mako resume {id}   or   mako stop {id}");
        } else if running > 0 && a.action == "suspend" && a.result == "done" {
            eprintln!();
            eprintln!("[! ] {project}, session {id}, was suspended at {since}, but is running");
            eprintln!("     again. Something other than Makowire let it continue.");
        }
    }
    Ok(())
}

/// The one item whose ID starts with `id`.
fn pick<T>(items: Vec<T>, id: &str, of: impl Fn(&T) -> &str) -> Result<Option<T>> {
    if id.len() < 4 {
        return Err("give at least 4 characters of the ID".into());
    }
    let mut found: Vec<T> = items
        .into_iter()
        .filter(|i| of(i).starts_with(id))
        .collect();
    if found.len() > 1 {
        let what = "more than one has an ID like that, so nothing was done. Give more of the ID. If two windows show the same session, close one first";
        return Err(what.into());
    }
    Ok(found.pop())
}

/// A session's own process, what is already known to be frozen, and its names.
struct Goal {
    roots: Vec<Proc>,
    session: String,
    project: String,
    place: String,
    /// Whether its program is one that Claude Code runs as.
    expected: bool,
}

fn goal(store: &Store, id: &str, end: bool) -> Result<Goal> {
    let running = respond::sessions(std::env::home_dir().as_deref())?;
    let mut frozen = vec![];
    for a in store.last_actions()? {
        let (procs, _) = state_now(&a)?;
        if !procs.is_empty() {
            frozen.push((a, procs));
        }
    }
    if let Some(s) = pick(running, id, |s| &s.id)? {
        let root = s.process.clone().map_err(|why| {
            format!("nothing was done, because this session can't be matched: {why}")
        })?;
        let expected = respond::is_claude(&root);
        let mut roots = vec![root];
        if let Some((_, procs)) = frozen.into_iter().find(|(a, _)| a.session == s.id) {
            for p in procs {
                if !roots.iter().any(|r| r.is(&p)) {
                    roots.push(p);
                }
            }
        }
        return Ok(Goal {
            roots,
            project: label(&s),
            place: format!("{}, {}", one_line(&s.cwd, 60), one_line(&s.status, 20)),
            session: s.id,
            expected,
        });
    }
    // Its own process has ended, but what it started may still be frozen.
    if end && let Some((a, roots)) = pick(frozen, id, |(a, _)| &a.session)? {
        return Ok(Goal {
            roots,
            project: one_line(&a.project, 30),
            place: "only suspended leftovers".into(),
            session: a.session,
            expected: true,
        });
    }
    Err("no running Claude Code session has that ID. Codex sessions can't be suspended yet. See: mako".into())
}

/// Refuses if a program runs this. An agent must not be able to stop other sessions,
/// or hide what it did.
fn need_person() -> Result<()> {
    if io::stdin().is_terminal() && io::stdout().is_terminal() {
        return Ok(());
    }
    Err("this needs a person to confirm it in a terminal. Nothing was done".into())
}

fn confirm(word: &str) -> Result<bool> {
    print!("Type {word} to confirm: ");
    io::stdout().flush()?;
    let mut typed = String::new();
    io::stdin().read_line(&mut typed)?;
    let same = typed.trim() == word.trim();
    if !same {
        println!("Not the same. Nothing was done.");
    }
    Ok(same)
}

/// Suspends a session, or ends it. Only after a person typed its name.
fn contain(id: &str, reason: Option<&str>, end: bool) -> Result<u8> {
    need_person()?;
    let store = Store::open(&default_dir()?)?;
    let goal = goal(&store, id, end)?;
    let family = process::family(&goal.roots, &process::list()?);
    if family.iter().any(|p| p.pid == std::process::id()) {
        return Err(
            "this terminal belongs to that session. Use a terminal of your own. Nothing was done"
                .into(),
        );
    }
    let states = process::states(&family)?;
    if !end && states.iter().all(|s| *s != State::Running) {
        println!("Already suspended.");
        return Ok(0);
    }

    println!(
        "{}",
        if end {
            "End this session?"
        } else {
            "Suspend this session?"
        }
    );
    println!();
    println!("  Project   {} ({})", goal.project, goal.place);
    println!("  Session   {}", one_line(&goal.session, 40));
    for (n, p) in family.iter().enumerate().take(12) {
        let what = ["Process", "Started"].get(n).unwrap_or(&"");
        println!("  {what:9} {} {}", one_line(&p.name, 40), p.pid);
    }
    if family.len() > 12 {
        println!("            and {} more", family.len() - 12);
    }
    // Any program of yours can write a session file that names another program.
    if !goal.expected {
        println!();
        println!("  CAREFUL: Claude Code normally runs as \"claude\" or \"node\". This doesn't,");
        println!("  so the session may be faked to make you hit the wrong program.");
    }
    println!();
    if end {
        println!("  All of these end at once. Unsaved work is lost. This can't be undone.");
    } else {
        println!("  All of these freeze until you resume them. After a long pause, the");
        println!("  session may have lost its connection to the AI service.");
    }
    println!("  What it already did or sent can't be taken back.");
    println!();
    // Names that are cut off or hard to type can't be asked for.
    let plain = |c: char| c.is_alphanumeric() || "-_. ".contains(c);
    let word = if goal.project.chars().all(plain) {
        goal.project.clone()
    } else {
        short(&goal.session)
    };
    if !confirm(&word)? {
        return Ok(1);
    }

    // While the person was reading, it may have ended. `process` checks that again.
    let action = if end { "stop" } else { "suspend" };
    let n = store.begin_action(action, &goal.session, &goal.project, reason, &family)?;
    let mut all = family;
    let save = |known: &[Proc]| {
        all = known.to_vec();
        store.update_action(n, known, "started")
    };
    let result = if end {
        respond::stop(&goal.roots, save)
    } else {
        respond::suspend(&goal.roots, save)
    };
    finish(
        &store,
        n,
        &all,
        if end { "Ended" } else { "Suspended" },
        result,
    )
}

fn resume(id: &str) -> Result<u8> {
    let store = Store::open(&default_dir()?)?;
    let mut frozen = vec![];
    for a in store.last_actions()? {
        let (procs, _) = state_now(&a)?;
        if !procs.is_empty() {
            frozen.push((a, procs));
        }
    }
    let Some((a, procs)) = pick(frozen, id, |(a, _)| &a.session)? else {
        return Err("no session with that ID was suspended by Makowire. See: mako".into());
    };
    let n = store.begin_action("resume", &a.session, &a.project, None, &procs)?;
    let result = respond::resume(&procs).map_err(Into::into);
    let code = finish(&store, n, &procs, "Resumed", result)?;
    if cfg!(unix) && code == 0 {
        println!("If it runs in a terminal, type `fg` there to bring it back.");
    }
    Ok(code)
}

/// Records and prints what really happened.
fn finish(
    store: &Store,
    n: i64,
    all: &[Proc],
    did: &str,
    result: Result<respond::Report>,
) -> Result<u8> {
    let report = match result {
        Ok(report) => report,
        Err(e) => {
            store.update_action(n, all, &format!("failed: {e}"))?;
            return Err(e);
        }
    };
    let (done, failed) = (report.done.len(), report.failed.len());
    let result = match (done, failed) {
        (0, 0) => "nothing left to do".to_owned(),
        (_, 0) => "done".to_owned(),
        _ => format!("{done} done, {failed} failed"),
    };
    store.update_action(n, all, &result)?;
    match (done, failed) {
        (0, 0) => println!("It had already ended."),
        (_, 0) => println!("{did}. Checked: {done} of {done} processes."),
        _ => {
            println!(
                "NOT FULLY {}: {done} processes done, {failed} failed.",
                did.to_uppercase()
            );
            for (p, why) in &report.failed {
                println!(
                    "  {} {}: {}",
                    one_line(&p.name, 40),
                    p.pid,
                    one_line(why, 100)
                );
            }
        }
    }
    Ok(if failed == 0 { 0 } else { 2 })
}

/// Prints every event in one session file.
fn events(file: &str, json: bool) -> Result<u8> {
    let path = Path::new(file);
    let input = open_log(path)?;
    let kind = SourceKind::of(path);
    let mut out = BufWriter::new(io::stdout().lock());
    let home = std::env::home_dir();
    let mut at = Position::default();
    let stats = sources::read(kind, input, file, home.as_deref(), &mut at, |mut event| {
        redact_event(&mut event);
        if json {
            writeln!(out, "{}", safe_json(&serde_json::to_string(&event)?))
        } else {
            writeln!(
                out,
                "{}",
                summary(
                    &serde_json::to_value(&event)?,
                    event.time.as_deref().unwrap_or("")
                )
            )
        }
    })?;
    out.flush()?;

    eprintln!(
        "{} records: {} events, {} not actions, {} not understood{}",
        stats.records,
        stats.events,
        stats.ignored,
        stats.not_understood(),
        if stats.unfinished {
            ", last line still being written"
        } else {
            ""
        }
    );
    if stats.broken > 0 {
        eprintln!("  broken or too long: {}", stats.broken);
    }
    for (kind, count) in &stats.unknown {
        eprintln!("  unknown type {}: {count}", one_line(kind, 60));
    }
    Ok(0)
}

/// The database after reading everything new, and what could not be read.
struct Caught {
    store: Store,
    found: Vec<SourceKind>,
    failed: Vec<(SourceKind, String)>,
}

fn catch_up() -> Result<Caught> {
    let mut store = Store::open(&default_dir()?)?;
    let (found, failed) = read_new(&mut store, &mut Seen::new());
    store.expire()?;
    Ok(Caught {
        store,
        found,
        failed,
    })
}

/// Size and time of each file when it was last read, so `watch` can skip the rest.
type Seen = HashMap<PathBuf, (u64, SystemTime)>;

fn read_new(store: &mut Store, seen: &mut Seen) -> (Vec<SourceKind>, Vec<(SourceKind, String)>) {
    let home = std::env::home_dir();
    let (mut files, mut found, mut failed) = (vec![], vec![], vec![]);
    for kind in SourceKind::ALL {
        match kind.files(home.as_deref()) {
            Ok(more) => {
                found.push(kind);
                files.extend(more.into_iter().map(|f| (kind, f)));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                found.push(kind);
                failed.push((kind, format!("{} logs: {e}", kind.name())));
            }
        }
    }
    let (total, done) = (files.len(), &AtomicUsize::new(0));
    let (stop, stopped) = channel::<()>();
    std::thread::scope(|threads| {
        // A thread of its own, because a single file can take long too.
        threads.spawn(move || {
            let mut wait = 1;
            while stopped.recv_timeout(Duration::from_secs(wait)) == Err(RecvTimeoutError::Timeout)
            {
                eprintln!("Reading logs: {} of {total} files done", done.load(Relaxed));
                wait = 5;
            }
        });
        // Dropping it stops the thread, also if something below panics.
        let _stop = stop;
        for (kind, path) in files {
            // Taken before reading, so what is written meanwhile is noticed next time.
            let stamp = fs::metadata(&path).and_then(|m| Ok((m.len(), m.modified()?)));
            if stamp.as_ref().is_ok_and(|s| seen.get(&path) == Some(s)) {
                continue;
            }
            match (store.import(kind, &path, home.as_deref()), stamp) {
                (Ok(()), Ok(stamp)) => {
                    seen.insert(path, stamp);
                }
                (Ok(()), Err(_)) => {}
                (Err(e), _) => failed.push((kind, format!("{}: {e}", path.display()))),
            }
            done.fetch_add(1, Relaxed);
        }
    });
    (found, failed)
}

/// Prints alerts as they happen. Only ends when it is stopped.
fn watch(events: bool) -> Result<u8> {
    // The usual reminder comes at the end, and this has none.
    remind()?;
    let mut store = Store::open(&default_dir()?)?;
    let mut seen = Seen::new();
    let (found, mut failed) = read_new(&mut store, &mut seen);
    store.expire()?;
    let count = |store: &Store| -> Result<HashMap<String, i64>> {
        let alerts = store.alerts(None, None)?;
        Ok(alerts.into_iter().map(|a| (a.id, a.count)).collect())
    };
    let mut known = count(&store)?;
    let mut last = store.newest()?;
    let names: Vec<_> = found.iter().map(|k| k.name()).collect();
    let names = if names.is_empty() {
        "for Claude Code or Codex logs, which don't exist yet".to_owned()
    } else {
        names.join(" and ")
    };
    println!("Watching {names}. Press Ctrl+C to stop.");
    println!("Only new alerts appear here. For earlier ones: mako scan");
    println!();
    let mut told = BTreeSet::new();
    loop {
        for (_, f) in failed {
            if told.insert(f.clone()) {
                eprintln!("Could not read {}", one_line(&f, 200));
            }
        }
        std::thread::sleep(Duration::from_secs(1));
        (_, failed) = read_new(&mut store, &mut seen);
        let (new, newest) = store.events_after(last)?;
        if newest == last {
            continue;
        }
        last = newest;
        let mut out = io::stdout().lock();
        if events {
            for e in &new {
                let project = e["project"]["name"].as_str().unwrap_or("(project unknown)");
                let time = store.local(e["time"].as_str().unwrap_or(""))?;
                writeln!(out, "{}  [{}]", summary(e, &time), one_line(project, 20))?;
            }
        }
        let running = running_ids();
        for a in store.alerts(None, None)? {
            let before = known.insert(a.id.clone(), a.count);
            if a.silenced {
                continue;
            }
            match before {
                Some(before) if before >= a.count => {}
                Some(_) => {
                    let title = a.rule().map_or("", |r| r.title);
                    let id = &a.id[..8];
                    writeln!(
                        out,
                        "[again] {title}, now {} times: mako report {id}",
                        a.count
                    )?;
                }
                None => print_alert(&mut out, &store, &a, &running)?,
            }
        }
        out.flush()?;
    }
}

/// What a cause is, in words. The rule's title says the rest.
fn cause(rule: &str, cause: &str) -> String {
    let title = makowire::rules::rule(rule).map_or("(unknown rule)", |r| r.title);
    match cause {
        "" => title.to_owned(),
        cause => format!("{title}: {}", one_line(cause, 100)),
    }
}

/// Lists what a person marked as normal.
fn silenced() -> Result<u8> {
    let store = Store::open(&default_dir()?)?;
    let all = store.silences()?;
    if all.is_empty() {
        println!("Nothing is silenced.");
        return Ok(0);
    }
    println!("Silenced:");
    println!();
    for s in &all {
        let project = match s.project.as_str() {
            "" => "(no project)".into(),
            name => one_line(name, 30),
        };
        let since = store.local(&s.time)?;
        println!("  {}  {project}, since {since}", &s.id[..8]);
        println!("            {}", cause(&s.rule, &s.cause));
    }
    println!();
    println!("Show one again: mako silence <id> --undo");
    Ok(0)
}

fn silence(id: &str, undo: bool) -> Result<u8> {
    if !undo {
        need_person()?;
    }
    let store = Store::open(&default_dir()?)?;
    if undo && let Some(s) = pick(store.silences()?, id, |s| &s.id)? {
        store.unsilence(&s.id)?;
        println!("Shown again: {}", cause(&s.rule, &s.cause));
        return Ok(0);
    }
    let Some(a) = pick(store.alerts(None, None)?, id, |a| &a.id)? else {
        return Err("no alert has that ID. See: mako scan".into());
    };
    if undo {
        let ids = a.silences();
        let mut found = store.silences()?;
        found.retain(|s| ids.contains(&s.id));
        for s in &found {
            store.unsilence(&s.id)?;
            println!("Shown again: {}", cause(&s.rule, &s.cause));
        }
        if found.is_empty() {
            println!("That alert isn't silenced.");
        }
        return Ok(0);
    }
    if a.silenced {
        println!("Already silenced.");
        return Ok(0);
    }

    println!("Treat this as normal from now on?");
    println!();
    // All of them: nobody should agree to something they weren't shown.
    for c in &a.causes {
        println!("  {}", cause(&a.rule, c));
    }
    println!();
    match &a.project {
        Some(name) => println!(
            "  Only in {} ({})",
            one_line(name, 30),
            one_line(&a.root, 100)
        ),
        None => println!("  In EVERY session where the project isn't known."),
    }
    println!("  It hides earlier and later alerts about exactly this. Nothing is deleted,");
    println!("  and scan still says how many are hidden.");
    println!();
    if !confirm("yes")? {
        return Ok(1);
    }
    store.silence(&a)?;
    println!(
        "Silenced. To show it again: mako silence {} --undo",
        &a.id[..8]
    );
    Ok(0)
}

/// Erases the database. The logs of the AI tools are not Makowire's to touch.
fn purge() -> Result<u8> {
    need_person()?;
    let path = default_dir()?.join("makowire.db");
    if !path.exists() {
        println!("Nothing is stored.");
        return Ok(0);
    }
    let shown = one_line(&path.display().to_string(), 300);
    let store = Store::open(&default_dir()?)
        .map_err(|e| format!("{e}. To erase it anyway, delete {shown} yourself"))?;
    // Without the record, nobody would know which session to resume.
    let none_frozen = |store: &Store| -> Result<()> {
        for a in store.last_actions()? {
            if !state_now(&a)?.0.is_empty() {
                let id = short(&a.session);
                let what = format!(
                    "session {id} is still suspended. First: mako resume {id}   or   mako stop {id}"
                );
                return Err(what.into());
            }
        }
        Ok(())
    };
    none_frozen(&store)?;
    let (mut events, mut gone) = (0, 0);
    for kind in SourceKind::ALL {
        let h = store.health(kind)?;
        events += h.events;
        gone += h.files_gone;
    }
    println!("Erase everything Makowire has stored?");
    println!();
    println!("  {shown}");
    println!(
        "  {} and {}",
        count(events, "event"),
        count(store.alerts(None, None)?.len(), "alert")
    );
    println!(
        "  {}, and the record of suspended and stopped sessions",
        count(store.silences()?.len(), "silenced cause")
    );
    println!();
    println!("  This can't be undone. The logs of Claude Code and Codex stay, and so do");
    println!("  reports you saved. The next scan reads the logs that still exist again.");
    if gone > 0 {
        let logs = count(gone, "deleted log");
        println!("  What came from {logs} is lost for good.");
    }
    println!();
    if !confirm("erase")? {
        return Ok(1);
    }
    store.purge(none_frozen)?;
    println!("Erased.");
    Ok(0)
}

/// A folder that is deleted again, whatever happens.
struct Temporary(PathBuf);

impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn demo() -> Result<u8> {
    let dir = Temporary(std::env::temp_dir().join(format!("makowire-demo-{}", std::process::id())));
    // Fails if it exists, so it can't be somebody else's folder.
    fs::create_dir(&dir.0)?;
    let store = makowire::demo::store(&dir.0)?;
    println!("DEMO. These sessions are made up. None of this happened on this computer,");
    println!("and the IDs only work in this example. For your own: mako scan");
    println!();
    let caught = Caught {
        store,
        found: SourceKind::ALL.to_vec(),
        failed: vec![],
    };
    // Alerts are what a demo should have, so they are no reason for an exit code.
    show(caught, since("7d")?, None, false)?;
    Ok(0)
}

/// Asks about each alert. Nothing is sent: the person passes the file on, or doesn't.
fn feedback() -> Result<u8> {
    need_person()?;
    let begun = Instant::now();
    let Caught {
        store,
        found,
        failed,
    } = catch_up()?;
    let mut result = Feedback {
        seconds: begun.elapsed().as_secs(),
        ..Default::default()
    };
    for kind in SourceKind::ALL {
        let h = store.health(kind)?;
        result.sources.push(feedback::Source {
            name: kind.name(),
            found: found.contains(&kind),
            files: h.files,
            unreadable: failed.iter().filter(|(k, _)| *k == kind).count(),
            sessions: h.sessions,
            events: h.events,
            records: h.stats.records,
            not_understood: h.stats.not_understood(),
        });
    }
    let mut alerts = store.alerts(None, None)?;
    let all = alerts.len();
    alerts.retain(|a| !a.silenced);
    result.silenced = all - alerts.len();

    println!("You will see your alerts. For each: was it worth seeing?");
    println!("The file gets only counts. No names, commands or other text from your logs.");
    println!();
    let mut go_on = true;
    for rule in makowire::rules::RULES {
        let mine: Vec<_> = alerts.iter().filter(|a| a.rule == rule.id).collect();
        if mine.is_empty() {
            continue;
        }
        let mut answers = feedback::Rule {
            id: rule.id,
            alerts: mine.len(),
            ..Default::default()
        };
        let (habit, single): (Vec<_>, Vec<_>) = mine.into_iter().partition(|a| in_group(a));
        // Five say enough about a rule, and nobody answers fifty.
        for a in single.into_iter().take(5) {
            if go_on {
                print_alert(&mut io::stdout(), &store, a, &[])?;
                go_on = ask(&mut answers)?;
            }
        }
        if go_on && !habit.is_empty() {
            let sessions = count(habit.len(), "session");
            println!("{} {}: {sessions}", mark(rule.severity), rule.title);
            println!("     Not proven: {}", rule.not_proven);
            println!();
            go_on = ask(&mut answers)?;
        }
        result.rules.push(answers);
    }

    let text = result.text();
    println!("This is the whole file:");
    println!();
    print!("{text}");
    println!();
    // Digits only, so that Windows accepts it as a file name.
    let mut now = store.now("+0 days")?;
    now.retain(|c| c.is_ascii_digit());
    let path = std::env::current_dir()?.join(format!("makowire-feedback-{now}.txt"));
    fs::File::create_new(&path)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .map_err(|e| format!("can't save {}: {e}. Copy the text above", path.display()))?;
    println!("Saved {}", one_line(&path.display().to_string(), 300));
    println!("Makowire doesn't send it. Read it, then pass it on yourself if you want to.");
    Ok(0)
}

/// Returns whether to ask more.
fn ask(answers: &mut feedback::Rule) -> Result<bool> {
    loop {
        print!("Worth seeing?  y = yes, n = no, Enter = not sure, q = stop asking: ");
        io::stdout().flush()?;
        let mut typed = String::new();
        // The input can end, such as when the window is closed.
        let answer = match io::stdin().read_line(&mut typed)? {
            0 => Some(Answer::Stop),
            _ => feedback::answer(&typed),
        };
        let Some(answer) = answer else { continue };
        println!();
        answers.add(answer);
        return Ok(answer != Answer::Stop);
    }
}

fn report(id: &str, json: bool, out: Option<&Path>) -> Result<u8> {
    let Caught { store, failed, .. } = catch_up()?;
    for (_, f) in failed.iter().take(5) {
        eprintln!("Could not read {}", one_line(f, 200));
    }
    let report = Report::new(&store, id)?;
    let text = if json {
        safe_json(&report.json()?.to_string()) + "\n"
    } else {
        report.markdown(&store)?
    };
    match out {
        // Never replaces a file, which could be an earlier report.
        Some(path) => {
            fs::File::create_new(path)
                .and_then(|mut f| f.write_all(text.as_bytes()))
                .map_err(|e| format!("can't save {}: {e}", path.display()))?;
            println!("Saved {}", one_line(&path.display().to_string(), 300));
        }
        None => {
            let mut out = io::stdout().lock();
            out.write_all(text.as_bytes())?;
            out.flush()?;
        }
    }
    Ok(0)
}

/// Sessions that can still be suspended. Only a hint, so a failure is no reason to fail.
fn running_ids() -> Vec<String> {
    respond::sessions(std::env::home_dir().as_deref())
        .unwrap_or_default()
        .into_iter()
        .filter(|s| s.process.is_ok())
        .map(|s| s.id)
        .collect()
}

fn print_alert(out: &mut impl Write, store: &Store, a: &Alert, running: &[String]) -> Result<()> {
    let Some(rule) = a.rule() else { return Ok(()) };
    let mark = mark(rule.severity);
    writeln!(out, "{mark} {:6}  {}", rule.severity.name(), rule.title)?;
    let times = match a.count {
        1 => String::new(),
        n => format!(", {n} times"),
    };
    writeln!(
        out,
        "     alert {}  {}  {}, {}, session {}{times}",
        &a.id[..8],
        &rule.id[..6],
        source_name(&a.source),
        one_line(a.project.as_deref().unwrap_or("(project unknown)"), 30),
        short(a.session.as_deref().unwrap_or("(unknown)")),
    )?;
    for e in &a.events {
        let time = store.local(e.time.as_deref().unwrap_or(""))?;
        writeln!(out, "     {time}  {}", one_line(&e.detail, 100))?;
    }
    for cause in a.new.iter().take(3) {
        writeln!(
            out,
            "     Not silenced, unlike the rest: {}",
            one_line(cause, 100)
        )?;
    }
    writeln!(out, "     Not proven: {}", rule.not_proven)?;
    writeln!(out, "     Next: {}", rule.next_step)?;
    let id = &a.id[..8];
    writeln!(
        out,
        "     Evidence: mako report {id}   Normal here? mako silence {id}"
    )?;
    if let Some(id) = a.session.as_ref().filter(|id| running.contains(id)) {
        writeln!(
            out,
            "     Still running. To freeze it: mako suspend {}",
            short(id)
        )?;
    }
    writeln!(out)?;
    Ok(())
}

fn scan(since: Since, project: Option<&str>, json: bool) -> Result<u8> {
    show(catch_up()?, since, project, json)
}

fn show(caught: Caught, since: Since, project: Option<&str>, json: bool) -> Result<u8> {
    let Caught {
        store,
        found,
        failed,
    } = caught;
    let from = since.0.map(|moved| store.now(&moved)).transpose()?;
    let to = store.now("+0 days")?;
    let mut alerts = store.alerts(from.as_deref(), project)?;
    let all = alerts.len();
    alerts.retain(|a| !a.silenced);
    let silenced = all - alerts.len();
    let mut not_understood = 0;
    for kind in SourceKind::ALL {
        not_understood += store.health(kind)?.stats.not_understood();
    }
    let checked = !found.is_empty() && failed.is_empty();
    let code = match (checked, alerts.is_empty()) {
        (false, _) => 2,
        (true, false) => 1,
        (true, true) => 0,
    };

    let running = running_ids();
    let mut out = BufWriter::new(io::stdout().lock());
    if json {
        let alerts: Vec<_> = alerts.iter().map(Alert::to_json).collect::<Result<_>>()?;
        let sources: Vec<_> = found.iter().map(|k| k.id()).collect();
        let failed: Vec<_> = failed.iter().map(|(_, what)| what).collect();
        let all = serde_json::json!({
            "from": from, "to": to, "sources": sources, "alerts": alerts,
            "silenced": silenced, "could_not_read": failed, "records_not_understood": not_understood,
        });
        writeln!(out, "{}", safe_json(&all.to_string()))?;
        out.flush()?;
        return Ok(code);
    }

    let day = |time: &str| -> Result<String> {
        Ok(one_line(&store.local(time)?, 16)
            .trim_end_matches('…')
            .to_owned())
    };
    let range = match &from {
        Some(from) => format!("{} to {}", day(from)?, day(&to)?),
        None => format!("everything up to {}", day(&to)?),
    };
    let names: Vec<_> = found.iter().map(|k| k.name()).collect();
    if names.is_empty() {
        writeln!(
            out,
            "No Claude Code or Codex logs were found, so nothing new was checked.\n\
             To see how it looks with made-up sessions: mako demo"
        )?;
    } else {
        writeln!(out, "Checked {}, {range}.", names.join(" and "))?;
    }
    writeln!(out)?;
    let (habit, single): (Vec<_>, Vec<_>) = alerts.iter().partition(|a| in_group(a));
    for a in single {
        print_alert(&mut out, &store, a, &running)?;
    }
    for rule in makowire::rules::RULES {
        let habit: Vec<_> = habit.iter().filter(|a| a.rule == rule.id).collect();
        let Some(newest) = habit.first() else {
            continue;
        };
        // The newest alert of each project stands for the rest.
        let mut projects: BTreeMap<&str, (&Alert, usize)> = BTreeMap::new();
        for a in &habit {
            projects.entry(&a.root).or_insert((a, 0)).1 += 1;
        }
        let mut projects: Vec<_> = projects.into_values().collect();
        projects.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
        writeln!(out, "[! ] MEDIUM  {}", rule.title)?;
        writeln!(
            out,
            "     {}, last {}  {}",
            count(habit.len(), "session"),
            day(newest.last.as_deref().unwrap_or(""))?,
            rule.id.trim_end_matches('b')
        )?;
        for (a, n) in projects.iter().take(5) {
            let name = one_line(a.project.as_deref().unwrap_or("(project unknown)"), 30);
            writeln!(out, "     {n:4}  {name:30}  alert {}", &a.id[..8])?;
        }
        if projects.len() > 5 {
            let more = count(projects.len() - 5, "more project");
            writeln!(out, "     and {more}")?;
        }
        writeln!(out, "     Normal in one of these? mako silence <alert>")?;
        writeln!(out, "     Not proven: {}", rule.not_proven)?;
        writeln!(out, "     Next: {}", rule.next_step)?;
        writeln!(out)?;
    }
    writeln!(
        out,
        "{}. {} not understood (see: mako sources).",
        tally(&alerts),
        count(not_understood, "record")
    )?;
    writeln!(out, "{silenced} more are silenced (see: mako silence).")?;
    for (_, f) in failed.iter().take(5) {
        writeln!(out, "Could not read {}", one_line(f, 200))?;
    }
    out.flush()?;
    Ok(code)
}

fn source_name(id: &str) -> &'static str {
    let kind = SourceKind::ALL.into_iter().find(|k| k.id() == id);
    kind.map_or("(unknown tool)", SourceKind::name)
}

/// Catches up with the logs, then says what can and can't be seen.
const GAPS: [&str; 3] = [
    "Logs deleted before Makowire read them. It only reads while running.",
    "Actions a tool never wrote to its log, or that someone removed from it.",
    "Chats in a browser or phone app, and work in cloud sessions.",
];

fn sources(json: bool) -> Result<u8> {
    let Caught {
        store,
        found,
        failed,
    } = catch_up()?;
    let code = if failed.is_empty() { 0 } else { 2 };
    let mut out = io::stdout().lock();
    if json {
        let mut all = vec![];
        for kind in SourceKind::ALL {
            let h = store.health(kind)?;
            let failed: Vec<_> = failed.iter().filter(|(k, _)| *k == kind).collect();
            let failed: Vec<_> = failed.iter().map(|(_, what)| what).collect();
            all.push(serde_json::json!({
                "id": kind.id(),
                "name": kind.name(),
                "found": found.contains(&kind),
                "last_event": h.last_event,
                "session_files": h.files,
                "events_stored": h.events,
                "records_read": h.stats.records,
                "records_not_understood": h.stats.not_understood(),
                "unknown_types": h.stats.unknown,
                "files_rewritten": h.files_changed,
                "files_deleted": h.files_gone,
                "repeated_ids_new_content": h.altered,
                "sessions": h.sessions,
                "sessions_permission_unknown": h.sessions_without_permission,
                "could_not_read": failed,
            }));
        }
        let all = serde_json::json!({
            "sources": all, "cannot_see": GAPS, "database": store.path.display().to_string(),
        });
        writeln!(out, "{}", safe_json(&all.to_string()))?;
        out.flush()?;
        return Ok(code);
    }
    for kind in SourceKind::ALL {
        let h = store.health(kind)?;
        let state = if found.contains(&kind) {
            "found"
        } else {
            "not found"
        };
        writeln!(out, "{:13} {state}", kind.name())?;
        let failed: Vec<_> = failed.iter().filter(|(k, _)| *k == kind).collect();
        let last = one_line(h.last_event.as_deref().unwrap_or("none"), 30);
        if h.files > 0 {
            for (what, value) in [
                ("last event", last),
                ("session files", h.files.to_string()),
                ("events stored", h.events.to_string()),
                ("records read", h.stats.records.to_string()),
                (
                    "records not understood",
                    h.stats.not_understood().to_string(),
                ),
            ] {
                writeln!(out, "  {what:29} {value}")?;
            }
            for (name, count) in &h.stats.unknown {
                writeln!(out, "    unknown type {}: {count}", one_line(name, 60))?;
            }
            for (what, value) in [
                ("files rewritten after reading", h.files_changed.to_string()),
                ("files since deleted", h.files_gone.to_string()),
                ("repeated IDs, new content", h.altered.to_string()),
                (
                    "permission mode unknown",
                    format!(
                        "{} of {} sessions",
                        h.sessions_without_permission, h.sessions
                    ),
                ),
            ] {
                writeln!(out, "  {what:29} {value}")?;
            }
        }
        if h.files > 0 || !failed.is_empty() {
            writeln!(
                out,
                "  {:29} {}",
                "files that could not be read",
                failed.len()
            )?;
        }
        for (_, f) in failed.iter().take(5) {
            writeln!(out, "    {}", one_line(f, 200))?;
        }
    }
    writeln!(out)?;
    writeln!(out, "What Makowire can't see here:")?;
    for gap in GAPS {
        writeln!(out, "  - {gap}")?;
    }
    writeln!(out)?;
    writeln!(
        out,
        "Stored in {}",
        one_line(&store.path.display().to_string(), 300)
    )?;
    writeln!(
        out,
        "Known secret formats are removed first. That does not catch every secret."
    )?;
    Ok(code)
}

/// `time` is like 2026-12-23T14:02:31.120Z. Only 14:02:31 is shown.
fn summary(e: &Value, time: &str) -> String {
    let time = time.get(11..19);
    let (what, detail) = describe(e);
    format!(
        "{:8}  {:18}  {}",
        one_line(time.unwrap_or("--:--:--"), 8),
        one_line(&what, 17),
        one_line(&detail, 100)
    )
}
