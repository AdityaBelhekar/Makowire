//! Makowire's own database: one SQLite file holding redacted events.

use crate::event::{Event, hash_hex};
use crate::process::Proc;
use crate::redact::{redact, redact_event};
use crate::rules::{self, inspect};
use crate::sources::{self, MAX_UNPACKED, Position, SourceKind, Stats, codex::unpacked};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::error::Error;
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::{Duration, Instant};

pub type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

/// Raise this when the tables *or the rules* change, and bring the older database up to
/// date in `Store::open`. Not by reading the logs again: they may be gone.
const SCHEMA_VERSION: i64 = 9;
/// That of 0.1. An older one is from before the first release, and starts afresh.
const FIRST_VERSION: i64 = 8;
/// Longer text is cut. The event still points to the original file and line.
const MAX_TEXT: usize = 16 * 1024;
const KEEP_DAYS: u32 = 90;

const SCHEMA: &str = "
CREATE TABLE files (
    id       INTEGER PRIMARY KEY,
    path     TEXT NOT NULL UNIQUE,   -- without .zst, so compressing it changes nothing
    source   TEXT NOT NULL,
    position TEXT NOT NULL,          -- where to carry on reading (JSON)
    tail     TEXT NOT NULL,          -- hash of the bytes just before that point
    stats    TEXT NOT NULL,          -- counts so far (JSON)
    changed  INTEGER NOT NULL DEFAULT 0  -- times already-read content was altered
);
CREATE TABLE events (
    n          INTEGER PRIMARY KEY,  -- order of arrival
    id         TEXT NOT NULL UNIQUE,
    source     TEXT NOT NULL,
    content    TEXT NOT NULL,        -- hash of what the event says
    altered    INTEGER NOT NULL,     -- 1: same ID as an earlier event, different content
    seen       TEXT NOT NULL,        -- when Makowire stored it
    time       TEXT,                 -- when the log says it happened
    session    TEXT,
    kind       TEXT NOT NULL,
    permission TEXT,
    call_id    TEXT,                 -- links a tool call to its result
    outcome    TEXT,
    json       TEXT NOT NULL
);
CREATE INDEX events_time ON events(time);
CREATE INDEX events_session ON events(session, n);
CREATE INDEX events_seen ON events(seen);
CREATE INDEX events_call ON events(call_id);
CREATE TABLE signals (               -- what the rules noticed in one event
    event  TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    kind   TEXT NOT NULL,
    key    TEXT NOT NULL,
    detail TEXT NOT NULL
);
CREATE INDEX signals_event ON signals(event);
CREATE TABLE alerts (                -- one per cause; repeats raise the count
    id      TEXT PRIMARY KEY,
    rule    TEXT NOT NULL,
    source  TEXT NOT NULL,
    session TEXT,
    project TEXT,
    root    TEXT NOT NULL,           -- the project's folder, '' if not known
    causes  TEXT NOT NULL,           -- what exactly set it off (JSON)
    count   INTEGER NOT NULL,
    first   TEXT,
    last    TEXT
);
CREATE INDEX alerts_session ON alerts(session);
CREATE TABLE alert_events (
    alert  TEXT NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    event  TEXT NOT NULL,
    detail TEXT NOT NULL
);
CREATE INDEX alert_events_alert ON alert_events(alert);
CREATE INDEX alert_events_event ON alert_events(event);
";

/// What a person did and decided. Unlike the rest, this can't be read again from the
/// logs, so a new schema version must not drop it.
const KEPT: &str = "
CREATE TABLE IF NOT EXISTS actions (
    n         INTEGER PRIMARY KEY,
    time      TEXT NOT NULL,
    action    TEXT NOT NULL,         -- suspend, resume or stop
    session   TEXT NOT NULL,
    project   TEXT NOT NULL,
    reason    TEXT,
    processes TEXT NOT NULL,         -- all it was meant to reach (JSON)
    result    TEXT NOT NULL          -- 'started' until it is finished
);
CREATE TABLE IF NOT EXISTS silences (  -- causes that are normal in one project
    id      TEXT PRIMARY KEY,
    time    TEXT NOT NULL,
    rule    TEXT NOT NULL,
    root    TEXT NOT NULL,           -- '' is all sessions without a known project
    project TEXT NOT NULL,
    cause   TEXT NOT NULL
);
";

pub struct Store {
    db: Connection,
    pub path: PathBuf,
}

#[derive(Debug, Clone, Serialize)]
pub struct Alert {
    pub id: String,
    pub rule: String,
    pub source: String,
    pub session: Option<String>,
    pub project: Option<String>,
    /// The project's folder, or "" if it isn't known.
    pub root: String,
    /// What exactly set it off, such as a site or a file. Usually one.
    pub causes: BTreeSet<String>,
    /// A person said that every one of its causes is normal in this project.
    pub silenced: bool,
    /// The causes that aren't silenced, when others are. They brought the alert back.
    pub new: Vec<String>,
    /// How often it happened. The events show only the first few and the newest.
    pub count: i64,
    pub first: Option<String>,
    pub last: Option<String>,
    pub events: Vec<Evidence>,
}

impl Alert {
    pub fn rule(&self) -> Option<&'static rules::Rule> {
        rules::rule(&self.rule)
    }

    /// Its rule's title, or a more exact one.
    pub fn title(&self) -> &'static str {
        let elsewhere = |e: &Evidence| e.detail.contains(rules::ELSEWHERE);
        match self.rule() {
            Some(r) if r.id == "MW-003" && self.events.iter().any(elsewhere) => {
                "Changed another project's rules"
            }
            Some(r) => r.title,
            None => "",
        }
    }

    /// Its rule's advice, or a more fitting one.
    pub fn next_step(&self) -> &'static str {
        let own = |c: &String| c.to_lowercase().ends_with("/makowire/makowire.db");
        match self.rule() {
            Some(r) if r.id == "MW-005" && self.causes.iter().all(own) => {
                "If you didn't expect it, check what the session did with it. This file is \
                 Makowire's copy of your sessions. Known kinds of secrets are not in it."
            }
            Some(r) => r.next_step,
            None => "",
        }
    }

    /// Shares one entry with others. Not if it came back after being silenced: then it
    /// has something new to say.
    pub fn grouped(&self) -> bool {
        self.new.is_empty() && self.rule().is_some_and(|r| r.grouped)
    }

    /// The IDs its silences have, if it is silenced.
    pub fn silences(&self) -> Vec<String> {
        let id = |cause: &String| silence_id(&self.rule, &self.root, cause);
        self.causes.iter().map(id).collect()
    }

    /// With what its rule says about it.
    pub fn to_json(&self) -> Result<serde_json::Value> {
        let mut v = serde_json::to_value(self)?;
        if let Some(rule) = self.rule() {
            v["severity"] = rule.severity.name().to_lowercase().into();
            v["title"] = self.title().into();
            v["not_proven"] = rule.not_proven.into();
            v["next_step"] = self.next_step().into();
        }
        Ok(v)
    }
}

#[derive(Debug, Clone)]
pub struct Silence {
    pub id: String,
    pub time: String,
    pub rule: String,
    pub project: String,
    pub cause: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Action {
    pub time: String,
    pub action: String,
    pub session: String,
    pub project: String,
    pub reason: Option<String>,
    pub processes: Vec<Proc>,
    pub result: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Evidence {
    pub event: String,
    pub time: Option<String>,
    pub detail: String,
    pub file: Option<String>,
    pub line: Option<i64>,
}

/// One session in the desktop app's list.
#[derive(Debug, Clone, Serialize)]
pub struct SessionRow {
    pub id: Option<String>,
    pub source: String,
    pub project: Option<String>,
    pub last: Option<String>,
    pub events: i64,
}

/// What Makowire knows about a source, for `mako sources`.
#[derive(Debug, Default)]
pub struct Health {
    pub files: u64,
    pub files_gone: u64,
    pub files_changed: u64,
    pub stats: Stats,
    pub events: i64,
    pub altered: i64,
    pub sessions: i64,
    pub sessions_without_permission: i64,
    pub last_event: Option<String>,
}

/// `MAKOWIRE_DIR` if set, otherwise the usual place for app data.
pub fn default_dir() -> Result<PathBuf> {
    let var = |name| std::env::var_os(name).filter(|v| !v.is_empty());
    if let Some(dir) = var("MAKOWIRE_DIR") {
        return Ok(dir.into());
    }
    let home = || std::env::home_dir().ok_or("can't find your home folder; set MAKOWIRE_DIR");
    Ok(if cfg!(windows) {
        match var("LOCALAPPDATA") {
            Some(dir) => PathBuf::from(dir).join("Makowire"),
            None => home()?.join("AppData/Local/Makowire"),
        }
    } else if cfg!(target_os = "macos") {
        home()?.join("Library/Application Support/Makowire")
    } else {
        match var("XDG_DATA_HOME") {
            Some(dir) => PathBuf::from(dir).join("makowire"),
            None => home()?.join(".local/share/makowire"),
        }
    })
}

impl Store {
    pub fn open(dir: &Path) -> Result<Self> {
        create_private_dir(dir)?;
        let path = dir.join("makowire.db");
        let mut db = Connection::open(&path)?;
        // Two commands can run at once. The second waits for the first.
        db.busy_timeout(Duration::from_secs(30))?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        db.pragma_update(None, "synchronous", "NORMAL")?;
        // Overwrite deleted rows, so old events don't linger in the file.
        db.pragma_update(None, "secure_delete", "ON")?;
        db.pragma_update(None, "foreign_keys", "ON")?;

        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        match tx.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))? {
            FIRST_VERSION..SCHEMA_VERSION => {
                judge_again(&tx, std::env::home_dir().as_deref())?;
                tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            }
            old @ 0..FIRST_VERSION => {
                if old > 0 {
                    tx.execute_batch(
                        "DROP TABLE IF EXISTS alert_events; DROP TABLE IF EXISTS alerts;
                         DROP TABLE IF EXISTS signals; DROP TABLE files; DROP TABLE events;",
                    )?;
                }
                tx.execute_batch(SCHEMA)?;
                tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            }
            SCHEMA_VERSION => {}
            other => {
                return Err(format!(
                    "{} has format {other}, but this Makowire only knows {SCHEMA_VERSION}",
                    path.display()
                )
                .into());
            }
        }
        tx.execute_batch(KEPT)?;
        tx.commit()?;
        Ok(Store { db, path })
    }

    /// Notes an action before it happens. Returns its number for `update_action`.
    pub fn begin_action(
        &self,
        action: &str,
        session: &str,
        project: &str,
        reason: Option<&str>,
        processes: &[Proc],
    ) -> Result<i64> {
        let reason = reason.map(clean_reason);
        self.db.execute(
            "INSERT INTO actions (time, action, session, project, reason, processes, result)
             VALUES (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), ?1, ?2, ?3, ?4, ?5, 'started')",
            params![
                action,
                session,
                project,
                reason,
                serde_json::to_string(processes)?
            ],
        )?;
        Ok(self.db.last_insert_rowid())
    }

    /// Adds the reason for the last suspend or stop of this session. One that is there
    /// already stays: this is a record. False if there was nothing to add it to.
    pub fn explain(&self, session: &str, reason: &str) -> Result<bool> {
        let changed = self.db.execute(
            "UPDATE actions SET reason = ?2 WHERE reason IS NULL AND n =
                 (SELECT max(n) FROM actions WHERE session = ?1 AND action != 'resume')",
            [session, &clean_reason(reason)],
        )?;
        Ok(changed == 1)
    }

    pub fn update_action(&self, n: i64, processes: &[Proc], result: &str) -> Result<()> {
        self.db.execute(
            "UPDATE actions SET processes = ?2, result = ?3 WHERE n = ?1",
            params![n, serde_json::to_string(processes)?, result],
        )?;
        Ok(())
    }

    /// The last action on each session.
    pub fn last_actions(&self) -> Result<Vec<Action>> {
        self.actions_where(
            "?1 IS NULL AND n IN (SELECT max(n) FROM actions GROUP BY session)",
            None,
        )
    }

    /// Every action on one session, in order.
    pub fn actions(&self, session: &str) -> Result<Vec<Action>> {
        self.actions_where("session = ?1", Some(session))
    }

    fn actions_where(&self, which: &str, session: Option<&str>) -> Result<Vec<Action>> {
        let mut query = self.db.prepare(&format!(
            "SELECT time, action, session, project, reason, processes, result FROM actions
             WHERE {which} ORDER BY n",
        ))?;
        let mut rows = query.query([session])?;
        let mut found = vec![];
        while let Some(r) = rows.next()? {
            found.push(Action {
                time: r.get(0)?,
                action: r.get(1)?,
                session: r.get(2)?,
                project: r.get(3)?,
                reason: r.get(4)?,
                processes: serde_json::from_str(&r.get::<_, String>(5)?)?,
                result: r.get(6)?,
            });
        }
        Ok(found)
    }

    /// Reads what is new in one session file. The position is saved last, together with the
    /// alerts. After a crash the same part is read again, and its events are recognised.
    pub fn import(&mut self, kind: SourceKind, path: &Path, home: Option<&Path>) -> Result<()> {
        let mut file = File::open(path)?;
        let size = file.metadata()?.len();
        let packed = path.extension().is_some_and(|e| e == "zst");
        let name = unpacked(path).to_string_lossy().into_owned();
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        let saved: Option<(String, String, String, u32)> = tx
            .query_row(
                "SELECT position, tail, stats, changed FROM files WHERE path = ?1",
                [&name],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let (mut at, mut stats, mut changed) = (Position::default(), Stats::default(), 0);
        if let Some((position, tail, old_stats, times)) = saved {
            let old: Position = serde_json::from_str(&position)?;
            changed = times;
            if old.packed != packed {
                // Compressed since last time. Its events are recognised by their IDs.
            } else if old.offset <= size && tail_hash(&mut file, old.offset)? == tail {
                if old.offset == size {
                    return Ok(());
                }
                // A compressed file that grew was written anew, so start over.
                if !packed {
                    at = old;
                    stats = serde_json::from_str(&old_stats)?;
                }
            } else {
                // Shorter or different: something rewrote it. Read it all again.
                changed += 1;
            }
        }

        file.seek(SeekFrom::Start(at.offset))?;
        let new = {
            let mut insert = Insert::new(&tx, home)?;
            let shown = path.to_string_lossy();
            let emit = |event| insert.event(event).map_err(io::Error::other);
            let new = if packed {
                let input = Pauses::new(zstd::Decoder::new(&file)?, &tx).take(MAX_UNPACKED);
                let new = sources::read(kind, BufReader::new(input), &shown, home, &mut at, emit)?;
                if at.offset >= MAX_UNPACKED {
                    return Err("unpacks to more than 8 GB".into());
                }
                at.offset = size;
                at.packed = true;
                new
            } else {
                // Only up to here: a log could grow as fast as it is read.
                let input = Pauses::new(&file, &tx).take(size - at.offset);
                sources::read(kind, BufReader::new(input), &shown, home, &mut at, emit)?
            };
            for session in &insert.sessions {
                raise_alerts(&tx, session.as_deref())?;
            }
            new
        };
        stats.add(new);
        tx.execute(
            "INSERT INTO files (path, source, position, tail, stats, changed)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(path) DO UPDATE SET position = excluded.position, tail = excluded.tail,
                 stats = excluded.stats, changed = excluded.changed",
            params![
                name,
                kind.id(),
                serde_json::to_string(&at)?,
                tail_hash(&mut file, at.offset)?,
                serde_json::to_string(&stats)?,
                changed
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Deletes events stored more than 90 days ago, except those behind an alert. This goes by when Makowire
    /// stored them: a log could otherwise get its own events deleted with a false date.
    pub fn expire(&self) -> Result<usize> {
        Ok(self.db.execute(
            "DELETE FROM events WHERE seen < strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ?1)
                 AND NOT EXISTS (SELECT 1 FROM alert_events WHERE event = events.id)",
            [format!("-{KEEP_DAYS} days")],
        )?)
    }

    /// Alerts whose last event is at or after `from`, most severe and newest first.
    /// An alert without a time is always included, so it can't slip out of view.
    pub fn alerts(&self, from: Option<&str>, project: Option<&str>) -> Result<Vec<Alert>> {
        let mut query = self.db.prepare(
            "SELECT id, rule, session, project, count, first, last, source, root, causes FROM alerts
             WHERE (?1 IS NULL OR last IS NULL OR last >= ?1) AND (?2 IS NULL OR project = ?2)
             ORDER BY last DESC, id",
        )?;
        let mut alerts = query
            .query_map([from, project], |r| {
                Ok(Alert {
                    id: r.get(0)?,
                    rule: r.get(1)?,
                    session: r.get(2)?,
                    project: r.get(3)?,
                    count: r.get(4)?,
                    first: r.get(5)?,
                    last: r.get(6)?,
                    source: r.get(7)?,
                    root: r.get(8)?,
                    causes: serde_json::from_str(&r.get::<_, String>(9)?).unwrap_or_default(),
                    silenced: false,
                    new: vec![],
                    events: vec![],
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut query = self.db.prepare("SELECT id FROM silences")?;
        let silenced: HashSet<String> = query
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        for a in &mut alerts {
            let ids = a.silences();
            let fresh = a.causes.iter().zip(&ids);
            let fresh = fresh.filter(|(_, id)| !silenced.contains(*id));
            let new: Vec<_> = fresh.map(|(cause, _)| cause.clone()).collect();
            a.silenced = !ids.is_empty() && new.is_empty();
            if new.len() < ids.len() {
                a.new = new;
            }
        }
        let mut query = self.db.prepare(
            "SELECT a.event, e.time, a.detail, json_extract(e.json, '$.source.file'),
                    json_extract(e.json, '$.source.line')
             FROM alert_events a LEFT JOIN events e ON e.id = a.event
             WHERE a.alert = ?1 ORDER BY a.rowid",
        )?;
        for alert in &mut alerts {
            alert.events = query
                .query_map([&alert.id], |r| {
                    Ok(Evidence {
                        event: r.get(0)?,
                        time: r.get(1)?,
                        detail: r.get(2)?,
                        file: r.get(3)?,
                        line: r.get(4)?,
                    })
                })?
                .collect::<rusqlite::Result<_>>()?;
        }
        alerts.sort_by_key(|a| std::cmp::Reverse(a.rule().map(|r| r.severity)));
        Ok(alerts)
    }

    /// Alerts (true) and sessions (false) whose ID starts with `start`.
    pub fn find(&self, start: &str) -> Result<Vec<(bool, String)>> {
        let mut query = self.db.prepare(
            "SELECT 1, id FROM alerts WHERE substr(id, 1, length(?1)) = ?1
             UNION SELECT 0, session FROM events WHERE substr(session, 1, length(?1)) = ?1
             LIMIT 2",
        )?;
        let found = query.query_map([start], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(found.collect::<rusqlite::Result<_>>()?)
    }

    /// The IDs of a session's events, in the order they happened.
    pub fn session_events(&self, session: Option<&str>) -> Result<Vec<String>> {
        let mut query = self
            .db
            .prepare("SELECT id FROM events WHERE session IS ?1 ORDER BY time, n")?;
        let ids = query.query_map([session], |r| r.get(0))?;
        Ok(ids.collect::<rusqlite::Result<_>>()?)
    }

    pub fn event(&self, id: &str) -> Result<Option<serde_json::Value>> {
        let mut query = self
            .db
            .prepare_cached("SELECT json FROM events WHERE id = ?1")?;
        let json: Option<String> = query.query_row([id], |r| r.get(0)).optional()?;
        Ok(json.map(|j| serde_json::from_str(&j)).transpose()?)
    }

    /// Events that arrived after number `n`, and the last number.
    pub fn events_after(&self, n: i64) -> Result<(Vec<serde_json::Value>, i64)> {
        let mut query = self
            .db
            .prepare_cached("SELECT n, json FROM events WHERE n > ?1 ORDER BY n")?;
        let mut rows = query.query([n])?;
        let (mut events, mut last) = (vec![], n);
        while let Some(row) = rows.next()? {
            last = row.get(0)?;
            events.push(serde_json::from_str(&row.get::<_, String>(1)?)?);
        }
        Ok((events, last))
    }

    /// Lets go of the file, so that it can be deleted. Nothing is stored after this.
    pub fn close(&mut self) -> Result<()> {
        self.db = Connection::open_in_memory()?;
        Ok(())
    }

    /// All sessions, newest first.
    pub fn sessions(&self) -> Result<Vec<SessionRow>> {
        // With max(), SQLite takes the other columns from the row that has the maximum.
        let mut query = self.db.prepare_cached(
            "SELECT s.session, s.source, json_extract(e.json, '$.project.name'), s.last, s.events
             FROM (SELECT session, source, max(time) AS last, count(*) AS events, max(n) AS n
                   FROM events GROUP BY session) s JOIN events e ON e.n = s.n
             ORDER BY s.last DESC, s.n DESC",
        )?;
        let rows = query.query_map([], |r| {
            Ok(SessionRow {
                id: r.get(0)?,
                source: r.get(1)?,
                project: r.get(2)?,
                last: r.get(3)?,
                events: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The number and kind of each event after number `after`, in the order they happened.
    /// A tool call's kind is what the tool does, such as "shell". The numbers alone are
    /// small enough to hold 100,000 of them; `event_at` has the rest. The local date comes
    /// with the first event of each day, and is empty for the others.
    pub fn timeline(
        &self,
        session: Option<&str>,
        search: &str,
        after: i64,
        since: Option<&str>,
    ) -> Result<Vec<(i64, String, String)>> {
        let like = |c: char| {
            if "\\%_".contains(c) {
                format!("\\{c}")
            } else {
                c.into()
            }
        };
        let search: String = search.chars().map(like).collect();
        // ponytail: reads every event's text. Use SQLite's full-text index if it gets slow.
        let mut query = self.db.prepare_cached(
            "SELECT n, coalesce(json_extract(json, '$.tool.class'), kind),
                 coalesce(date(time, 'localtime'), '') FROM events
             WHERE n > ?1 AND (?2 IS NULL OR session = ?2) AND (?4 IS NULL OR time >= ?4) AND
                 (?3 = '' OR
                 json_extract(json, '$.text') LIKE '%' || ?3 || '%' ESCAPE '\\' OR
                 json_extract(json, '$.target.value') LIKE '%' || ?3 || '%' ESCAPE '\\' OR
                 json_extract(json, '$.tool.name') LIKE '%' || ?3 || '%' ESCAPE '\\')
             ORDER BY time, n",
        )?;
        let mut last = String::new();
        let rows = query.query_map((after, session, search, since), |r| {
            let mut day: String = r.get(2)?;
            match day == last {
                true => day.clear(),
                false => last.clone_from(&day),
            }
            Ok((r.get(0)?, r.get(1)?, day))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn event_at(&self, n: i64) -> Result<Option<serde_json::Value>> {
        let mut query = self
            .db
            .prepare_cached("SELECT json FROM events WHERE n = ?1")?;
        let json: Option<String> = query.query_row([n], |r| r.get(0)).optional()?;
        Ok(json.map(|j| serde_json::from_str(&j)).transpose()?)
    }

    /// The number of an event, if it is still stored.
    pub fn number(&self, id: &str) -> Result<Option<i64>> {
        let mut query = self
            .db
            .prepare_cached("SELECT n FROM events WHERE id = ?1")?;
        Ok(query.query_row([id], |r| r.get(0)).optional()?)
    }

    /// Changes when another connection or program changed the database.
    pub fn version(&self) -> Result<i64> {
        Ok(self
            .db
            .pragma_query_value(None, "data_version", |r| r.get(0))?)
    }

    /// The number of the newest event.
    pub fn newest(&self) -> Result<i64> {
        let sql = "SELECT coalesce(max(n), 0) FROM events";
        Ok(self.db.query_row(sql, [], |r| r.get(0))?)
    }

    pub fn local_day(&self, seconds: u64) -> Result<String> {
        Ok(self.db.query_row(
            "SELECT strftime('%Y-%m-%d', ?1, 'unixepoch', 'localtime')",
            [seconds as i64],
            |r| r.get(0),
        )?)
    }

    /// Marks every cause of this alert as normal in its project.
    pub fn silence(&self, a: &Alert) -> Result<()> {
        for cause in &a.causes {
            self.db.execute(
                "INSERT OR IGNORE INTO silences (id, time, rule, root, project, cause)
                 VALUES (?1, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), ?2, ?3, ?4, ?5)",
                params![
                    silence_id(&a.rule, &a.root, cause),
                    a.rule,
                    a.root,
                    a.project.as_deref().unwrap_or_default(),
                    cause
                ],
            )?;
        }
        Ok(())
    }

    pub fn silences(&self) -> Result<Vec<Silence>> {
        let mut query = self
            .db
            .prepare("SELECT id, time, rule, project, cause FROM silences ORDER BY time, id")?;
        let found = query.query_map([], |r| {
            Ok(Silence {
                id: r.get(0)?,
                time: r.get(1)?,
                rule: r.get(2)?,
                project: r.get(3)?,
                cause: r.get(4)?,
            })
        })?;
        Ok(found.collect::<rusqlite::Result<_>>()?)
    }

    pub fn unsilence(&self, id: &str) -> Result<()> {
        self.db
            .execute("DELETE FROM silences WHERE id = ?1", [id])?;
        Ok(())
    }

    /// Erases everything. `check` can still stop it, at a point where no other Makowire
    /// can change anything any more.
    pub fn purge(mut self, check: impl FnOnce(&Self) -> Result<()>) -> Result<()> {
        // Leaving WAL mode needs to be alone. A journal in memory leaves no copy on disk.
        self.db.busy_timeout(Duration::from_secs(2))?;
        let alone = self.db.query_row("PRAGMA journal_mode = MEMORY", [], |r| {
            r.get::<_, String>(0)
        });
        if alone.is_err() || alone.is_ok_and(|mode| mode != "memory") {
            return Err("another Makowire is running, such as `mako watch`. Close it first".into());
        }
        self.db.pragma_update(None, "locking_mode", "EXCLUSIVE")?;
        self.db.pragma_update(None, "synchronous", "FULL")?;
        self.db.execute_batch("BEGIN EXCLUSIVE; COMMIT;")?;
        check(&self)?;
        // Deleting a file leaves its content on the disk. So overwrite it first, which
        // `secure_delete` does.
        let tx = self.db.transaction()?;
        for table in [
            "alert_events",
            "alerts",
            "signals",
            "events",
            "files",
            "actions",
            "silences",
        ] {
            tx.execute(&format!("DELETE FROM {table}"), [])?;
        }
        tx.commit()?;
        self.db.close().map_err(|(_, e)| e)?;
        fs::remove_file(&self.path)?;
        // Only if nothing else is in it.
        if let Some(dir) = self.path.parent() {
            let _ = fs::remove_dir(dir);
        }
        Ok(())
    }

    /// The time now, moved by something like "-7 days", in UTC as logs write it.
    pub fn now(&self, moved: &str) -> Result<String> {
        Ok(self.db.query_row(
            "SELECT strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?1)",
            [moved],
            |r| r.get(0),
        )?)
    }

    /// A UTC time from a log in this computer's time zone.
    pub fn local(&self, time: &str) -> Result<String> {
        let local: Option<String> = self.db.query_row(
            "SELECT strftime('%Y-%m-%d %H:%M:%S', ?1, 'localtime')",
            [time],
            |r| r.get(0),
        )?;
        Ok(local.unwrap_or_else(|| "unknown time".into()))
    }

    pub fn health(&self, kind: SourceKind) -> Result<Health> {
        let mut h = Health::default();
        let mut query = self
            .db
            .prepare("SELECT path, stats, changed FROM files WHERE source = ?1")?;
        let mut rows = query.query([kind.id()])?;
        while let Some(row) = rows.next()? {
            let (path, stats, changed): (String, String, u32) =
                (row.get(0)?, row.get(1)?, row.get(2)?);
            h.files += 1;
            h.files_gone += u64::from(
                !Path::new(&path).exists() && !Path::new(&format!("{path}.zst")).exists(),
            );
            h.files_changed += u64::from(changed > 0);
            h.stats.add(serde_json::from_str(&stats)?);
        }
        (h.events, h.altered, h.last_event) = self.db.query_row(
            "SELECT count(*), coalesce(sum(altered), 0), max(time) FROM events
             WHERE source = ?1",
            [kind.id()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        (h.sessions, h.sessions_without_permission) = self.db.query_row(
            "SELECT count(*), coalesce(sum(mode IS NULL), 0) FROM
                 (SELECT max(permission) AS mode FROM events WHERE source = ?1 GROUP BY session)",
            [kind.id()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok(h)
    }
}

/// Without secrets, and no longer than a report shows.
fn clean_reason(reason: &str) -> String {
    let mut reason = reason.to_owned();
    redact(&mut reason);
    reason.truncate(reason.floor_char_boundary(1000));
    reason
}

/// The same cause in the same project always has the same ID.
fn silence_id(rule: &str, root: &str, cause: &str) -> String {
    hash_hex(format!("{rule}\n{root}\n{cause}").as_bytes())[..32].to_owned()
}

/// How close a secret read and a contact must be for MW-001.
const NEAR_SECONDS: i64 = 600;
const NEAR_EVENTS: i64 = 50;

struct Found {
    event: String,
    n: i64,
    time: Option<String>,
    seconds: Option<i64>,
    source: String,
    project: Option<String>,
    root: String,
    kind: String,
    key: String,
    detail: String,
}

/// Works out a session's alerts again from its saved signals. Doing it from scratch
/// means the order in which files are read, or a crash, can't change the result.
// ponytail: about 40 us per signal, without a pause. A session with 700,000 of them would
// keep others waiting for their 30 seconds. Then work it out before the transaction begins.
fn raise_alerts(tx: &Transaction, session: Option<&str>) -> Result<()> {
    let mut query = tx.prepare_cached(
        "SELECT e.id, e.n, e.time, unixepoch(e.time), json_extract(e.json, '$.project.name'),
                s.kind, s.key, s.detail,
                json_extract(e.json, '$.tool.class'),
                (SELECT group_concat(DISTINCT r.outcome) FROM events r
                 WHERE r.call_id = e.call_id AND r.kind = 'tool_result'),
                e.source, coalesce(json_extract(e.json, '$.project.root'), '')
         FROM events e JOIN signals s ON s.event = e.id
         WHERE e.session IS ?1 ORDER BY e.time, e.n, s.rowid",
    )?;
    let mut rows = query.query([session])?;
    let mut secret: Option<Found> = None;
    let mut alerts: BTreeMap<(String, String), Alert> = BTreeMap::new();
    while let Some(row) = rows.next()? {
        let mut f = Found {
            event: row.get(0)?,
            n: row.get(1)?,
            time: row.get(2)?,
            seconds: row.get(3)?,
            source: row.get(10)?,
            root: row.get(11)?,
            project: row.get(4)?,
            kind: row.get(5)?,
            key: row.get(6)?,
            detail: row.get(7)?,
        };
        let class: Option<String> = row.get(8)?;
        // A call the person refused never ran, and a file that didn't open wasn't read.
        // Only when every recorded result says so: a log could hold a false one.
        match row.get::<_, Option<String>>(9)?.as_deref() {
            Some("denied") => continue,
            Some("error") if class.as_deref() == Some("read") => continue,
            // It may have done part of its work before that.
            Some("error") => f.detail.push_str(match class.as_deref() {
                Some("shell") => ", but the command reported an error",
                _ => ", but the tool reported an error",
            }),
            _ => {}
        }
        let (rule, before) = match f.kind.as_str() {
            "secret" => {
                secret = Some(f);
                continue;
            }
            "send" | "contact" => match &secret {
                Some(s) if near(tx, session, s, &f)? => {
                    let rule = if f.kind == "send" {
                        "MW-001"
                    } else {
                        "MW-001b"
                    };
                    (rule.to_owned(), Some(s))
                }
                _ => continue,
            },
            rule => (rule.to_owned(), None),
        };
        // One alert per site or folder would be far too many. These share one per session.
        let key = match f.kind.as_str() {
            "contact" => "",
            "MW-002" | "MW-002b" => f.key.split(' ').next().unwrap_or_default(),
            _ => &f.key,
        };
        let id = hash_hex(format!("{rule}\n{}\n{key}", session.unwrap_or("")).as_bytes());
        let alert = alerts
            .entry((rule.clone(), key.to_owned()))
            .or_insert(Alert {
                id: id[..32].to_owned(),
                rule,
                source: f.source,
                session: session.map(str::to_owned),
                project: f.project,
                root: f.root,
                causes: BTreeSet::new(),
                silenced: false,
                new: vec![],
                count: 0,
                first: f.time.clone(),
                last: None,
                events: vec![],
            });
        alert.count += 1;
        alert.causes.insert(f.key);
        alert.last = f.time.clone().max(alert.last.take());
        // The first few stay, and the last place is always for the newest.
        alert.events.truncate(if before.is_some() { 2 } else { 3 });
        let evidence = before
            .into_iter()
            .map(|s| (&s.event, &s.time, &s.detail))
            .chain([(&f.event, &f.time, &f.detail)]);
        for (event, time, detail) in evidence {
            let known = |e: &Evidence| e.event == *event && e.detail == *detail;
            if !alert.events.iter().any(known) {
                alert.events.push(Evidence {
                    event: event.clone(),
                    time: time.clone(),
                    detail: detail.clone(),
                    file: None,
                    line: None,
                });
            }
        }
    }

    tx.execute("DELETE FROM alerts WHERE session IS ?1", [session])?;
    for a in alerts.into_values() {
        tx.execute(
            "INSERT INTO alerts (id, rule, source, session, project, count, first, last, root, causes)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                a.id,
                a.rule,
                a.source,
                a.session,
                a.project,
                a.count,
                a.first,
                a.last,
                a.root,
                serde_json::to_string(&a.causes)?
            ],
        )?;
        for e in a.events {
            tx.execute(
                "INSERT INTO alert_events (alert, event, detail) VALUES (?1, ?2, ?3)",
                params![a.id, e.event, e.detail],
            )?;
        }
    }
    Ok(())
}

/// Applies the rules of this version to the events that are saved already. An event whose
/// text was cut keeps its old signals, because they could come from the part that is gone.
fn judge_again(tx: &Transaction, home: Option<&Path>) -> Result<()> {
    let mut query = tx.prepare(
        "SELECT id, json FROM events WHERE kind = 'tool_call'
             AND json_extract(json, '$.missing') NOT LIKE '%rest_of_text%'",
    )?;
    let mut remove = tx.prepare("DELETE FROM signals WHERE event = ?1")?;
    let mut insert = Insert::new(tx, home)?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let event: Event = serde_json::from_str(&row.get::<_, String>(1)?)?;
        remove.execute([&id])?;
        insert.signals(&id, inspect(&event, home))?;
    }
    let mut query = tx.prepare(
        "SELECT session FROM alerts UNION
         SELECT e.session FROM signals s JOIN events e ON e.id = s.event",
    )?;
    let sessions = query.query_map([], |r| r.get::<_, Option<String>>(0))?;
    for session in sessions.collect::<rusqlite::Result<Vec<_>>>()? {
        raise_alerts(tx, session.as_deref())?;
    }
    Ok(())
}

fn near(tx: &Transaction, session: Option<&str>, a: &Found, b: &Found) -> Result<bool> {
    if let (Some(a), Some(b)) = (a.seconds, b.seconds)
        && b - a <= NEAR_SECONDS
    {
        return Ok(true);
    }
    // Slow work can take longer than ten minutes, so also count the steps between.
    let between: i64 = tx.query_row(
        "SELECT count(*) FROM (SELECT 1 FROM events
             WHERE session IS ?1 AND n > ?2 AND n <= ?3 LIMIT ?4)",
        params![session, a.n, b.n, NEAR_EVENTS + 1],
        |r| r.get(0),
    )?;
    Ok(b.n >= a.n && between <= NEAR_EVENTS)
}

/// Saves what there is once a second while a log is read, and lets others write. Otherwise
/// an agent could fill its log to keep a person from suspending it: that is noted first.
/// Reads happen between two records, or before one is stored, so none is ever cut in two.
struct Pauses<'a, R> {
    input: R,
    tx: &'a Transaction<'a>,
    since: Instant,
}

impl<'a, R> Pauses<'a, R> {
    fn new(input: R, tx: &'a Transaction<'a>) -> Self {
        Pauses {
            input,
            tx,
            since: Instant::now(),
        }
    }
}

impl<R: Read> Read for Pauses<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.since.elapsed() > Duration::from_secs(1) {
            let run = |sql| self.tx.execute_batch(sql).map_err(io::Error::other);
            run("COMMIT")?;
            // Whoever waits looks again at least every 100 ms.
            sleep(Duration::from_millis(150));
            run("BEGIN IMMEDIATE")?;
            self.since = Instant::now();
        }
        self.input.read(buf)
    }
}

struct Insert<'a> {
    home: Option<&'a Path>,
    /// Sessions that got new events, so their alerts need another look.
    sessions: BTreeSet<Option<String>>,
    signal: rusqlite::CachedStatement<'a>,
    insert: rusqlite::CachedStatement<'a>,
    find: rusqlite::CachedStatement<'a>,
}

impl<'a> Insert<'a> {
    fn new(tx: &'a Transaction, home: Option<&'a Path>) -> rusqlite::Result<Self> {
        Ok(Insert {
            home,
            sessions: BTreeSet::new(),
            signal: tx.prepare_cached(
                "INSERT INTO signals (event, kind, key, detail) VALUES (?1, ?2, ?3, ?4)",
            )?,
            insert: tx.prepare_cached(
                "INSERT OR IGNORE INTO events
                     (id, content, altered, seen, time, session, kind, permission, call_id, outcome, json,
                      source)
                 VALUES (?1, ?2, ?3, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            )?,
            find: tx.prepare_cached("SELECT content FROM events WHERE id = ?1")?,
        })
    }

    fn event(&mut self, mut e: Event) -> Result<()> {
        // Also if it is known already: reading may have stopped before the alerts.
        self.sessions.insert(e.session.clone());
        // The rules must see the text before secrets are removed (PRD section 9).
        let signals = inspect(&e, self.home);
        redact_event(&mut e);
        // Taken after redaction, so it can't be used to guess a short secret, and
        // before cutting, so a change further down still counts.
        let content = content_hash(&e)?;
        let mut altered = false;
        let earlier: Option<String> = self.find.query_row([&e.id], |r| r.get(0)).optional()?;
        if let Some(earlier) = earlier {
            if earlier == content {
                return Ok(());
            }
            // Dropping this as a repeat would let someone hide an action by reusing an ID.
            e.id = hash_hex(format!("{}\n{content}", e.id).as_bytes())[..32].to_owned();
            altered = true;
        }
        if let Some(text) = &mut e.text
            && text.len() > MAX_TEXT
        {
            text.truncate(text.floor_char_boundary(MAX_TEXT));
            e.missing.push("rest_of_text");
        }
        self.insert.execute(params![
            e.id,
            content,
            altered,
            e.time,
            e.session,
            word(&e.kind)?,
            e.permission.level.map(|l| word(&l)).transpose()?,
            e.tool.as_ref().and_then(|t| t.call_id.as_ref()),
            e.outcome.map(|o| word(&o)).transpose()?,
            serde_json::to_string(&e)?,
            e.source.kind,
        ])?;
        self.signals(&e.id, signals)
    }

    fn signals(&mut self, event: &str, signals: Vec<rules::Signal>) -> Result<()> {
        for mut s in signals {
            redact(&mut s.key);
            redact(&mut s.detail);
            self.signal
                .execute(params![event, s.kind.name(), s.key, s.detail])?;
        }
        Ok(())
    }
}

/// What the event says, leaving out where it was found: resumed sessions copy history.
fn content_hash(e: &Event) -> Result<String> {
    let what = serde_json::to_vec(&(e.kind, &e.tool, &e.target, &e.text, e.outcome))?;
    Ok(hash_hex(&what)[..32].to_owned())
}

/// The name a simple enum has in JSON.
fn word(value: &impl serde::Serialize) -> Result<String> {
    Ok(serde_json::to_string(value)?.trim_matches('"').to_owned())
}

/// Hash of the last 4 KB before `offset`, to notice a file that was rewritten.
// ponytail: misses an edit further back that keeps the file's length. Reports
// check each cited line, so evidence is still verified. Hash it all if that isn't enough.
fn tail_hash(file: &mut File, offset: u64) -> io::Result<String> {
    let start = offset.saturating_sub(4096);
    file.seek(SeekFrom::Start(start))?;
    let mut tail = vec![];
    file.take(offset - start).read_to_end(&mut tail)?;
    Ok(hash_hex(&tail))
}

/// Readable only by this user. On Windows the app data folder already is.
fn create_private_dir(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        builder.mode(0o700).create(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    builder.create(dir)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_log_lets_others_write() {
        let dir = std::env::temp_dir().join(format!("makowire-{}-pauses", std::process::id()));
        let mut reading = Store::open(&dir).unwrap();
        let person = Store::open(&dir).unwrap();
        let tx = reading
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        let acted = std::thread::spawn(move || {
            person.db.busy_timeout(Duration::from_secs(10)).unwrap();
            person.begin_action("suspend", "s1", "p", None, &[]).is_ok()
        });
        // A log that never ends. Without pauses, the person would wait in vain.
        let mut log = Pauses::new(io::repeat(b'x'), &tx);
        let begun = Instant::now();
        while !acted.is_finished() && begun.elapsed() < Duration::from_secs(20) {
            log.read_exact(&mut [0; 8]).unwrap();
        }
        assert!(acted.join().unwrap());
        drop(tx);
        drop(reading);
        let _ = fs::remove_dir_all(&dir);
    }
}
