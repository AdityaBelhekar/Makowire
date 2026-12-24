//! What a person can do about a session or an alert, for the command line and the desktop
//! app alike. Each of these must ask the person first, with the text given here.

use crate::process::{self, Proc, State};
use crate::respond::{self, Report};
use crate::store::{Action, Alert, Result, Store};
use crate::text::one_line;
use std::fmt::Write;

/// What the logged processes of an action are doing now: which are frozen, and how many
/// are running. The real state counts, not what Makowire did last.
pub fn state_now(a: &Action) -> Result<(Vec<Proc>, usize)> {
    let states = process::states(&a.processes)?;
    let with = |want| {
        let pairs = a.processes.iter().zip(&states);
        pairs
            .filter(move |(_, s)| **s == want)
            .map(|(p, _)| p.clone())
    };
    Ok((with(State::Frozen).collect(), with(State::Running).count()))
}

/// Sessions that Makowire suspended, with what is still frozen of them.
pub fn frozen(store: &Store) -> Result<Vec<(Action, Vec<Proc>)>> {
    let mut found = vec![];
    for a in store.last_actions()? {
        let (procs, _) = state_now(&a)?;
        if !procs.is_empty() {
            found.push((a, procs));
        }
    }
    Ok(found)
}

/// The one item whose ID starts with `id`.
pub fn pick<T>(items: Vec<T>, id: &str, of: impl Fn(&T) -> &str) -> Result<Option<T>> {
    if id.len() < 4 {
        return Err("give at least 4 characters of the ID".into());
    }
    let mut found: Vec<T> = items
        .into_iter()
        .filter(|i| of(i).starts_with(id))
        .collect();
    // A whole ID means that one, also if another one begins with it.
    if found.iter().any(|i| of(i) == id) {
        found.retain(|i| of(i) == id);
    }
    if found.len() > 1 {
        let what = "more than one has an ID like that, so nothing was done. Give more of the ID. If two windows show the same session, close one first";
        return Err(what.into());
    }
    Ok(found.pop())
}

/// What suspending or ending a session would do. Nothing has happened yet.
#[derive(Debug)]
pub struct Plan {
    pub session: String,
    pub project: String,
    place: String,
    end: bool,
    /// The session's own process, and what is already known to be frozen.
    roots: Vec<Proc>,
    /// Those, and everything they started.
    family: Vec<Proc>,
    /// Whether its program is one that Claude Code runs as.
    expected: bool,
}

/// None if it is suspended already.
pub fn plan(store: &Store, id: &str, end: bool) -> Result<Option<Plan>> {
    let running = respond::sessions(std::env::home_dir().as_deref())?;
    let frozen = frozen(store)?;
    // An agent can fake a second one to get in the way. Say which programs they are, so
    // that a person can still act at once.
    let same: Vec<String> = running
        .iter()
        .filter(|s| s.id == id)
        .filter_map(|s| s.process.as_ref().ok())
        .map(|p| format!("{} {}", one_line(&p.name, 40), p.pid))
        .collect();
    if same.len() > 1 {
        return Err(format!(
            "{} programs claim to be this session, so nothing was done: {}. One may be fake. Close the wrong one first, or end the right one in your system's task manager",
            same.len(),
            same[..same.len().min(3)].join(", ")
        )
        .into());
    }
    let mut plan = if let Some(s) = pick(running, id, |s| &s.id)? {
        let root = s.process.map_err(|why| {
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
        Plan {
            session: s.id,
            project: one_line(s.project.as_deref().unwrap_or("(project unknown)"), 30),
            place: format!("{}, {}", one_line(&s.cwd, 60), one_line(&s.status, 20)),
            end,
            roots,
            family: vec![],
            expected,
        }
    } else if end && let Some((a, roots)) = pick(frozen, id, |(a, _)| &a.session)? {
        // Its own process has ended, but what it started may still be frozen.
        Plan {
            session: a.session,
            project: one_line(&a.project, 30),
            place: "only suspended leftovers".into(),
            end,
            roots,
            family: vec![],
            expected: true,
        }
    } else {
        return Err("no running Claude Code session has that ID. Codex sessions can't be suspended yet. See: mako".into());
    };
    plan.family = process::family(&plan.roots, &process::list()?);
    if plan.family.iter().any(|p| p.pid == std::process::id()) {
        return Err("Makowire was started by that session, and would freeze or end itself. Open it from outside the session. Nothing was done".into());
    }
    let states = process::states(&plan.family)?;
    if !end && states.iter().all(|s| *s != State::Running) {
        return Ok(None);
    }
    Ok(Some(plan))
}

impl Plan {
    pub fn title(&self) -> &'static str {
        if self.end {
            "End this session?"
        } else {
            "Suspend this session?"
        }
    }

    /// All a person should know before saying yes.
    pub fn text(&self) -> String {
        let mut o = String::new();
        // Writing to a String can't fail.
        let _ = self.write(&mut o);
        o
    }

    fn write(&self, o: &mut String) -> std::fmt::Result {
        writeln!(o, "Project: {} ({})", self.project, self.place)?;
        writeln!(o, "Session: {}", one_line(&self.session, 40))?;
        for (n, p) in self.family.iter().enumerate().take(12) {
            let what = ["Process: ", "Started: "].get(n).unwrap_or(&"");
            writeln!(o, "{what}{} {}", one_line(&p.name, 40), p.pid)?;
        }
        if self.family.len() > 12 {
            writeln!(o, "and {} more", self.family.len() - 12)?;
        }
        writeln!(o)?;
        // Any program of yours can write a session file that names another program.
        if !self.expected {
            writeln!(
                o,
                "CAREFUL: Claude Code normally runs as \"claude\" or \"node\"."
            )?;
            writeln!(
                o,
                "This doesn't, so the session may be faked to make you hit the"
            )?;
            writeln!(o, "wrong program.")?;
            writeln!(o)?;
        }
        if self.end {
            writeln!(o, "All of these end at once. Unsaved work is lost.")?;
            writeln!(o, "This can't be undone.")?;
        } else {
            writeln!(
                o,
                "All of these freeze until you resume them. After a long pause,"
            )?;
            writeln!(
                o,
                "the session may have lost its connection to the AI service."
            )?;
        }
        writeln!(o, "What it already did or sent can't be taken back.")
    }

    /// Does it, and records what really happened. Only after a person said yes.
    pub fn run(self, store: &Store, reason: Option<&str>) -> Result<Report> {
        // While the person was reading, it may have ended. `process` checks that again.
        let action = if self.end { "stop" } else { "suspend" };
        let n = store.begin_action(action, &self.session, &self.project, reason, &self.family)?;
        let mut all = self.family;
        let save = |known: &[Proc]| {
            all = known.to_vec();
            store.update_action(n, known, "started")
        };
        let result = if self.end {
            respond::stop(&self.roots, save)
        } else {
            respond::suspend(&self.roots, save)
        };
        record(store, n, &all, result)
    }
}

/// Lets a session that Makowire suspended continue.
pub fn resume(store: &Store, id: &str) -> Result<Report> {
    let Some((a, procs)) = pick(frozen(store)?, id, |(a, _)| &a.session)? else {
        return Err("no session with that ID was suspended by Makowire. See: mako".into());
    };
    let n = store.begin_action("resume", &a.session, &a.project, None, &procs)?;
    record(
        store,
        n,
        &procs,
        respond::resume(&procs).map_err(Into::into),
    )
}

fn record(store: &Store, n: i64, all: &[Proc], result: Result<Report>) -> Result<Report> {
    let text = match &result {
        Err(e) => format!("failed: {e}"),
        Ok(r) => match (r.done.len(), r.failed.len()) {
            (0, 0) => "nothing left to do".to_owned(),
            (_, 0) => "done".to_owned(),
            (done, failed) => format!("{done} done, {failed} failed"),
        },
    };
    store.update_action(n, all, &text)?;
    result
}

/// What to tell the person afterwards. `did` is such as "Suspended".
pub fn outcome(did: &str, r: &Report) -> String {
    let (done, failed) = (r.done.len(), r.failed.len());
    match (done, failed) {
        (0, 0) => "It had already ended.".into(),
        (_, 0) => format!("{did}. Checked: {done} of {done} processes."),
        _ => {
            let did = did.to_uppercase();
            let mut o = format!("NOT FULLY {did}: {done} processes done, {failed} failed.");
            for (p, why) in &r.failed {
                let (name, why) = (one_line(&p.name, 40), one_line(why, 100));
                let _ = write!(o, "\n  {name} {}: {why}", p.pid);
            }
            o
        }
    }
}

/// What a cause is, in words. The rule's title says the rest.
pub fn cause(rule: &str, cause: &str) -> String {
    let title = crate::rules::rule(rule).map_or("(unknown rule)", |r| r.title);
    match cause {
        "" => title.to_owned(),
        cause => format!("{title}: {}", one_line(cause, 100)),
    }
}

pub const SILENCE_TITLE: &str = "Treat this as normal from now on?";

/// All of its causes: nobody should agree to something they weren't shown.
pub fn silence_text(a: &Alert) -> String {
    let mut o = String::new();
    for c in &a.causes {
        let _ = writeln!(o, "{}", cause(&a.rule, c));
    }
    let _ = match &a.project {
        Some(name) => writeln!(
            o,
            "\nOnly in {} ({})",
            one_line(name, 30),
            one_line(&a.root, 100)
        ),
        None => writeln!(o, "\nIn EVERY session where the project isn't known."),
    };
    o + "It hides earlier and later alerts about exactly this. Nothing is deleted,\nand Makowire still says how many are hidden.\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_longer_id_does_not_get_in_the_way() {
        let pick = |id| pick(vec!["agent-1", "agent-12", "other"], id, |i| i);
        assert_eq!(pick("agent-1").unwrap(), Some("agent-1"));
        assert_eq!(pick("othe").unwrap(), Some("other"));
        assert!(pick("agent").is_err());
        assert!(pick("oth").is_err());
    }
}
