//! The desktop app.
//!
//! The screens are web pages, and log text is not to be trusted. So they insert it as plain
//! text, and can only call the few functions here. Those that suspend, end or hide something
//! first ask in a window of the system itself, which the page can neither fill in nor press.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod notify;
mod question;

use makowire::act;
use makowire::process::{self, State as Running};
use makowire::read::{GAPS, Progress, Seen, read_new};
use makowire::report::{Report, describe};
use makowire::respond;
use makowire::rules::RULES;
use makowire::sources::SourceKind;
use makowire::store::{Alert, Result, Store, default_dir};
use makowire::text::{lines, one_line, safe_json};
use notify::News;
use question::ask;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Manager, RunEvent, State, WebviewUrl, WebviewWindowBuilder};
use tauri_plugin_dialog::DialogExt;

/// What the reading thread last found.
#[derive(Default)]
struct Read {
    rounds: u64,
    found: Vec<SourceKind>,
    failed: Vec<(SourceKind, String)>,
    /// Why reading stopped.
    problem: Option<String>,
    /// Why the last notification failed.
    silent: Option<String>,
}

struct App {
    store: Mutex<Store>,
    read: Mutex<Read>,
    progress: Progress,
    /// Held while the person answers a question, so that there is only ever one.
    asking: Mutex<()>,
    /// The one on the screen, so that exactly what the person looked through is saved.
    report: Mutex<Option<Shown>>,
    /// The alert whose notification was clicked, until the page has taken it.
    open: Mutex<Option<String>>,
}

#[derive(Clone)]
struct Shown {
    name: String,
    markdown: String,
    json: String,
}

/// Also after a panic elsewhere: what is inside is still whole.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

type Answer = std::result::Result<Value, String>;

fn answer(result: Result<Value>) -> Answer {
    result.map_err(|e| one_line(&e.to_string(), 300))
}

/// Small enough to ask every second: whether anything changed, and what is running.
#[tauri::command(async)]
fn pulse(app: State<App>) -> Answer {
    answer((|| {
        let store = lock(&app.store);
        let mut running = vec![];
        for s in respond::sessions(std::env::home_dir().as_deref())? {
            let state = match &s.process {
                Err(_) => "unmatched",
                Ok(p) if process::states(std::slice::from_ref(p))? == [Running::Frozen] => "frozen",
                Ok(_) => "running",
            };
            running.push(json!({ "id": s.id, "state": state, "why": s.process.err() }));
        }
        let mut suspended = vec![];
        for a in store.last_actions()? {
            let (frozen, moving) = act::state_now(&a)?;
            let escaped = frozen.is_empty() && a.action == "suspend" && a.result == "done";
            if !frozen.is_empty() || escaped && moving > 0 {
                suspended.push(json!({
                    "id": a.session, "project": one_line(&a.project, 30),
                    "since": store.local(&a.time)?, "frozen": frozen.len(), "running": moving,
                }));
            }
        }
        let read = lock(&app.read);
        Ok(json!({
            "version": store.version()?,
            "rounds": read.rounds.min(1),
            "done": app.progress.done.load(Relaxed),
            "total": app.progress.total.load(Relaxed),
            "problem": read.problem,
            "open": lock(&app.open).take(),
            "running": running,
            "suspended": suspended,
        }))
    })())
}

/// Alerts and sessions. `since` is as SQLite writes it, such as "-7 days".
#[tauri::command(async)]
fn overview(app: State<App>, since: Option<&str>) -> Answer {
    answer((|| {
        let store = lock(&app.store);
        let from = since.map(|s| store.now(s)).transpose()?;
        let all = store.alerts(from.as_deref(), None)?;
        let mut alerts = vec![];
        for a in all.iter().filter(|a| !a.silenced) {
            let Some(rule) = a.rule() else { continue };
            let mut events = vec![];
            for e in &a.events {
                events.push(json!({
                    "n": store.number(&e.event)?,
                    "time": store.local(e.time.as_deref().unwrap_or(""))?,
                    "detail": one_line(&e.detail, 400),
                }));
            }
            alerts.push(json!({
                "id": a.id, "rule": a.rule, "severity": rule.severity.name().to_lowercase(),
                "title": rule.title, "not_proven": rule.not_proven, "next_step": rule.next_step,
                "grouped": a.grouped(), "count": a.count, "session": a.session,
                "source": source_name(&a.source),
                "project": one_line(a.project.as_deref().unwrap_or("Unknown project"), 60),
                "last": store.local(a.last.as_deref().unwrap_or(""))?,
                "new": a.new.iter().map(|c| one_line(c, 200)).collect::<Vec<_>>(),
                "events": events,
            }));
        }
        let mut sessions = vec![];
        for s in store.sessions()? {
            sessions.push(json!({
                "id": s.id, "source": source_name(&s.source), "events": s.events,
                "project": one_line(s.project.as_deref().unwrap_or("Unknown project"), 60),
                "last": store.local(s.last.as_deref().unwrap_or(""))?,
            }));
        }
        let hidden = all.iter().filter(|a| a.silenced).count();
        let mut silences = vec![];
        for s in store.silences()? {
            let project = if s.project.is_empty() {
                "Unknown project"
            } else {
                &s.project
            };
            silences.push(json!({
                "id": s.id, "what": act::cause(&s.rule, &s.cause), "project": one_line(project, 60),
            }));
        }
        Ok(json!({
            "alerts": alerts, "hidden": hidden, "silences": silences, "sessions": sessions,
        }))
    })())
}

fn source_name(id: &str) -> &'static str {
    let kind = SourceKind::ALL.into_iter().find(|k| k.id() == id);
    kind.map_or("Unknown tool", SourceKind::name)
}

/// The number and kind of every event that fits, without its text. `since` as in `overview`.
#[tauri::command(async)]
fn timeline(
    app: State<App>,
    session: Option<&str>,
    search: &str,
    after: i64,
    since: Option<&str>,
) -> Answer {
    answer((|| {
        let store = lock(&app.store);
        let from = since.map(|s| store.now(s)).transpose()?;
        Ok(json!(store.timeline(
            session,
            search,
            after,
            from.as_deref()
        )?))
    })())
}

/// One line each for the events with these numbers.
#[tauri::command(async)]
fn rows(app: State<App>, numbers: Vec<i64>) -> Answer {
    answer((|| {
        let store = lock(&app.store);
        let mut rows = vec![];
        for n in numbers.into_iter().take(500) {
            let Some(e) = store.event_at(n)? else {
                continue;
            };
            let (what, detail) = describe(&e);
            rows.push(json!({
                "n": n,
                "time": store.local(e["time"].as_str().unwrap_or(""))?,
                "what": one_line(&what, 40),
                "detail": one_line(&detail, 300),
                "project": one_line(e["project"]["name"].as_str().unwrap_or(""), 40),
            }));
        }
        Ok(json!(rows))
    })())
}

/// The input of a tool call, field by field. Decoding brings hidden characters back, so each
/// part is made safe after it, not before.
fn fields(text: &str, most: usize) -> Option<Vec<(String, String)>> {
    let Ok(Value::Object(map)) = serde_json::from_str(text) else {
        return None;
    };
    let part = |(name, v): (String, Value)| {
        let v = match v {
            Value::String(s) => s,
            v => serde_json::to_string_pretty(&v).unwrap_or_default(),
        };
        (one_line(&name, 60), lines(&v, most))
    };
    Some(map.into_iter().map(part).collect::<Vec<_>>()).filter(|f| !f.is_empty())
}

#[tauri::command(async)]
fn event(app: State<App>, n: i64) -> Answer {
    const MOST: usize = 20_000;
    answer((|| {
        let store = lock(&app.store);
        let Some(e) = store.event_at(n)? else {
            return Err("This event is no longer stored.".into());
        };
        let (what, _) = describe(&e);
        let field = |v: &Value| v.as_str().map(|s| one_line(s, 400));
        let text = e["text"].as_str();
        let cut = text.is_some_and(|t| t.chars().nth(MOST).is_some());
        let file = field(&e["source"]["file"]);
        Ok(json!({
            "what": one_line(&what, 60),
            "text": text.map(|t| lines(t, MOST)),
            "fields": text.filter(|_| !cut).and_then(|t| fields(t, MOST)),
            "cut": cut,
            "facts": [
                ["Time", store.local(e["time"].as_str().unwrap_or(""))?],
                ["About", field(&e["target"]["value"])],
                ["Folder", field(&e["cwd"])],
                ["Permission mode", field(&e["permission"]["raw"])],
                ["Sub-agent", field(&e["agent"]).filter(|a| a != "main")],
                ["Secrets removed", e["redacted"].as_u64().filter(|n| *n > 0).map(|n| n.to_string())],
                ["Log file", file.map(|f| format!("{f}, line {}", e["source"]["line"]))],
            ],
        }))
    })())
}

#[tauri::command(async)]
fn sources(app: State<App>) -> Answer {
    answer((|| {
        // In the same order as `pulse`, or the two could wait for each other forever.
        let store = lock(&app.store);
        let read = lock(&app.read);
        let mut all = vec![];
        for kind in SourceKind::ALL {
            let h = store.health(kind)?;
            let failed = read.failed.iter().filter(|(k, _)| *k == kind);
            let failed: Vec<_> = failed.map(|(_, f)| one_line(f, 300)).collect();
            all.push(json!({
                "name": kind.name(), "found": read.found.contains(&kind), "failed": failed,
                "facts": [
                    ["Last event", store.local(h.last_event.as_deref().unwrap_or(""))?],
                    ["Sessions", h.sessions.to_string()],
                    ["Events", h.events.to_string()],
                    ["Records not understood", h.stats.not_understood().to_string()],
                    ["Log files that could not be read", failed.len().to_string()],
                    ["Log files changed after reading", h.files_changed.to_string()],
                    ["Log files since deleted", h.files_gone.to_string()],
                    ["Sessions without a known permission mode",
                     h.sessions_without_permission.to_string()],
                ],
            }));
        }
        let rules: Vec<_> = RULES.iter().map(|r| r.title).collect();
        let stored = one_line(&store.path.display().to_string(), 400);
        Ok(
            json!({ "sources": all, "gaps": GAPS, "rules": rules, "stored": stored, "silent": read.silent, "windows": cfg!(windows) }),
        )
    })())
}

/// Suspends or ends a session, if the person agrees. Null if they don't.
#[tauri::command(async)]
fn contain(handle: AppHandle, app: State<App>, id: &str, end: bool) -> Answer {
    answer((|| {
        let _one = app
            .asking
            .try_lock()
            .map_err(|_| "Answer the open question first.")?;
        // Never held while asking: the screens go on meanwhile.
        let Some(plan) = act::plan(&lock(&app.store), id, end)? else {
            return Ok(json!("It is suspended already."));
        };
        let (yes, did) = if end {
            ("End it", "Ended")
        } else {
            ("Suspend", "Suspended")
        };
        if !ask(&handle, plan.title(), &plan.text(), yes)? {
            return Ok(Value::Null);
        }
        Ok(json!(act::outcome(
            did,
            &plan.run(&lock(&app.store), None)?
        )))
    })())
}

/// Adds why a session was suspended or ended, for the report. Comes after the action, so that
/// nobody has to type first. It can't change a reason, so it needs no question.
#[tauri::command(async)]
fn explain(app: State<App>, id: &str, reason: &str) -> Answer {
    answer((|| {
        let reason = one_line(reason, 300);
        if reason.trim().is_empty() {
            return Err("Write a reason first.".into());
        }
        if !lock(&app.store).explain(id, reason.trim())? {
            return Err("This already has a reason.".into());
        }
        Ok(json!("The reason is saved. Reports show it."))
    })())
}

/// Undoes a suspend, so it needs no question.
#[tauri::command(async)]
fn resume(app: State<App>, id: &str) -> Answer {
    answer((|| {
        Ok(json!(act::outcome(
            "Resumed",
            &act::resume(&lock(&app.store), id)?
        )))
    })())
}

/// Marks what an alert is about as normal, if the person agrees. Null if they don't.
#[tauri::command(async)]
fn silence(handle: AppHandle, app: State<App>, id: &str) -> Answer {
    answer((|| {
        let _one = app
            .asking
            .try_lock()
            .map_err(|_| "Answer the open question first.")?;
        let all = lock(&app.store).alerts(None, None)?;
        let alert = act::pick(all, id, |a| &a.id)?.ok_or("This alert is no longer stored.")?;
        // More would not fit on a screen, and nobody should agree to what they can't see.
        if alert.causes.len() > 15 {
            let (n, id) = (alert.causes.len(), &alert.id[..8]);
            return Err(format!(
                "This alert has {n} causes, too many to show in a question. Use: mako silence {id}"
            )
            .into());
        }
        if !ask(
            &handle,
            act::SILENCE_TITLE,
            &act::silence_text(&alert),
            "Treat as normal",
        )? {
            return Ok(Value::Null);
        }
        lock(&app.store).silence(&alert)?;
        Ok(json!(
            "Marked as normal. You can undo it below the list of alerts."
        ))
    })())
}

/// Shows more, not less, so it needs no question.
#[tauri::command(async)]
fn unsilence(app: State<App>, id: &str) -> Answer {
    answer((|| {
        lock(&app.store).unsilence(id)?;
        Ok(json!("Shown again."))
    })())
}

/// A report to look through before saving it.
#[tauri::command(async)]
fn report(app: State<App>, id: &str) -> Answer {
    answer((|| {
        let store = lock(&app.store);
        let report = Report::new(&store, id)?;
        let short = id.chars().filter(char::is_ascii_alphanumeric).take(8);
        let shown = Shown {
            name: format!("makowire-report-{}.md", short.collect::<String>()),
            markdown: report.markdown(&store)?,
            json: safe_json(&report.json()?.to_string()) + "\n",
        };
        let text = lines(&shown.markdown, usize::MAX);
        *lock(&app.report) = Some(shown);
        Ok(json!(text))
    })())
}

/// Saves the report on the screen where the person says. Null if they don't.
#[tauri::command(async)]
fn save_report(handle: AppHandle, app: State<App>) -> Answer {
    answer((|| {
        let _one = app
            .asking
            .try_lock()
            .map_err(|_| "Answer the open question first.")?;
        let shown = lock(&app.report).clone().ok_or("Open the report first.")?;
        let window = handle
            .get_webview_window("main")
            .ok_or("the window is gone")?;
        let question = handle
            .dialog()
            .file()
            .set_parent(&window)
            .set_file_name(shown.name);
        let question = question
            .add_filter("Markdown", &["md"])
            .add_filter("JSON", &["json"]);
        let Some(path) = question.blocking_save_file() else {
            return Ok(Value::Null);
        };
        let path = path.into_path()?;
        let json = path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("json"));
        let text = if json { shown.json } else { shown.markdown };
        std::fs::write(&path, text).map_err(|e| format!("Can't save {}: {e}", path.display()))?;
        Ok(json!(format!(
            "Saved {}",
            one_line(&path.display().to_string(), 300)
        )))
    })())
}

/// Makes every address unknown to Windows' web component, so that no page can reach one. The
/// screens are part of the app and need none. Microsoft's own diagnostic data still gets out:
/// apps can't switch that off. The first line is what Tauri sets by default.
#[cfg(windows)]
const NO_ADDRESSES: &str = "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection \
    --host-resolver-rules=\"MAP * ~NOTFOUND\"";

/// Reads new log lines every second, until the app closes.
fn keep_reading(handle: &AppHandle, dir: &Path) -> Result<()> {
    let app = handle.state::<App>();
    let mut store = Store::open(dir)?;
    let (mut seen, mut news, mut last) = (Seen::new(), News::default(), None);
    for round in 0.. {
        let (found, failed) = read_new(&mut store, &mut seen, &app.progress);
        if round % 3600 == 0 {
            store.expire()?;
        }
        // Also what another copy, such as `mako scan`, read first.
        let newest = Some(store.newest()?);
        if newest != last {
            last = newest;
            news.add(store.alerts(None, None)?);
        }
        tell(handle, &news.take(Instant::now()), "");
        let mut read = lock(&app.read);
        (read.found, read.failed) = (found, failed);
        read.rounds += 1;
        drop(read);
        std::thread::sleep(Duration::from_secs(1));
    }
    Ok(())
}

/// Shows a notification. A click on it opens the first of these alerts.
fn tell(handle: &AppHandle, news: &[Alert], before: &str) {
    let Some((title, text)) = notify::words(news) else {
        return;
    };
    let (window, id) = (handle.clone(), news[0].id.clone());
    let shown = notify::show(&format!("{before}{title}"), &text, move || {
        *lock(&window.state::<App>().open) = Some(id.clone());
        if let Some(w) = window.get_webview_window("main") {
            let _ = w.unminimize();
            let _ = w.set_focus();
        }
    });
    lock(&handle.state::<App>().read).silent = shown.err().map(|e| one_line(&e, 200));
}

fn run() -> Result<()> {
    // `--demo` shows the same made-up sessions as `mako demo`, and reads nothing else.
    let demo = std::env::args().any(|a| a == "--demo");
    let temporary = std::env::temp_dir().join(format!("makowire-app-demo-{}", std::process::id()));
    let (dir, read, store) = if demo {
        std::fs::create_dir(&temporary)?;
        let read = Read {
            rounds: 1,
            found: SourceKind::ALL.to_vec(),
            ..Default::default()
        };
        (None, read, makowire::demo::store(&temporary)?)
    } else {
        let dir = default_dir()?;
        let store = Store::open(&dir)?;
        (Some(dir), Read::default(), store)
    };
    let title = if demo {
        "Makowire (made-up example)"
    } else {
        "Makowire"
    };
    let result = tauri::Builder::default()
        .manage(App {
            store: Mutex::new(store),
            read: Mutex::new(read),
            progress: Progress::default(),
            asking: Mutex::new(()),
            report: Mutex::new(None),
            open: Mutex::new(None),
        })
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            pulse,
            overview,
            timeline,
            rows,
            event,
            sources,
            contain,
            explain,
            resume,
            silence,
            unsilence,
            report,
            save_report
        ])
        .setup(move |app| {
            let window = WebviewWindowBuilder::new(app, "main", WebviewUrl::default());
            #[cfg(windows)]
            let window = window.additional_browser_args(NO_ADDRESSES);
            window
                .title(title)
                .inner_size(1240.0, 800.0)
                .min_inner_size(760.0, 480.0)
                // Leaves nothing from the logs in the web component's own folder.
                .incognito(true)
                // Nothing in a log can lead the window to another page.
                .on_navigation(|url| {
                    url.scheme() == "tauri" || url.host_str() == Some("tauri.localhost")
                })
                .build()?;
            let handle = app.handle().clone();
            std::thread::spawn(move || {
                let Some(dir) = dir else {
                    // An example of a notification too.
                    let all = lock(&handle.state::<App>().store).alerts(None, None);
                    return tell(&handle, &all.unwrap_or_default(), "Made-up example: ");
                };
                if let Err(e) = keep_reading(&handle, &dir) {
                    let problem = Some(one_line(&e.to_string(), 300));
                    lock(&handle.state::<App>().read).problem = problem;
                }
            });
            Ok(())
        })
        .build(tauri::generate_context!())?
        .run_return(|app, event| {
            if let RunEvent::Exit = event {
                let _ = lock(&app.state::<App>().store).close();
            }
        });
    if demo {
        let _ = std::fs::remove_dir_all(&temporary);
    }
    match result {
        0 => Ok(()),
        code => Err(format!("the window ended with code {code}").into()),
    }
}

fn main() {
    // Also what is loaded later comes from Windows' own folder only, never from the one the
    // app is in. See .cargo/config.toml for what is loaded before this.
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::LibraryLoader::*;
        // SAFETY: takes no pointers. It can only fail for flags that don't exist.
        unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) };
    }
    // WebKitGTK's quicker way to draw leaves the window empty on some graphics cards, and
    // always in WSL. This window doesn't need it. A value the person set stays.
    #[cfg(target_os = "linux")]
    if std::env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER").is_none() {
        // SAFETY: nothing else runs yet that could read the environment.
        unsafe { std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1") };
    }
    if let Err(e) = run() {
        let text = format!("Makowire can't start: {}", one_line(&e.to_string(), 300));
        eprintln!("{text}");
        rfd::MessageDialog::new()
            .set_title("Makowire")
            .set_level(rfd::MessageLevel::Error)
            .set_description(text)
            .show();
        std::process::exit(2);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn decoded_fields_have_no_hidden_characters() {
        let text = r#"{"command":"a\u202eb\u001b[31m\nc","n\u200b":{"x":"\u202e"},"timeout":5}"#;
        let found = super::fields(text, 100).unwrap();
        assert!(found.contains(&("command".into(), "a\u{FFFD}b\u{FFFD}[31m\nc".into())));
        assert!(found.contains(&("timeout".into(), "5".into())));
        let all = format!("{found:?}");
        assert!(
            !all.contains("u{202e}") && !all.contains("u{200b}"),
            "{all}"
        );
        assert_eq!(super::fields("plain words", 100), None);
        assert_eq!(super::fields("{}", 100), None);
    }

    /// Log text in these would run as code or become part of the page.
    #[test]
    fn screens_never_treat_text_as_html() {
        let ui = concat!(
            include_str!("../ui/app.js"),
            include_str!("../ui/index.html")
        );
        for bad in [
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "DOMParser",
            "createContextualFragment",
            "srcdoc",
            "eval(",
            "new Function",
            "http://",
            "https://",
        ] {
            assert!(!ui.contains(bad), "{bad}");
        }
    }
}
