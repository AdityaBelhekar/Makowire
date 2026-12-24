//! Tells the person about new alerts, also while the window is out of sight.

use makowire::store::Alert;
use makowire::text::one_line;
use std::collections::HashMap;
#[cfg(not(windows))]
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// A session can set off alerts faster than anyone can read them.
const PAUSE: Duration = Duration::from_secs(20);

/// Which alerts the person hasn't been told about yet.
#[derive(Default)]
pub struct News {
    /// How many causes each alert had. None until the logs were read once: what was in
    /// there already is not news.
    known: Option<HashMap<String, usize>>,
    waiting: Vec<Alert>,
    told: Option<Instant>,
}

impl News {
    /// Takes note of what is new: an alert, or a further cause of one, such as another file.
    /// Not the same thing once more, what is silenced, or what is usually normal.
    pub fn add(&mut self, alerts: Vec<Alert>) {
        let first = self.known.is_none();
        let known = self.known.get_or_insert_default();
        for a in alerts {
            let before = known.insert(a.id.clone(), a.causes.len());
            if first || a.silenced || a.grouped() || before.is_some_and(|n| n >= a.causes.len()) {
                continue;
            }
            self.waiting.retain(|w| w.id != a.id);
            self.waiting.push(a);
        }
    }

    /// What to say now, most severe first. Empty if nothing is new or it was said just before.
    pub fn take(&mut self, now: Instant) -> Vec<Alert> {
        let early = self.told.is_some_and(|t| now.duration_since(t) < PAUSE);
        if early || self.waiting.is_empty() {
            return vec![];
        }
        self.told = Some(now);
        let mut news = std::mem::take(&mut self.waiting);
        news.sort_by_key(|a| std::cmp::Reverse(a.rule().map(|r| r.severity)));
        news
    }
}

/// The heading and the text. The system keeps notifications in a place of its own, and may
/// show them on a locked screen. So nothing from the log but the project's name.
pub fn words(news: &[Alert]) -> Option<(String, String)> {
    let first = news.first()?;
    let rule = first.rule()?;
    let project = one_line(first.project.as_deref().unwrap_or("Unknown project"), 60);
    let more = match news.len() {
        1 => String::new(),
        n => format!(", and {} more", n - 1),
    };
    Some((rule.title.to_owned(), format!("In {project}{more}")))
}

/// `clicked` is also called for a click in the notification centre, as long as the app runs.
#[cfg(windows)]
pub fn show(title: &str, text: &str, clicked: impl Fn() + Send + 'static) -> Result<(), String> {
    use tauri_winrt_notification::Toast;
    register()?;
    Toast::new(ID)
        .title(title)
        .text1(text)
        .on_activated(move |_| {
            clicked();
            Ok(())
        })
        .show()
        .map_err(|e| e.to_string())
}

#[cfg(any(windows, target_os = "macos"))]
const ID: &str = "dev.makowire.desktop";

/// Without a name in the registry, Windows drops the notifications and reports no error.
#[cfg(windows)]
fn register() -> Result<(), String> {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, REG_SZ, RegSetKeyValueW};
    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain([0]).collect() };
    let key = wide(&format!("Software\\Classes\\AppUserModelId\\{ID}"));
    let (field, name) = (wide("DisplayName"), wide("Makowire"));
    // SAFETY: the texts end with a zero, and the size is that of `name` in bytes.
    let result = unsafe {
        RegSetKeyValueW(
            HKEY_CURRENT_USER,
            key.as_ptr(),
            field.as_ptr(),
            REG_SZ,
            name.as_ptr().cast(),
            size_of_val(name.as_slice()) as u32,
        )
    };
    match result {
        0 => Ok(()),
        e => Err(format!("can't register the name (error {e})")),
    }
}

/// Any program can pose as the notification service of Linux and never answer. That must not
/// keep Makowire from reading, so this waits only a moment, in a thread of its own.
#[cfg(not(windows))]
pub fn show(title: &str, text: &str, clicked: impl Fn() + Send + 'static) -> Result<(), String> {
    use notify_rust::{Notification, NotificationResponse};
    // Linux desktops may read the text as HTML.
    let text = match cfg!(target_os = "macos") {
        true => text.to_owned(),
        false => text
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;"),
    };
    // Otherwise macOS asks the person where an app called "use_default" is.
    #[cfg(target_os = "macos")]
    let _ = notify_rust::set_application(ID); // Fails when it was set already.
    let mut notification = Notification::new();
    notification.appname("Makowire").summary(title).body(&text);
    // Linux only reports a click if there is an action with this name.
    notification.action("default", "Open");
    if UNANSWERED.swap(true, Ordering::Relaxed) {
        return Err("the system hasn't answered the one before".into());
    }
    let (send, answer) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let shown = notification.show();
        UNANSWERED.store(false, Ordering::Relaxed);
        let _ = send.send(shown.as_ref().map(|_| ()).map_err(|e| e.to_string()));
        // Waits until it is clicked or closed.
        let _ = shown.map(|s| {
            s.wait_for_response(move |r: &NotificationResponse| {
                if !matches!(r, NotificationResponse::Closed(_)) {
                    clicked();
                }
            })
        });
    });
    answer
        .recv_timeout(Duration::from_secs(2))
        .unwrap_or_else(|_| Err("the system doesn't answer".into()))
}

/// One is still on its way. So there is never more than one thread that hangs.
#[cfg(not(windows))]
static UNANSWERED: AtomicBool = AtomicBool::new(false);

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(id: &str, rule: &str, causes: &[&str]) -> Alert {
        Alert {
            id: id.into(),
            rule: rule.into(),
            source: "claude-code".into(),
            session: None,
            project: Some("shop\n<b>".into()),
            root: String::new(),
            causes: causes.iter().map(|c| c.to_string()).collect(),
            silenced: false,
            new: vec![],
            count: 1,
            first: None,
            last: None,
            events: vec![],
        }
    }

    #[test]
    fn tells_only_what_is_new() {
        let usual = makowire::rules::RULES
            .iter()
            .find(|r| r.grouped)
            .unwrap()
            .id;
        let (mut news, start) = (News::default(), Instant::now());
        let mut take = |alerts, seconds| {
            news.add(alerts);
            news.take(start + Duration::from_secs(seconds))
        };
        let old = alert("old", "MW-002b", &["/a"]);
        assert!(
            take(vec![old.clone()], 0).is_empty(),
            "it was there already"
        );
        assert!(take(vec![old.clone()], 1).is_empty(), "nothing happened");

        let silenced = Alert {
            silenced: true,
            ..alert("s", "MW-001", &["x"])
        };
        let again = Alert { count: 9, ..old };
        assert!(take(vec![silenced, again, alert("u", usual, &["x"])], 2).is_empty());

        // A further cause, but the second one has to wait. Then the most severe comes first.
        assert_eq!(
            take(vec![alert("old", "MW-002b", &["/a", "/b"])], 3).len(),
            1
        );
        assert!(take(vec![alert("m", "MW-002b", &["/c"])], 4).is_empty());
        assert!(take(vec![alert("h", "MW-001", &["/d"])], 5).is_empty());
        let both = take(vec![], 60);
        assert_eq!(
            both.iter().map(|a| &a.id[..]).collect::<Vec<_>>(),
            ["h", "m"]
        );
        assert!(take(vec![], 120).is_empty(), "said already");

        let (title, text) = words(&both).unwrap();
        assert_eq!(title, both[0].rule().unwrap().title);
        assert_eq!(
            text,
            format!("In {}, and 1 more", one_line("shop\n<b>", 60))
        );
    }
}
