//! Suspend, resume and stop, on harmless programs that these tests start themselves.

use makowire::process::{self, Act, Proc, State};
use makowire::respond::{is_claude, resume, sessions, stop, suspend};
use makowire::store::Store;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

/// Not a test, but the harmless program: it counts in a file, and may start another
/// one like itself. It ends by itself after a minute, whatever happens.
#[test]
#[ignore = "started by the other tests"]
fn dummy() {
    let Some(dir) = std::env::var_os("MAKOWIRE_DUMMY").map(PathBuf::from) else {
        return;
    };
    let level: u32 = std::env::var("MAKOWIRE_LEVEL").unwrap().parse().unwrap();
    let mut child = (level > 0).then(|| start(&dir, level - 1));
    let begun = Instant::now();
    let mut n = 0;
    while begun.elapsed() < Duration::from_secs(60) {
        n += 1;
        fs::write(dir.join(level.to_string()), n.to_string()).unwrap();
        sleep(Duration::from_millis(10));
    }
    if let Some(child) = &mut child {
        child.wait().unwrap();
    }
}

fn start(dir: &PathBuf, level: u32) -> Child {
    Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "dummy", "--ignored"])
        .env("MAKOWIRE_DUMMY", dir)
        .env("MAKOWIRE_LEVEL", level.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

/// A program, its child and its grandchild, all counting. Ended with the test.
struct Dummy {
    dir: PathBuf,
    child: Child,
    root: Proc,
}

impl Dummy {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("makowire-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let child = start(&dir, 2);
        wait(|| (0..3).all(|l| dir.join(l.to_string()).exists()));
        let all = process::list().unwrap();
        let root = all.into_iter().find(|p| p.pid == child.id()).unwrap();
        Dummy { dir, child, root }
    }
    fn family(&self) -> Vec<Proc> {
        let family = process::family(std::slice::from_ref(&self.root), &process::list().unwrap());
        assert!(family.len() >= 3, "{family:?}");
        family
    }
    fn counts(&self) -> Vec<String> {
        let read = |l: u32| fs::read_to_string(self.dir.join(l.to_string())).unwrap_or_default();
        (0..3).map(read).collect()
    }
    /// A busy computer can hold all of them up for a moment, so this looks again.
    fn all_move(&self) {
        wait(|| self.moving() == [true; 3]);
    }
    /// Which of the three are still counting.
    fn moving(&self) -> Vec<bool> {
        let before = self.counts();
        sleep(Duration::from_millis(400));
        let after = self.counts();
        before.iter().zip(&after).map(|(a, b)| a != b).collect()
    }
}

impl Drop for Dummy {
    fn drop(&mut self) {
        let all = process::list().unwrap_or_default();
        for p in process::family(std::slice::from_ref(&self.root), &all) {
            let _ = process::act(&p, Act::End);
        }
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn wait(ready: impl Fn() -> bool) {
    let begun = Instant::now();
    while !ready() {
        assert!(begun.elapsed() < Duration::from_secs(20), "took too long");
        sleep(Duration::from_millis(20));
    }
}

fn ignore(_: &[Proc]) -> io::Result<()> {
    Ok(())
}

#[test]
fn suspend_freezes_everything_and_resume_continues_it() {
    let d = Dummy::new("suspend");
    let roots = [d.root.clone()];
    d.all_move();

    let mut saved = vec![];
    let report = suspend(&roots, |known| {
        // Written down before anything is frozen.
        if saved.is_empty() {
            assert!(!process::states(known)?.contains(&State::Frozen));
        }
        saved = known.to_vec();
        io::Result::Ok(())
    })
    .unwrap();
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert_eq!(report.done.len(), saved.len());
    assert_eq!(d.moving(), [false; 3]);

    // A second time must not need a second resume.
    suspend(&roots, ignore).unwrap();
    let report = resume(&saved).unwrap();
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert_eq!(report.done.len(), saved.len());
    d.all_move();
}

/// A start time counted back from the clock changes when the clock is corrected, such as after
/// a laptop slept. Then a frozen program could not be found again.
#[test]
#[cfg(target_os = "linux")]
fn start_times_do_not_depend_on_the_clock() {
    let d = Dummy::new("clock");
    let up = fs::read_to_string("/proc/uptime").unwrap();
    let up: f64 = up.split(' ').next().unwrap().parse().unwrap();
    assert!((d.root.start as f64 - up).abs() < 30.0, "{:?}", d.root);
}

#[test]
fn stop_ends_everything_also_when_frozen() {
    for freeze_first in [false, true] {
        let mut d = Dummy::new("stop");
        let family = d.family();
        if freeze_first {
            suspend(std::slice::from_ref(&d.root), ignore).unwrap();
        }
        // Someone has to notice that it ended, or Linux and Macs keep its entry.
        let report = stop(std::slice::from_ref(&d.root), ignore).unwrap();
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        assert_eq!(d.moving(), [false; 3]);
        d.child.wait().unwrap();
        let states = process::states(&family).unwrap();
        assert!(states.iter().all(|s| *s == State::Gone), "{states:?}");
    }
}

#[test]
fn a_reused_id_is_never_touched() {
    let d = Dummy::new("reused");
    // The same ID, but a program that started at another time.
    let mut other = d.root.clone();
    other.start -= 100;
    for act in [Act::Freeze, Act::End] {
        assert!(process::act(&other, act).is_err());
    }
    assert_eq!(process::states(&[other.clone()]).unwrap(), [State::Gone]);
    d.all_move();
}

#[test]
fn finds_a_session_only_when_certain() {
    if std::env::var_os("CLAUDE_CONFIG_DIR").is_some() {
        return;
    }
    let d = Dummy::new("find");
    let folder = d.dir.join(".claude/sessions");
    fs::create_dir_all(&folder).unwrap();
    let file = folder.join(format!("{}.json", d.root.pid));
    // On Windows `start` is exact. Elsewhere the session notes the time itself.
    let started = if cfg!(windows) {
        1
    } else {
        process::clock().unwrap() * 1000
    };
    let good = serde_json::json!({"pid": d.root.pid, "sessionId": "s1", "cwd": "/home/sam/shop-api",
        "procStart": d.root.start.to_string(), "startedAt": started, "status": "busy"});
    let find = |change: serde_json::Value| {
        let mut v = good.clone();
        for (k, x) in change.as_object().unwrap() {
            v[k] = x.clone();
        }
        fs::write(&file, v.to_string()).unwrap();
        sessions(Some(&d.dir)).unwrap()
    };

    let found = find(serde_json::json!({}));
    assert_eq!(found.len(), 1);
    assert!(found[0].process.as_ref().unwrap().is(&d.root));

    let reused = serde_json::json!({"procStart": (d.root.start - 1).to_string(),
        "startedAt": started.saturating_sub(60_000)});
    assert!(find(reused).is_empty());
    for unsure in [
        serde_json::json!({"procStart": null, "startedAt": null}),
        serde_json::json!({"pid": 1}),
        serde_json::json!({"pidDomain": "elsewhere:box"}),
    ] {
        assert!(find(unsure.clone())[0].process.is_err(), "{unsure}");
    }
    fs::write(&file, "{\"pid\":").unwrap();
    assert!(sessions(Some(&d.dir)).unwrap().is_empty());
}

#[test]
fn commands_refuse_without_a_person_and_keep_reminding() {
    let d = Dummy::new("commands");
    let claude = d.dir.join("claude");
    fs::create_dir_all(claude.join("sessions")).unwrap();
    let started = if cfg!(windows) {
        1
    } else {
        process::clock().unwrap() * 1000
    };
    let session = serde_json::json!({"pid": d.root.pid, "sessionId": "abcd-1234", "cwd": "/x/shop-api",
        "procStart": d.root.start.to_string(), "startedAt": started, "status": "busy"});
    fs::write(
        claude.join(format!("sessions/{}.json", d.root.pid)),
        session.to_string(),
    )
    .unwrap();
    let data = d.dir.join("data");
    let mako = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_mako"))
            .args(args)
            .env("MAKOWIRE_DIR", &data)
            .env("CLAUDE_CONFIG_DIR", &claude)
            .env("CODEX_HOME", d.dir.join("codex"))
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        (
            out.status.code().unwrap(),
            text(&out.stdout) + &text(&out.stderr),
        )
    };
    let (code, text) = mako(&[]);
    assert!(
        code == 0 && text.contains("abcd-123") && text.contains("shop-api"),
        "{text}"
    );
    for action in ["suspend", "stop"] {
        let (code, text) = mako(&[action, "abcd"]);
        assert!(code == 2 && text.contains("needs a person"), "{text}");
    }
    d.all_move();

    // As if Makowire had crashed right after freezing: the note still says "started".
    let family = d.family();
    let store = Store::open(&data).unwrap();
    store
        .begin_action("suspend", "abcd-1234", "shop-api", None, &family)
        .unwrap();
    drop(store);
    assert!(
        !mako(&["sources"]).1.contains("SUSPENDED"),
        "nothing is frozen yet"
    );
    suspend(std::slice::from_ref(&d.root), ignore).unwrap();
    for args in [&[][..], &["sources"], &["scan"], &["scan", "--json"]] {
        assert!(mako(args).1.contains("SUSPENDED"), "{args:?}");
    }
    assert_eq!(mako(&["resume", "abc"]).0, 2, "too short to be sure");
    let (code, text) = mako(&["resume", "abcd"]);
    assert!(code == 0 && text.contains("Resumed"), "{text}");
    d.all_move();
    assert!(!mako(&["sources"]).1.contains("SUSPENDED"));
}

#[test]
fn a_session_that_names_another_program_is_noticed() {
    let named = |name: &str| Proc {
        pid: 1,
        parent: 0,
        start: 0,
        name: name.into(),
    };
    for name in ["claude", "claude.exe", "node.exe", "2.1.355"] {
        assert!(is_claude(&named(name)), "{name}");
    }
    for name in ["explorer.exe", "firefox", "claude2", "", "nodes"] {
        assert!(!is_claude(&named(name)), "{name}");
    }
}
