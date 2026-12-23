//! Broken and hostile logs must never crash Makowire or keep it busy for long.
//! The random numbers are the same on every run, so a failure can be repeated.

use makowire::event::Shell;
use makowire::redact::{redact, redact_event};
use makowire::rules::inspect;
use makowire::shell::parse;
use makowire::sources::{Position, SourceKind, read};
use std::path::Path;
use std::time::{Duration, Instant};

const HOME: &str = "/home/sam";

struct Random(u64);

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % limit as u64) as usize
    }
}

/// More rounds: `HOSTILE_ROUNDS=200000 cargo test --release --test hostile`.
fn rounds(normal: usize) -> usize {
    let set = std::env::var("HOSTILE_ROUNDS").ok();
    set.and_then(|n| n.parse().ok()).unwrap_or(normal)
}

/// Everything that happens to a log on its way into the database.
fn process(kind: SourceKind, log: &[u8]) -> usize {
    let mut count = 0;
    let home = Some(Path::new(HOME));
    let mut at = Position::default();
    read(kind, log, "x", home, &mut at, |mut e| {
        inspect(&e, home);
        redact_event(&mut e);
        count += 1;
        Ok(())
    })
    .unwrap();
    count
}

/// A log of either kind in which an agent runs `command`.
fn with_command(kind: SourceKind, command: &str) -> Vec<u8> {
    let record = match kind {
        SourceKind::ClaudeCode => serde_json::json!({"type": "assistant", "uuid": "u",
            "cwd": "/home/sam/shop", "message": {"content": [{"type": "tool_use", "id": "t",
            "name": "Bash", "input": {"command": command}}]}}),
        SourceKind::Codex => serde_json::json!({"timestamp": "2026-12-24T00:00:00Z",
            "ordinal": 1, "type": "response_item", "payload": {"type": "custom_tool_call",
            "name": "exec", "input": command}}),
    };
    format!("{record}\n").into_bytes()
}

#[test]
fn damaged_logs_do_not_crash_it() {
    let samples: [(SourceKind, &[u8]); 2] = [
        (
            SourceKind::ClaudeCode,
            include_bytes!("samples/claude_code/basic.jsonl"),
        ),
        (
            SourceKind::Codex,
            include_bytes!("samples/codex/rollout-basic.jsonl"),
        ),
    ];
    let mut random = Random(0x9E37_79B9_7F4A_7C15);
    let mut events = 0;
    for _ in 0..rounds(300) {
        for (kind, sample) in samples {
            let mut log = sample.to_vec();
            for _ in 0..1 + random.below(8) {
                let (at, other) = (random.below(log.len()), random.below(log.len()));
                match random.below(5) {
                    0 => log[at] = random.below(256) as u8,
                    1 => log[at] = b"\"\\{}[]:,\n0"[random.below(10)],
                    2 => log.truncate(at.max(1)),
                    3 => log.swap(at, other),
                    _ => {
                        let part = log[at.min(other)..at.max(other)].to_vec();
                        let part = &part[..part.len().min(400)];
                        log.splice(at..at, part.iter().copied());
                    }
                }
            }
            events += process(kind, &log);
        }
    }
    assert!(events > 100, "the damage left nothing to test: {events}");
}

#[test]
fn an_impossible_time_does_not_hide_an_event() {
    for (time, kept) in [
        ("2026-12-24T00:00:00Z", true),
        ("1970-01-01T00:00:00Z", false),
        ("0000", false),
        ("", false),
        ("\u{e9}\u{e9}\u{e9}", false),
        ("20261224T000000Z", false),
    ] {
        for (kind, name) in [
            (SourceKind::ClaudeCode, "assistant"),
            (SourceKind::Codex, "response_item"),
        ] {
            let log = String::from_utf8(with_command(kind, "rm -rf /")).unwrap();
            let mut r: serde_json::Value = serde_json::from_str(&log).unwrap();
            assert_eq!(r["type"], name);
            r["timestamp"] = time.into();
            let mut seen = vec![];
            let log = format!("{r}\n");
            let at = &mut Position::default();
            read(kind, log.as_bytes(), "x", None, at, |e| {
                seen.push(e.time);
                Ok(())
            })
            .unwrap();
            assert!(!seen.is_empty());
            assert!(seen.iter().all(|t| t.is_some() == kept), "{time}: {seen:?}");
        }
    }
}

#[test]
fn strange_commands_do_not_crash_it() {
    const PARTS: &[&str] = &[
        "$(",
        ")",
        "`",
        "'",
        "\"",
        "\\",
        "|",
        "||",
        "&&",
        ";",
        "\n",
        " ",
        "<<EOF\n",
        "EOF\n",
        "<<",
        ">",
        ">>",
        "<(",
        "{",
        "}",
        "(",
        "@'\n",
        "\n'@",
        "@\"\n",
        "$",
        "${",
        "~",
        "~/",
        "..",
        "/",
        "*",
        "C:",
        "C:\\",
        "=",
        "-",
        "--",
        "#",
        "é",
        "\u{202e}",
        "\u{0}",
        "😀",
        "rm",
        "-rf",
        "curl",
        "-d",
        "@.env",
        "https://a.example/x",
        "http://[::1",
        "://",
        "sh",
        "bash",
        "-c",
        "sudo",
        "xargs",
        "git",
        "push",
        "--force",
        "dd",
        "of=/dev/sda",
        "python",
        "powershell",
        "-Command",
        "iex",
        "claude",
        "mcp",
        "add",
        "cd",
        "X=1",
        "tools.",
        "exec_command",
        "({",
        "cmd:",
        "})",
        "await ",
        "const a = ",
        "`${",
        "/*",
        "*/",
        "//",
        "password=",
        "sk-",
        "Bearer ",
    ];
    let mut random = Random(0xD1B5_4A32_D192_ED03);
    for _ in 0..rounds(4000) {
        let count = 1 + random.below(25);
        let mut text: String = (0..count)
            .map(|_| PARTS[random.below(PARTS.len())])
            .collect();
        for kind in SourceKind::ALL {
            process(kind, &with_command(kind, &text));
        }
        parse(&text, Shell::PowerShell);
        redact(&mut text);
    }
}

#[test]
fn huge_nonsense_does_not_keep_it_busy() {
    for part in [
        "(",
        "{",
        "[",
        "$(",
        "`",
        "'",
        "\"",
        "\\",
        "<<a\n",
        "<(",
        "|",
        ";",
        "\n",
        "&&",
        "a ",
        "$a",
        "a=",
        "x=1 ",
        "~/",
        "../",
        "*",
        "://",
        "http://",
        "https://a.b ",
        "tools.",
        "tools.a(",
        "tools.exec_command({cmd:\"",
        "${",
        "`${",
        "/*",
        "//",
        "@'\n",
        "bash -c \"",
        "sudo ",
        "eval ",
        "password=",
        "sk-",
        "Bearer ",
        "-----BEGIN PRIVATE KEY-----",
        "eyJ",
        "curl ",
        "curl -u ",
        "cd ..;",
        "rm -rf ",
        "é",
        "\u{0}",
    ] {
        let text = part.repeat(200_000 / part.len());
        for kind in SourceKind::ALL {
            let begun = Instant::now();
            process(kind, &with_command(kind, &text));
            let took = begun.elapsed();
            if std::env::var("HOSTILE_ROUNDS").is_ok() {
                println!("{:>8} ms  {kind:?} {part:?}", took.as_millis());
            }
            assert!(
                took < Duration::from_secs(20),
                "{took:?} for {kind:?} {part:?}"
            );
        }
    }
}
