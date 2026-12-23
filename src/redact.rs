//! Removes known secret formats before anything is stored or shown.
//!
//! This catches known key formats and obvious `password=` text. It does not
//! catch every secret, and nothing may claim that it does (PRD section 10).

use crate::event::{Event, Target};
use regex::Regex;
use std::sync::LazyLock;

/// What to look for. The group named `s` is the secret; the rest is kept.
const PATTERNS: &[(&str, &str)] = &[
    (
        "private-key",
        r"(?s)(?P<s>-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\z))",
    ),
    ("aws-key", r"\b(?P<s>(?:AKIA|ASIA)[A-Z0-9]{16})\b"),
    (
        "github-token",
        r"\b(?P<s>gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,})",
    ),
    ("gitlab-token", r"\b(?P<s>glpat-[A-Za-z0-9_.-]{20,})"),
    (
        "slack-token",
        r"\b(?P<s>xox[a-z]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,})",
    ),
    (
        "slack-webhook",
        r"hooks\.slack\.com/services/(?P<s>[A-Za-z0-9/_-]{20,})",
    ),
    // Anthropic, OpenAI and others share this prefix.
    ("api-key", r"\b(?P<s>sk-[A-Za-z0-9_-]{20,})"),
    (
        "stripe-key",
        r"\b(?P<s>[sr]k_(?:live|test)_[A-Za-z0-9]{10,}|whsec_[A-Za-z0-9]{20,})",
    ),
    (
        "google-key",
        r"\b(?P<s>AIza[A-Za-z0-9_-]{35}|ya29\.[A-Za-z0-9_-]{20,}|GOCSPX-[A-Za-z0-9_-]{20,})",
    ),
    (
        "package-token",
        r"\b(?P<s>npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_-]{50,}|dckr_pat_[A-Za-z0-9_-]{20,})",
    ),
    ("huggingface-token", r"\b(?P<s>hf_[A-Za-z0-9]{30,})"),
    (
        "sendgrid-key",
        r"\b(?P<s>SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})",
    ),
    (
        "jwt",
        r"\b(?P<s>eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*)",
    ),
    ("url-password", r"://[^\s/:@'\x22]*:(?P<s>[^\s/@'\x22]+)@"),
    (
        "auth-header",
        r"(?i)\bauthorization[\x22'\\]*\s*[:=]\s*[\x22'\\]*(?:(?:basic|bearer|token|digest)\s+)?(?P<s>[^\s\x22'\\]{6,})",
    ),
    (
        "bearer-token",
        r"(?i)\bbearer\s+(?P<s>[A-Za-z0-9._~+/=-]{20,})",
    ),
    (
        "curl-login",
        r"\bcurl\b[^\n|;]*?\s(?:-u|--user)[ =]?[\x22']?[^\s:\x22']+:(?P<s>[^\s\x22']+)",
    ),
    (
        "password-option",
        r"(?i)--[a-z-]*(?:password|passphrase|token|secret|api-?key)\s+[\x22']?(?P<s>[^\s\x22'\\-][^\s\x22'\\]{3,})",
    ),
];

/// `password = "..."`, `"api_key": "..."`, `DB_PASSWORD=...`, also inside JSON.
/// Three patterns because a quoted value may contain spaces.
const NAMED: &str = r"(?i)(?:password|passwd|passphrase|_pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|secret[_-]?key(?:[_-]base)?)[\x22'\\]*\s*(?:=>|:=|[:=]{1,3})\s*";
const VALUES: &[&str] = &[
    r"\\?\x22(?P<s>[^\x22\\\r\n]{4,})",
    r"\\?'(?P<s>[^'\\\r\n]{4,})",
    r"(?P<s>[^\s\x22'\\,;&]{4,})",
];

/// Values that are plainly code, such as `token: string`.
const NOT_SECRETS: &[&str] = &[
    "string",
    "str",
    "true",
    "false",
    "null",
    "none",
    "undefined",
    "number",
    "boolean",
    "required",
    "optional",
];

static RULES: LazyLock<Vec<(&str, Regex)>> = LazyLock::new(|| {
    let fixed = PATTERNS.iter().map(|(name, p)| (*name, (*p).to_owned()));
    let named = VALUES.iter().map(|v| ("value", format!("{NAMED}{v}")));
    fixed
        .chain(named)
        .map(|(name, p)| (name, Regex::new(&p).expect("built-in pattern")))
        .collect()
});

/// Replaces each secret with `[redacted <kind>]`. Returns how many there were.
pub fn redact(text: &mut String) -> u32 {
    let mut count = 0;
    for (name, rule) in RULES.iter() {
        let mut out = String::new();
        let mut done = 0;
        for found in rule.captures_iter(text) {
            let secret = &found["s"];
            if secret.starts_with("[redacted")
                || NOT_SECRETS.contains(&secret.to_lowercase().as_str())
            {
                continue;
            }
            let range = found.name("s").expect("every pattern has s").range();
            out.push_str(&text[done..range.start]);
            out.push_str("[redacted ");
            out.push_str(name);
            out.push(']');
            done = range.end;
            count += 1;
        }
        if done > 0 {
            out.push_str(&text[done..]);
            *text = out;
        }
    }
    count
}

/// Redacts every part of an event that comes from the log as free text.
pub fn redact_event(e: &mut Event) {
    let mut count = 0;
    let tool = e.tool.as_mut();
    let (name, server, call_id) = match tool {
        Some(t) => (t.name.as_mut(), t.server.as_mut(), t.call_id.as_mut()),
        None => (None, None, None),
    };
    let target = e.target.as_mut().map(|t| match t {
        Target::File(s) | Target::Host(s) => s,
    });
    for field in [
        e.text.as_mut(),
        target,
        e.cwd.as_mut(),
        e.time.as_mut(),
        e.session.as_mut(),
        Some(&mut e.agent),
        e.source.version.as_mut(),
        e.permission.raw.as_mut(),
        e.project.name.as_mut(),
        e.project.root.as_mut(),
        name,
        server,
        call_id,
    ]
    .into_iter()
    .flatten()
    {
        count += redact(field);
    }
    e.redacted += count;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Built at run time so no key-shaped text sits in the repository.
    fn fake(prefix: &str, len: usize) -> String {
        format!("{prefix}{}", "Ab1".repeat(len).get(..len).unwrap())
    }

    #[test]
    fn removes_known_formats_wherever_they_sit() {
        let secrets = [
            format!("AKIA{}", "Z9".repeat(8)),
            fake("ghp_", 36),
            fake("github_pat_", 40),
            fake("glpat-", 20),
            fake("xoxb-", 30),
            fake("sk-ant-api03-", 60),
            fake("sk-proj-", 40),
            fake("sk_live_", 24),
            fake("AIza", 35),
            fake("npm_", 36),
            fake("hf_", 34),
            format!("{}.{}.{}", fake("eyJ", 20), fake("eyJ", 30), fake("", 40)),
            format!(
                "-----BEGIN RSA PRIVATE {}-----\nMIIabc\n-----END RSA PRIVATE KEY-----",
                "KEY"
            ),
        ];
        for secret in &secrets {
            for around in ["{}", "x={} y", "say \"{}\", ok", "a\n{}\nb"] {
                let mut text = around.replace("{}", secret);
                assert!(redact(&mut text) >= 1, "missed {secret} in {around}");
                assert!(!text.contains(secret.as_str()), "{text}");
            }
        }
    }

    #[test]
    fn removes_named_values_and_keeps_the_rest() {
        for (before, after) in [
            (
                "DB_PASSWORD=hunter22 npm start",
                "DB_PASSWORD=[redacted value] npm start",
            ),
            (
                r#"{"api_key":"abc def","port":80}"#,
                r#"{"api_key":"[redacted value]","port":80}"#,
            ),
            (
                r#"{\"secret\": \"abcd1234\"}"#,
                r#"{\"secret\": \"[redacted value]\"}"#,
            ),
            ("password: 'two words'", "password: '[redacted value]'"),
            (
                "git clone https://sam:pw@host.example/x",
                "git clone https://sam:[redacted url-password]@host.example/x",
            ),
            (
                "curl -u sam:pw1 https://a.example",
                "curl -u sam:[redacted curl-login] https://a.example",
            ),
            (
                "login --token abcd1234 now",
                "login --token [redacted password-option] now",
            ),
            (
                "Authorization: Basic c2FtOnB3MTIz",
                "Authorization: Basic [redacted auth-header]",
            ),
        ] {
            let mut text = before.to_owned();
            assert_eq!(redact(&mut text), 1, "{before}");
            assert_eq!(text, after);
            assert_eq!(redact(&mut text), 0, "second pass changes nothing: {text}");
        }
    }

    #[test]
    fn leaves_ordinary_text_alone() {
        for text in [
            "max_tokens: 4096",
            "token: string",
            "cat .env | grep PORT",
            "https://example.com:8080/path",
            "PWD=/home/sam/shop-api",
            "a basic understanding of the task-list-and-other-things",
            "git commit -m 'fix the token parser'",
        ] {
            let mut copy = text.to_owned();
            assert_eq!(redact(&mut copy), 0, "{copy}");
        }
    }
}
