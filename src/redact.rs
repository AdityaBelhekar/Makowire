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
    (
        "gitlab-token",
        r"\b(?P<s>gl(?:pat|rt|dt|ft|ptt|oas|cbt)-[A-Za-z0-9_.-]{20,})",
    ),
    (
        "slack-token",
        r"\b(?P<s>xox[a-z]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,})",
    ),
    (
        "slack-webhook",
        r"hooks\.slack\.com/services/(?P<s>[A-Za-z0-9/_-]{20,})",
    ),
    (
        "discord-webhook",
        r"discord(?:app)?\.com/api/(?:v[0-9]+/)?webhooks/[0-9]+/(?P<s>[A-Za-z0-9_-]{30,})",
    ),
    (
        "api-key",
        r"\b(?P<s>figd_[A-Za-z0-9_-]{30,}|tskey-[a-z]+-[A-Za-z0-9-]{20,})",
    ),
    // Said in a chat. Needs a digit or sign, or "the password is wrong" would match.
    (
        "value",
        r"(?i)\bpass(?:word|code|phrase)\s+is:?\s+[\x22'`]?(?P<s>[^\s\x22'`]{3,}[0-9!@#$%^&*][^\s\x22'`]*|[^\s\x22'`]*[0-9!@#$%^&*][^\s\x22'`]{3,})",
    ),
    // Anthropic, OpenAI and others share this prefix.
    ("api-key", r"\b(?P<s>sk-[A-Za-z0-9_-]{20,})"),
    // Groq, xAI, Perplexity, Replicate, Linear, Notion, Supabase, Databricks, Mailgun,
    // Twilio, DigitalOcean, Vault, Shopify, Postman, Grafana, Doppler, Square.
    (
        "api-key",
        r"\b(?P<s>gsk_[A-Za-z0-9]{40,}|xai-[A-Za-z0-9]{40,}|pplx-[A-Za-z0-9]{32,}|r8_[A-Za-z0-9]{30,}|lin_api_[A-Za-z0-9]{32,}|ntn_[A-Za-z0-9]{40,}|sbp_[a-f0-9]{40}|dapi[a-f0-9]{32}|key-[a-f0-9]{32}|SK[a-f0-9]{32}|do[opr]_v1_[a-f0-9]{40,}|hv[sbr]\.[A-Za-z0-9_-]{24,}|shp(?:at|ca|pa|ss)_[A-Fa-f0-9]{32}|PMAK-[a-f0-9]{24}-[a-f0-9]{34}|gl(?:sa|c)_[A-Za-z0-9_+/=]{32,}|dp\.(?:pt|st|ct|sa|scim|audit)\.[A-Za-z0-9]{40,}|EAAA[A-Za-z0-9_-]{56,}|sq0[a-z]{3}-[A-Za-z0-9_-]{22,})",
    ),
    ("age-key", r"\b(?P<s>AGE-SECRET-KEY-1[A-Z0-9]{50,})"),
    (
        "azure-secret",
        r"\b(?P<s>[A-Za-z0-9_-]{3}[0-9]Q~[A-Za-z0-9_~.-]{31,34})",
    ),
    (
        "telegram-token",
        r"\b(?P<s>[0-9]{8,10}:AA[A-Za-z0-9_-]{32,34})\b",
    ),
    (
        "discord-token",
        r"\b(?P<s>[MNO][A-Za-z0-9_-]{23,27}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,})",
    ),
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
    // Up to the last "@", because passwords may hold "/" and "@". The first part must have
    // something other than digits, or the port in `localhost:3000/@vite` would match.
    (
        "url-password",
        r"://[^\s/:@'\x22]*:(?P<s>[0-9]*[^\s/@'\x220-9][^\s'\x22]*|[0-9]+)@",
    ),
    (
        "signed-url",
        r"(?i)[?&](?:X-Amz-Signature|X-Amz-Security-Token|X-Goog-Signature|signature|sig)=(?P<s>[^\s&'\x22]{16,})",
    ),
    (
        "cookie",
        r"(?i)\bcookie[\x22'\\]*\s*:\s*[\x22'\\]*(?P<s>[^\s=;'\x22{}]+=[^\r\n'\x22\\]{8,})",
    ),
    (
        "cookie",
        r"\bcurl\b[^\n|;]*?\s(?:-b|--cookie)[ =]?[\x22']?(?P<s>[^\s=\x22']+=[^\s\x22']{4,})",
    ),
    // `mysql -pSECRET` without a space, `sshpass -p SECRET` with one.
    (
        "password-option",
        r"\b(?:mysql|mysqldump|mysqladmin|mariadb)\b[^\n|;]*?\s-p[\x22']?(?P<s>[^\s\x22']{4,})",
    ),
    (
        "password-option",
        r"\b(?:sshpass|(?:docker|podman|registry)\s+login)\b[^\n|;]*?\s-p\s*[\x22']?(?P<s>[^\s\x22']{4,})",
    ),
    (
        "password-option",
        r"\bopenssl\b[^\n|;]*?\s-[kK]\s+[\x22']?(?P<s>[^\s\x22']{4,})",
    ),
    (
        "password-option",
        r"(?i)(?:\bpass|\s/password):[\x22']?(?P<s>[^\s\x22'\\]{4,})",
    ),
    (
        "password-option",
        r"(?i)\bnet\s+user\s+[^\s/]+\s+[\x22']?(?P<s>[^\s/*\x22'][^\s\x22']{3,})",
    ),
    (
        "password-option",
        r"(?i)\bConvertTo-SecureString\s+(?:-String\s+)?[\x22'](?P<s>[^\x22'\r\n]{4,})",
    ),
    // Capital letters, or `primary_key=...` in ordinary code would match.
    (
        "value",
        r"\b[A-Z][A-Z0-9_]*_KEY=[\x22']?(?P<s>[^\s\x22'$\\][^\s\x22'\\]{11,})",
    ),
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
const NAMED: &str = r"(?i)(?:password|passwd|passphrase|passcode|_pwd|;\s*pwd|_pass|_credentials?|secret|token|account[_-]?key|api[_-]?key|access[_-]?key|private[_-]?key|secret[_-]?key(?:[_-]base)?)[\x22'\\]*\s*(?:=>|:=|[:=]{1,3})\s*";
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
            // Done already. `[redacted]hunter2` is not: only this file writes a space there.
            if secret == "[redacted"
                || secret.starts_with("[redacted ")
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
            fake("figd_", 40),
            fake("tskey-auth-", 40),
            fake("my password is ", 14),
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
    fn removes_secrets_from_commands_and_newer_formats() {
        let (word, hex) = (fake("", 24), "0a1b2c3d".repeat(8));
        for text in [
            fake("gsk_", 52),
            fake("xai-", 80),
            fake("pplx-", 48),
            fake("r8_", 37),
            fake("lin_api_", 40),
            fake("ntn_", 46),
            fake("hvs.", 90),
            fake("glrt-", 20),
            fake("123456789:AA", 33),
            fake("abc8Q~", 34),
            format!("dop_v1_{hex}"),
            format!("dapi{}", &hex[..32]),
            format!("shpat_{}", &hex[..32]),
            format!("sbp_{}", &hex[..40]),
            format!("{}.{}.{}", fake("M", 23), fake("", 6), fake("", 38)),
            format!("AGE-SECRET-KEY-1{}", "Q9".repeat(29)),
            format!("export DB_PASS={word}"),
            format!("STRIPE_KEY={word}"),
            format!("Server=x;Uid=a;Pwd={word};"),
            format!("AccountName=a;AccountKey={word}=="),
            format!("mysql -uroot -p{word} shop"),
            format!("sshpass -p {word} ssh a@b"),
            format!("docker login -u a -p {word} r.example"),
            format!("cmdkey /add:h /user:a /pass:{word}"),
            format!("net user sam {word} /add"),
            format!("openssl enc -k {word}"),
            format!("ConvertTo-SecureString \"{word}\" -AsPlainText"),
            format!("curl -b session={word} https://a.example"),
            format!("https://b.example/f?sv=1&sig={word}"),
            format!("postgres://sam:ab/{word}@db.example/x"),
            format!("postgres://sam:ab@{word}@db.example/x"),
            format!("password=[redacted]{word}"),
        ] {
            let mut after = text.clone();
            assert_eq!(redact(&mut after), 1, "{text} -> {after}");
            assert!(
                !after.contains("Ab1Ab1") && !after.contains("0a1b2c"),
                "{after}"
            );
            assert_eq!(
                redact(&mut after),
                0,
                "second pass changes nothing: {after}"
            );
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
            "http://localhost:3000/@vite/client",
            "primary_key=products.identifier",
            "fetch(url, { credentials: 'include' })",
            "const cookie: { httpOnly: boolean }",
            "mysql -u root -p shop",
            "mkdir -p src/components",
            "STRIPE_KEY=$STRIPE_KEY_FROM_VAULT",
            "a basic understanding of the task-list-and-other-things",
            "git commit -m 'fix the token parser'",
        ] {
            let mut copy = text.to_owned();
            assert_eq!(redact(&mut copy), 0, "{copy}");
        }
    }
}
