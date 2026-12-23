//! Claude Code session files (`~/.claude/projects/**/*.jsonl`).

use super::*;

/// Record types known to hold no action of their own. `api-request-blob` repeats
/// tool calls that also have a normal record, so reading it would count them twice.
const NOT_ACTIONS: &[&str] = &[
    "agent-name",
    "ai-title",
    "api-request",
    "api-request-blob",
    "api-request-route",
    "api-request-shape",
    "atis-latch",
    "bridge-session",
    "call-started",
    "cost-state",
    "custom-title",
    "data-flow-incomplete",
    "data-flow-records",
    "denial-counts",
    "derived-from",
    "file-history-delta",
    "file-history-snapshot",
    "frame-link",
    "last-prompt",
    "mode",
    "queue-operation",
    "relocated",
    "started",
    "summary",
    "tools-used",
];

pub fn files(home: Option<&Path>) -> io::Result<Vec<PathBuf>> {
    let top = base("CLAUDE_CONFIG_DIR", home, ".claude").join("projects");
    walk(&top, |name| name.ends_with(".jsonl"))
}

pub(super) fn record(
    r: &Value,
    state: &mut State,
    home: Option<&Path>,
    stats: &mut Stats,
) -> Option<Record> {
    if state.project.is_none()
        && let Some(cwd) = str_of(r, "cwd")
    {
        state.project = Some(project(&cwd, home));
    }
    // Only some records carry the mode, so the last value stays in force.
    if let Some(mode) = str_of(r, "permissionMode") {
        state.permission = permission(mode);
    }

    let parts = match r["type"].as_str() {
        Some("user") => user(r),
        Some("assistant") => assistant(r, stats),
        Some("system") => match r["subtype"].as_str() {
            Some("stop_hook_summary") => vec![],
            Some("api_error") => vec![(0, Part::text(Kind::Error, Some("API error".into())))],
            other => {
                let text = str_of(r, "content").or_else(|| other.map(str::to_owned));
                vec![(0, Part::text(Kind::Session, text))]
            }
        },
        // Prompts sent while the agent is busy are stored only here.
        Some("attachment") if r["attachment"]["type"] == "queued_command" => {
            let a = &r["attachment"];
            let person = match a["origin"]["kind"].as_str() {
                Some(kind) => kind == "human",
                None => a["commandMode"] == "prompt",
            };
            let kind = if person && a["isMeta"] != true {
                Kind::Prompt
            } else {
                Kind::Context
            };
            vec![(0, Part::text(kind, content_text(&a["prompt"])))]
        }
        Some("attachment") => vec![],
        Some(t) if NOT_ACTIONS.contains(&t) => vec![],
        other => {
            stats.unknown(other.unwrap_or("(no type)").to_owned());
            return None;
        }
    };
    Some(Record {
        id: str_of(r, "uuid"),
        time: str_of(r, "timestamp"),
        session: str_of(r, "sessionId"),
        agent: str_of(r, "agentId"),
        version: str_of(r, "version"),
        cwd: str_of(r, "cwd"),
        parts,
    })
}

fn user(r: &Value) -> Vec<(usize, Part)> {
    let content = &r["message"]["content"];
    let results: Vec<_> = blocks(content)
        .filter(|(_, b)| b["type"] == "tool_result")
        .map(|(i, b)| {
            let outcome = if r.get("toolDenialKind").is_some_and(|k| !k.is_null()) {
                Outcome::Denied
            } else if b["is_error"] == true {
                Outcome::Error
            } else {
                Outcome::Ok
            };
            let part = Part::result(
                str_of(b, "tool_use_id"),
                content_text(&b["content"]),
                Some(outcome),
            );
            (i, part)
        })
        .collect();
    if !results.is_empty() {
        return results;
    }
    // "user" records also carry reminders, summaries and messages from other agents.
    let injected = r["isMeta"] == true
        || r["isCompactSummary"] == true
        || r["origin"]["kind"].as_str().is_some_and(|k| k != "human");
    let kind = if injected {
        Kind::Context
    } else {
        Kind::Prompt
    };
    vec![(0, Part::text(kind, content_text(content)))]
}

fn assistant(r: &Value, stats: &mut Stats) -> Vec<(usize, Part)> {
    let content = &r["message"]["content"];
    let text_kind = if r["isApiErrorMessage"] == true {
        Kind::Error
    } else {
        Kind::Response
    };
    if content.is_string() {
        return vec![(0, Part::text(text_kind, content_text(content)))];
    }
    let mut parts = vec![];
    for (i, b) in blocks(content) {
        match b["type"].as_str() {
            Some("text") => parts.push((i, Part::text(text_kind, str_of(b, "text")))),
            Some("tool_use") => parts.push((i, tool_call(b))),
            // Makowire records actions, not the model's reasoning.
            Some("thinking" | "redacted_thinking") => {}
            other => {
                let name = format!("assistant/{}", other.unwrap_or("(no type)"));
                stats.unknown(name);
            }
        }
    }
    parts
}

fn blocks(content: &Value) -> impl Iterator<Item = (usize, &Value)> {
    content.as_array().into_iter().flatten().enumerate()
}

fn tool_call(b: &Value) -> Part {
    let input = &b["input"];
    let name = str_of(b, "name");
    let (class, shell) = classify(name.as_deref().unwrap_or(""));
    let text = match class {
        ToolClass::Shell => str_of(input, "command"),
        _ => None,
    }
    .or_else(|| (!input.is_null()).then(|| input.to_string()));
    let target = match class {
        ToolClass::Read | ToolClass::Write => ["file_path", "notebook_path", "path"]
            .iter()
            .find_map(|k| str_of(input, k))
            .map(Target::File),
        ToolClass::Web => str_of(input, "url")
            .and_then(|u| first_host(&u))
            .map(Target::Host),
        ToolClass::Shell => text.as_deref().and_then(first_host).map(Target::Host),
        _ => None,
    };
    let tool = Tool {
        server: name.as_deref().and_then(mcp_server),
        name,
        class: Some(class),
        shell,
        call_id: str_of(b, "id"),
    };
    Part::call(tool, target, text)
}

fn classify(name: &str) -> (ToolClass, Option<Shell>) {
    let class = match name {
        "PowerShell" => return (ToolClass::Shell, Some(Shell::PowerShell)),
        "Bash" | "Monitor" => return (ToolClass::Shell, Some(Shell::Posix)),
        // Glob is not here: it lists names and doesn't open files.
        "Read" | "Grep" | "NotebookRead" => ToolClass::Read,
        "Write" | "Edit" | "MultiEdit" | "NotebookEdit" => ToolClass::Write,
        "WebFetch" | "WebSearch" => ToolClass::Web,
        "Agent" | "Task" | "Workflow" => ToolClass::Agent,
        _ if name.starts_with("mcp__") => ToolClass::Mcp,
        _ => ToolClass::Other,
    };
    (class, None)
}

fn permission(raw: String) -> Permission {
    let level = match raw.as_str() {
        "default" | "plan" => Some(Level::Ask),
        "auto" | "acceptEdits" | "dontAsk" => Some(Level::Auto),
        "bypassPermissions" => Some(Level::Off),
        _ => None,
    };
    Permission {
        level,
        raw: Some(raw),
    }
}
