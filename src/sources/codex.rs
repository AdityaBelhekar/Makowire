//! Codex session files (`~/.codex/sessions/**/rollout-*.jsonl`, often `.zst`).
//!
//! Newer versions run every tool from JavaScript passed to one tool, `exec`. The
//! commands are in that code; only some also get a tidy record of their own.

use super::*;

/// Kinds of `event_msg` that hold no action, or repeat a `response_item`.
const NOT_ACTIONS: &[&str] = &[
    "agent_message",
    "agent_reasoning",
    "agent_reasoning_raw_content",
    "context_compacted",
    "patch_apply_end",
    "task_complete",
    "task_started",
    "thread_settings_applied",
    "token_count",
    "turn_aborted",
    "user_message",
];

/// How many commands to remember while waiting for their repeats.
const REMEMBER: usize = 64;

pub fn files(home: Option<&Path>) -> io::Result<Vec<PathBuf>> {
    let base = base("CODEX_HOME", home, ".codex");
    let wanted = |name: &str| {
        name.starts_with("rollout-") && (name.ends_with(".jsonl") || name.ends_with(".jsonl.zst"))
    };
    let mut files = walk(&base.join("sessions"), wanted)?;
    match walk(&base.join("archived_sessions"), wanted) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        other => files.extend(other?),
    }
    // While a file is being compressed, both forms exist. One is enough.
    let plain: std::collections::HashSet<_> = files.iter().cloned().collect();
    files.retain(|f| f.extension().is_none_or(|e| e != "zst") || !plain.contains(&unpacked(f)));
    Ok(files)
}

/// The name a compressed file had before.
pub fn unpacked(path: &Path) -> PathBuf {
    match path.extension() {
        Some(e) if e == "zst" => path.with_extension(""),
        _ => path.to_owned(),
    }
}

pub(super) fn record(
    r: &Value,
    state: &mut State,
    home: Option<&Path>,
    stats: &mut Stats,
) -> Option<Record> {
    let p = &r["payload"];
    let kind = p["type"].as_str();
    let mut unknown = |group: &str| {
        stats.unknown(format!("{group}{}", kind.unwrap_or("(no type)")));
        None
    };
    let parts = match r["type"].as_str() {
        // A forked session also repeats the first one's header. Its own comes first.
        Some("session_meta") if state.session.is_some() => vec![],
        Some("session_meta") => {
            state.session = str_of(p, "id").or_else(|| str_of(p, "session_id"));
            state.version = str_of(p, "cli_version");
            state.cwd = str_of(p, "cwd");
            state.project = state.cwd.as_deref().map(|cwd| project(cwd, home));
            if p["thread_source"] == "subagent" || p["source"].is_object() {
                state.agent = state.session.clone();
            }
            vec![(0, Part::text(Kind::Session, Some("Session started".into())))]
        }
        Some("turn_context") => {
            state.cwd = str_of(p, "cwd").or(state.cwd.take());
            state.permission = permission(p);
            if state.project.is_none() {
                state.project = state.cwd.as_deref().map(|cwd| project(cwd, home));
            }
            vec![]
        }
        Some("compacted" | "token_usage_record" | "world_state") => vec![],
        Some("event_msg") => match kind {
            Some("item_completed") => match item(&p["item"], state) {
                Some(parts) => parts,
                None => {
                    let name = p["item"]["type"].as_str().unwrap_or("(no type)");
                    stats.unknown(format!("item/{name}"));
                    return None;
                }
            },
            Some("error") => vec![(0, Part::text(Kind::Error, str_of(p, "message")))],
            Some(k) if NOT_ACTIONS.contains(&k) => vec![],
            _ => return unknown("event_msg/"),
        },
        Some("response_item") => match kind {
            Some("message") => vec![(0, message(p, state))],
            Some("reasoning" | "configuration_update" | "additional_tools") => vec![],
            Some("custom_tool_call") if p["name"] == "exec" => code(p, state),
            Some("custom_tool_call") if p["name"] == "apply_patch" => patch(p),
            Some("custom_tool_call" | "function_call") => vec![(0, function(p, state))],
            Some("local_shell_call") => {
                let (command, shell) = command_line(&p["action"]["command"], state);
                let dir = str_of(&p["action"], "working_directory");
                let id = str_of(p, "call_id");
                vec![(0, shell_call("local_shell", command, shell, dir, id, state))]
            }
            Some("web_search_call") => {
                let text = p["action"].to_string();
                let target = first_host(&text).map(Target::Host);
                let tool = tool("web_search", ToolClass::Web, str_of(p, "id"));
                vec![(0, Part::call(tool, target, Some(text)))]
            }
            Some("custom_tool_call_output" | "function_call_output") => {
                let text = content_text(&p["output"]);
                // "Script completed" says the code ran, not that its commands worked.
                let failed = text
                    .as_deref()
                    .is_some_and(|t| t.starts_with("Script failed"));
                let outcome = failed.then_some(Outcome::Error);
                let part = Part {
                    missing: (!failed).then_some("outcome"),
                    ..Part::result(str_of(p, "call_id"), text, outcome)
                };
                vec![(0, part)]
            }
            _ => return unknown("response_item/"),
        },
        other => {
            stats.unknown(other.unwrap_or("(no type)").to_owned());
            return None;
        }
    };
    // Items carry IDs like "item-20" that repeat between sessions, so theirs aren't used.
    let id = match (r["type"].as_str(), str_of(p, "id"), r["ordinal"].as_u64()) {
        (Some("response_item"), Some(id), _) => Some(id),
        (_, _, Some(n)) => state.session.as_ref().map(|s| format!("{s}/{n}")),
        _ => None,
    };
    Some(Record {
        id,
        time: str_of(r, "timestamp"),
        session: state.session.clone(),
        agent: state.agent.clone(),
        version: state.version.clone(),
        cwd: state.cwd.clone(),
        parts,
    })
}

fn message(p: &Value, state: &mut State) -> Part {
    let text = content_text(&p["content"]);
    let kind = match p["role"].as_str() {
        Some("assistant") => Kind::Response,
        Some("user") => {
            let kinds = &p["internal_chat_message_metadata_passthrough"]["content_item_kinds"];
            match kinds.as_array() {
                Some(kinds) if kinds.iter().any(|k| k == "user.text") => Kind::Prompt,
                Some(kinds) if !kinds.is_empty() => Kind::Context,
                // Older versions don't say, but what they add starts with a tag or a title.
                _ => match text.as_deref().map(str::trim_start) {
                    Some(t) if t.starts_with('<') || t.starts_with("# AGENTS.md") => Kind::Context,
                    _ => Kind::Prompt,
                },
            }
        }
        _ => Kind::Context,
    };
    // Codex tells the model which shell it has. Take only its own word for it.
    if kind == Kind::Context
        && let Some((_, rest)) = text.as_deref().unwrap_or("").split_once("<shell>")
        && let Some((name, _)) = rest.split_once("</shell>")
    {
        state.shell = Some(shell_named(name));
    }
    Part::text(kind, text)
}

/// Tool calls made from code.
fn code(p: &Value, state: &mut State) -> Vec<(usize, Part)> {
    let call_id = str_of(p, "call_id");
    let code = str_of(p, "input").unwrap_or_default();
    let calls = js::calls(&code);
    // Code can reach a tool in ways the scanner doesn't follow, such as another name
    // for it. Then keep all of the code, so that nothing is hidden.
    let commands = calls.iter().filter(|c| c.name == "exec_command").count();
    let unclear = calls.is_empty() || code.matches("exec_command").count() > commands;
    let whole = unclear.then(|| {
        let part = Part {
            missing: Some("command"),
            ..Part::call(
                tool("exec", ToolClass::Other, call_id.clone()),
                None,
                Some(code.clone()),
            )
        };
        (calls.len(), part)
    });
    let mut parts: Vec<_> = calls
        .iter()
        .enumerate()
        // Codex records every applied change itself, with the exact files.
        .filter(|(_, c)| c.name != "apply_patch")
        .map(|(i, c)| {
            let id = call_id.clone();
            let part = match (classify(&c.name), c.field("cmd").or(c.field("command"))) {
                (ToolClass::Shell, Some(command)) => {
                    let shell = c.field("shell").map(shell_named);
                    let dir = c.field("workdir").map(str::to_owned);
                    shell_call(&c.name, Some(command.to_owned()), shell, dir, id, state)
                }
                (ToolClass::Shell, None) => Part {
                    // The code builds the command. Codex may still record it itself.
                    missing: Some("command"),
                    ..Part::call(
                        tool(&c.name, ToolClass::Other, id),
                        None,
                        Some(c.args.clone()),
                    )
                },
                (class, _) => other_call(&c.name, class, c.field("path"), c.args.clone(), id),
            };
            // What is typed into a running program can be a command too.
            let part = match c.field("chars").filter(|t| !t.trim().is_empty()) {
                Some(typed) if c.name == "write_stdin" => {
                    let id = call_id.clone();
                    shell_call(&c.name, Some(typed.to_owned()), None, None, id, state)
                }
                _ => part,
            };
            (i, part)
        })
        .collect();
    parts.extend(whole);
    parts
}

/// A tool called directly, with JSON arguments.
fn function(p: &Value, state: &mut State) -> Part {
    let mut name = str_of(p, "name").unwrap_or_default();
    if let Some(space) = str_of(p, "namespace").filter(|s| s.starts_with("mcp__")) {
        name = format!("{}__{name}", space.trim_end_matches('_'));
    }
    let raw = str_of(p, "arguments")
        .or_else(|| str_of(p, "input"))
        .unwrap_or_default();
    let args: Value = serde_json::from_str(&raw).unwrap_or_default();
    let id = str_of(p, "call_id");
    let class = classify(&name);
    if class == ToolClass::Shell {
        let command = ["cmd", "command"].iter().find(|k| !args[**k].is_null());
        if let Some(key) = command {
            let (command, mut shell) = command_line(&args[*key], state);
            if let Some(named) = args["shell"].as_str() {
                shell = Some(shell_named(named));
            }
            let dir = str_of(&args, "workdir");
            return shell_call(&name, command, shell, dir, id, state);
        }
    }
    let path = str_of(&args, "path").or_else(|| str_of(&args, "file_path"));
    other_call(&name, class, path.as_deref(), raw, id)
}

/// `*** Update File: src/a.ts` and the like.
fn patch(p: &Value) -> Vec<(usize, Part)> {
    let text = str_of(p, "input").unwrap_or_default();
    let file = |line: &str| {
        ["Add File: ", "Update File: ", "Delete File: ", "Move to: "]
            .iter()
            .find_map(|k| line.strip_prefix("*** ")?.strip_prefix(k))
            .map(|path| path.trim().to_owned())
    };
    let mut parts: Vec<(usize, Part)> = vec![];
    for line in text.lines() {
        if let Some(path) = file(line) {
            let tool = tool("apply_patch", ToolClass::Write, str_of(p, "call_id"));
            let part = Part::call(tool, Some(Target::File(path)), Some(String::new()));
            parts.push((parts.len(), part));
        } else if let Some((_, part)) = parts.last_mut()
            && let Some(text) = &mut part.text
        {
            text.push_str(line);
            text.push('\n');
        }
    }
    parts
}

/// What Codex records once something is done. None if the type is new.
fn item(i: &Value, state: &mut State) -> Option<Vec<(usize, Part)>> {
    let id = str_of(i, "id");
    let failed = match i["status"].as_str() {
        Some("declined") => Some(Outcome::Denied),
        Some("failed") => Some(Outcome::Error),
        _ => None,
    };
    let mut parts = vec![];
    match i["type"].as_str()? {
        "FileChange" => {
            for (path, change) in i["changes"].as_object().into_iter().flatten() {
                let text = str_of(change, "unified_diff").or_else(|| str_of(change, "content"));
                for path in [Some(path.clone()), str_of(change, "move_path")] {
                    let Some(path) = path else { continue };
                    let tool = tool("apply_patch", ToolClass::Write, id.clone());
                    parts.push(Part::call(tool, Some(Target::File(path)), text.clone()));
                }
            }
            if failed.is_some() {
                parts.push(Part::result(id, None, failed));
            }
        }
        "CommandExecution" => {
            let (command, shell) = command_line(&i["command"], state);
            let seen = command.as_deref().map(fingerprint);
            if let Some(at) = state.commands.iter().position(|c| Some(c) == seen.as_ref()) {
                state.commands.remove(at);
                return Some(vec![]);
            }
            let dir = str_of(i, "cwd");
            let outcome = failed.or_else(|| {
                i["exit_code"].as_i64().map(|code| match code {
                    0 => Outcome::Ok,
                    _ => Outcome::Error,
                })
            });
            let call = shell_call("exec_command", command, shell, dir, id.clone(), state);
            state.commands.pop(); // This is the repeat, so none will follow.
            parts.push(call);
            parts.push(Part::result(id, str_of(i, "aggregated_output"), outcome));
        }
        // Repeats of messages and calls that have a record of their own.
        "AgentMessage" | "ContextCompaction" | "Reasoning" | "UserMessage" | "WebSearch" => {}
        _ => return None,
    }
    Some(parts.into_iter().enumerate().collect())
}

fn shell_call(
    name: &str,
    command: Option<String>,
    shell: Option<Shell>,
    dir: Option<String>,
    call_id: Option<String>,
    state: &mut State,
) -> Part {
    if let Some(command) = &command {
        if state.commands.len() >= REMEMBER {
            state.commands.remove(0);
        }
        state.commands.push(fingerprint(command));
    }
    let cwd = dir.map(|dir| match &state.cwd {
        Some(cwd) if !(dir.starts_with(['/', '\\', '~']) || dir.contains(':')) => {
            format!("{cwd}/{dir}")
        }
        _ => dir,
    });
    let target = command.as_deref().and_then(first_host).map(Target::Host);
    let tool = Tool {
        shell: Some(shell.unwrap_or_else(|| default_shell(state))),
        ..tool(name, ToolClass::Shell, call_id)
    };
    Part {
        cwd,
        ..Part::call(tool, target, command)
    }
}

fn other_call(
    name: &str,
    class: ToolClass,
    path: Option<&str>,
    args: String,
    call_id: Option<String>,
) -> Part {
    let target = match class {
        ToolClass::Read | ToolClass::Write => path.map(|p| Target::File(p.to_owned())),
        ToolClass::Web => first_host(&args).map(Target::Host),
        _ => None,
    };
    Part::call(tool(name, class, call_id), target, Some(args))
}

fn tool(name: &str, class: ToolClass, call_id: Option<String>) -> Tool {
    Tool {
        name: Some(name.to_owned()),
        class: Some(class),
        server: mcp_server(name),
        shell: None,
        call_id,
    }
}

fn classify(name: &str) -> ToolClass {
    match name {
        "exec_command" | "shell" | "shell_command" | "local_shell" | "container.exec" => {
            ToolClass::Shell
        }
        "view_image" | "read_file" => ToolClass::Read,
        "web_search" => ToolClass::Web,
        "spawn_agent" | "send_input" => ToolClass::Agent,
        _ if name.starts_with("web__") => ToolClass::Web,
        _ if name.starts_with("mcp__") => ToolClass::Mcp,
        _ => ToolClass::Other,
    }
}

/// `["bash", "-lc", "ls"]` or plain text. A shell's own argument is the command.
fn command_line(command: &Value, state: &State) -> (Option<String>, Option<Shell>) {
    if let Some(text) = command.as_str() {
        return (Some(text.to_owned()), None);
    }
    let Some(words) = command.as_array() else {
        return (None, None);
    };
    let words: Vec<&str> = words.iter().filter_map(Value::as_str).collect();
    if let [program, .., option, script] = words[..]
        && matches!(
            option.to_lowercase().as_str(),
            "-c" | "-lc" | "-command" | "/c"
        )
    {
        return (Some(script.to_owned()), Some(shell_named(program)));
    }
    let quoted: Vec<String> = words
        .iter()
        .map(|w| {
            let plain = |c: char| c.is_ascii_alphanumeric() || "-_./:=@%+,\\~".contains(c);
            if !w.is_empty() && w.chars().all(plain) {
                (*w).to_owned()
            } else {
                format!("'{}'", w.replace('\'', "'\\''"))
            }
        })
        .collect();
    (Some(quoted.join(" ")), Some(default_shell(state)))
}

fn shell_named(name: &str) -> Shell {
    let name = name.to_lowercase();
    if name.contains("powershell") || name.contains("pwsh") {
        Shell::PowerShell
    } else {
        Shell::Posix
    }
}

/// Codex uses PowerShell on Windows unless told otherwise.
fn default_shell(state: &State) -> Shell {
    let windows = state
        .cwd
        .as_deref()
        .is_some_and(|c| c.as_bytes().get(1) == Some(&b':'));
    state.shell.unwrap_or(if windows {
        Shell::PowerShell
    } else {
        Shell::Posix
    })
}

fn fingerprint(command: &str) -> String {
    hash_hex(command.as_bytes())[..16].to_owned()
}

fn permission(p: &Value) -> Permission {
    let approval = p["approval_policy"].as_str();
    let sandbox = p["sandbox_policy"]["type"].as_str();
    let level = match (approval, sandbox) {
        (Some("never"), Some("danger-full-access")) => Some(Level::Off),
        (Some("never" | "on-failure"), Some(_)) => Some(Level::Auto),
        // Someone other than the person decides.
        (Some("untrusted" | "on-request"), _)
            if p["approvals_reviewer"]
                .as_str()
                .is_some_and(|r| r != "user") =>
        {
            Some(Level::Auto)
        }
        (Some("untrusted" | "on-request"), _) => Some(Level::Ask),
        _ => None,
    };
    let raw = approval.map(|a| format!("{a}, {}", sandbox.unwrap_or("sandbox not recorded")));
    Permission { level, raw }
}
