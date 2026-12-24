# Makowire

See what AI coding tools did on your computer, and get told what looks wrong.

Makowire reads the logs that **Claude Code** and **Codex** already keep, checks them with five rules, and shows you the exact lines behind every alert. You can freeze a Claude Code session that worries you, look into it, and let it continue.

It makes no network connections, needs no account, and never changes another tool's files.

```text
$ mako demo
[!!] HIGH    Read a secret, then sent data to an outside site
     alert 1b090764  MW-001  Claude Code, shop-api, session 5b1f0c2e
     2026-12-23 19:19:42  read shop-api/.env
     2026-12-23 19:19:42  curl sends data to paste.example
     Not proven: Makowire can't tell whether the secret was in what was sent.
     Next: Check what was sent. Replace the secret if it could be in there.
     Evidence: mako report 1b090764   Normal here? mako silence 1b090764
```

## Install

Version 0.1 isn't released yet, so there is no download. Once it is, the [Releases page](https://github.com/AdityaBelhekar/Makowire/releases) will have one for Windows, macOS and Linux: unpack it, open a terminal in that folder and run `./mako`. The downloads won't be signed, so Windows and macOS will warn you.

Until then, you need [Rust](https://rustup.rs) and a C compiler:

```sh
cargo install --git https://github.com/AdityaBelhekar/Makowire makowire --locked
```

Both give you `mako`, and the same program as `makowire` in case another program on your computer is called `mako`.

## Use

```text
mako                 running sessions, recent alerts, source health
mako demo            try it on made-up sessions
mako scan            alerts from the last 7 days (--since 24h, 30d or all)
mako watch           print alerts as they happen
mako report <id>     what happened before and after an alert, or in a session
mako suspend <id>    freeze a session and everything it started
mako resume <id>     let it continue
mako stop <id>       end it for good
mako silence <id>    mark what caused an alert as normal in that project
mako sources         what Makowire can and can't see here
mako purge           erase everything Makowire has stored
mako feedback        rate your alerts, and save a file with counts only
```

The first scan reads all your logs, so it can take from seconds to minutes. Later ones read only what is new.

`scan`, `sources` and `report` print JSON with `--json`. `scan` ends with exit code 0 for no alerts, 1 for alerts, and 2 if something could not be read.

`suspend`, `stop`, `silence` and `purge` ask you to type a confirmation in a terminal, and refuse to run without one. No alert ever triggers an action by itself.

## The rules

| Rule | Alerts when an agent |
|---|---|
| MW-001 | read a secret file, then contacted an outside site. High if it sent data, otherwise one shared entry |
| MW-002 | ran a download without looking at it, erased a disk, force-pushed, deleted the main branch on the server, shut down Makowire or deleted its data, or deleted your whole project, home folder or drive. Medium for any other folder outside the project |
| MW-003 | changed its own rules: settings, hooks, MCP servers, or files such as `CLAUDE.md` |
| MW-004 | worked without approval prompts |
| MW-005 | read credentials outside the project, or had a tool print them, such as `gh auth token` |

An alert is a reason to look, not proof. Each one says what it does not prove.

## How it works

```mermaid
flowchart LR
    A[Claude Code logs] --> C[Read only what is new]
    B[Codex logs] --> C
    C --> D[Check the rules]
    D --> E[Remove known secrets]
    E --> F[(Local database)]
    F --> G[Alerts and reports]
    G --> H{You decide}
    H --> I[Suspend, resume or stop]
```

- **Commands are parsed, not searched for words.** Makowire follows pipes, variables, nested shells and `cd`, so `X=.env; cat $X` counts as reading a secret.
- **Evidence can be checked.** A report compares each line with the original log, and says if it changed or is gone.
- **Big logs are fine.** A made-up 190 MB log took 13 seconds and at most 15 MB of memory on a Windows laptop.
- **Logs are treated as hostile.** An agent can write anything into them, so the tests feed Makowire damaged and malicious ones.

It is written in Rust and stores its data in SQLite.

## What it can't see

**No alerts does not mean nothing went wrong.** The rules read the text in the logs, so these get past them:

- Commands that are encoded, put together from variables, nested very deeply, or hidden in a script the agent runs.
- Anything a tool did not log, and logs deleted before Makowire read them. It only reads while you run it.
- What MCP tools and web searches contact.
- The deletion of single named files outside the project.
- Codex actions whose code Makowire can't follow. They are kept, but the rules can't check them.
- Chats in a browser or phone app, and cloud sessions.

Also:

- A program running under your account can change the logs, Makowire's database, or fake a terminal. It can also fake a session, so check the program names before you confirm `suspend` or `stop`. Makowire warns if they look wrong.
- Codex sessions can't be suspended, because Codex doesn't record which process they use.
- Suspending can't take back what was already sent or deleted. A session may lose its connection during a long pause.

## Your data

Makowire keeps its own copy of what it reads in one database, which only your user account can open. `mako sources` shows where it is. Known formats of keys and passwords are removed before anything is stored. **That does not catch every secret**, so look through a report before you share it.

Events are deleted after 90 days. Alerts and their evidence stay until you run `mako purge`.

Set `MAKOWIRE_DIR` to keep the database somewhere else.

If the database is ever damaged, Makowire tells you and leaves the file alone. Rename it and scan again.

## Desktop app (early)

The next version has a window: alerts with what came before and after them, a searchable timeline of every session, and what Makowire can and can't see. Along the top runs the wire: every event hangs below it, and alerts stand on it as shark fins. It uses the same rules and database as the command line. You can suspend, resume or end a session and note why, mark an alert as normal, and save a report. Before it suspends, ends or hides something, it asks in a window of the system itself. New alerts also appear as a notification while the window is open or minimised. It names the project, but not the command or file. On Windows, the app stores its name for that in the registry, in `HKEY_CURRENT_USER\Software\Classes\AppUserModelId\dev.makowire.desktop`. It is not finished. It was tried on Windows 11 and on Arch Linux (in WSL), and not on macOS yet.

```
cd app
cargo run --release -- --demo    # made-up sessions
cargo run --release              # your own
```

To build the installer for Windows (in Git Bash), or the packages for Debian, Ubuntu and Arch Linux, with [Tauri's build tool](https://tauri.app) and Python:

```
cargo install tauri-cli --version 2.13.1 --locked
cd app
python ../scripts/licenses.py x86_64-pc-windows-msvc > target/THIRD-PARTY-LICENSES.txt    # or x86_64-unknown-linux-gnu
cargo tauri build --config installer.json -- --locked
```

The installer is not signed, so Windows warns about it. If WebView2 is missing, which is rare, the installer downloads it from Microsoft.

On Windows, the window is drawn by Microsoft's WebView2, which sends Microsoft diagnostic data about itself. [Apps can't switch that off](https://learn.microsoft.com/microsoft-edge/webview2/concepts/data-privacy). If you don't want it, use the command line.

## Status

Version 0.1 is not released yet. All tests pass on Windows 11 and on Arch Linux (in WSL). macOS is supported by the code, but the tests have not run there yet. The log formats it reads are not documented by their makers and can change at any time. `mako sources` shows how many records it did not understand.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Want to try Makowire for a few days and say what you think? See [TESTING.md](TESTING.md). Found a security problem? Please follow [SECURITY.md](SECURITY.md) instead of opening an issue.

## Licence

Copyright 2026 Aditya Belhekar. Free to use, change and share under the [Apache License 2.0](LICENSE).
