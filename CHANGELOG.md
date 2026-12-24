# Changelog

The part about a version becomes the text of its release on GitHub.

## 0.1.0

The first release: `mako`, a command-line app that shows what Claude Code and Codex did on your computer, and points out what looks wrong. It runs only on your computer and makes no network connections.

**What it does**

- Reads the logs of Claude Code and Codex, and reads only what is new the next time.
- Alerts on five things: a secret read before contacting an outside site, destructive or blind commands, an agent changing its own rules, sessions without approval prompts, and credentials read outside the project.
- Shows what happened before and after an alert, and checks each line against the original log.
- Freezes, resumes or ends a running Claude Code session. Freezing and ending need your typed confirmation.
- Removes known formats of keys and passwords before it stores anything.

**Install**

Download the file for your computer below and unpack it. Open a terminal in the new folder and try it on made-up sessions:

| Computer | File | Run |
|---|---|---|
| Windows | `windows-x64.zip` | `.\mako.exe demo` |
| Mac with an M chip | `macos-apple-silicon.tar.gz` | `./mako demo` |
| Mac with an Intel chip | `macos-intel.tar.gz` | `./mako demo` |
| Linux, 64-bit Intel or AMD | `linux-x64.tar.gz` | `./mako demo` |

The files are not signed, so Windows or macOS may warn you. If macOS refuses to open it, run `xattr -d com.apple.quarantine mako makowire` in that folder. Do that only for a file you got from this page.

**Good to know**

- No alerts does not mean nothing went wrong. The README lists [what it can't see](https://github.com/AdityaBelhekar/Makowire#what-it-cant-see).
- Codex sessions can't be frozen, because Codex doesn't record which process they use.
- All tests pass on Windows, Linux and macOS, but nobody has used it on a real Mac yet.
- The desktop app is not part of this release. It's still being built.
