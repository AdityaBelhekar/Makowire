# Changelog

The part about a version becomes the text of its release on GitHub.

## 0.2.0-beta.4

A test version of the desktop app, with better alerts than [beta 3](https://github.com/AdityaBelhekar/Makowire/releases/tag/v0.2.0-beta.3), where you can read what the app does. Please try it and say what breaks. The finished version for the command line is still [0.1.0](https://github.com/AdityaBelhekar/Makowire/releases/tag/v0.1.0), and `mako` is in this version too.

**Fewer false alarms**

- A file now counts only when an inline script (`python -c`, `node -e` and the like) really opens, writes or copies it. Before, a script that edited a web page raised a High alert if the page contained the text `~/.aws/credentials`. This also finds some files that were missed, such as when a script opens them in a function.

**Clearer alerts**

- Each step of an alert keeps its reason, such as "read .aws/credentials", above the command.
- An alert always has its newest event, not only the first three. The steps show the date when the day changes.
- If a command reported an error, its step says so. The alert stays, because the command may have done part of its work.
- "Changed another project's rules" is now told apart from "Changed its own rules".
- Opening Makowire's own database no longer advises you to replace credentials.

**When you update**

- Alerts that are already saved are judged again, without the logs. This can take a few seconds, once.
- If you also use `mako`, take the one from this page. After the update, older versions, 0.1.0 included, can't open the database, and say so.
- On Linux, if you froze a session with 0.1.0, resume it before you update.

**Install the app**

| Computer | File |
|---|---|
| Windows 10 or 11 | `x64-setup.exe` |
| Any Mac, with an M or Intel chip | `universal.dmg`. Drag Makowire into Applications |
| Ubuntu 22.04, Debian 12, or newer | `amd64.deb` |
| Arch Linux | `arch-linux.tar.gz`. Unpack it, and run `makepkg -si` in that folder |

The other files are the command line, as in 0.1.0.

The app is not signed by Microsoft or Apple, so Windows and macOS warn you. On Windows, choose **More info**, then **Run anyway**. On a Mac, try to open it once, then go to **System Settings**, **Privacy & Security**, and choose **Open Anyway**. Do that only for a file you got from this page.

**Not tried yet**

- Nobody has used the app on their own Mac, or on an Ubuntu desktop. GitHub's computers only installed it and checked that it stays open.
- On Windows, the part that draws the window sends Microsoft diagnostic data about itself, and apps can't switch that off. `mako` doesn't use it.

## 0.2.0-beta.3

A test version of the desktop app. Please try it and say what breaks. The finished version for the command line is still [0.1.0](https://github.com/AdityaBelhekar/Makowire/releases/tag/v0.1.0), and `mako` is in this version too, with the same rules.

**The app**

- Shows every alert with what happened before and after it, and every session from start to finish, with search and filters.
- Freezes, resumes or ends a running Claude Code session. A window asks you before it freezes or ends one, and Enter alone never says yes.
- Saves a report, marks what is normal in a project, and notifies you about new alerts while it's open.
- Uses the same database as `mako`.

**Fixed since 0.1.0**

- On Linux, `mako resume` could not find a frozen session after the computer's clock was corrected, such as after sleep. If you froze a session with 0.1.0 on Linux, resume it before you update.

**Install the app**

| Computer | File |
|---|---|
| Windows 10 or 11 | `x64-setup.exe` |
| Any Mac, with an M or Intel chip | `universal.dmg`. Drag Makowire into Applications |
| Ubuntu 22.04, Debian 12, or newer | `amd64.deb` |
| Arch Linux | `arch-linux.tar.gz`. Unpack it, and run `makepkg -si` in that folder |

The other files are the command line, as in 0.1.0.

The app is not signed by Microsoft or Apple, so Windows and macOS warn you. On Windows, choose **More info**, then **Run anyway**. On a Mac, try to open it once, then go to **System Settings**, **Privacy & Security**, and choose **Open Anyway**. Do that only for a file you got from this page.

**Not tried yet**

- Nobody has used the app on their own Mac, or on an Ubuntu desktop. GitHub's computers only installed it and checked that it stays open.
- On Windows, the part that draws the window sends Microsoft diagnostic data about itself, and apps can't switch that off. `mako` doesn't use it.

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
