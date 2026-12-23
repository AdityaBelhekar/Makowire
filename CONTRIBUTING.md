# Contributing

Thanks for looking. Bug reports, new rules, support for more AI tools and better wording all help.

## Before anything else

**Never put real logs, keys, names or project paths in an issue, a test or a pull request.** Logs of AI tools hold prompts, file contents and passwords. Write a small made-up example that shows the same problem.

## Build and test

You need [Rust](https://rustup.rs) and a C compiler.

```sh
cargo run -- demo                               # see it work on made-up sessions
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt
```

A change is ready when all of these pass. For a harder run of the tests with damaged logs:

```sh
HOSTILE_ROUNDS=20000 cargo test --release --test hostile
```

## Where things are

| File | What it does |
|---|---|
| `src/sources/` | Reads the logs of one tool each, and turns them into events |
| `src/shell.rs` | Splits shell commands into programs, arguments, pipes and files |
| `src/rules.rs` | Decides what looks wrong |
| `src/redact.rs` | Removes known secret formats before anything is stored |
| `src/store.rs` | The database, and grouping findings into alerts |
| `src/respond.rs`, `src/process.rs` | Suspend, resume and stop |
| `src/main.rs` | The commands and what they print |

[PRD.md](PRD.md) explains why it works the way it does.

## Change or add a rule

1. Change `src/rules.rs`. A new rule also needs an entry in `RULES`, which says what the alert **doesn't** prove and what to do next.
2. Add commands that must raise it **and** harmless ones that must not to `tests/rules.rs`. The harmless ones matter more: people stop reading a tool that cries wolf.
3. Update the table in `README.md`.

## Add another AI tool

1. Write a reader in `src/sources/`. `codex.rs` is a good example.
2. Add it to `SourceKind` and its `ALL` list in `src/sources/mod.rs`. The compiler points at most of the other places.
3. Add a made-up log to `tests/samples/`, and tests for it.

A record the reader doesn't understand must be counted, never skipped silently.

## Good places to start

- A secret format that `src/redact.rs` misses.
- A harmless command that raises an alert, or a dangerous one that doesn't.
- A log record that `mako sources` counts as not understood.
- Trying Makowire on Linux or macOS and reporting what breaks.

## What won't be accepted

- Anything that makes a network connection. A test checks this.
- Anything that writes to the files of another tool.
- Suspending or stopping a session without a person confirming it.
- A secret in the code, even a made-up one that looks real. Tests put them together while they run.

Please open an issue before a large change, so that nobody works for nothing. By contributing, you agree that your work is under the [Apache License 2.0](LICENSE).
