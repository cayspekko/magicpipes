# SEC-094 On Linux, an archive of a very deep served folder leaves files out and uses up the agent's file handles (and a test build aborts)

- **Severity**: Low (needs a folder more than about 1,000 levels deep inside a folder someone serves; a release build then leaves entries out of the download and holds the agent's file handles while it walks; only a test build aborts)
- **Status**: fixed after the audit (`91d1c00`), verified by the auditor on Linux and macOS 2026-12-07; the review is in `turns/after-audit/REVIEW-SEC-094.md`
- **Found**: after the audit, 2026-12-07, by CI: the first push of the merged branch to `main` (`e36ed29`) failed in "Test (ubuntu-24.04)". It is lead LR-35 (T05 review, U-4), which T06 tested on macOS only ("Linux allows about 2,000 levels and was not run").
- **Breaks**: ISO-Q5, ISO-Q6 · `CLAUDE.md` "Bound everything", "No panics on remote input" · CWE-674 (uncontrolled recursion), CWE-772 (a handle kept per level)
- **Attacker**: a visitor who may download a served folder as an archive (`?archive`), where that folder holds a tree deeper than about 1,000 levels. The visitor does not choose the depth: the tree has to be there (an unpacked archive, a checkout, a folder others write to).
- **Where**: `crates/magicpipes-cli/src/agent/serve/archive.rs`, `add` (at `e36ed29`, lines 131-161): it called itself once per folder level, and each level kept its folder open until the levels below it were done (`let real = opened.path;` moved only the path out of `opened`, so the handle stayed until the function returned, although the comment beside it says "Not kept open while walking the folders below").

## What happens

On Linux a folder can nest about 2,039 levels deep with one-letter names (macOS stops near 477, where none of this shows). Archiving such a folder at `e36ed29`:

- **A release build** (what people run), with the usual limit of 1,024 open files: the walk keeps one folder open per level, runs out of file handles near level 1,000, and skips what it can no longer open. The download ends normally and is missing everything below that depth, with nothing said to the visitor. While the walk runs the agent has no file handle left for anything else (new connections to local applications, other files it serves). With a limit of 65,536 the same build archives all 2,039 levels: the stack is not the limit in a release build.
- **A test build** (debug, larger stack frames): the 2 MiB stack of the blocking thread overflows and the process aborts. This is what CI saw.

## How to see it

```bash
cargo test --locked -p magicpipes-cli --bin magicpipes -- an_archive_of_the_deepest_folder_possible_fits_a_blocking_threads_stack
```

On Linux only. The auditor's runs (aarch64, static musl, in a local virtual machine, the binaries cross-built from `e36ed29`):

- debug build: `an archive 2039 folders deep: ExitStatus(unix_wait_status(134))`, "thread '<unknown>' has overflowed its stack", 3 of 3 runs;
- release build, 1,024 open files: the child exits 101 with `Ok(false)` (the archive was written without the deepest file);
- release build, 65,536 open files: passes.

Not measured: x86-64 (CI's machine, where the test build aborted or failed the same test: the job's log needs a sign-in and was not read), and the depth at which a release build's stack would give out.

## What it should do

Use stack and file handles that do not grow with the depth of the folder, and archive every entry it may serve.

## Fix

`91d1c00` (a fixer): `add` is a loop over a list of the folders being walked, kept on the heap. Each level keeps the folder's real path, its name in the archive and the names of its children still to add; the folder itself is closed before its children are walked. Entry order, what is skipped and the `open_servable` check for every entry are as before. No depth limit was added and the thread's stack is unchanged.

## Verification

The auditor, 2026-12-07, with the test unchanged:

- Linux (as above), `91d1c00`: the test passes in a debug build 3 of 3 runs and in a release build, both with 1,024 open files; all six suites pass once with 65,536 open files (core 55, server 354 / 3 ignored, CLI 70, `flood` 1, `e2e` 90 / 8, `trust` 126 / 11).
- macOS, `91d1c00`: clippy clean, `cargo deny check` passes, `cargo test --locked --workspace` passes (the same counts).
- The fixer showed the same on macOS by shrinking the test's stack to 256 KiB: aborts before, passes after (and at 64 KiB).

The test takes about 55 s on Linux in the virtual machine (it builds and walks 2,039 levels, and each level's path is resolved from the root), against about 7 s on macOS.
