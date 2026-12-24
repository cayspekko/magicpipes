# SEC-050 Windows: a served file swapped for a link after the check is served from outside the folder

- **Severity**: Medium, by reading only (no Windows machine in this audit)
- **Status**: fixed on a Windows 11 machine on 2026-12-23, outside the audit: reproduced there first, then fixed and tested by the fix's author; not yet reviewed by the auditor, and not pushed. Before that: deferred, since it couldn't be reproduced, nor a fix compiled or tested, without a Windows machine; for the owner (ledger). EXC-11 doesn't cover it as written
- **Found**: T05, by the reviewer (candidate T05-R-3); the auditor read the lines
- **Breaks**: ISO-A2 · `CLAUDE.md` "Static file serving must stay inside the served root, including through symlinks" · ASVS 5.3.2 · CWE-367, CWE-59
- **Attacker**: another local user, or anyone who can write in the served folder, racing requests they make themselves
- **Where**: `crates/magicpipes-cli/src/platform.rs` `open_beneath` for Windows refuses a reparse point only in the last component (directories along the path follow junctions); `handle_path` returns `None` on Windows, so `agent/serve/mod.rs` `Opened::handle()` falls back to the path and the file is opened again by name, following links, and the handle that was checked is dropped

## What happens

On Unix the file that was checked is the file that is served (through `/proc/self/fd` or `/dev/fd`). On Windows the check and the serving are two opens by name, so a file replaced by a link between them is served from wherever the link points: any file the agent's user can read.

## How to see it

No test: `serve/mod.rs` `swapping_in_a_symlink_never_leaves_the_root` is `#[cfg(unix)]`. On Windows, the same test with a junction and a file symlink.

## What it should do

On Windows the response is read from the handle that was checked, and every component of the path is refused if it is a reparse point.

## Reproduced (Windows 11, 2026-12-23, as an ordinary user)

Both halves, each with a test that puts the swap where the finding says it lands:

- **A link on the way is followed.** With `site\away` a junction to a folder outside (any account
  can make one; a symlink to a file needs a privilege ordinary accounts don't have),
  `open_beneath(root, "away\b.txt")` opened the file outside: `a_junction_on_the_way_to_a_file_is_not_followed`
  failed with "a junction on the way was followed". So a junction put where a folder was, after
  the path was resolved, was enough: the second open wasn't even needed.
- **The name is opened again.** A file opened and checked, then renamed away with another put under
  its name, was answered with the other file's contents: `the_file_that_was_checked_is_the_one_served`
  failed with `"SWAPPED"` where `"fine"` was expected.

Not reproduced as a race: flipping a folder between itself and a junction while requesting a file
in it (`swapping_in_a_junction_never_leaves_the_root`) never read the outside file in 12 runs
before the fix. A swap is two renames on Windows, and both have to land between the check and the
open. Someone who can hold the agent at that point (an oplock on the folder, by reasoning; not
tried) wouldn't need luck, so the severity stays as it was.

## Fix

- `platform::open_beneath` for Windows walks the path as the Unix one does: the root is opened, then
  each name in the folder that is already open (`access::open_in`: `NtCreateFile` with that folder
  as its root directory and `FILE_OPEN_REPARSE_POINT`), and a junction or symlink at any step is
  refused. Nothing is looked up by path after the root.
- A file's contents are read from that handle. tower-http only opens names, and Windows has no
  name for an open file, so `agent/serve/checked.rs` gives it a file system of one file (its
  `Backend`): whatever name it asks for, it gets another handle on the open file. Ranges,
  conditions and `HEAD` remain tower-http's.
- Not changed: a folder is still listed by its path, on every system, with each entry checked
  through `open_servable` (ARCHITECTURE "The check can't be separated from the read"). A listing
  raced this way can show the size and date of a file outside under a name inside, never its
  contents, as on Unix.

## Verification

By the fix's author, on the same machine; the auditor has not looked at it.

- The two tests above pass, and the first also tries the root, a folder, names in another case,
  `..`, an absolute path and a missing name.
- `answers_from_the_open_file_are_those_for_its_name`: for 20 requests on each of two files (whole,
  `HEAD`, ranges that fit, don't fit and come in several parts, the four conditions, other
  methods), the answer from the open file equals tower-http's answer for the file's name: status,
  every header, every byte. The cases reach 200, 206, 304, 405, 412 and 416.
- The client's unit tests (128), and the `e2e` (98), `trust` (132) and `flood` (2) suites pass,
  which serve folders through a real server.
- Speed, release builds taking turns three times, 16 clients asking for a 6-byte file through a
  real server on one machine: 9,268 to 9,542 requests a second where it was 7,462 to 7,882 for a
  file at the top of the folder (one open fewer than before), and 7,492 to 7,912 where it was
  7,343 to 7,547 four folders down (the runs overlap). The cost is one open for each folder on the
  way: a test that archives a folder 2,048 deep went from under half a minute to 100 s, and now goes
  1,024 deep (20 s).
- Not tried: a symlink to a file (the last name; refused by the same check as a junction, which
  was tried), a second local account, an oplock, a network share or a drive that isn't NTFS.
