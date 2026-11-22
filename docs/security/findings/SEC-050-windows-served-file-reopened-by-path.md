# SEC-050 Windows: a served file swapped for a link after the check is served from outside the folder

- **Severity**: Medium, by reading only (no Windows machine in this audit)
- **Status**: deferred: it can't be reproduced, nor a fix compiled or tested, without a Windows machine; for the owner (ledger). EXC-11 doesn't cover it as written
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

## Fix

## Verification
