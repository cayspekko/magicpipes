# Review of `91d1c00` (SEC-094: the archive walk)

2026-12-07. An independent reviewer (a fresh subagent, Opus 5.5) read the commit and changed
nothing; this is its report, written here by the auditor, shortened only in layout. It ran on
macOS; the Linux runs are the auditor's (`findings/SEC-094-a-very-deep-folder-and-the-archive-walk.md`).

## Verdict: holds, with remarks

The new walk writes the same entries as the old recursion, in the same order, and its stack use
no longer grows with depth. It also ends a file handle kept per level, which the commit message
doesn't mention. One loop needs a race that someone keeps winning; it existed before this commit.
Test coverage of the walk is thin.

## 1. Equivalence (by reading `archive.rs:134-184`)

- **Order**: depth first, each folder's entry before its children. `entry()` writes the folder's
  entry before it returns its `Folder`, and `last_mut().children.next()` takes the children in
  sorted order, coming back to a parent's remaining children after `pop`: the same order as the
  old `for child in children { add(...)? }`.
- **Skips are unchanged**: a failed `symlink_metadata` (`:159`), a failed `open_servable`
  (`:161`), a symlink to a folder (`:167`), an unreadable folder, logged and skipped (`:172-177`),
  and names that aren't UTF-8 or that `servable_name` refuses (`:180`).
- **Containment**: every child still goes through `open_servable(root, path)`, built from
  `folder.real`, the canonical path, as before.
- **Errors**: `append_dir` and `append_data` failures still end the download through `?`.

## 2. Resources

- **Before**: `let real = opened.path;` moved only one field out, so the open handle on the folder
  stayed until the loop ended: one per level, about 2,039 on Linux, above the usual soft limit of
  1,024. Past that limit `open_servable` would fail and the rest would be skipped silently.
- **Now**: `entry` drops the handle when it returns, so none is held per level, and the comment
  at `:182` is true.
- **Per level** the walk keeps `real`, `name` and the remaining child names. The two paths grow
  with depth, so memory is quadratic in depth, but `canonicalize` keeps depth under the system's
  path limit: a few MB. The old code held about the same.
- **Stack**: flat with depth (`entry` and `open_servable` don't recurse, the tar calls are flat,
  dropping a `Vec<Folder>` is a loop). By reading, not measured.

## 3. Hostile input (by reading)

- No new panics: no indexing, `unwrap` or arithmetic on the input.
- **R-8, a loop through a swapped symlink (not new)**: folder symlinks aren't followed. A loop is
  possible only if someone who can write in the served folder swaps a folder for a symlink to an
  ancestor between `symlink_metadata` and `canonicalize`, and does it again at every level. `real`
  stays bounded, but `name` grows by one component per level with no cap. The old code would in
  the end have overflowed its stack; the new code runs on, held back only by the download's time
  and rate limits. A cap on the archive name's length or depth would close it.
- **R-9, a very wide folder (not new)**: the list of one folder's child names has no cap in an
  archive (listings stop at 5,000, `MAX_LISTED`).

## 4. Tests

Run with `MAGICPIPES_HOME` set to a scratch folder: `cargo test --locked -p magicpipes-cli --bin
magicpipes -- agent::serve --nocapture`, 21 passed (the deep-folder test printed `depth 477:
ExitStatus(unix_wait_status(0))`); `cargo test --locked -p magicpipes-cli --test e2e
static_files`, 1 passed. On macOS the deep-folder test reaches 477 levels, which the old code also
handled, so there it doesn't show the fix; only Linux does.

No test covers: the order after coming back up (a later sibling after a folder's whole subtree);
a symlink to a folder being skipped in an archive; an unreadable subfolder skipped while the walk
goes on; a name that isn't UTF-8; the number of handles per level; two or more children per level
at depth.

## 5. Style

No added line over 120 columns; nothing newer than Rust 1.99; the comments match the code.

## Not checked by the reviewer

Linux, Windows, clippy, `cargo deny`, the benchmarks, the old code run for comparison. (The
auditor ran Linux, the old code there, clippy and `cargo deny`; nobody ran Windows or a benchmark:
the change is to the archive walk, which the benchmarks don't exercise.)
