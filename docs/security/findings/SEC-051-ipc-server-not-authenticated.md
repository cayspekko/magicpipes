# SEC-051 The CLI trusts whoever answers on the agent's pipe or socket

- **Severity**: Medium on Windows with more than one user, by reading only; Low on Unix (only where the user set `MAGICPIPES_SOCKET` to a path in a shared directory)
- **Status**: Unix half verified (T06), without a second user to test the peer check; the Windows half is deferred: it can't be reproduced or its fix tested without a Windows machine; for the owner
- **Found**: T05, by the reviewer (candidate T05-R-4); the auditor read the lines
- **Breaks**: ISO-A4 · ASVS 13.2.1 · CWE-283, CWE-668
- **Attacker**: another local user on the agent's machine
- **Where**: `crates/magicpipes-cli/src/platform.rs`: on Windows the pipe's name is `sha256(home)[..16]` in the namespace all users share, `ipc_connect` opens it without checking who serves it, and an attacker who creates it first also keeps the agent from starting (`first_pipe_instance`); on Unix the client checks no peer uid. `ipc.rs:224` reads answers by line with no size limit; `upgrading.rs:48` takes the path of the file to replace from the answer

## What happens

A user who creates the pipe (or the socket, where `MAGICPIPES_SOCKET` points somewhere they can write) before the agent does receives the victim's CLI requests (`add` with command lines and folder paths), answers them with anything, and with `magicpipes --upgrade` names the file that a signed binary is then written over.

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust the_cli_reads_a_bounded_answer -- --ignored
cargo test --locked -p magicpipes-cli --test trust magicpipes_upgrade_replaces_only_its_own_binary -- --ignored
```

Reproduced by the auditor on `dfd24f0`. As first written: No test. Unix: a socket at `MAGICPIPES_SOCKET` served by a process the test starts stands in for the other user as far as one uid allows: the size limit on answers and the owner check on the socket file can be tested; a second uid can't.

## What it should do

Before sending anything the CLI checks that the peer is its own user (Unix: `peer_cred`, and the socket file's owner; Windows: the pipe server's process user), reads at most a bounded answer, and `--upgrade` replaces only its own running binary's path. The README's `MAGICPIPES_SOCKET` paragraph says the directory must be the user's own.

## Fix

`7f058c7` (Unix): the CLI reads at most 4 MiB of an answer, checks the socket file's owner and the peer's user before sending anything, and `--upgrade` writes only over its own binary. The README says `MAGICPIPES_SOCKET`'s directory must be the user's own.

## Verification

T06: reviewer verified (`turns/T06/REVIEW.md`); the auditor reran the gates and this finding's test on `3bd4470` (`turns/T06/VERDICT.md`). The peer check was read, not tested (one user on this machine).

## Windows, after the audit (2026-12-23, on a Windows 11 machine; not reviewed by the auditor)

- The command asks who owns the pipe it opened and sends nothing unless that is the account the agent runs as, the system or administrators (`platform` `windows_ipc::trusted`; commit `9dde130`). It then fails with `agent_unavailable` and starts no agent.
- The agent's pipe is made with its own list: that account, the system and administrators (`access::private_pipe`). The system's list for a pipe also let everyone open it for reading.
- Tested with one account: the rule's unit tests, `pipes_and_private_folders_are_for_this_account_alone` (the pipe's list as the system reports it, beside a pipe made the system's way), and every end-to-end test, whose commands all pass the check. **Not tested: a pipe that another account made.** That takes a second local account, which takes administrator rights to create. Until then this half stays open.
