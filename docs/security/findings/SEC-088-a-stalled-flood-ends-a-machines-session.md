# SEC-088 With uploads and downloads both stalled on one public tunnel, the machine's whole session ends (seen on macOS only)

- **Severity**: Medium (one unauthenticated visitor pattern takes every tunnel of one machine offline for about a second, as often as it is repeated. **Seen only with everything on one Mac**; whether it happens with a Linux server or across machines is not known)
- **Status**: open (T09 fix list)
- **Found**: T09, by test (candidate T09-2, while measuring SEC-082's number)
- **Breaks**: ISO-Q5, ISO-Q2 · `CLAUDE.md` "Public traffic can't starve control traffic" · ASVS 15.2.2 · CWE-400, CWE-755
- **Attacker**: T1 Eve, unauthenticated, against any public tunnel whose application answers before it has read the request body and streams its response
- **Where**: `crates/magicpipes-core/src/mux.rs:327` (`Batched::poll_send`, `?` on `poll_write`) and the read path: any I/O error ends the yamux session (`mux.rs:430`, logged at `debug` only, which the server's default filter hides)

## What happens

Eve opens 224 `POST`s to such a tunnel, uploads without end and reads nothing. Within half a second the kernel runs short of network buffers and a write on a session's socket returns ENOBUFS ("No buffer space available", os error 55). The mux treats it as fatal: the connection ends, the others follow within 0.2 s, the server logs `agent disconnected`, and every other tunnel of that machine answers `502 agent_offline` until the agent reconnects, about a second later. The server's log gives no reason at its default level.

The same happens with the test's stand-in agent and with the real one (`magicpipes login`, `add --public`, four connections). Upload only, or download only, keeps the session.

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust -- --ignored --exact both_directions_full_on_one_tunnel_do_not_end_its_machines_session --nocapture
```

Reproduced by the auditor on `30e2e01`: 151 of 224 requests reached the application, the machine's other tunnel answered `502 agent_offline`, and the server's log has `mux session ended with error error=i/o error: No buffer space available (os error 55)`.

**Not known**: on macOS loopback the visitors, the server, the agent and the application share one kernel's buffers, and Linux returns ENOBUFS from TCP sockets far more rarely. Until it is tried with the server on Linux (the Lima VM) or across two machines, this is a result for a server on macOS, or an agent on a Mac serving such an application.

## What it should do

A shortage of buffers that passes is not the end of a session: the mux waits and tries again, for a bounded time, and the session's other tunnels go on. When a session does end on an I/O error, the server's log says why at its default level.

## Fix

## Verification
