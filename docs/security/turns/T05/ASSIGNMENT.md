# T05 assignment: W5 the agent and its machine

- **Checkout**: `/Users/eappdou/playground/magicpipes/.claude/worktrees/magicpipes-security-audit-d49c74`,
  branch `claude/magicpipes-security-audit-d49c74`. Commit here; never push.
- **Base commit**: `90da131` (`Security audit T04: verdict`; the reviewer diffs from here).
- **Scope**: `crates/magicpipes-core/src/` (`proto.rs`, `mux.rs`, `upgrade.rs`, `release.rs`,
  `fds.rs`); `crates/magicpipes-cli/src/`: all of `agent/` (`session`, `forward`, `ops`, `serve/`,
  `shell/`, `udp`, `unix`, `local_tls`, `ingress`, `kube`, `declared`, `takeover`, `upgrades`,
  `tunnels`, `health`, `probe`), `ipc.rs`, `platform.rs`, `state.rs`, `client.rs`, `https.rs`,
  `declared.rs`, `upgrading.rs`, `connect.rs`, `main.rs`. For the open findings also the server's
  `data/terminal.rs`, `data/proxy.rs`, `proxy_header.rs`, `data/ports.rs`, `control/rules.rs`,
  `store/rules.rs`, `mgmt/accounts.rs`, `data/gate.rs`, `control/settings.rs`, `control/sso.rs`.
- **Attackers and entry points**:
  - T5, a hostile or compromised server (scenario S6), through everything the agent accepts from
    it: the handshake, RPC responses, `ServerOpen` frames, data streams, upgrade requests, error
    texts. The harness has no hostile server yet: build one (a TLS listener the agent trusts,
    speaking the gateway's protocol with hostile contents), as `HostileAgent` is for the server.
  - T4, another local user on the agent's machine, and a file or symlink in a served folder
    (ISO-A2, A4).
  - T1 Eve and T3 a visitor, through a web terminal's page and a served folder (ISO-A2, A3, B6).
  - An Ingress author in another team's namespace (scenario S9), through `FakeKube`
    (`tests/common/mod.rs`).
  - T2 with a stolen agent token (scenario S5) only where T01's tests left something: say what.
- **Invariants to test**: ISO-R4 (what a server-opened stream can name: unknown, removed and
  another agent's tunnel ids, oversized and malformed frames, unknown variants, extra fields),
  ISO-A1 (no message from the server sets a host, port, path, argument, environment or flag; an
  upgrade is honoured only where the user opted in, and installs only a signed, newer release
  for this platform), ISO-A2 (nothing outside a served folder's root: traversal, encodings,
  symlinks, a symlink swapped mid-request, archives, hidden names), ISO-A3 (a read-only terminal
  discards input; a writable one refuses without the key before starting anything; `Origin` must
  equal `Host`; what it starts is bounded; the program gets no secret of the agent's), ISO-A4
  (only the same local user drives the agent: the IPC socket, state files and their modes after
  every write, the lock, take-over, inherited descriptors), ISO-A5 (an Ingress publishes only
  Services of its own namespace, to names and tags the gateway may use), ISO-A6 (the agent
  authenticates the server, bounds what it accepts from it, and withdraws a tunnel the server
  registered differently from what was asked). ISO-C5 held in T01: add only what a hostile
  server's side of it needs. Scenarios S5, S6, S9.
- **Leads to settle**: L23 to L27 (AUDIT-PLAN.md "W5"); LR-12 (the agent logs the server-sent
  `peer` with `%`: newlines in the agent's log); LR-28 (`magicpipes connect` prints the server's
  error text raw: terminal escape sequences); LR-29 (xterm.js OSC 8 links whose text differs
  from their target, and a `javascript:` target under the page's CSP: say what can be shown
  without a browser, and try it in Chrome if the existing terminal test allows); LR-27 (request
  trailers named like identity headers; an identity header configured with `_` in its name);
  LR-25 (a provider sign-in in flight while the provider is removed).
- **Open findings without a test** (files in `docs/security/findings/`). Write these first; each
  file's "How to see it" says what the test does:
  - SEC-034: an SSH server as the tunnel's target that accepts any certificate and never answers
    a channel open; the ninth terminal.
  - SEC-035: a private tunnel's endless response and a removed tag; the same at the cookie's
    expiry. With it, the missing test for SEC-032's fix: a WebSocket to a private tunnel ends
    when its tunnel cookie expires (that one should pass).
  - SEC-036: `PROXY UNKNOWN`, and v2 with `AF_UNSPEC` and with a Unix address, from a trusted
    proxy, against a port whose allow-list includes the proxy; v2 `LOCAL` as the control that may
    keep the proxy's address.
  - SEC-037: a rule bound by the wrong organization first; what the Tags page and the API show
    of a binding; unbinding.
  - SEC-038: the `Reader` worker with the second tunnel private and the visitor not admitted
    (Chrome), and the same without a browser: what the refusal says to a cookie from the name's
    earlier tunnel.
  - SEC-039: a unit test in `control/tests.rs`: the session-ending step fails after the row is
    gone, then a second Remove.
  - EXC-10's edge that no test holds end to end: a browser terminal refuses a machine whose SSH
    host key changed, and says so (should pass).
- **ASVS chapters to assess** (reviewer, from the 5.0.0 text): V5 (file handling: served
  folders, archives, uploads if any), V13 (configuration: the agent's files, secrets in the
  environment and on disk), V15 (secure coding and architecture: the agent's dependencies and
  dangerous functionality, process spawning), and V12 for the agent's and CLI's connections
  (`client.rs`, `https.rs`, `agent/local_tls.rs`), at Level 2. Top 10:2025 A01, A05, A08. API
  Security 2023 API10 (unsafe consumption of APIs: the agent consuming the server and the
  Kubernetes API). Proactive Controls C3, C10.
- **Exception candidates to check**: EXC-03 (a writable web terminal is a shell for whoever
  holds the link), EXC-04 (read-only web terminals are anonymous), EXC-09 (the agent reaches
  sockets and folders as its own user; `--allow-sensitive-socket`, `--allow-sensitive-root`),
  EXC-10 for `--local-https` certificates, EXC-11 (Windows: the pipe's ACL, state files, only
  the last path component protected: by reading, there is no Windows here), EXC-16 (`--upgrade
  --allow-remote`), EXC-21 (the agent-to-application leg is plain TCP).
- **Out of scope this turn**: floods and memory limits of the agent under a hostile server
  beyond a single oversized frame (T06), the release pipeline and the manifest's signing keys
  as operated (T07; the agent's checking of a manifest is in scope), Windows behaviour that
  needs a Windows machine.
- **Owner approvals in force**: none. Not decided by the owner, so not to be built: a rule about
  who may take a released name (SEC-012, SEC-007), an edge rule for cross-origin requests between
  tunnels (SEC-013), what a password reset removes (SEC-009), a required second factor, what an
  API token's `connect` connection follows (SEC-032's consequence: leave it as T04 left it).
- **Data-path fixes** (`data/`, `listen.rs`, `mux.rs`, `agent/forward.rs`, `agent/serve/`) are
  measured with `scripts/bench` (alternating builds; re-run before calling a difference noise)
  or reported `needs-bench`. SEC-035's fix must add no task or timer to a request that finishes
  at once. The agent stays small: a fix in the agent says what it does to memory.
- **Gates when this turn began** (auditor, on `3701dcd`, the same code as the base): clippy,
  `cargo test --locked --workspace` (`trust` 60 passed), `cargo deny check` and the six ignored
  `browser_` e2e tests pass. Ignored tests that fail as expected: `trust`
  `browser_a_sibling_cannot_act_on_another_tunnel` (SEC-013),
  `browser_a_sibling_cannot_plant_or_push_out_cookies` (SEC-014),
  `a_private_name_stays_private_through_remove_and_add` (SEC-007),
  `a_password_reset_ends_what_an_intruder_added` and
  `a_password_reset_ends_an_ssh_key_an_intruder_added` (SEC-009); `control/device.rs`
  `a_waiting_login_outlasts_clients_with_many_addresses` (SEC-023). They stay ignored.

## Fix list

Written by the auditor after the tests are triaged.
