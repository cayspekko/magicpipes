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

Auditor, 2026-11-22, after reproducing every ignored test on `ddc51d4` (`trust -- --ignored
--test-threads 1`: 4 pass, 16 fail as the table says; server unit `-- --ignored`: 4 fail).
Highest severity first. Each test is `#[ignore]`d with its finding's id; a fix removes that line
and changes nothing else in the test.

| # | Finding | Severity | Test | Notes for the fixer |
|---|---|---|---|---|
| 1 | SEC-044 | Medium | `trust` `an_ingress_to_an_external_name_service_is_refused` | Refuse; no opt-in (that would be the owner's). README's Kubernetes section: what Services can make the gateway reach |
| 2 | SEC-047 | Low (gate) | `cargo deny check` | `cargo update -p url`, lock file only. Say what else moved in `Cargo.lock` |
| 3 | SEC-034 | Low | `trust` `a_machine_that_never_opens_a_channel_cannot_use_up_a_persons_terminals` | One deadline over everything `log_in` waits for; the slot is freed when the WebSocket closes first |
| 4 | SEC-035 | Low | `trust` `a_streaming_response_from_a_private_tunnel_ends_with_the_visitors_access`, `…_ends_when_its_cookie_expires` | Data path. Private tunnels only; no task, timer or allocation for a response that ends at once (measure, and say how a keep-alive connection's next request is treated). Public tunnels turned private while a response streams: say what happens |
| 5 | SEC-036 | Low | `trust` `a_proxy_header_without_a_client_address_matches_no_allow_list` | Listener path. v2 `LOCAL` keeps the proxy's address (the test's control). HTTP listeners behind a trusted proxy use the same function: say what an address-less connection is there |
| 6 | SEC-037 | Low | `control/tests.rs` `the_rules_list_says_which_organization_a_github_rule_is_bound_to` | Show the binding (API field added, Tags page) and let an administrator unbind, audited; with a test for unbinding. A page changes: `CLAUDE.md` "UI rules" apply (look at it, real amounts of data, 320 px). Binding at creation from GitHub is the owner's: don't build it |
| 7 | SEC-041 | Low | `trust` `magicpipes_connect_shows_no_terminal_controls_from_a_server` | At the place errors are printed and wherever a server's strings are printed (`add`'s `public_url`, hostnames); one helper. `--json` unchanged |
| 8 | SEC-042 | Low | `trust` `a_web_terminal_starts_nothing_without_its_key_and_hands_its_program_no_secret` | Remove the agent's own secret variables only; list which. Check every place the agent starts a program |
| 9 | SEC-046 | Low | `trust` `a_sign_in_in_flight_when_its_provider_goes_gives_nothing` | Check with the session's creation; a rule whose issuer has no provider matches nobody (a provider from the configuration file sharing the issuer still counts) |
| 10 | SEC-038 | Info | `trust` `a_cookie_from_a_names_earlier_tunnel_names_nobody_on_the_next` | `a_released_name_hands_its_next_holder_nothing` (T01) must keep passing: it wants a 403 for a request that isn't a navigation and no success for one that is; neither needs the address |
| 11 | SEC-039 | Info | `control/tests.rs` `removing_a_provider_again_ends_what_a_failed_removal_left` | Sessions first, or one transaction |
| 12 | SEC-040 | Info | `trust` `a_hostile_server_cannot_write_lines_into_the_agents_log` | Also other server-sent text logged with `%` in the agent |
| 13 | SEC-043 | Info | `trust` `the_agents_lock_files_are_its_users_alone_whatever_the_umask` | Through `platform.rs` |
| 14 | SEC-045 | Info | `data/proxy.rs` `an_identity_header_with_underscores_is_dropped_in_every_spelling` | Data path, with SEC-035's measurement |

Not on the list (their tests stay ignored): SEC-007's name half, SEC-009 (two tests), SEC-013,
SEC-014: the owner's decisions. SEC-023: T06.

The test author added `russh` (the workspace's version, already the server's dependency) as a
dev-dependency of `magicpipes-cli` for the SEC-034 test: no new crate, license or source, so the
auditor let it stand; it is listed for the owner.

If the list is too long for one pass, do it in this order and report what is left; a finding
left open goes to T06.
