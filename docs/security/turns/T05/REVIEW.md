# T05 review

Reviewer, 2026-11-22, on `claude/magicpipes-security-audit-d49c74` at `bbbe17e`. Part 1 reads the
fixes `e52bd4a..bbbe17e`; part 2 reads W5's scope from base `90da131`. No code, test or other
document was changed.

Gates run by me on `bbbe17e`:

- `cargo clippy --locked --workspace --all-targets -- -D warnings`: clean.
- `cargo deny check`: advisories, bans, licenses and sources ok.
- `cargo test --locked --workspace --no-fail-fast`: everything passed except one test. Counts: cli
  unit 59, e2e 86 (+8 ignored), core 41, server 265 (+1 ignored), and `trust` 80 passed, 1 failed,
  9 ignored.
  - The failure is `trust` `a_connection_joins_only_its_own_agents_runs`, a TLS
    `AlertReceived(AccessDenied)` at `common/mod.rs:466`. It passed twice when run alone. The fixer
    saw the same flake (see Unconfirmed U-6).
  - Every test this turn un-ignored ran in that run and passed.
- Not run: the `browser_*` tests, `scripts/bench`, Windows.

Attacker names follow AUDIT-PLAN.md: T4 a stolen agent token, T5 a hostile server, T6 a local user.
The assignment calls the local user "T4".

Part 2 was split. Three delegated readers covered `agent/serve/`, `agent/shell/` with
`https`/`client`/`connect`/`local_tls`, and `upgrade`/`release`/`ipc`/`platform`/`state`/`takeover`.
I read `proto`, `forward.rs`, the fixes and the server files. I checked every candidate below
against the code myself; where a candidate rests on reading alone, it says so.

## Fixes

| Finding | Verdict | Why |
|---|---|---|
| SEC-044 | verified | `agent/ingress.rs` `words` serves only `ClusterIP`, `NodePort`, `LoadBalancer` or no type, and refuses an unknown type (fails closed). The type is read each time the Service is looked up (`RESYNC`, every 60 s), so a Service changed to `ExternalName` later is refused at the next lookup. Cross-namespace names were already refused. The trust test and the unit tests pass. |
| SEC-047 | verified | Only `Cargo.lock` changed: `url` 2.5.9 and `form_urlencoded` 1.2.3. `cargo deny check` passes. |
| SEC-034 | verified | `data/terminal.rs` `run`: everything `log_in` waits for is under one `LOGIN_TIMEOUT`, and the inner timeouts are gone. The WebSocket is read meanwhile; a close, an error or its end returns, which drops the slot. `pump` checks access once before `ready`, which closes the "publish during login" gap. The test is sound: it opens nine terminals and needs the slot back for `box`. |
| SEC-035 | **verified, with a concern** | The cause is gone for revocations published after the response head. But `Admitting` subscribes to `generation` only at the end of `proxy()` (`data/proxy.rs:227`), after the response head arrived. A tokio `watch` receiver marks everything sent before `subscribe()` as seen, and `still_admitted` (`:255`) checks the table only on a later change. So a revocation published between `gate::check` (`:101`) and the head is never checked for that response, until some other publish or the cookie's expiry. The 101 path's `access_gone` checks the table first and has no such gap, and neither does SEC-034's `pump`. See T05-R-1. |
| SEC-036 | verified | v1 `UNKNOWN` and v2 `PROXY` with family 0 or 3 now give `[::]:0`. `Cidr::contains` matches it only against `::/n` lists, and it isn't a trusted proxy. v2 `LOCAL` keeps the proxy's address. All three callers (`listen.rs`, `data/ports.rs`, `data/ssh.rs`) share the function. Minor, not a finding: a v2 command nibble other than 0 or 1 is treated as `PROXY` (the spec says drop); only a trusted proxy can send it. |
| SEC-037 | verified | `bound_ids` is shown in the view, the API and the Tags page, escaped. Unbinding goes through `authz::authorize(Manage, Org)`; a member gets a refusal and an unknown rule 404s. One transaction clears the binding and the matches, then it audits and calls `refresh`. The route matrix has both routes, and the UI route takes `Posted<NoFields>` (CSRF). The new unit test has a member control and an unknown-rule control. I did not look at the page in a browser. |
| SEC-038 | verified | `gate::check`: a cookie from the name's earlier tunnel gets "You don't have access to <host>" with no address. A cookie of this tunnel still names its user, which is that tunnel's own origin. Only cookies authenticate here, so there's no other branch to cover. |
| SEC-039 | verified | Remove deletes the row if it is there, then sweeps every source in use that has no provider. That doesn't depend on the row, so a repeated Remove finishes the job. `ANY_SOURCE` is excluded, and password sessions (source NULL) are untouched. |
| SEC-040 | verified | `run_agent` formats every event and span field, and the message, through `shown()` (`fmt_fields(debug_fn…)`). That covers every `%` field, not just `forward.rs`. The test checks both the forged line and ESC. |
| SEC-041 | **verified, with a concern** | The error printers and the strings `add`, `list`, `status`, `remove`, `login` and `probe` print are escaped. `--json` is unchanged. One server string is still printed raw: `status` prints `c.agent_id` (`main.rs:1179`), which is the server's `EnrollResponse.agent_id` saved unvalidated at login (`main.rs:803`). `login` escapes it once but stores it as sent. Info; a one-line fix (`shown(&c.agent_id)`, or validate the id at enrollment). |
| SEC-042 | **verified, with a concern** | Both variables are removed from the terminal program and from the browser opener, and every spawn site is listed correctly. The concern is that the agent still holds both tokens in its own environment. A writable terminal's program is the agent's child and runs as the same uid, so on Linux it can read `/proc/$PPID/environ`. For a key holder the fix is therefore only skin-deep. EXC-03 already gives that person the agent's user, and `config.json`'s agent token with it, but the enrollment and API tokens are more than that. The read-only case, the one the finding is about, holds. See T05-R-6. |
| SEC-043 | verified | `platform::open_lock` creates with 0600 and tightens a looser file; it is used at all four sites. It follows a symlink at the lock's path. That only matters if the home was not 0700 before `create_private_dir` tightened it (not traced further). |
| SEC-045 | verified | `same_when_dashed` compares the configured identity name with a client header, reading `_` as `-` on both sides. It allocates nothing, and the length check comes first. |
| SEC-046 | **verified, with a concern** | The session and its rule matches are made in transactions that first check the provider exists, so either the removal or the sign-in wins cleanly. What still runs before the first check (`control/oidc.rs:162`, `:165`) is `accept_invitation_with` (which consumes an invitation and makes its account) or `sso_account` (which can make an account on first sign-in). So a sign-in finishing after the removal still leaves an account, or a spent invitation, with no session. `mark_email_verified` can also run between the first check and the session's. Info. |

Bench: SEC-035 and SEC-045 stay **needs-bench** on static Linux, as FIXES.md says. The fixer's macOS
numbers don't exercise `Admitting` (the suite's tunnels are public). I didn't re-run them.

## Tests

No fixer commit changed an assertion. The trust and unit tests lost only their `#[ignore]` lines
(`git diff e52bd4a..HEAD -- crates/magicpipes-cli/tests crates/magicpipes-server/src/control/tests.rs`).

| Test | Sound? | Note |
|---|---|---|
| `a_hostile_server_reaches_only_the_targets_its_user_configured` | yes | Controls before and after, a bystander listener and a marker file. It would fail if the agent honoured `host`, `port` or `command`. |
| `a_hostile_server_cannot_write_lines_into_the_agents_log` | yes | Has a control (an ordinary peer is logged). It checks both the line split and ESC. |
| `the_agent_withdraws_a_tunnel_the_server_registered_otherwise` | yes | Checks both at `add` and on reconnect, with honest controls. |
| `the_agent_tells_nothing_to_a_server_it_cannot_authenticate` | yes | The control proves the recorder sees `Bearer`. |
| `a_server_can_ask_for_an_upgrade_only_to_a_signed_newer_release_its_user_allowed` | yes | Byte-for-byte comparison plus `.old`; the control installs. Debug build only; release behaviour is by reading. |
| `magicpipes_connect_shows_no_terminal_controls_from_a_server` | yes, narrow | Covers `connect` only. Nothing covers `status`'s stored `agent_id` (see SEC-041), and no test drives `add` or `list` with hostile `public_url` or name. The new unit test `a_servers_text_reaches_the_terminal_without_controls` pins `shown()` itself. |
| `a_machine_that_never_opens_a_channel_cannot_use_up_a_persons_terminals` | yes | With only the 20 s deadline (no WebSocket watch) it might still pass, since the final loop waits about 20 s. It doesn't separate the two halves of the fix. |
| `a_streaming_response_from_a_private_tunnel_ends_with_the_visitors_access` | yes, but misses R-1 | It revokes after the head has arrived, so it can't see T05-R-1. A public-tunnel control is included. |
| `…_ends_when_its_cookie_expires`, `a_websocket_to_a_private_tunnel_ends_when_its_cookie_expires` | yes | `stops` returns false on a 5 s silence, so a stalled stream doesn't pass. |
| `a_proxy_header_without_a_client_address_matches_no_allow_list` | yes | Controls: `LOCAL`, an inside and an outside TCP4 address, and an open port. |
| `the_rules_list_says_which_organization_a_github_rule_is_bound_to` | weak | It accepts any field whose name contains "bound" or "binding" and whose value contains `2`. The fixer's `unbinding_a_github_rule_lets_the_next_sign_in_bind_it` asserts the exact value. |
| `unbinding_a_github_rule_lets_the_next_sign_in_bind_it` (fixer's) | yes | Covers a member, an unknown id, the audit entry, idempotence and rebinding. |
| `a_cookie_from_a_names_earlier_tunnel_names_nobody_on_the_next` | yes | Checks both navigation and non-navigation. |
| `removing_a_provider_again_ends_what_a_failed_removal_left` | yes | Has a one-go control. |
| `a_terminal_refuses_a_machine_whose_host_key_changed_until_its_owner_forgets_it` | yes | EXC-10's SSH edge, with an audit check. |
| `a_web_terminal_starts_nothing_without_its_key_and_hands_its_program_no_secret` | yes, for read-only | Doesn't try `/proc/$PPID/environ` from a writable terminal (T05-R-6). |
| `nothing_outside_a_served_folder_or_hidden_in_it_reaches_a_visitor` | yes, Unix only | Its race and symlink parts can't show the Windows gap (T05-R-3). |
| `only_the_agents_own_user_can_read_its_state_or_inherit_its_descriptors`, `the_agents_lock_files_are_its_users_alone_whatever_the_umask` | yes | One uid only; the IPC peer check is by reading. |
| `an_ingress_publishes_only_services_of_its_own_namespace`, `an_ingress_to_an_external_name_service_is_refused` | yes | Plus the unit tests for unknown types and `LoadBalancer`. |
| `a_request_trailer_never_names_who_is_asking` | yes | Has a body control. |
| `an_identity_header_with_underscores_is_dropped_in_every_spelling` | yes | Has a control. |
| `a_sign_in_in_flight_when_its_provider_goes_gives_nothing` | yes | Doesn't check for an account or invitation left behind (the SEC-046 concern). |
| `proxy_header::tests::v1`, `v2` (extended) | yes | |

## Candidates

### T05-R-1 A private tunnel's response outlives a revocation published before its head arrived

- **Severity**: Low.
- **Attacker**: Carol (T2), who is about to lose access to a private tunnel. She needs a request
  whose response head comes late: a slow upload she controls (`response_within` waits on
  `uploading`), or an application endpoint that answers late, such as long-poll or export.
- **Path**: `crates/magicpipes-server/src/data/proxy.rs:101` admits her. Root's change is
  published while the request is in flight. `:227` then calls `dp.generation.subscribe()`, which
  marks that publish as seen. `:255` (`has_changed()` is false) skips `gate::still_admitted` for
  every frame after.
- **What she gets**: the response streams until the next unrelated publish on the server or the
  tunnel cookie's expiry (`session_max_age_secs`, hours to days). The finding's first input (a
  revocation after the head) is fixed; this one isn't.
- **Breaks**: ISO-I6; ASVS 8.3.1 (authorization at the point of use); CWE-367.
- **How to test**: the `streaming` app answers `/events` only after a delay (say 3 s). Carol
  requests it, Root removes team:a during the delay, and the stream must stop within 20 s.
- **Fix idea**: subscribe in `gate::check` (or just before forwarding), or run the table check
  unconditionally on the first frame, as `access_gone` and `pump` do.

### T05-R-2 A hostile server chooses where the agent's `add` probe connects

- **Severity**: Low.
- **Attacker**: T5, a hostile or compromised server, during a user's `magicpipes add` of a public
  HTTP tunnel.
- **Path**: `Register` answers `TunnelInfo.public_url`, which `agent/ops.rs:403` saves
  unvalidated. `agent/probe.rs:54` runs `https::parse_server(&t.public_url)`, then
  `https::connect(host, port)` and a `GET <probe_path>` with the probe header. `ops.rs:467` trusts
  a server-sent `authority_ca` for it.
- **What they get**: the agent opens a TCP connection and a TLS ClientHello to any `host:port` the
  server names, on the agent's network too. Its timing and errors reveal open ports, and the
  user's probe path is sent as a GET to any public HTTPS host. No token is sent. This contradicts
  "the server names a tunnel, never an address" (ISO-A1).
- **Breaks**: ISO-A1; API10 (unsafe consumption of the server's API); ASVS 13.2.4; CWE-918.
- **How to test**: `HostileServer` answers `Register` with `public_url = https://localhost:<bystander port>`
  (and once with `authority_ca` set). The bystander must see no connection, and `add` must report
  `protocol` or `server_outdated`.
- **Fix idea**: require `public_url`'s host to equal `info.hostname` and lie under the base domain
  or a hostname the agent asked for.

### T05-R-3 Windows: a served file swapped for a link after the check is served from outside the root

- **Severity**: Medium, by reading only (no Windows machine).
- **Attacker**: T6, a local user, or anyone who can write in the served folder (ISO-A2). The
  attacker only needs to win a race against visitor requests they can make themselves.
- **Path**: `crates/magicpipes-cli/src/platform.rs:95`. Windows `open_beneath` refuses a reparse
  point only in the last component, so directories along the path follow junctions. Then
  `platform.rs:109-113`: `handle_path` returns `None` on Windows, so `agent/serve/mod.rs:335`
  `Opened::handle()` falls back to the path. At `:380`, `ServeFile` reopens the file by name,
  following links, and throws away the handle that was checked.
- **What they get**: any file the agent's user can read, served to visitors of the tunnel. This
  goes beyond what EXC-11 describes ("only the last path component protected"): even the last
  component's check is undone by the reopen.
- **Breaks**: ISO-A2; ASVS 5.3.2; CWE-367, CWE-59.
- **How to test**: on Windows, port `serve/mod.rs` `swapping_in_a_symlink_never_leaves_the_root`
  (currently `#[cfg(unix)]`), using a junction and a file symlink.
- **Fix idea**: serve from the open handle on Windows, and refuse reparse points per component.

### T05-R-4 Windows: another local user can squat the agent's named pipe, and the CLI trusts whoever answers

- **Severity**: Medium, by reading only. It applies to Windows machines with more than one user.
- **Attacker**: T6, another local user.
- **Path**:
  - `crates/magicpipes-cli/src/platform.rs:339-345`: the pipe name is
    `sha256(lowercase home)[..16]`, which anyone can compute, in the namespace all users share.
  - The attacker creates the pipe first, at boot or after `agent stop`. The agent's
    `first_pipe_instance(true)` then fails, so it can't start.
  - `ipc_connect` (`:347-357`) opens the pipe without checking who serves it.
  - The CLI sends its requests to the attacker: `Add` with shell command lines and folder paths.
    It reads the answers with `lines()` and no cap (`ipc.rs:224`).
  - `magicpipes --upgrade` takes the file to replace from the answer's `agent.exe`
    (`upgrading.rs:48`), then renames a signed binary over that path.
- **What they get**:
  - The victim's agent can't start.
  - Their commands and configuration are disclosed, and the answers they see are forged.
  - With `--upgrade`, a file of the attacker's choosing in a directory the victim can write is
    replaced by the magicpipes binary.
- **Breaks**: ISO-A4; ASVS 13.2.1; CWE-283, CWE-668.
- **How to test**: on the Windows test machine, a second account creates
  `\\.\pipe\magicpipes-<hash>` with an open DACL. Then `magicpipes status` as the victim must
  refuse, and so must `magicpipes --upgrade`.
- **Unix**: the same holds only when the user sets `MAGICPIPES_SOCKET` in a shared directory
  (README.md:1542 offers that variable for long paths and gives no warning). The client side checks
  no peer uid.
- **Fix idea**: check the pipe server's process user (`GetNamedPipeServerProcessId`, plus the
  token SID) and on Unix `peer_cred` before sending anything. Cap the answer's size.

### T05-R-5 One visitor holds every archive download on the agent

- **Severity**: Low.
- **Attacker**: T1 Eve, anonymous, on any public `--serve` tunnel of an agent.
- **Path**: `crates/magicpipes-cli/src/agent/serve/archive.rs:30,37`: `SLOTS` is a process-wide
  semaphore of 8, with no per-client share. Eve sends 8 `GET <dir>/?archive` and reads nothing.
  Each slot is held until the 512 KiB channel fills, then up to `SEND_TIMEOUT` (30 s) per chunk.
  `too_slow` applies only after `RATE_GRACE` (30 s) and only when a chunk is sent. She repeats.
- **What she gets**: archive downloads answer 503 for every tunnel served by that agent, which
  breaks "one public client must not use up a resource shared with other tunnels".
- **Breaks**: ASVS 15.2.2; CWE-400.
- **How to test**: 8 stalled archive requests from one client, then a ninth from another client
  must succeed.

### T05-R-6 A writable web terminal still reads the agent's tokens from the agent's own environment

- **Severity**: Info. EXC-03 already gives a key holder the agent's user.
- **Attacker**: whoever holds a `--write` link.
- **Path**: `agent/shell/session.rs:286` removes `SECRET_VARS` from the child only. The agent
  process keeps `MAGICPIPES_TOKEN` and `MAGICPIPES_API_TOKEN`, and the child can read
  `/proc/$PPID/environ` (Linux, same uid). The child also inherits `SSH_AUTH_SOCK` and any cloud
  credentials.
- **What they get**: the enrollment token and a person's API token, which SEC-042's fix and the
  README say the program doesn't get.
- **How to test**: on Linux, a writable terminal runs `tr '\0' '\n' </proc/$PPID/environ`.
- **Fix idea**: remove the variables from the agent's environment at start-up, before any thread
  starts. At minimum, EXC-03 and the README should say a key holder gets everything the agent's
  user has, its tokens included.

### T05-R-7 A server allowed to upgrade the agent can keep it in a download-install-rollback loop

- **Severity**: Low, with the user's opt-in (EXC-16). By reading; not run.
- **Attacker**: T5, a hostile server talking to an agent with `--allow-remote`.
- **Path**: `agent/upgrades.rs:26,40` only rate-limits asks (`ASK_COOLDOWN` 60 s, counted from the
  start). The server sends `Upgrade`, then refuses the new agent's connection. `takeover.rs:106`
  `READY_WITHIN` (60 s) expires, the child is killed and the agent rolls back. The next ask is
  accepted at once.
- **What they get**: about one download of up to 256 MiB, a disk write and a process start each
  minute, indefinitely. It is never a downgrade.
- **How to test**: `HostileServer` with remote upgrade on, refusing every second session. Count
  downloads from `FakeRelease` over five minutes; there should be at most one per back-off.

## Unconfirmed

- **U-1, a shell tunnel's kept HTTP connection after a re-add**
  (`agent/forward.rs:163-169`: unlike `Static`, there's no `select!` on `ended`).
  - A WebSocket upgrade on that connection would use the old `Terminal`, with the old key, command
    and cwd.
  - By reading `data/proxy.rs`, the server gives every upgrade a connection of its own, so this
    looks unreachable through an honest server.
  - Settle it with a test: re-add with another cwd, then upgrade.
- **U-2, the web terminal's write key is 190.5 bits** (`random_string(32)` over base62,
  `agent/ops.rs:253`), just under `CLAUDE.md`'s ≥192 bits. It is also stored in plain text in
  `tunnels.json`, which is needed to print the link again. Info; 33 characters would meet the rule.
- **U-3, a writable session can queue up to 256 MiB of input**
  (`shell/session.rs:311`, 256 × `MAX_MESSAGE` 1 MiB), times `max_clients`. That's against "the
  agent stays small". Settle it by measuring RSS with a program that doesn't read stdin (T06).
- **U-4, archive recursion has no depth limit** (`serve/archive.rs:74`, recursive `add`). A
  2,000-level tree written by the folder's owner might overflow the blocking thread's stack and
  abort the agent. Settle it with a scratch test in a release build.
- **U-5, pre-release versions compare as strings** (`core/release.rs:182`): `-rc.10` < `-rc.9`.
  This matters only if pre-releases are ever signed into the release source.
- **U-6, a recurring trust flake.** `a_connection_joins_only_its_own_agents_runs` failed with a TLS
  `AccessDenied` alert in the full run, as in the fixer's run, and passed alone twice. A server's
  TLS layer refusing a handshake under load may be a per-client limit answering with an alert; it
  is worth one look in T06.
- **U-7, an Ingress Service's cluster IP is reused** within `RESYNC` (60 s) after the Service is
  deleted. The gateway keeps the old IP until its next lookup. Another namespace's new Service
  would have to receive that IP, which the Ingress author doesn't control.

## ASVS

Level 2, assessed against the 5.0.0 text (fetched from the OWASP/ASVS `v5.0.0` tag), for the agent
and CLI.

| Requirement | Verdict | Evidence |
|---|---|---|
| 5.1.1 | n/a | No uploads; served folders are read-only. The archive limits are documented in README "Serving files". |
| 5.2.1–5.2.3 | n/a | Nothing is uploaded or unpacked; archives are produced, never unpacked. |
| 5.3.1 | met | Served HTML and XML get a sandbox CSP without scripts, plus `nosniff` (`serve/mod.rs` `file`). |
| 5.3.2 | **not met on Windows** (T05-R-3) | Unix: per-segment decoding, `open_beneath` with `O_NOFOLLOW`, hidden names checked on the canonical path, and the trust test. |
| 5.4.1, 5.4.2 | met | `Content-Disposition` with an ASCII fallback and an encoded `filename*` (`serve/mod.rs:257-262`, `:389`). |
| 5.4.3 | n/a | The user serves their own files. |
| 12.1.1, 12.1.2 | met | rustls+ring defaults (`https.rs:22-36`). |
| 12.1.3 | n/a | No mTLS. |
| 12.2.1 | met | Agent and CLI use `https://` only (`https::parse_server`), with no fallback. |
| 12.3.1, 12.3.3 | not met, excepted | The agent-to-application leg is plain TCP (EXC-21, candidate). |
| 12.3.2 | met | webpki roots or the configured CA, hostname from the user's server (`https.rs`). `the_agent_tells_nothing_to_a_server_it_cannot_authenticate`. One gap: the probe's destination comes from the server (T05-R-2). |
| 12.3.4 | met, with EXC-10 | `--local-https` pins the leaf certificate's SHA-256 on first use (`agent/local_tls.rs`). Only the local user re-pins it, and a mismatch is refused and reported. |
| 13.1.1 | met | README lists the agent's outbound calls: server, release source, Kubernetes API. |
| 13.2.1 | not met | The agent authenticates with a static bearer token (`config.json`); this is a known design point. |
| 13.2.2 | met | The agent token manages only its own tunnels (T01). |
| 13.2.3 | met | No default credentials. |
| 13.2.4, 13.2.5 | **not met** (T05-R-2) | The probe goes where the server says. Otherwise the agent dials only the server, the targets the user configured, and the release source. |
| 13.3.1, 13.3.2 | met for a CLI | Secrets are 0600 in a 0700 home (umask tests). Windows pipe: not met (T05-R-4). The agent's environment keeps its tokens (T05-R-6). |
| 13.4.1 | met | Hidden names are never served or listed (trust test). |
| 13.4.2 | met | `MAGICPIPES_TEST_RELEASE_KEY` is behind `cfg!(debug_assertions)`; releases are `--release`. By reading. |
| 13.4.3 | met | Listings only with the user's `--serve` default, which is documented; `--no-list` exists. |
| 13.4.4, 13.4.5 | met | The agent's static server answers GET and HEAD only; there are no debug endpoints. |
| 15.1.2 | met | `Cargo.lock` plus `cargo deny` (crates.io only). |
| 15.1.3 | partly | Archive and listing limits are documented. The global archive semaphore is not per client (T05-R-5). |
| 15.2.1 | met | `cargo deny check` passes after SEC-047. |
| 15.2.2 | **not met** (T05-R-5, U-3) | |
| 15.2.3 | met | Test-only code is behind `cfg(test)` or `debug_assertions` (`set_session_source` is now test-only). |
| 15.3.2 | met | `https.rs` follows no redirects. Release downloads follow at most 5, https-only, and are SHA-256-checked. |
| 15.3.3 | met | `ServerOpen` fields beyond the id are ignored (trust test). |
| 15.3.4 | met | SEC-036 closed the address-less PROXY header. |
| 15.3.5 | met | serde-typed frames; a wrong type is `unsupported`. |
| 15.3.6 | met | The terminal page's script sets `textContent` only and keeps no state in object literals keyed by input. |
| 15.3.7 | n/a | |

Top 10:2025: A01 (broken access control) holds but for T05-R-1 and T05-R-3; A05 (security
misconfiguration) holds but for T05-R-4 (Windows defaults); A08 (software and data integrity: the
upgrade checks) holds, with T05-R-7 for availability. API10 (unsafe consumption of APIs): the server's
answers are bounded (64 KiB JSON) and their strings are escaped for the terminal after SEC-041,
except T05-R-2 and the stored `agent_id`. The Kubernetes API is consumed with types checked after
SEC-044. Proactive Controls: C3 (validate input) as API10 says; C10 (stop SSRF) is not met for the
probe (T05-R-2).

## Exceptions checked

All of these are still **candidates** in EXCEPTIONS.md's table; only EXC-10 has a full entry.

| EXC | Bounded as documented? | Told to the user where? | Edges tested by |
|---|---|---|---|
| EXC-03 writable terminal | Yes for start-up and the key. A key holder also gets the agent's tokens from its environment (T05-R-6); the README says the program runs "without" them. | README "--write lets visitors type" ("share it like a password") | `a_web_terminal_starts_nothing_without_its_key…`; e2e `web_terminal` |
| EXC-04 read-only terminals anonymous | Yes: 60 starts a minute, `--max-clients` (default 5), and input discarded | README web terminal section | e2e `web_terminal`; `shell/mod.rs` `origins` |
| EXC-09 sockets and folders as the agent's user | Yes: sensitive sockets and roots refused without the flags | README :404-405, :990, :1067 | existing unit tests in `agent/unix.rs` and `serve/` (not re-read) |
| EXC-10 `--local-https` | Yes: leaf SHA-256 pin set only by the local user's `add`, mismatch refused and reported (`CertificateChanged`) | README :1085 | by reading only (`agent/local_tls.rs`); no trust test drives a changed local certificate |
| EXC-11 Windows | **No**: the reopen by path undoes even the last-component check (T05-R-3), and the pipe can be squatted by another user, not just read (T05-R-4) | README :984 (symlinks only); the pipe isn't mentioned | none (no Windows) |
| EXC-16 remote upgrade | Yes for integrity (signed, newer, own source); availability not bounded (T05-R-7) | README :1515 | `a_server_can_ask_for_an_upgrade_only_to_a_signed_newer_release…` |
| EXC-21 plain agent-to-app leg | Yes | README :1085 (`--local-https` as the alternative) | none needed |

## Not reviewed

- **Windows**: everything is by reading only. T05-R-3 and T05-R-4 need the Windows test machine.
- **Browser**: no browser test was run. I did not look at SEC-037's Tags page, and I did not check
  LR-29 (OSC 8 links) in Chrome; I accept the test author's reading of xterm.js.
- **Bench**: not run (SEC-035 and SEC-045 stay needs-bench on Linux).
- **Delegated reading**: `agent/serve/`, `agent/shell/`, `upgrade`/`release`, `ipc`/`state`/`takeover`
  were read in depth by delegated readers. I spot-checked only the lines each candidate cites.
- **Not read in depth**: `core/mux.rs`, `agent/session.rs` beyond the handshake and withdrawal
  paths, `agent/kube.rs`'s HTTP client (timeouts and sizes), `declared.rs`, `agent/health.rs`,
  `agent/udp.rs`, `agent/unix.rs`.
- **Out of scope (T06)**: hostile-server floods and the agent's memory under them.
- **Owner's tests**: the owner's ignored tests (SEC-007, SEC-009 ×2, SEC-013, SEC-014) and SEC-023
  were not re-run with `--ignored`.
