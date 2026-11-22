# T07 assignment: W7 platform, configuration and supply chain, with the rest of W6

Two workstreams in one turn: T06 did not reach all of W6, and W7 is independent of the others
(ledger, "Now"). **Order of work for the test author: part A, then B, then C.** Say in TESTS.md
what was not reached; T09 is the last turn with a test author.

- **Checkout**: `/Users/eappdou/playground/magicpipes/.claude/worktrees/magicpipes-security-audit-d49c74`,
  branch `claude/magicpipes-security-audit-d49c74`. Commit here; never push.
- **Base commit**: `3be90a4` (`Security audit T06: verdict`; the reviewer diffs from here).

## Part A: open findings without a test (write these first)

Files in `docs/security/findings/`; each one's "How to see it" says what the test does.

- SEC-064 (Medium): four connections that send a PROXY header and nothing more, then a fifth
  to the management host's name (`listen.rs` unit test).
- SEC-065 (Medium): one UDP source's 401 queries, then another source's; 32 idle TCP
  connections from one address, then another's query (`certs/dns.rs` unit tests).
- SEC-066 (Medium): one agent's registrations and an administrator's audit entry across
  `prune()` (a server unit test with a test-sized limit).
- SEC-067: the blocked bucket's one attempt kept spent (`mgmt/mod.rs` unit test).
- SEC-068: an account with no link this hour after 30 addresses used the links' share
  (`control/email.rs` unit test).
- SEC-048's rest: a publish between the route lookup and the subscription (`data/proxy.rs`;
  if no test can reach a window without an `.await`, say so and leave it to the fixer and
  reviewer by reading).
- SEC-049's rest: `login` answered with an all-digit base domain (`0.0.1`), then `add`
  answered with `hostname = 10.0.0.1` (`HostileServer`); and, to record what stays open for the
  owner, a `public_url` on the tunnel's own hostname with another port (ignored, with the
  finding's id, saying it needs the wire change).
- SEC-023's documented edge: 1,001 networks each holding one device login (should it pass or
  fail? Write what happens; lead LR-43).

## Part B: the rest of W6 (shared resources and failure)

- **Scope**: as T06's assignment (`turns/T06/ASSIGNMENT.md`), for what its TESTS.md lists under
  "Could not test".
- **Invariants to test**, each with its control and one over each limit:
  - ISO-Q1: the management host's places counted apart for established connections and (with
    SEC-064) in the handshake; UDP flows per source address (L32: what a forged source can
    take, shown through what the harness allows); the SSH gateway's authenticated connections
    per client; many IPv6 /64s through a trusted proxy's header; lead LR-42 (10,000 established
    connections with no share per tunnel: with a test-sized limit, do few addresses hold every
    tunnel's place?).
  - ISO-Q3: a `HostileAgent` with the most connections and a reader that never reads: what the
    server holds (lead LR-40, EXC-22: one connection is enough to show whether a window fills;
    measure the server process's memory before and after, and say the numbers); an RPC flood
    (4 connections × 256 register and unregister calls) while another agent's ping and a
    management page are timed (lead LR-41); ACME orders, certificates and ports one agent can
    use up (the limits in `control/registry.rs` and `certs/`).
  - ISO-Q4: the `use_code` table (`data`).
  - ISO-Q5: a stalled provider (`FakeOidc` held open), mail server (`FakeSmtp`), webhook
    receiver, DNS client and database, each with something else timed meanwhile (a tunnel
    request, a management page, another person's sign-in).
  - ISO-B6 (never tested; from W2): a file in a served folder can't script against the
    visitor's session unless the tunnel has `--site`: HTML, SVG and XML files, the headers they
    get with and without `--site`, and a listing with hostile file names (escaped).
- **Leads**: LR-32 (a shell tunnel's kept connection after the tunnel is added again), LR-34
  (256 × 1 MiB of queued input per writable terminal session: the agent's memory with a
  program that never reads), LR-43 (the SEC-052 and SEC-061 notes), V16 under a flood (what a
  refused connection leaves in the log at the default level).

## Part C: W7 platform, configuration and supply chain

- **Scope** (under `crates/magicpipes-server/src/` unless a crate is named): `config.rs`,
  `main.rs`, `certs/`, `store/mod.rs`, `handover.rs`, `upgrading.rs`, `control/notify.rs`,
  `control/upgrades.rs`, `gateway.rs`, `mail.rs`, `oidc.rs`, `github.rs` (outbound requests);
  `Dockerfile`, `docker/`, `docker-compose.yml`, `docs/KUBERNETES.md`, `magicpipesd.example.toml`;
  `.github/workflows/`, `scripts/release-*`, `deny.toml`, `Cargo.lock`; the vendored browser
  assets (`crates/magicpipes-core/assets/terminal/`, the RDP and VNC clients under
  `mgmt/assets/`: their READMEs, versions, licenses, and whether the files match their stated
  sources as far as that can be checked without fetching anything); logging throughout.
- **Attackers and entry points**: an administrator, or someone with an administrator's session
  (T7 if the plan names one), making the server send requests (webhooks, provider discovery,
  mail, release sources: L36); T4/T6 a local user on the server's machine reading its files
  (L37); T1 to T3 putting text into the server's log and audit log (L38); a compromised
  dependency, action or release channel (L35), by reading.
- **Invariants to test**: ISO-R7 and ISO-C6 held in T01 and T02: add only what W7's scope
  needs (the text log and `/metrics` for ISO-C6). ISO-Q5 for the outbound clients (part B).
- **Leads to settle**: L35 (actions pinned to tags; no SBOM, provenance or image signature: by
  reading; findings or proposals), L36 (where each outbound request can go: resolved
  addresses, private ranges, redirects, plain HTTP; test with local listeners), L37 (mode and
  ownership of every file that holds a secret after every write, under umask 000, and what a
  `VACUUM INTO` backup contains), L38 (which refusals on the data plane are recorded; remote
  strings in the text log: a hostname, a path, a user agent, an agent's name with newlines and
  escape sequences; that no token, cookie, code or key is ever written, at debug level too),
  L39 (no `SECURITY.md`: T08 drafts it), LR-26 (`ssh_reports` drops audit lines under a
  burst: count them), LR-38 (pre-release versions compare as strings), and the two `lettre`
  STARTTLS advisories that T03 left to this turn (RUSTSEC-2026-0560, -0562, -0565: fixed by the
  update; say whether the mail transport's configuration allows a downgrade today).
- **ASVS chapters to assess** (reviewer, from the 5.0.0 text): V13 (configuration, the
  server's side), V14 (data protection: what is stored, cached and sent; secrets at rest), V16
  (logging: inventory, content, encoding, protection) at Level 2; V11 for release signatures
  and V12 for the server's outbound clients and mail. Top 10:2025 A02, A03, A04, A08, A09. API
  Security 2023 API7, API8. Proactive Controls C5, C6, C9, C10. By reading: OWASP CI/CD
  Security Top 10 against `.github/workflows/`, Kubernetes Top 10 against `docs/KUBERNETES.md`
  and the manifests it shows, the Docker cheat sheet against `Dockerfile` and `docker/`.
- **Exception candidates to check**: EXC-07 (per-name ACME certificates put every tunnel
  hostname in public certificate logs), EXC-19 (plain HTTP to this machine is allowed for
  providers and webhooks, and debug builds trust `MAGICPIPES_TEST_RELEASE_KEY`, both for
  tests), EXC-22 (measure, part B).

## For every part

- **Out of scope**: anything on Windows; fetching anything from the internet (no checks
  against upstream sources or registries: say what would need one); pushing, tagging,
  touching release keys, registries or CI secrets (rule 2); benchmark-sized floods (a test goes
  one over a limit, or uses a test-sized limit).
- **Owner approvals in force**: none. Not decided by the owner, so not to be built: a rule
  about who may take a released name, an edge rule for cross-origin requests between tunnels,
  what a password reset removes, a required second factor, what an API token's `connect`
  connection follows, binding a GitHub rule when it is made, a share of data streams per
  tunnel, the wire change for SEC-049's port, rebuilding the registry after a panic, shipping
  the audit log elsewhere, new dependencies, changes to CI workflows or release scripts
  (propose them: a workflow can't be tested here).
- **Data-path fixes** (`data/`, `listen.rs`, `mux.rs`, `agent/forward.rs`, `agent/serve/`) are
  measured with `scripts/bench` (alternating builds; re-run before calling a difference noise)
  or reported `needs-bench`. SEC-064's fix is on the accept path of every connection.
- **Gates when this turn began** (auditor, on `3bd4470`, the same code as the base): clippy,
  `cargo test --locked --workspace` (`trust` 92 passed), `cargo deny check` and the six ignored
  `browser_` e2e tests pass. Ignored tests that fail as expected and stay ignored: `trust`
  `browser_a_sibling_cannot_act_on_another_tunnel` (SEC-013),
  `browser_a_sibling_cannot_plant_or_push_out_cookies` (SEC-014),
  `a_private_name_stays_private_through_remove_and_add` (SEC-007),
  `a_password_reset_ends_what_an_intruder_added` and
  `a_password_reset_ends_an_ssh_key_an_intruder_added` (SEC-009),
  `a_flooded_tunnel_leaves_its_sibling_on_the_same_agent_its_share` (SEC-055, EXC-18);
  `control/tests.rs` `a_panic_under_the_registry_lock_does_not_stop_every_registration`
  (SEC-062, the owner's).
- **The trust suite takes three minutes, and its start-up waits have failed under load.** Keep
  new tests short; prefer unit tests beside the code where a limit can be shown there.

## Fix list

Written by the auditor after the tests are triaged.
