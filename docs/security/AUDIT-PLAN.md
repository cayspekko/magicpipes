# Audit plan

Read [README.md](README.md) first. This file says what is audited, against what, in which order,
and when the audit is finished. Written 2026-11-21 against `cb242fe` (release 0.2.0), from
`docs/ARCHITECTURE.md`, `docs/USERS.md`, `docs/ROADMAP.md`, `docs/KUBERNETES.md` and a read of the
authorization, sign-in and proxy code. Nothing was run.

## Objective

1. **Verify** that the boundaries MagicPipes documents hold, with a test for each
   ([ISOLATION.md](ISOLATION.md)).
2. **Cover** OWASP's guidance for building software, requirement by requirement
   ([OWASP-COVERAGE.md](OWASP-COVERAGE.md)): ASVS 5.0 at Level 2, and Level 3 for authorization,
   tokens, cryptography and communication.
3. **Compare** with what Zscaler Private Access, Cloudflare Access and ngrok document, and say
   for each gap whether to close it or accept it ("Zero-trust parity" below).
4. **Record** every risk the product takes on purpose as an explicit, bounded exception
   ([EXCEPTIONS.md](EXCEPTIONS.md)).

Out of scope: live deployments, third-party services themselves (identity providers, Let's
Encrypt, GitHub), the applications behind tunnels, and `crates/magicpipes-bench`.

## Trust zones

```text
 Z0 internet client ─┐                                          Z7 outside services
 Z1 signed-in user ──┼─ B1 ─▶ ┌────────── magicpipesd (Z5) ─────────┐ ◀─ B6 ─ providers, mail,
 Z2 administrator ───┘        │ data plane │ control plane │ mgmt   │         ACME, DNS, webhooks,
                              └─────▲──────────────▲────────────────┘         release source, kube API
                                    │ B3           │ B2
                     Z3 agent (machine credential), always dialing out
                                    │ B4
                     Z4 local targets: port, socket, HTTPS app, folder, program in a pty
                     Z6 other local users on the agent's machine ── B5 ── agent IPC
```

| Zone | Trust | Notes |
|---|---|---|
| Z0 internet client | none | Reaches public listeners, public ports, the SSH gateway, port 53 with DNS-01, the sign-in pages |
| Z1 user (member) | authenticated, not trusted with others' tunnels | Session, API tokens, connect passes, SSH keys; may own machines |
| Z2 administrator, admin token | manages everything, connects to nothing by role | The admin token is break-glass: always valid, no second factor |
| Z3 agent | authenticated, not trusted with other agents' tunnels | Personal (a user's) or service. Assume its token can be stolen |
| Z4 application behind a tunnel | hostile | Controls every byte it returns, and script in visitors' browsers |
| Z5 server host and operator | trusted | Holds `session-key`, the SSH user CA, CA keys, plaintext of tunnel traffic. An exception, not a finding |
| Z6 local users beside the agent | none | Must not drive the agent or read its state |
| Z7 outside services | authenticated where possible, input untrusted | Every answer is bounded, timed and parsed defensively |

Boundaries: **B1** public and management listeners, **B2** agent gateway and RPCs, **B3**
server-opened streams, **B4** agent to local target, **B5** agent IPC and files, **B6** outbound
requests, **B7** between tunnels in a visitor's browser (no code sits on it; see ISO-B).

## Attackers

| | Attacker | Wants |
|---|---|---|
| T1 | Eve, unauthenticated | A private tunnel, an account, the server, or to stop everyone's traffic |
| T2 | Mallory, a member with a machine | Someone else's tunnel, names, traffic or session; an administrator's role |
| T3 | A hostile application, or script injected into a legitimate one | The visitor's other tunnels and their management session |
| T4 | A stolen agent token | Other agents' tunnels, wider access, a silent share of traffic |
| T5 | A hostile or compromised server, from the agent's side | Anything on the machine that the user didn't publish |
| T6 | A local user on the agent's machine | The agent's credential and control of its tunnels |
| T7 | A compromised dependency, action or release channel | Code running in the server or on every machine |
| T8 | An administrator acting quietly | Reading private tunnels without a trace |

## Method per workstream

1. **Model**: the auditor names the assets, entry points and attacker for the scope, from this
   plan and the code, in the turn's assignment.
2. **Test trust**: the test author turns the workstream's invariants into tests against the real
   server and agent. A failing test is the evidence of a finding.
3. **Fix**: the fixer makes them pass under `CLAUDE.md`'s rules, or says why the right answer is
   a design change or an exception.
4. **Review**: the reviewer reads the fixes and then the workstream's code for what tests don't
   reach: logic, races, error paths, cryptographic use, unbounded input.
5. **Decide**: the auditor reruns the gates, registers findings, updates the ledger.

Method references: OWASP Web Security Testing Guide for test technique, the OWASP Threat Modeling
and Attack Surface Analysis cheat sheets, STRIDE per boundary, OWASP SAMM's Verification
practices for what "done" means.

## Workstreams

Leads are **unverified**. They are what a planning read suggested checking first, not findings.

### W1. Authorization and tenancy

- **Scope**: `authz.rs`; `control/` (`registry`, `directory`, `tags`, `rules`, `hostnames`,
  `views`, `users`, `sessions`); `mgmt/api.rs`, `mgmt/extract.rs`, `mgmt/accounts.rs`,
  `mgmt/ui.rs`; `store/` (`users`, `tags`, `rules`).
- **Invariants**: ISO-C1 to C6, ISO-I7, ISO-I8. Scenarios S2, S5, S7.
- **OWASP**: ASVS V8, V2, V4; Top 10 A01, A06; API1, API3, API5, API9.
- **Questions**: Does every access decision go through `authorize`, with no owner compared
  inline? Is every route in the route × principal matrix? Does any view, metric or message name
  what its reader may not discover? Can any request body carry a field its sender may not set?
- **Leads**
  - L01 `/auth/tunnel` answers "not found" and "no access" differently, so a signed-in member can
    tell which private hostnames exist. `USERS.md` accepts this for anonymous clients; check
    whether the signed-in case tells more (custom hostnames, names under a wildcard).
  - L02 API tokens carry their user's whole role, a connect pass every tunnel its user may reach,
    an SSH key every SSH tunnel. None can be narrowed to one tunnel or to read-only.
  - L03 The server's own checks reach private tunnels without a user (`control/checks.rs`), and
    the check path is the owner's. Confirm that nothing of the answer reaches anyone but those
    who manage the tunnel, and that an administrator can't use a check to read one.
  - L04 `/metrics` labels series by tunnel name and agent id; history, alerts, digest email and
    webhooks carry names too. Confirm each reader gets only their own.

### W2. Tunnel-to-tunnel isolation on the data plane

- **Scope**: `data/` (`mod`, `proxy`, `pool`, `gate`, `io`), `tunnel_auth.rs`, `listen.rs`,
  `forwarded.rs`, `proxy_header.rs`; `mgmt/accounts.rs` `auth_tunnel`; `agent/forward.rs`.
- **Invariants**: ISO-R1 to R3, R7, ISO-I1 to I6, ISO-B1 to B5, B7. Scenarios S1, S8.
- **OWASP**: ASVS V3, V4, V7, V9, V12; Top 10 A01, A05, A06; Proactive Controls C8.
- **Questions**: What can a page on one tunnel do to another origin under the same base domain?
  Is every signed token bound to host, user, kind and time? Can two visitors' messages cross on a
  pooled connection? What does an application learn about its visitor, and can a client forge it?
- **Leads**
  - L05 Tunnels are same-site with each other, so a page on one can send credentialed requests,
    unsafe methods and WebSocket handshakes included, to another private tunnel the visitor is
    signed in to. Nothing at the edge looks at `Origin` or `Sec-Fetch-Site` for tunnel traffic.
  - L06 `/auth/tunnel` issues a code on a GET with no page in between. Confirm only the tunnel's
    own host can start it (the `__Host-` state cookie) and that `host` and `return` can't send a
    code anywhere else.
  - L07 `X-MagicPipes-User` is a plain header. An application can trust it only if the agent is
    its only way in. Compare with a signed assertion an application can verify (W8).
  - L08 Only the management host sends `Strict-Transport-Security`; the pages MagicPipes serves
    on tunnel hosts don't.
  - L09 `/.magicpipes/logout` answers any method, so another site can sign a visitor out.
  - L10 A script can set a cookie for the base domain with `document.cookie`, which header
    rewriting never sees: cookie tossing against sibling applications, eviction of the management
    session cookie, and oversized headers against the management host.
  - L11 The tunnel cookie names a hostname and a user, not a tunnel or its owner. See ISO-R5 for
    what a name's next holder inherits.
  - L12 The upstream pool depends on hyper agreeing with every application about where a message
    ends. Test the classic disagreements rather than assume.

### W3. Identity, sessions and the management site

- **Scope**: `mgmt/` (all pages, `extract`, `html`, `ui.js`, `codes`, `email`, `settings`,
  `proxy_auth`), `oidc.rs`, `github.rs`, `proxy_auth.rs`, `totp.rs`, `mail.rs`, `control/`
  (`oidc`, `sso`, `totp`, `email`, `device`, `users`, `settings`), `store/` (`users`, `email`,
  `settings`), `magicpipes-core` `secret`.
- **Invariants**: ISO-I3, I6, I7, ISO-B2, ISO-Q4.
- **OWASP**: ASVS V1, V3, V6, V7, V9, V10, V11, V14; Top 10 A04, A05, A07; API2, API6; Proactive
  Controls C2, C7, C8.
- **Questions**: Is every password, code, link, token and cookie generated, stored, compared,
  limited and ended as the OWASP cheat sheets say? Is every interpolated value escaped and every
  CSP as tight as its page allows? Which GETs have effects?
- **Leads**
  - L13 One `session-key` signs six kinds of token and derives the encryption key. Check domain
    separation field by field, what a leak costs, and that there is a way to rotate it.
  - L14 Account linking by address (`link_by_email`, `trust_email`): can a provider's claim, or
    an unverified address, become someone else's account, tags or SSH principal?
  - L15 Proxy sign-in by plain headers rests on `trusted_proxies` and one shared secret. Test
    duplicate, folded and differently-cased headers, and the path that reaches the listener
    without the proxy.
  - L16 The device flow (`/cli`) can be phished: an attacker starts it and sends the victim the
    link. Check what the approval page says, the code's size and life, and the 1,000-entry table.
  - L17 Sign-in codes are optional and the admin token takes none. Nothing lets an administrator
    require a second factor.

### W4. Ports, SSH, terminals and desktops

- **Scope**: `data/` (`ports`, `connect`, `ssh`, `terminal`, `desktop`), `mgmt/terminal.rs`,
  `mgmt/desktop.rs`, `control/ssh.rs`, `store/ssh_keys.rs`, `magicpipes-cli` `connect.rs`,
  `agent/udp.rs`, the vendored browser clients.
- **Invariants**: ISO-R5, R6, ISO-I6, I7, I9, ISO-Q1. Scenarios S3, S4.
- **OWASP**: ASVS V4, V8, V11, V12; Top 10 A01, A04, A07.
- **Questions**: Does each entry point reach only its own kinds? Is every long-lived connection
  rechecked on publish? What does the server hold or read for each kind, and is that in
  `EXCEPTIONS.md`?
- **Leads**
  - L18 The browser terminal's certificate has the person's email as its principal. Follow where
    that address comes from and whether two accounts can ever present the same one.
  - L19 The certificate lasts five minutes but a session lasts as long as it likes. Check what
    ends it, and whether the certificate could be limited further (source address, one host).
  - L20 A connect pass approved in a browser lasts `session_max_age_secs` and covers every tunnel
    its user may reach. Check where the CLI keeps it and what revokes it.
  - L21 PROXY protocol and `X-Forwarded-For` are believed from `trusted_proxies` only. Test an
    untrusted peer sending them on every listener, and allow-lists behind a proxy.
  - L22 RDP: the client's `destination` is ignored and the server completes TLS itself. Test that
    nothing the page sends chooses where the stream goes, and the DER and TPKT parsing.

### W5. The agent and its machine

- **Scope**: `magicpipes-core` (`proto`, `mux`, `upgrade`, `release`), `magicpipes-cli` (all of
  `agent/`, `ipc`, `platform`, `state`, `client`, `https`, `declared`, `upgrading`, `main`).
- **Invariants**: ISO-R4, ISO-A1 to A6, ISO-C5. Scenarios S5, S6, S9.
- **OWASP**: ASVS V5, V12, V13, V15; Top 10 A01, A05, A08; API10; Proactive Controls C3, C10.
- **Questions**: What can a hostile server make an agent do? What can a local user, an Ingress
  author, or a file in a served folder make it do?
- **Leads**
  - L23 The web terminal's program is started with `TERM` and `COLORTERM` added and nothing
    removed, so it may inherit the agent's environment. In a container that can include
    `MAGICPIPES_TOKEN`.
  - L24 Ingress backends are looked up "in the Ingress's namespace only". Test `ExternalName`
    Services, headless Services and annotations that set tags or visibility.
  - L25 Windows: the pipe's default ACL, files that rely on the profile's ACL, and only the last
    path component protected against symlinks. Documented; decide between fixing and excepting.
  - L26 `--local-https`, RDP certificates and SSH host keys are trusted on first use. Check who
    can reset each and whether a reset is audited.
  - L27 Self-upgrade: the manifest's signature, the "newer only" rule, the `.new` and `.old`
    files beside the binary, and `MAGICPIPES_TEST_RELEASE_KEY` being unreachable in release builds.

### W6. Shared resources and failure

- **Scope**: `listen.rs`, `mux.rs`, `data/pool.rs`, `data/ports.rs`, `control/sessions.rs`,
  `control/registry.rs`, `certs/dns.rs`, every limiter and bounded table, every parser of remote
  bytes (`proto.rs`, `proxy_header.rs`, `forwarded.rs`, `certs/dns.rs`, `data/desktop.rs`,
  `core` `cidr`, `url`, `names`, `agent/kube.rs`).
- **Invariants**: ISO-Q1 to Q6. Scenario S10.
- **OWASP**: ASVS V2, V15, V16; Top 10 A10, A06; API4; Proactive Controls C3.
- **Questions**: For every buffer, queue, map, connection and stream: what is its bound and
  timeout, who shares it, and what happens above the bound? What does a panic take with it?
- **Leads**
  - L28 Each agent connection may buffer 128 MiB of receive window, an agent has up to 8, and
    members enroll machines. Work out what one member can make the server hold.
  - L29 `publish` rebuilds the whole table under the registry lock. Check what limits how often
    one agent can cause it.
  - L30 Limiter tables hold 10,000 keys. Check what eviction does when an attacker fills one.
  - L31 The DNS responder answers UDP on port 53 with one global rate limit: reflection, and a
    flood that starves certificate renewal.
  - L32 UDP flows are per source address, which can be forged; one address may hold an eighth.
  - L33 There is no fuzzing or property testing anywhere. Add it for every parser above without a
    nightly toolchain (the workspace is pinned to Rust 1.99).
  - L34 Panics unwind (no profile sets otherwise). Find every `std` lock a panic could poison on
    a path remote input reaches, and what stops afterward.

### W7. Platform, configuration and supply chain

- **Scope**: `config.rs`, `main.rs`, `certs/`, `store/mod.rs`, `handover.rs`, `upgrading.rs`,
  `control/notify.rs`, `control/upgrades.rs`, `gateway.rs`; `Dockerfile`, `docker/`,
  `docker-compose.yml`, `docs/KUBERNETES.md`; `.github/workflows/`, `scripts/release-*`,
  `deny.toml`, `Cargo.lock`; vendored assets; logging throughout.
- **Invariants**: ISO-R7, ISO-C6, ISO-Q5.
- **OWASP**: ASVS V11, V12, V13, V14, V16; Top 10 A02, A03, A04, A08, A09; API7, API8; Proactive
  Controls C5, C6, C9, C10; OWASP CI/CD Security Top 10; Kubernetes Top 10; Docker cheat sheet.
- **Questions**: Is every default the safe one? Where can the server be made to send a request,
  and to whom? What is logged, who can read it, and would an attack be noticed? Could a release
  be forged or a dependency swapped?
- **Leads**
  - L35 Actions are pinned to tags (`actions/checkout@v4`, `Swatinem/rust-cache@v2`,
    `dtolnay/rust-toolchain@1.99` and others), not commits. Releases carry a signed manifest but
    no SBOM, provenance attestation or image signature.
  - L36 Outbound requests (provider discovery, webhooks, mail, release downloads) allow plain
    HTTP to loopback by host name. Check resolved addresses, private ranges, redirects and
    rebinding; a webhook is an administrator's way to reach the server's own network.
  - L37 Files that hold secrets: `session-key`, `ssh-user-ca`, `ssh-host-key`, provider secrets,
    webhook files, backups from `VACUUM INTO`, the generated configuration, logs. Check mode,
    ownership and what a backup contains.
  - L38 The audit log is bounded and lives in the same database it describes. Check which
    refusals on the data plane are recorded, whether remote strings can forge lines in the text
    log, and that no secret is ever written.
  - L39 There is no `SECURITY.md`, so no stated way to report a vulnerability.

### W8. Zero-trust parity and policy

Design work. Its output is decisions and proposals for the owner, not code, unless a gap is small.

- **Scope**: the whole product against NIST SP 800-207's tenets and what Zscaler Private Access,
  Cloudflare Access and ngrok publish. **Check vendor claims against their current documentation
  during this turn; the table below is from memory.**
- **Invariants**: ISO-B3, ISO-R5, ISO-I8, and every one still `unknown`.
- **OWASP**: ASVS V8, V15; Top 10 A06; SAMM Design (Threat Assessment, Security Requirements).
- **Deliverables**: `turns/T08/PARITY.md` (each row below: holds, gap to close, or exception),
  proposals for the gaps worth closing, the final exceptions register, and a draft `SECURITY.md`.

## Zero-trust parity

| Capability | Others | MagicPipes today (to verify) | Plan |
|---|---|---|---|
| Connectors dial out; nothing listens on the private network | all three | Yes: the agent always dials out | Test ISO-A1 |
| Access per application, never to a network | ZPA segments, Access applications | Yes: a tunnel is one target | Test ISO-R4, R6 |
| Identity checked on every request, revocation at once | Access, ZPA | Yes for HTTP; on publish for long connections | Test ISO-I6 |
| Tenants on separate sites in the browser | ngrok's domains are public suffixes | No: one base domain, same-site | L05, L10: decide ISO-B3, B4 |
| Policy per application: session length, second factor, network, country | Access, ZPA, ngrok traffic policy | Tags only; allow-lists for ports only | Proposal |
| Device posture | Access, ZPA | None | Exception or roadmap |
| A signed identity assertion the application verifies | Access's JWT header | A plain header | L07: proposal |
| Credentials scoped to one application | Access service tokens | User-wide passes, tokens, keys | L02: proposal |
| Short-lived SSH certificates | Access | Yes, five minutes | Test ISO-I9 |
| The operator cannot read traffic (end-to-end option) | ngrok agent-side TLS, ZPA double encryption | No, except SSH through the gateway | Exception, or proposal |
| A reserved name stays with its account | ngrok reserved domains | Unknown | ISO-R5 |
| Every access decision logged, exportable, tamper-evident | all three | Bounded audit log in SQLite | L38: proposal |
| Second factor enforceable by administrators | all three | Optional per person | L17: proposal |
| Provisioning and offboarding from the provider (SCIM, back-channel logout) | Access, ZPA | Re-checks and idle disabling only | Exception or roadmap |
| Signed releases with provenance | ngrok, Cloudflare | Signed manifest; no provenance or SBOM | L35 |

## Turn schedule

Ten turns at most. Findings a review raises in turn N are tested and fixed in turn N+1, so the
last two turns are for what is still open.

| Turn | Workstream | Why here |
|---|---|---|
| T01 | W1 Authorization and tenancy | Every other boundary leans on it; builds the cast and the route matrix |
| T02 | W2 Tunnel-to-tunnel isolation | The product's core promise; needs T01's fixture |
| T03 | W3 Identity, sessions, management site | Who a principal is, before what kinds they reach |
| T04 | W4 Ports, SSH, terminals, desktops | Highest privilege per session |
| T05 | W5 The agent and its machine | The other side of the trust boundary |
| T06 | W6 Shared resources and failure | Needs the harnesses T02 to T05 built |
| T07 | W7 Platform, configuration, supply chain | Independent of the others |
| T08 | W8 Zero-trust parity and policy | Needs every earlier verdict |
| T09 | Regression | The whole trust suite, every fix reviewed together, open items |
| T10 | Closure | Final verification and `FINAL-REPORT.md`; spare if an earlier workstream needed a second turn |

The auditor may reorder, merge two workstreams, or give one a second turn, and says why in the
ledger. Stop early when the completion criteria are met; stop at T10 whatever is open, and list it.

## Severity

| | Meaning here | Must be |
|---|---|---|
| **Critical** | Without authorization: a private tunnel's traffic, another tenant's session or credential, code on the server or a machine, a signing or session key | Fixed and verified |
| **High** | The same with a precondition (an account, an agent token, a visitor's click); an administrator's role from a member's; one unauthenticated client stopping every tenant | Fixed and verified |
| **Medium** | A broken invariant with no complete attack yet; one tenant degrading another; other tenants' names or targets disclosed | Fixed, excepted or deferred with a reason |
| **Low** | A missing layer of defence; a deviation from a cheat sheet with no path to harm | Fixed when cheap, else listed |
| **Info** | Worth knowing | Listed |

A finding also records its CWE, the ASVS section it fails, the invariants it breaks and the
attacker (T1 to T8) who could use it.

## Completion criteria

1. W1 to W8 each have a verdict.
2. No invariant in `ISOLATION.md` is `unknown`.
3. No row in `OWASP-COVERAGE.md` is `not assessed`.
4. No Critical or High finding is open; every Medium is fixed, excepted or deferred with a reason
   written for the owner.
5. `cargo clippy --locked --workspace --all-targets -- -D warnings`, `cargo test --locked
   --workspace` and `cargo deny check` pass, run by the auditor. Browser tests were run, or the
   ledger says they weren't and why.
6. Every exception has its edges pinned by a test, or says why none is possible, and is listed
   for the owner's signature.
7. `FINAL-REPORT.md` exists: what was checked, what was found, what changed, what is still open,
   what the owner must decide.

## What changes need

Every fix follows `CLAUDE.md`. In particular: a data-path fix (`data/`, `listen.rs`, `mux.rs`,
`agent/forward.rs`, `agent/serve/`) is measured before and after with `scripts/bench` or is
marked `needs-bench` in the ledger; a sign-in, cookie, redirect or CSP fix also runs the ignored
browser tests; a user-visible change updates `README.md`, a design change `ARCHITECTURE.md`, a new
error code the README's list; new behavior gets an end-to-end test.
