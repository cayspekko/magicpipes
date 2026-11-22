# OWASP coverage

What OWASP asks of software being built, mapped to where MagicPipes answers it and which
workstream checks it. The auditor fills **Status** as turns close: `not assessed` → `met` (the
test or code that shows it) | `finding` (SEC id) | `excepted` (EXC id) | `n/a` (why).

The mapping is at chapter and section level. **Requirement numbers are taken from the standard's
text when a row is assessed, not from memory**: a role that cites `ASVS 8.2.1` has read it. The
standards: ASVS 5.0.0, Top 10:2025, API Security Top 10 2023, Proactive Controls 2024, with the
Web Security Testing Guide and the Cheat Sheet Series for technique.

## Application Security Verification Standard 5.0

Target: **Level 2** throughout; **Level 3** for V8, V9, V11 and V12, where a failure crosses
tenants.

| Chapter | In MagicPipes | Code | Turn | Status |
|---|---|---|---|---|
| V1 Encoding and Sanitization | Server-rendered HTML, file listings, the terminal page, SVG charts, email bodies, log lines, the request line of a check, header values built from input | `mgmt/html.rs` and every page, `agent/serve/listing.rs`, `core/terminal.rs`, `mgmt/chart.rs`, `mail.rs`, `control/checks.rs` | T03, T05 | not assessed in full: T03 met for the management pages and email (`turns/T03/REVIEW.md`, both passes, from the 5.0.0 text); finding SEC-025 fixed. File listings and the terminal page are T05's |
| V2 Validation and Business Logic | Names, hostnames, CIDRs, tags, ports, check paths, tunnel declarations, quotas, limits that can't be skipped or raced | `core` `names`, `cidr`, `url`; `control/registry.rs`, `control/tags.rs`, `declared.rs`, `config.rs` | T01, T06 | not assessed in full: T01 met for W1's scope (`turns/T01/REVIEW.md`), finding SEC-008 (2.2.3); T06 pending; T06 for 2.4 (anti-automation and limits): 2.4.1 not met until SEC-064, SEC-065, SEC-066 and SEC-067 are fixed; limiters for sign-in, mail, device logins and archives hold (SEC-022, 023, 052, 057, 058 fixed) |
| V3 Web Frontend Security | CSPs per page, cookies and their prefixes, same-site tunnels, CORS, framing, `ui.js`, vendored xterm.js, IronRDP and noVNC | `mgmt/mod.rs`, `data/gate.rs`, `mgmt/assets/`, `core/assets/terminal/` | T02, T03 | met with findings and exceptions (T02 tunnel hosts, T03 the management site): SEC-012, SEC-013 open; SEC-014 excepted (EXC-13); SEC-016, 017, 019, 021 fixed; not met without a finding: 3.4.1 (`includeSubDomains`), 3.4.7, 3.4.8 (EXC-24 candidate) |
| V4 API and Web Service | The JSON API, WebSockets (terminals, desktops, proxied), HTTP message handling in the proxy, upgrades | `mgmt/api.rs`, `data/proxy.rs`, `data/terminal.rs`, `data/desktop.rs`, `gateway.rs` | T01, T02, T04 | T01 met for the JSON API (4.1); T02 met 4.2 (hyper; 26 framing cases), finding SEC-020; T04 met 4.4.1, 4.4.2 (terminal and desktop WebSockets: WSS only, `Origin` checked, with and without Fetch Metadata); 4.4.3, 4.4.4 not applicable; findings SEC-028, SEC-033 fixed; 4.3 (GraphQL) not applicable. Assessed |
| V5 File Handling | Static folders, archives, certificates and keys pasted on the Settings page, the upgrade download | `agent/serve/`, `certs/provided.rs`, `core/upgrade.rs` | T05, T07 | not assessed in full: T05 at Level 2 for served folders and archives: 5.3.1, 5.4.1, 5.4.2 met; 5.3.2 met on Unix, not met on Windows by reading (SEC-050, deferred); 5.1, 5.2 not applicable (nothing is uploaded or unpacked). Pasted certificates and the upgrade download's storage: T07 |
| V6 Authentication | Passwords (Argon2id), sign-in codes and recovery codes, emailed links, invitations, the admin token, limits per client and per account, enrollment | `control/users.rs`, `totp.rs`, `control/totp.rs`, `control/email.rs`, `mgmt/ui.rs` | T03 | met with findings and exceptions (T03, `turns/T03/REVIEW.md`, both passes, from the 5.0.0 text): SEC-022 fixed, SEC-029 open; not met: 6.3.3 (EXC-05, EXC-20), 6.2.4 and 6.2.12 (no breached-password check), 6.1.2 (EXC-24 candidate) |
| V7 Session Management | Management sessions, tunnel cookies, sign-out everywhere, limits, re-checks with the provider, idle disabling | `control/sessions.rs`, `control/sso.rs`, `tunnel_auth.rs`, `data/gate.rs` | T02, T03 | met with findings (T02 tunnel cookies, T03 management sessions): SEC-015, SEC-018 fixed; SEC-027, SEC-030 open; not met: 7.3.1 (no inactivity timeout), 7.1.2 (EXC-24 candidate) |
| V8 Authorization | `authorize`, tags, the access policy on every route, object and field level checks in the API | `authz.rs`, `control/`, `mgmt/extract.rs`, `data/mod.rs` | T01 | met at Level 2 (T01: the matrix and C1 to C6 trust tests, `turns/T01/REVIEW.md`); findings SEC-002, SEC-003 fixed; SEC-007, SEC-008, SEC-010 open; Level 3 8.2.4 and 8.4.2 not met: EXC-15, EXC-20, EXC-05; T04 at Level 3 for ports, the gateway, terminals, desktops and `connect`: 8.2.1, 8.2.2, 8.3.1, 8.3.3 met; 8.3.2 and 8.4.1 met with SEC-034, SEC-035 open (Low); 8.1.3 met for addresses with EXC-08 and SEC-036 |
| V9 Self-contained Tokens | Signed codes, cookies and passes; the OpenID Connect attempt cookie; ID tokens and proxy tokens checked | `tunnel_auth.rs`, `oidc.rs`, `proxy_auth.rs` | T02, T03 | met (T02: codes, cookies, passes; T03: ID tokens and proxy tokens, `turns/T03/REVIEW.md`, both passes, from the 5.0.0 text) |
| V10 OAuth and OIDC | Authorization code flow with PKCE, GitHub, account linking, refresh and re-check, sign-out at the provider, the device flow | `oidc.rs`, `github.rs`, `control/oidc.rs`, `control/sso.rs`, `control/device.rs` | T03 | met with a finding (T03): SEC-031 open (10.5.2 for GitHub organization rules); EXC-14 |
| V11 Cryptography | HMAC and AES-GCM under `session-key`, digests of secrets, constant-time comparison, randomness, the SSH user CA, TLS CAs with name constraints, release signatures | `core/secret.rs`, `tunnel_auth.rs`, `certs/authority.rs`, `control/ssh.rs`, `core/release.rs` | T03, T04, T07 | not assessed in full: T03 for `secret.rs`, `session-key`, TOTP: met for algorithms and randomness; not met: 11.1.1 to 11.1.4, 11.2.2 (no key-management policy, no versioning), 11.4.4 (`sealing_key` is not an approved KDF; no practical risk), SEC-029; SSH CA T04, release signatures and TLS CAs T07; T04 for the SSH user CA, certificates and host keys: met 11.2.1, 11.2.3 to 11.2.5, 11.5.1, 11.6.1, 11.6.2, 11.7.2; not met 11.1.1 to 11.1.4 (no key inventory or rotation procedure), 11.2.2 (fixed algorithms), 11.7.1 (EXC-12): EXC-24 candidate; release signatures T07 |
| V12 Secure Communication | rustls configuration on every listener and client, certificate checks by the agent and CLI, the agent-to-application leg, mail transport, HSTS | `listen.rs`, `certs/`, `https.rs`, `client.rs`, `agent/local_tls.rs`, `mail.rs` | T02, T07 | not assessed in full: T02 met 12.1.1, 12.1.2 for the public listeners; not met 12.1.4 (no OCSP stapling), 12.1.5 (no ECH), 12.3.1, 12.3.3 (EXC-21), 12.3.5 (the agent authenticates by token, not mutual TLS); clients and mail T07; T04 for the SSH gateway, terminals and desktops: 12.3.2, 12.3.4 met with EXC-10 (trust on first use); VNC and the agent-to-target leg plain (EXC-12, EXC-21); 12.3.5 not met (agents use bearer tokens); T05 for the agent and CLI: 12.1.1, 12.1.2, 12.2.1, 12.3.2 met (`the_agent_tells_nothing_to_a_server_it_cannot_authenticate`), 12.3.4 met with EXC-10, 12.3.1 and 12.3.3 not met (EXC-21); mail transport and the server's outbound clients T07 |
| V13 Configuration | Defaults, the file and the database, secrets in files, the generated copy, containers, what `debug` builds allow | `config.rs`, `control/settings.rs`, `Dockerfile`, `docker/`, `docs/KUBERNETES.md` | T07 | not assessed in full: T05 at Level 2 for the agent and CLI: 13.1.1, 13.2.2, 13.2.3, 13.3.1, 13.3.2 (0600 in a 0700 home, SEC-043 fixed), 13.4.1 to 13.4.5 met; 13.2.1 not met (a static bearer token, by design); 13.2.4, 13.2.5 not met until SEC-049 is fixed; Windows pipe SEC-051. The server's configuration: T07 |
| V14 Data Protection | What the server stores and for how long, what it sees of targets, caching headers, what browsers keep, backups | `store/`, `handover.rs`, `data/gate.rs`, `mgmt/` | T03, T07 | not assessed in full: T03 for the management site (caching headers, what browsers keep); storage and backups T07 |
| V15 Secure Coding and Architecture | Dependencies and their policy, the two planes, bounded resources, concurrency, panics, `unsafe` | `deny.toml`, `Cargo.lock`, `mux.rs`, the workspace | T06, T07 | not assessed in full: T05 at Level 2 for the agent: 15.1.2, 15.2.1 (SEC-047 fixed), 15.2.3, 15.3.2 to 15.3.6 met; 15.2.2 not met until SEC-052 is fixed (and leads LR-34, LR-35); bounded resources, concurrency and panics T06; dependencies' policy T07; T06: 15.1.3 met in part (limits documented; EXC-22's product per member and the DNS rate aren't), 15.2.2 not met until SEC-064, SEC-065 are fixed (SEC-055 under EXC-18), 15.2.3 met; concurrency (15.4, Level 3): SEC-059, SEC-061 fixed, lead LR-41; dependencies' policy T07 |
| V16 Security Logging and Error Handling | The audit log, text logs, alerts, error pages and codes, failing closed | `store/` audit, `control/alerts.rs`, `core/error.rs`, `data/proxy.rs` | T06, T07 | not assessed in full: T06 for 16.3 to 16.5 under load: 16.3.1 met, 16.3.3 met in part (connection refusals are logged at debug only), 16.4.2 not met until SEC-066 is fixed, 16.4.3 not met by design (the audit log is in the server's own database: for the owner), 16.5.2 and 16.5.3 met for what was tested (SEC-060, SEC-061, SEC-062). The log's content, inventory and encoding: T07 |
| V17 WebRTC | Not used | | | n/a |

## Top 10:2025

| | Risk | Where the audit answers it | Status |
|---|---|---|---|
| A01 | Broken Access Control | W1, W2, W4; every ISO-C, ISO-I and ISO-R invariant | W1 (T01) and W2 (T02) done; W4 (T04) done: holds for ports, the gateway, terminals, desktops and `connect`; SEC-012 verified in Chrome; open SEC-013 (High, the owner's), SEC-034 to SEC-038 (Low, T05). Assessed |
| A02 | Security Misconfiguration | W7: defaults, headers, containers, example configurations | not assessed |
| A03 | Software Supply Chain Failures | W7: `cargo deny`, pinned actions, release signing, vendored assets, images | not assessed |
| A04 | Cryptographic Failures | W3, W4, W7: keys, tokens, certificates, TLS | not assessed in full: T03 done for tokens and keys; W4 (T04) done: holds within EXC-10 and EXC-12; W7 pending |
| A05 | Injection | W3, W5: HTML, headers, request lines, SQL (parameters only), arguments to programs, log lines | T03 done for HTML and email (SEC-025 fixed); W5 (T05) done: log lines (SEC-040) and terminal output (SEC-041) fixed; no message from a server becomes an argument, path or command (ISO-A1, ISO-R4). Assessed |
| A06 | Insecure Design | W8, and the threat model in each assignment | not assessed in full: T06 for limits: not met until SEC-064, SEC-065, SEC-066 are fixed; the threat model and W8: T08 |
| A07 | Authentication Failures | W3, W4 | T03 done (SEC-022 fixed; EXC-05, EXC-20); W4 (T04) done: gateway keys are checked by signature before lookup, terminal certificates are brief and narrow, open sessions end with their credential (SEC-032). Assessed |
| A08 | Software or Data Integrity Failures | W5, W7: self-upgrade, handover, migrations, deserialization of frames | not assessed in full: W5 (T05) done for the agent: an upgrade installs only a signed, newer release from the agent's own source, frames are typed and bounded; SEC-054 open (availability). The release pipeline, handover and migrations: T07 |
| A09 | Security Logging and Alerting Failures | W7 | not assessed |
| A10 | Mishandling of Exceptional Conditions | W6: panics, timeouts, failing closed, error paths | T06: met in part: no parser panics on 19 mutation tests; 15 shared locks recover from a panic (SEC-062); the registry lock turns one panic into a control-plane outage until a restart (fails closed; the owner's). Stalled peers: T07. Assessed |

## API Security Top 10 2023

| | Risk | Where | Status |
|---|---|---|---|
| API1 | Broken Object Level Authorization | W1: the route × principal matrix by object owner | met (T01: `a_refusal_about_another_members_object_reads_as_not_found`, the matrix) |
| API2 | Broken Authentication | W3: tokens, passes, the device flow, the agent endpoint | met with findings (T03): SEC-022 fixed, SEC-023 open; the agent endpoint in T01's matrix |
| API3 | Broken Object Property Level Authorization | W1: extra fields in every body; fields in every answer | met (T01: `members_cannot_give_themselves_what_only_administrators_give`; views in `control/views.rs`) |
| API4 | Unrestricted Resource Consumption | W6 | not assessed in full: T06: not met until SEC-064, SEC-065, SEC-066 are fixed; EXC-18 and EXC-22 proposed; memory under a hostile agent T07 |
| API5 | Broken Function Level Authorization | W1: administrator-only routes as every other principal | met (T01: the matrix, 151 routes × 15 principals) |
| API6 | Unrestricted Access to Sensitive Business Flows | W3: enrollment, invitations, sign-in links, device approvals | met (T03: device approvals, invitations, sign-in links; L16); open: SEC-023, LR-15 |
| API7 | Server Side Request Forgery | W7: providers, webhooks, mail, release downloads; W5: the agent's targets | not assessed |
| API8 | Security Misconfiguration | W7 | not assessed |
| API9 | Improper Inventory Management | W1: every route listed and tested; old API fields and protocol versions | met for routes (T01: `every_route_has_a_row_in_the_matrix`); protocol versions in T05 |
| API10 | Unsafe Consumption of APIs | W3, W5, W7: answers from providers, GitHub, ACME, the Kubernetes API, the release source | not assessed in full: W5 (T05) done for the agent consuming the server (bounded answers, strings escaped, a tunnel registered otherwise is withdrawn; SEC-049 open) and the Kubernetes API (SEC-044 fixed); providers and GitHub were T03's (SEC-031, SEC-037); ACME and the release source T07 |

## Proactive Controls 2024

| | Control | Where | Status |
|---|---|---|---|
| C1 | Implement Access Control | W1 | met (T01), with SEC-007, SEC-008 open |
| C2 | Use Cryptography to Protect Data | W3, W7 | not assessed in full: T03 done; W7 pending |
| C3 | Validate all Input and Handle Exceptions | W5, W6 | T05 done for the agent as API10 says; T06 done for parsers of remote bytes (mutation tests, SEC-063). Assessed |
| C4 | Address Security from the Start | W8: the threat model, `SECURITY.md`, this folder kept current | not assessed |
| C5 | Secure By Default Configurations | W7 | not assessed |
| C6 | Keep your Components Secure | W7 | not assessed |
| C7 | Secure Digital Identities | W3 | met with exceptions (T03): EXC-05, EXC-20; SEC-029 open |
| C8 | Leverage Browser Security Features | W2, W3 | met with findings (T02, T03): `__Host-` cookies, CSP, HSTS, Fetch Metadata on the management host and the tunnel sign-in; SEC-013 open |
| C9 | Implement Security Logging and Monitoring | W7 | not assessed |
| C10 | Stop Server Side Request Forgery | W5, W7 | not assessed in full: W5 (T05): the agent dials only its user's targets, the server and the release source, and no longer an `ExternalName` (SEC-044); not met for the `add` probe until SEC-049 is fixed. The server's outbound requests T07 |

## Other OWASP references used

| Reference | For |
|---|---|
| Web Security Testing Guide | How each web test is done (session, authorization, client-side and business-logic chapters) |
| Cheat sheets: Authentication, Password Storage, Session Management, Cross-Site Request Forgery Prevention, Content Security Policy, HTTP Headers, OAuth 2.0, Multifactor Authentication, Forgot Password, Logging, Secrets Management, Server Side Request Forgery Prevention, Denial of Service, File Upload, Docker Security, Kubernetes Security, Threat Modeling, Attack Surface Analysis | The detail behind each ASVS chapter |
| SAMM | Threat Assessment, Security Requirements, Security Testing and Defect Management as the process this folder implements |
| CI/CD Security Top 10, Software Component Verification Standard | W7's supply-chain questions |
| Kubernetes Top 10 | The gateway agent, its RBAC and the manifests in `docs/KUBERNETES.md` |
