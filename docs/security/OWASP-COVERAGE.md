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
| V1 Encoding and Sanitization | Server-rendered HTML, file listings, the terminal page, SVG charts, email bodies, log lines, the request line of a check, header values built from input | `mgmt/html.rs` and every page, `agent/serve/listing.rs`, `core/terminal.rs`, `mgmt/chart.rs`, `mail.rs`, `control/checks.rs` | T03, T05 | not assessed |
| V2 Validation and Business Logic | Names, hostnames, CIDRs, tags, ports, check paths, tunnel declarations, quotas, limits that can't be skipped or raced | `core` `names`, `cidr`, `url`; `control/registry.rs`, `control/tags.rs`, `declared.rs`, `config.rs` | T01, T06 | not assessed in full: T01 met for W1's scope (`turns/T01/REVIEW.md`), finding SEC-008 (2.2.3); T06 pending |
| V3 Web Frontend Security | CSPs per page, cookies and their prefixes, same-site tunnels, CORS, framing, `ui.js`, vendored xterm.js, IronRDP and noVNC | `mgmt/mod.rs`, `data/gate.rs`, `mgmt/assets/`, `core/assets/terminal/` | T02, T03 | not assessed in full: T02 assessed the tunnel hosts against the 5.0.0 text (`turns/T02/REVIEW.md`): findings SEC-012, 013, 014, 016, 017, 019, 021; not met 3.4.1 (no `includeSubDomains`), 3.4.7, 3.4.8, 3.5.1, 3.5.3, 3.5.7, 3.5.8. The management site is T03's |
| V4 API and Web Service | The JSON API, WebSockets (terminals, desktops, proxied), HTTP message handling in the proxy, upgrades | `mgmt/api.rs`, `data/proxy.rs`, `data/terminal.rs`, `data/desktop.rs`, `gateway.rs` | T01, T02, T04 | not assessed in full: T01 met for the JSON API (4.1); T02 met 4.2 (hyper; 26 framing cases), finding SEC-020; WebSockets T04 |
| V5 File Handling | Static folders, archives, certificates and keys pasted on the Settings page, the upgrade download | `agent/serve/`, `certs/provided.rs`, `core/upgrade.rs` | T05, T07 | not assessed |
| V6 Authentication | Passwords (Argon2id), sign-in codes and recovery codes, emailed links, invitations, the admin token, limits per client and per account, enrollment | `control/users.rs`, `totp.rs`, `control/totp.rs`, `control/email.rs`, `mgmt/ui.rs` | T03 | not assessed |
| V7 Session Management | Management sessions, tunnel cookies, sign-out everywhere, limits, re-checks with the provider, idle disabling | `control/sessions.rs`, `control/sso.rs`, `tunnel_auth.rs`, `data/gate.rs` | T02, T03 | not assessed in full: T02 for tunnel cookies: findings SEC-015 (fixed), SEC-018, SEC-012 (7.2.1 not met); 7.3.1 not met (no inactivity timeout on the tunnel cookie). Management sessions T03 |
| V8 Authorization | `authorize`, tags, the access policy on every route, object and field level checks in the API | `authz.rs`, `control/`, `mgmt/extract.rs`, `data/mod.rs` | T01 | met at Level 2 (T01: the matrix and C1 to C6 trust tests, `turns/T01/REVIEW.md`); findings SEC-002, SEC-003 fixed; SEC-007, SEC-008, SEC-010 open; Level 3 8.2.4 and 8.4.2 not met: EXC-15, EXC-20, EXC-05 |
| V9 Self-contained Tokens | Signed codes, cookies and passes; the OpenID Connect attempt cookie; ID tokens and proxy tokens checked | `tunnel_auth.rs`, `oidc.rs`, `proxy_auth.rs` | T02, T03 | not assessed in full: T02 met for codes, cookies and passes (9.1.1 to 9.2.4; `every_signed_kind_opens_only_as_itself`); ID tokens and proxy tokens T03 |
| V10 OAuth and OIDC | Authorization code flow with PKCE, GitHub, account linking, refresh and re-check, sign-out at the provider, the device flow | `oidc.rs`, `github.rs`, `control/oidc.rs`, `control/sso.rs`, `control/device.rs` | T03 | not assessed |
| V11 Cryptography | HMAC and AES-GCM under `session-key`, digests of secrets, constant-time comparison, randomness, the SSH user CA, TLS CAs with name constraints, release signatures | `core/secret.rs`, `tunnel_auth.rs`, `certs/authority.rs`, `control/ssh.rs`, `core/release.rs` | T03, T04, T07 | not assessed |
| V12 Secure Communication | rustls configuration on every listener and client, certificate checks by the agent and CLI, the agent-to-application leg, mail transport, HSTS | `listen.rs`, `certs/`, `https.rs`, `client.rs`, `agent/local_tls.rs`, `mail.rs` | T02, T07 | not assessed in full: T02 met 12.1.1, 12.1.2 for the public listeners; not met 12.1.4 (no OCSP stapling), 12.1.5 (no ECH), 12.3.1, 12.3.3 (EXC-21), 12.3.5 (the agent authenticates by token, not mutual TLS); clients and mail T07 |
| V13 Configuration | Defaults, the file and the database, secrets in files, the generated copy, containers, what `debug` builds allow | `config.rs`, `control/settings.rs`, `Dockerfile`, `docker/`, `docs/KUBERNETES.md` | T07 | not assessed |
| V14 Data Protection | What the server stores and for how long, what it sees of targets, caching headers, what browsers keep, backups | `store/`, `handover.rs`, `data/gate.rs`, `mgmt/` | T03, T07 | not assessed |
| V15 Secure Coding and Architecture | Dependencies and their policy, the two planes, bounded resources, concurrency, panics, `unsafe` | `deny.toml`, `Cargo.lock`, `mux.rs`, the workspace | T06, T07 | not assessed |
| V16 Security Logging and Error Handling | The audit log, text logs, alerts, error pages and codes, failing closed | `store/` audit, `control/alerts.rs`, `core/error.rs`, `data/proxy.rs` | T06, T07 | not assessed |
| V17 WebRTC | Not used | | | n/a |

## Top 10:2025

| | Risk | Where the audit answers it | Status |
|---|---|---|---|
| A01 | Broken Access Control | W1, W2, W4; every ISO-C, ISO-I and ISO-R invariant | not assessed in full: W1 (T01) and W2 (T02) done; open SEC-008, SEC-012, SEC-013; W4 pending |
| A02 | Security Misconfiguration | W7: defaults, headers, containers, example configurations | not assessed |
| A03 | Software Supply Chain Failures | W7: `cargo deny`, pinned actions, release signing, vendored assets, images | not assessed |
| A04 | Cryptographic Failures | W3, W4, W7: keys, tokens, certificates, TLS | not assessed |
| A05 | Injection | W3, W5: HTML, headers, request lines, SQL (parameters only), arguments to programs, log lines | not assessed |
| A06 | Insecure Design | W8, and the threat model in each assignment | not assessed |
| A07 | Authentication Failures | W3, W4 | not assessed |
| A08 | Software or Data Integrity Failures | W5, W7: self-upgrade, handover, migrations, deserialization of frames | not assessed |
| A09 | Security Logging and Alerting Failures | W7 | not assessed |
| A10 | Mishandling of Exceptional Conditions | W6: panics, timeouts, failing closed, error paths | not assessed |

## API Security Top 10 2023

| | Risk | Where | Status |
|---|---|---|---|
| API1 | Broken Object Level Authorization | W1: the route × principal matrix by object owner | met (T01: `a_refusal_about_another_members_object_reads_as_not_found`, the matrix) |
| API2 | Broken Authentication | W3: tokens, passes, the device flow, the agent endpoint | not assessed |
| API3 | Broken Object Property Level Authorization | W1: extra fields in every body; fields in every answer | met (T01: `members_cannot_give_themselves_what_only_administrators_give`; views in `control/views.rs`) |
| API4 | Unrestricted Resource Consumption | W6 | not assessed |
| API5 | Broken Function Level Authorization | W1: administrator-only routes as every other principal | met (T01: the matrix, 151 routes × 15 principals) |
| API6 | Unrestricted Access to Sensitive Business Flows | W3: enrollment, invitations, sign-in links, device approvals | not assessed |
| API7 | Server Side Request Forgery | W7: providers, webhooks, mail, release downloads; W5: the agent's targets | not assessed |
| API8 | Security Misconfiguration | W7 | not assessed |
| API9 | Improper Inventory Management | W1: every route listed and tested; old API fields and protocol versions | met for routes (T01: `every_route_has_a_row_in_the_matrix`); protocol versions in T05 |
| API10 | Unsafe Consumption of APIs | W3, W5, W7: answers from providers, GitHub, ACME, the Kubernetes API, the release source | not assessed |

## Proactive Controls 2024

| | Control | Where | Status |
|---|---|---|---|
| C1 | Implement Access Control | W1 | met (T01), with SEC-007, SEC-008 open |
| C2 | Use Cryptography to Protect Data | W3, W7 | not assessed |
| C3 | Validate all Input and Handle Exceptions | W5, W6 | not assessed |
| C4 | Address Security from the Start | W8: the threat model, `SECURITY.md`, this folder kept current | not assessed |
| C5 | Secure By Default Configurations | W7 | not assessed |
| C6 | Keep your Components Secure | W7 | not assessed |
| C7 | Secure Digital Identities | W3 | not assessed |
| C8 | Leverage Browser Security Features | W2, W3 | not assessed in full: T02 partial: `__Host-` cookies, CSP and HSTS on the pages MagicPipes writes; no `Sec-Fetch-*` checks on tunnels (SEC-013). T03 for the management site |
| C9 | Implement Security Logging and Monitoring | W7 | not assessed |
| C10 | Stop Server Side Request Forgery | W5, W7 | not assessed |

## Other OWASP references used

| Reference | For |
|---|---|
| Web Security Testing Guide | How each web test is done (session, authorization, client-side and business-logic chapters) |
| Cheat sheets: Authentication, Password Storage, Session Management, Cross-Site Request Forgery Prevention, Content Security Policy, HTTP Headers, OAuth 2.0, Multifactor Authentication, Forgot Password, Logging, Secrets Management, Server Side Request Forgery Prevention, Denial of Service, File Upload, Docker Security, Kubernetes Security, Threat Modeling, Attack Surface Analysis | The detail behind each ASVS chapter |
| SAMM | Threat Assessment, Security Requirements, Security Testing and Defect Management as the process this folder implements |
| CI/CD Security Top 10, Software Component Verification Standard | W7's supply-chain questions |
| Kubernetes Top 10 | The gateway agent, its RBAC and the manifests in `docs/KUBERNETES.md` |
