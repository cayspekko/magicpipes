# Zero-trust parity (T08)

MagicPipes against NIST SP 800-207's tenets and against what Zscaler Private Access (ZPA),
Cloudflare Access and ngrok document, for each row of AUDIT-PLAN.md's "Zero-trust parity" table.
The auditor built this from the T08 reviewer's "## Parity" section (`REVIEW.md`), which has the
vendor pages each claim was read from on 2026-11-30. Every row ends as **holds**, **gap** (worth
closing: a proposal for the owner, none built) or **exception** (`EXCEPTIONS.md`).

How sure the vendor claims are: Cloudflare's and ngrok's come from their documentation pages.
Zscaler's help site needs scripts to render, so ZPA's claims come from search snippets of the
named pages: one step less certain. No vendor product was tried.

## NIST SP 800-207, section 2.1

| Tenet | MagicPipes | Evidence |
|---|---|---|
| 1. Every data source and service is a resource | met | A tunnel is one target; nothing else on the agent's network is reachable (ISO-A1, ISO-R4) |
| 2. All communication is secured whatever the network | met up to the application | TLS from visitor to server and from agent to server; the agent-to-application leg is plain unless the application speaks TLS (EXC-21); the server reads the traffic (EXC-02) |
| 3. Access is granted per session, to one resource | met | Access to a tunnel is decided per request and per connection, never to a network (ISO-R6) |
| 4. Access is decided by dynamic policy (identity, application, device state, behaviour) | partly | Identity and tags, a network allow-list on ports; no device state or behaviour (EXC-15) |
| 5. The enterprise monitors the posture of its assets | not met | No device posture (EXC-15) |
| 6. Authentication and authorization are dynamic and enforced before access | met | Checked on every request and again on every change of users, tags or roles, open connections included (ISO-I6) |
| 7. The enterprise collects information and uses it to improve | partly | A bounded audit log and metrics; no export stream (gap below) |

## The table

| # | Capability | What the others document | MagicPipes today | Verdict |
|---|---|---|---|---|
| 1 | Connectors dial out; nothing listens on the private network | All three | The agent always dials out; a hostile server reaches only targets the local user configured (ISO-A1: T05 `a_hostile_server_reaches_only_the_targets_its_user_configured`; SEC-054 fixed). Open: the port of the `add` check (SEC-049, the owner's wire change) | **holds** |
| 2 | Access per application, never to a network | ZPA application segments; Access applications; ngrok per-endpoint policy | A tunnel is one target; each entry point reaches only its own kinds (ISO-R4, ISO-R6: T04 `each_entry_point_reaches_only_its_own_kinds`) | **holds** |
| 3 | Identity checked on every request, revocation at once | The plan's table overstated the others. Access re-checks at session expiry and revokes with up to a minute's lag; ZPA re-authenticates on a timeout (default 7 days); ngrok re-checks at an interval | Every request, and every open connection on each change (ISO-I6 on every path: SEC-015, 018, 030, 032, 035, 039, 046, 048, 060, 061 fixed). Lags: the identity provider's (EXC-14); a public tunnel's running response when it turns private (ledger 9g) | **holds**, ahead of the three |
| 4 | Tenants on separate sites in the browser | ngrok's default domains are all on the Public Suffix List; Cloudflare's `trycloudflare.com` is | One registrable domain: a page on one tunnel can act on a sibling as its visitor (ISO-B3: SEC-013, High, open) and set cookies for all (ISO-B4: SEC-014, SEC-084, EXC-13) | **gap**, the owner's: an edge rule for private tunnels, and for public deployments a documented Public Suffix List entry (ledger 2) |
| 5 | Policy per application: session length, second factor, network, country | Access, ZPA and ngrok each have several of these per application | Tags with `access`; `--allow-cidr` on ports only | **gap** for a per-tunnel "second factor required" and an IP allow-list on HTTP tunnels (small, no new dependency). Country needs a GeoIP database, a new dependency: not proposed |
| 6 | Device posture | ZPA and Access, through their client programs; ngrok none | None | **exception** (EXC-15), at ngrok's level |
| 7 | A signed identity assertion the application verifies | Only Access: a signed JWT header with issuer, audience and expiry | Plain `X-MagicPipes-User` headers, stripped from clients: true through the server, not for anyone who reaches the application another way | **gap**: a short-lived signed token with the tunnel's hostname as audience (lead L07); the server already has a key for it |
| 8 | Credentials scoped to one application | Access service tokens per application; ngrok authtoken ACLs | API tokens carry the whole role; passes and SSH keys every tunnel their user reaches; a token can mint lasting credentials | **gap** in part: tokens that can't mint lasting credentials. The rest: EXC-23 |
| 9 | Short-lived SSH certificates | Access, 3 minutes; ZPA uses stored credentials; ngrok none | 360 seconds, terminal only, the key never leaves the server (ISO-I9, T04 and T05 tests) | **holds** |
| 10 | The operator cannot read traffic | ngrok agent-side TLS; ZPA double encryption (not with browser access); Cloudflare ends TLS at its edge | The server ends TLS; end to end only for `ssh -J`, native clients through `magicpipes connect`, and port tunnels whose own protocol is encrypted | **exception** (EXC-02). A TLS-passthrough tunnel kind would match ngrok: roadmap |
| 11 | A reserved name stays with its account | ngrok: an account owns its domains; Cloudflare: hostnames come from the account's zones | A released name hands its next holder nothing (ISO-R5 holds for connections, ports, passes, cookies, codes), but the name itself is first come; what a browser kept shows once (EXC-25) | **gap**, the owner's: a hold period for a released name, or EXC-25 (ledger 1, 7) |
| 12 | Every access decision logged and exportable | Access Logpush, ZPA log streaming, ngrok event subscriptions. None claims tamper evidence | A bounded audit log in SQLite, 1,000 rows by API; private-tunnel refusals logged at debug only | **gap** for export: a stream of audit entries to a file or webhook (ASVS 16.4.3). Tamper evidence is beyond parity and dropped from the row |
| 13 | Second factor enforceable by administrators | Access and ngrok can require it; ZPA through the identity provider | Each person's choice (EXC-20); the admin token takes none (EXC-05) | **gap**: an organization setting that requires a second factor for password sign-ins (ledger 9b) |
| 14 | Provisioning and offboarding from the provider | Access and ZPA: SCIM; ngrok through support | Provider re-checks and idle disabling; no SCIM or back-channel logout | **exception** now (EXC-14); SCIM on the roadmap |
| 15 | Signed releases with provenance | ngrok signs macOS and Windows builds, checksums on Linux; cloudflared publishes checksums only; ZPA a signed package repository | An Ed25519-signed manifest with a digest per binary, checked by the agent; no SBOM, provenance or image signatures (SEC-075) | **holds** at parity; an SBOM is ASVS 15.1.2: proposal (ledger 9n) |

Five rows hold, seven are gaps worth closing, three are exceptions.

## Proposals for the gaps, in the order the auditor would take them

None is built. Each is a design change, so each is the owner's (ledger "For the owner", 9v).

1. **Separate browser sites (row 4).** The only gap with a High finding behind it (SEC-013).
   For private tunnels, refuse cross-site unsafe methods and WebSocket handshakes by
   `Sec-Fetch-Site` and `Origin` unless the tunnel opts in; for public deployments, document a
   Public Suffix List entry for the base domain. Closes ISO-B3, narrows EXC-13.
2. **A second factor an administrator can require (rows 13 and 5).** An organization setting
   for password sign-ins, then a per-tunnel "second factor required". Narrows EXC-20 and EXC-05.
3. **API tokens that can't mint lasting credentials (row 8).** A token that can't add an SSH
   key, enroll a machine or make another token; narrows EXC-23.
4. **A signed identity token for applications (row 7).** Beside the plain header, for
   applications that can be reached another way.
5. **An export stream for the audit log (row 12).** To a file or a webhook, with private-tunnel
   refusals in it; answers ASVS 16.4.3 and what ISO-I8 leaves open against an administrator who
   also runs the server.
6. **An IP allow-list on HTTP tunnels (row 5).** The check exists for ports.
7. **A hold period for a released name (row 11).** With SEC-007 and SEC-012's remainder.

Roadmap, not proposals: a TLS-passthrough tunnel kind (row 10), SCIM (row 14), an SBOM and
provenance with each release (row 15, with SEC-075).
