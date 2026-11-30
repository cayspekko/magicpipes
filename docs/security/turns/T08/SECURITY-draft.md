# Draft `SECURITY.md` (T08)

A draft for the repository's root, written by the auditor. **It is not in force**: the owner fills
in what is marked `TODO(owner)`, changes what they disagree with, and moves it to `SECURITY.md`.
The time frames are placeholders the auditor chose as a starting point, not commitments anyone
made. Everything below the line is the draft.

---

# Security policy

MagicPipes is a self-hosted tunnel server (`magicpipesd`) and agent (`magicpipes`). Whoever runs
the server is responsible for that deployment; this policy is about the software.

## Reporting a vulnerability

- Report privately: `TODO(owner): a contact address, or "use GitHub's private vulnerability
  reporting on this repository"`. Please don't open a public issue for a vulnerability.
- Say what you saw, on which version (`magicpipes --version`, `magicpipesd --version`), and how
  to see it again. A failing test is the best report.
- Test against a server you run yourself. Don't test against anyone else's deployment.

## What to expect

`TODO(owner): confirm or change these.`

- An answer within 7 days saying whether we can reproduce it.
- A fix or a stated decision within 30 days for anything that lets one tenant reach another's
  tunnel, data or machine, or that lets an unauthenticated client stop the server for everyone;
  within 90 days for the rest.
- A dependency with a published advisory is updated in the next release, sooner when the
  advisory is reachable. `cargo deny check` runs in CI and fails on new advisories.
- Credit in the release notes if you want it.

## Supported versions

`TODO(owner)`: the latest release. Agents and servers one protocol version apart work together,
so upgrade the server first.

## What the software promises

- An agent dials out; the server never chooses an address, path or command on the agent's
  machine.
- One agent, user or tunnel can't read, change or stop another's, and a private tunnel admits
  only people who share a tag with it whose `access` is on.
- A change to users, tags or roles takes effect at once, open connections included.
- Secrets are stored as digests, never logged, and never put in a URL's query string.

`docs/ARCHITECTURE.md` ("Security model", "Bounded resources", "Known limitations") has the
design. `TODO(owner)`: a "Threat model" section there (assets, trust zones, attackers), which
today exists only in `docs/security/AUDIT-PLAN.md` and `docs/security/ISOLATION.md`.

## What it doesn't promise

Risks taken on purpose, each written down with its edges in `docs/security/EXCEPTIONS.md`
(`TODO(owner)`: only the ones you accept belong in this list):

- A public tunnel is anonymous: anyone with the address gets in.
- A writable web terminal is a shell as the agent's user for whoever holds the link.
- The server ends TLS for HTTP tunnels, browser terminals and desktops, so whoever runs it can
  read that traffic. `ssh -J`, native clients through `magicpipes connect` and port tunnels with
  an encrypted protocol stay end to end.
- Tunnels under one base domain are one site to a browser unless that domain is on the Public
  Suffix List: a hostile application on one tunnel can set cookies for the others.
- There is no device posture check: access is who you are and your tags.
- On Windows, the agent isn't protected from other local users of the same machine.

## Audits

A security audit against OWASP ASVS 5.0.0 (Level 2), the OWASP Top 10:2025 and API Security Top
10 ran in November 2026 on release 0.2.0 and the changes after it. Its record is `docs/security/`
(`LEDGER.md` first, `FINAL-REPORT.md` for the summary): what was checked, what was found and
fixed, and what is still open.
