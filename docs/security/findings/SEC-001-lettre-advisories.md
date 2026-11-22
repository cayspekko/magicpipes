# SEC-001 The mail client (lettre 0.11.23) has six published advisories, and `cargo deny check` fails

- **Severity**: Medium (no complete attack shown yet; T03 decides whether RUSTSEC-2026-0563 or
  -0561 is reachable through an address or text a member or an invited person chooses, which
  would make it High)
- **Status**: verified (T01)
- **Found**: T01, by the base gates (`cargo deny check` on `2c5803b`, 2026-11-21)
- **Breaks**: `CLAUDE.md` "Dependencies: `cargo deny check` must pass" · ASVS V15 (dependencies) ·
  Top 10:2025 A03 · CWE-1395 (dependency on a vulnerable third-party component)
- **Attacker**: T1 or T2 for -0563 and -0561 (someone who can choose a recipient address or text
  that goes into a message); a man in the middle between the server and its mail server, or the
  mail server itself (Z7), for -0560, -0562 and -0565
- **Where**: `Cargo.lock` (`lettre 0.11.23`), used by `crates/magicpipes-server/src/mail.rs`

## What happens

`cargo deny check` reports `advisories FAILED` with six vulnerabilities, all in `lettre 0.11.23`
and all fixed in 0.11.24:

| Advisory | What |
|---|---|
| RUSTSEC-2026-0560 | STARTTLS response injection: a man in the middle forges SMTP replies |
| RUSTSEC-2026-0561 | No dot-stuffing after a bare LF or CR: SMTP command injection through message content |
| RUSTSEC-2026-0562 | Panic on an `EHLO` reply line of only white space |
| RUSTSEC-2026-0563 | A message for an address with a quoted local part goes to a different address (`"d "@example.com` becomes `d@example.com`) |
| RUSTSEC-2026-0564 | Panic on a mailbox display name containing CR or LF |
| RUSTSEC-2026-0565 | Unbounded buffering of an SMTP reply |

MagicPipes mails sign-in links, invitations and digests, so a message that reaches a mailbox
other than the one the server validated (-0563) may be a way into an account. Whether any of
these is reachable here has not been traced: that is T03's (identity, `mail.rs`).

The gate is also the repository's own rule, so until this is fixed no later turn can tell its own
dependency failures from this one.

## How to see it

```bash
cargo deny check          # advisories FAILED; six errors, all lettre v0.11.23
```

## What it should do

`cargo deny check` passes: `lettre` at 0.11.24 or later, by `cargo update -p lettre` (same
`0.11` requirement in the root `Cargo.toml`; no new dependency, license or source). If the update
brings in a new crate, license or source, that part is a proposal for the owner.

## Fix

`5f3013b`: `Cargo.lock` only, `lettre 0.11.24` and `email-encoding 0.4.3`. No new crate, license or source.

## Verification

Verified in T01 by the auditor on `90a456e`, 2026-11-21: the reviewer's verdict is in `turns/T01/REVIEW.md`; the auditor reran clippy, `cargo test --locked --workspace` (trust: 16 passed, 1 ignored), `cargo deny check` and the six ignored browser tests, all passing; this finding's test passes without its `#[ignore]`. Whether any advisory was reachable before the update is still T03's question (lead LR-06).
