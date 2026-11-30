# SEC-089 One machine's churn of tunnel names makes the server keep every name's certificate for a week

- **Severity**: Low (a member with one machine grows the server's memory; only where the server issues certificates itself: the dev CA or `[[tls.authorities]]`)
- **Status**: verified (T09)
- **Found**: T09, by test (candidate T09-3; lead LR-47)
- **Breaks**: ISO-Q3 · `CLAUDE.md` "Bound everything" · ASVS 15.2.2 · CWE-770
- **Attacker**: T2 Mallory, a member with one machine
- **Where**: `crates/magicpipes-server/src/certs/mod.rs:540` `ensure` adds an entry for every name, `set_wanted` (`:646`) only marks it, `maintain` (`:658`) forgets it after `FORGET_UNWANTED_AFTER`, 7 days; `max_new_certificates_per_day` counts only ACME orders

## What happens

1,000 names, each registered and given up in turn (one machine renaming one tunnel), leave 1,000 entries in the certificate manager and 1,000 certificates with their keys in the resolver (802 KiB of certificates alone), in 0.3 s; each stays a week. Nothing limits how fast one machine registers (ledger 9o). With ACME the daily limit bounds it, and under a wildcard every name shares one entry.

## How to see it

```bash
cargo test --locked -p magicpipes-server --bin magicpipesd -- --ignored a_churn_of_names_keeps --nocapture
```

Reproduced by the auditor on `30e2e01`.

## What it should do

Certificates for names no tunnel uses are kept within a fixed bound, whatever the churn: the oldest unused ones go first. (The test asserts 256; the number is the fixer's to choose and document.)

## Fix

`f3763f7` (T09): at most 256 certificates of names no tunnel uses are kept (`certs/mod.rs` `MAX_UNWANTED`); past that the ones given up longest ago are forgotten at once, on every publish and in the hourly round. Documented in ARCHITECTURE.md.

## Verification

T09: `a_churn_of_names_keeps_a_bounded_number_of_unused_certificates` passes (the auditor's three full runs and the ignored browser run on `171f677`). Reviewer: verified; only names no tunnel uses can be evicted, never one in use or a registered hostname. Unconfirmed edge (lead LR-58): on a server with both a certificate authority of its own and ACME for other names, churn of free names can evict another tenant's recently removed ACME name, whose return costs one of the day's orders.
