# SEC-011 Members still publish the management host's label and lookalikes of sign-in names

- **Severity**: Low (what SEC-005 left: no access by itself)
- **Status**: verified (T02) for the management label; lookalikes are the owner's
- **Found**: T01, by review (candidate T01-R-5); no test yet
- **Breaks**: scenario S2 · CWE-451
- **Attacker**: T2 Mallory: a member whose machine may publish
- **Where**: `crates/magicpipes-server/src/control/registry.rs` (about `:271-286`: only
  `SIGN_IN_NAMES`, `names::RESERVED` and the management hostname by equality are refused)

## What happens

With the management host at `mp.example.com` and the base domain `t.example.com`, a member gets
`mp.t.example.com`. `login1`, `sso-corp` and `signin-acme` are accepted.

## How to see it

No test yet (T02 writes it): in `a_member_cannot_publish_names_that_pass_for_the_product`, a
server whose management hostname is `mp.<parent>` and a tunnel named `mp`.

## What it should do

The management hostname's first label is refused as a tunnel name. Lookalikes in general can't
be listed; whether administrators can add reserved names or approve names is the owner's
(proposal from T01's fixer), and this finding is fixed as far as the management label.

## Fix

`d607876`: the management hostname's first label joins `SIGN_IN_NAMES` for new tunnels.

## Verification

T02: reviewer verified (`turns/T02/REVIEW.md`); the auditor reran the gates and this finding's test on `eb5e46c` (see `turns/T02/VERDICT.md`).
