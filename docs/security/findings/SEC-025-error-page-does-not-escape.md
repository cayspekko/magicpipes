# SEC-025 The tunnel error page puts its message into HTML without escaping

- **Severity**: Low (no path to harm today: every way to make an account refuses `<`, `>`, `"`, `'`)
- **Status**: verified (T03); `needs-bench` on Linux
- **Found**: T03, by test and reading (lead LR-07, from T02)
- **Breaks**: `CLAUDE.md` "HTML: escape every interpolated value" · ASVS V1 (1.2.1) · CWE-79
- **Attacker**: none today; whoever can one day store an address or any other value that reaches a message
- **Where**: `crates/magicpipes-server/src/data/proxy.rs:627` (`error_page` doesn't escape
  `message`); `data/gate.rs:170` passes `user.email`

## What happens

`trust` `no_way_in_keeps_an_address_with_markup` shows no address with markup can be stored, so
the "no access" page is safe only because of validation somewhere else.

## How to see it

Read `error_page`; there is no failing test. The fixer adds a unit test beside it.

## What it should do

`error_page` escapes what it interpolates, whatever its callers pass.

## Fix

`225bb99`: `error_page` escapes its message; unit test added.

## Verification

T03: reviewer verified (`turns/T03/REVIEW.md`); the auditor reran the gates and this finding's test on `50b2ffd` (`turns/T03/VERDICT.md`).
