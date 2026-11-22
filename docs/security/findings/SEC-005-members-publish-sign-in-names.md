# SEC-005 Members can publish tunnels named `login`, `auth`, `sso` and similar under the base domain

- **Severity**: Medium (no access by itself; a ready place to harvest colleagues' passwords on
  the product's own domain, which is same-site with the management host)
- **Status**: verified (T01)
- **Found**: T01, by test (candidate T01-4)
- **Breaks**: scenario S2, ISO-C1 · ASVS V2 (business logic) · CWE-1021 / CWE-451 (misleading
  representation)
- **Attacker**: T2 Mallory: a member whose machine may publish public tunnels (the default)
- **Where**: `crates/magicpipes-core/src/names.rs:8` (`RESERVED`); the management host's label is
  refused only when a tunnel's hostname equals `management.hostname` (`control/registry.rs`)

## What happens

Mallory's machine registers public tunnels `login`, `auth`, `signin`, `sign-in`, `sso`,
`account`, `accounts`, `id` and `oauth`. `admin`, `manage`, `magicpipes` and `localhost` are
refused. A page at `login.<base>` that looks like the product's sign-in page is one link away
from a colleague's password.

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust a_member_cannot_publish_names_that_pass_for_the_product -- --ignored
```

## What it should do

The names the test lists are reserved like `admin`. Tunnels that already hold such a name on a
running server keep working after an upgrade (a reconnect or a re-registration of an existing
tunnel must not start failing), and the change is in the README. A reserved list can't cover
every lookalike: whether administrators should be able to add to it, or approve names, is a
proposal for the owner, not part of this fix.

## Fix

`ae4c8a8`, `9b144ec`: `SIGN_IN_NAMES` in `control/registry.rs`, refused with `invalid_name` for new tunnels only; existing tunnels keep their names through reconnects and re-adds (unit test `sign_in_names_are_refused_to_new_tunnels_only`). README and ARCHITECTURE.md updated. The management label and lookalikes are SEC-011.

## Verification

Verified in T01 by the auditor on `90a456e`, 2026-11-21: the reviewer's verdict is in `turns/T01/REVIEW.md`; the auditor reran clippy, `cargo test --locked --workspace` (trust: 16 passed, 1 ignored), `cargo deny check` and the six ignored browser tests, all passing; this finding's test passes without its `#[ignore]`.
