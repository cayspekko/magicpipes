# SEC-081 One stalled identity provider holds the server's sign-in exchanges; sign-ins through other providers are refused

- **Severity**: Low (while one provider is slow or silent, anyone can keep all 16 places taken without an account, and nobody signs in through any provider; passwords and tunnels are not affected)
- **Status**: verified (T08) for one stalled provider. The rest (two stalled providers held every exchange) is fixed after the audit (reviewed after the audit, `turns/after-audit/REVIEW.md`): the owner decided on 2026-12-03 on a share that shrinks as providers are added (ledger "Decided after the final report", 9), see "After the audit"
- **Found**: T08, by test (candidate T08-3)
- **Breaks**: ISO-Q5 (a slow peer holds only its own place) · ASVS 2.4.1, 15.2.2 · CWE-400
- **Attacker**: a provider that slows down or stops; then T1, who starts sign-in attempts and calls back with any code
- **Where**: `crates/magicpipes-server/src/control/oidc.rs:31` (`MAX_EXCHANGES` = 16), `:147` (`try_acquire` on one semaphore for every provider, `control/mod.rs:357`), each held up to `FINISH_TIMEOUT` (12 s); `mgmt/oidc.rs:104`

## What happens

With one provider's token endpoint silent and 32 sign-ins through it started, 16 wait at it, and a sign-in through another provider, which answers, is refused at once: "The server is busy. Try again in a moment." A password sign-in took 235 ms and a tunnel request 2.6 ms meanwhile (`a_provider_that_never_answers_holds_up_no_password_sign_in_or_tunnel` passes).

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust a_provider_that_never_answers_holds_up_no_other -- --ignored
```

## What it should do

Each provider has places of its own within the total, so a silent one holds only its own sign-ins.

## Fix

`5e8e5e6` (T08): each provider may hold at most half (8) of the 16 code exchanges.

## Verification

T08: reproduced failing by the auditor on `a8255a0`; `a_provider_that_never_answers_holds_up_no_other_providers_sign_in` passes on `31b9b38` (auditor, three runs; reviewer). Not closed: two stalled providers together hold all 16, and a third provider's sign-ins are then refused as busy for up to 12 s an attempt; the test has one stalled provider. A share that follows the number of providers is proposed to the owner.

## After the audit

Fixed after the audit (reviewed after the audit, `turns/after-audit/REVIEW.md`), commit `d6cafc8`: each provider may hold an equal share of the exchanges, at most half (`control/oidc.rs` `share_of`): 8 with one or two providers, 5 with three, 4 with four, one each from sixteen. However many providers stop answering, the last keeps its share. The total is a setting, `[users] max_sign_in_exchanges` (16, between 2 and 256); with more providers than places each holds one and the guarantee no longer follows, which the README says.

**The test's control changed.** `two_providers_that_never_answer_hold_up_no_third_providers_sign_in` waited for 8 sign-ins at each of the two stalled providers, the share of that time, which both can't hold once the third keeps its own. It now waits for 5 at each (and asserts it); what it asserts about Bob's sign-in is unchanged. It passes without its `#[ignore]` (the fixer, 2026-12-03, macOS), with `control/oidc.rs` `a_providers_share_of_the_exchanges_follows_how_many_there_are`.

What it leaves: adding a provider on the Settings page takes one of the same places for its check (administrators only); more providers than places.
