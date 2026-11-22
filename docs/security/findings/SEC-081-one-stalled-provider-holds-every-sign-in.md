# SEC-081 One stalled identity provider holds the server's sign-in exchanges; sign-ins through other providers are refused

- **Severity**: Low (while one provider is slow or silent, anyone can keep all 16 places taken without an account, and nobody signs in through any provider; passwords and tunnels are not affected)
- **Status**: open (T08 fix list)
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

## Verification
