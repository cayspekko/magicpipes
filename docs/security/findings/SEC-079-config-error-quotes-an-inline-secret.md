# SEC-079 A configuration error quotes the line it is on, a secret written inline included

- **Severity**: Low (needs an administrator to have written a secret inline by mistake; then it is in the start-up output, wherever that goes)
- **Status**: open (T08 fix list)
- **Found**: T08, by test (candidate T08-1; lead LR-44 from T07's review)
- **Breaks**: `CLAUDE.md` "Never log a token, cookie, enrollment code or key" · ASVS 14.2.x, 16.2.5 · CWE-532
- **Attacker**: nobody acts: whoever reads the server's start-up output (a log shipper, a support ticket, a pasted error)
- **Where**: `crates/magicpipes-server/src/config.rs:949` (`toml::from_str(&text).with_context(…)`: the `toml` crate's error shows the offending source line) and `main.rs:94`, which prints it

## What happens

An unterminated `client_secret = "…` and a well-formed `client_secret = "…"` (not a setting: `client_secret_file` is) are both printed whole under "TOML parse error at line 9". A bad value on the line after a mail `password = "…"` doesn't quote it.

## How to see it

```bash
cargo test --locked -p magicpipes-server --bin magicpipesd a_config_error_does_not_quote -- --ignored
```

## What it should do

A configuration error names the file, the line and the column and says what is wrong, without the line's text.

## Fix

## Verification
