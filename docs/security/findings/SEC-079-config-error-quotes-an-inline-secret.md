# SEC-079 A configuration error quotes the line it is on, a secret written inline included

- **Severity**: Low (needs an administrator to have written a secret inline by mistake; then it is in the start-up output, wherever that goes)
- **Status**: verified (T08) for quoted values; a number written without quotes is still printed (SEC-085, T09)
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

`98c4a20`, `cddffe0` (T08): a configuration error gives the file, line, column and the parser's message, never the line's text, and values the message quotes are dropped (an escaped quote inside a value included). The agent's `config.json` and `tunnels.json` use the same function.

## Verification

T08: reproduced failing by the auditor on `a8255a0`; `a_config_error_does_not_quote_a_secret_written_inline` and core `parse_errors_lose_the_values_they_quote` pass on `31b9b38` (auditor, three runs; reviewer). The reviewer found the remainder: serde writes numbers in backticks, which the filter keeps (SEC-085).
