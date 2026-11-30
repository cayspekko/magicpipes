# SEC-085 A secret written as a number without quotes is still printed in a configuration error

- **Severity**: Info (the operator's own file, shown to whoever reads the start-up output or the service log; only a value of digits written without quotes)
- **Status**: open (T08 review); T09 fix list
- **Found**: T08, by the reviewer (candidate T08-R-3, on SEC-079's fix)
- **Breaks**: `CLAUDE.md` "Secrets: never log" · ASVS 16.2.5 · CWE-532
- **Attacker**: none remote; a reader of the log
- **Where**: `crates/magicpipes-core/src/secret.rs:67` `without_quoted_values` keeps text in backticks; serde writes numbers, characters and unknown variants that way (``invalid type: integer `83920174`, expected a string``); used by `crates/magicpipes-server/src/config.rs:946` and the CLI's `state.rs:138`, `:336`

## What happens

`[smtp] password = 83920174` (no quotes) is a type error, and the message names the number.

## How to see it

No test yet. Proposed: extend `a_config_error_does_not_quote_a_secret_written_inline` with that line.

## What it should do

A parse error names where and what kind, never a value from the file: values in backticks are dropped too, or the message is reduced to its kind.

## Fix

## Verification
