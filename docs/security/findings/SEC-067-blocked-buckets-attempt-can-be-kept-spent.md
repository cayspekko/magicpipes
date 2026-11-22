# SEC-067 Spending a blocked bucket's one attempt as it opens keeps clients that never failed locked out

- **Severity**: Low (SEC-057's remainder, at about ten times the attacker's cost)
- **Status**: open: not fixed (T07), and no fix found that doesn't give the attacker as much: every way to let a second fresh client through a blocked bucket can be probed for free, or means hashing every password. Proposed under EXC-26; the owner may choose a share per account instead
- **Found**: T06, by the reviewer (candidate T06-R-1, on SEC-057's fix)
- **Breaks**: ISO-Q4 · ASVS 2.4.1 · CWE-400
- **Attacker**: T1 Eve, with the client table kept full of blocked clients and, for each bucket she targets, more than 16 addresses the bucket doesn't remember (an IPv6 /32 covers all 4,096 buckets)
- **Where**: `crates/magicpipes-server/src/mgmt/mod.rs:438` (`Bucket::refuses`: blocked, and known or before `next`), `:451` (`next` moves 30 seconds on at any failure that was let through)

## What happens

SEC-057's fix lets one client that never failed through a blocked bucket every 30 seconds. An attacker who fails once from a fresh address just as each attempt opens spends it, and an honest client's try lands in the gap about one time in sixty. The fixer's own test `fresh_networks_in_a_blocked_bucket_share_one_attempt` shows the step.

## How to see it

```bash
cargo test --locked -p magicpipes-server --bin magicpipesd an_attempt_spent_as_it_opens -- --ignored
```

Reproduced by the auditor on `b8199ab`. As first written: No test yet. A unit test in `mgmt/mod.rs`: with the table full and a bucket blocked, a fresh address fails as soon as the bucket lets one through, repeatedly; an innocent address checked at a fixed offset after each must sometimes get in.

## What it should do

A failed attempt through a blocked bucket costs the attacker more than it costs the next honest client: for instance the attempt that opens is given to an address chosen by something the attacker can't time (a keyed draw), or a correct password is never refused by a bucket alone.

## Fix

None. `turns/T07/FIXES.md` "SEC-067: not fixed" gives the four ways tried and why each fails.

## Verification

T07: the reviewer checked the fixer's argument and agrees (`turns/T07/REVIEW.md`). The test stays ignored.
