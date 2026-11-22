# T06 verdict: W6 shared resources and failure (first part)

Auditor, 2026-11-22, on `claude/magicpipes-security-audit-d49c74`. Base `2b0d08d`, head before
this commit `89e72e2`.

## What the turn established

- **No parser of network bytes panics**: 19 seeded, reproducible mutation tests over frames and
  messages, CIDRs, URLs, names, PROXY headers, forwarded headers, the DNS responder, the RDP
  framing and request parsers, and Kubernetes objects and watch streams. One correctness bug
  came out of them (SEC-063, fixed).
- **Control traffic survives a flood of data streams**: with all 224 data streams of an agent
  connection held, a ping and a registration answer at once, and no address holds more than 64.
  The agent's other tunnels are shut out meanwhile: that is the documented limit, now SEC-055
  under EXC-18 (proposed).
- **Several shared limits gave way and are fixed**: the sign-in limiter locking out clients
  that never failed (SEC-057), the server's mail (SEC-058), an agent's archive downloads
  (SEC-052), the device-login table (SEC-023), an upgrade loop (SEC-054). Two of the fixes left
  a smaller version of their problem (SEC-067, SEC-068).
- **The review found three Medium gaps the tests had not reached**: connections in their TLS
  handshake share one count with the management host (SEC-064), the DNS responder has one rate
  for everyone (SEC-065), and one machine's registrations can push every earlier entry out of
  the audit log (SEC-066). They are T07's first fixes.
- **Part of W6 was not reached** and moves to T07 with W7: limits per client on the management
  host, DNS and UDP; what a hostile agent can make the server hold or delay; stalled providers,
  mail servers, webhook receivers and databases.
- Sixteen fixes verified (one by reading only, SEC-053, whose test needs Linux); SEC-049 is
  partly fixed and stays open.

## Gates (run by the auditor on `3bd4470`; `89e72e2` adds only the review)

| Gate | Result |
|---|---|
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | passes |
| `cargo test --locked --workspace --no-fail-fast` | passes: `magicpipesd` 287 and 1 ignored, `magicpipes-core` 48, CLI unit 65, `e2e` 86 and 8 ignored, `trust` 92 and 10 ignored |
| `cargo deny check` | passes |
| `e2e browser_ -- --ignored` | 6 passed |
| `trust -- --ignored --test-threads 1` (Chrome) | 4 pass (SEC-012's three, the management-host one). 6 fail as expected: SEC-013, SEC-014 (EXC-13), SEC-007's name half, SEC-009 (two tests), SEC-055 (EXC-18) |
| server unit tests `-- --ignored` | 1 fails as expected: SEC-062's registry lock (the owner's) |
| `scripts/bench` | not run by the auditor. The fixer's two runs (macOS): nothing repeats outside the noise. Static Linux not run |

The fixer's and the test author's full runs each had one or two `trust` tests time out at a
start-up wait under load; the auditor's two full runs had none. T09 looks at the harness's
fixed waits (with LR-16).

## Findings

| Id | Severity | Status after T06 |
|---|---|---|
| SEC-023, 048, 052, 054, 057, 058, 060 | Low | verified; SEC-048 has a microsecond window left (T07); SEC-057 and SEC-058 left SEC-067 and SEC-068 |
| SEC-041 | Low | verified in full |
| SEC-051 | Medium on Windows, Low on Unix | Unix half verified (the peer check by reading); Windows half deferred to the owner |
| SEC-049 | Low | open: the host is pinned; the port needs a wire change (the owner's); an all-digit base domain is T07's |
| SEC-053 | Info | fixed for agents the CLI starts; by reading only (its test needs Linux) |
| SEC-056, 059, 061, 063 | Info | verified |
| SEC-062 | Info | verified for 15 locks; the registry lock is the owner's |
| SEC-055 | Low | excepted (EXC-18 proposed) |
| SEC-064, SEC-065, SEC-066 | Medium | open, T07 (review) |
| SEC-067, SEC-068 | Low | open, T07 (review, on SEC-057's and SEC-058's fixes) |
| SEC-050 | Medium | deferred to the owner: Windows |
| SEC-007, SEC-009, SEC-013 | Medium, Medium, High | open: the owner's decisions |
| SEC-014 | Medium | excepted (EXC-13 proposed) |

SEC-064's severity: Medium by the auditor's reading (a broken invariant; about 157 addresses
and a thousand connections a second, within what the documented connection limits allow
anyway). By the letter of the plan's scale it can be read as High. Listed for the owner.

## Duties

Checked with `git log --stat 2b0d08d..89e72e2` and `git diff c1375c6..3bd4470`:

- Test author (`dfd24f0`): tests, `#[cfg(test)]` modules, the harness, `TESTS.md`. It changed
  one existing test, `a_connection_joins_only_its_own_agents_runs`, to wait for its tunnel's
  certificate (lead LR-36: the test's own race).
- Fixer (`7f058c7` to `3bd4470`): in `tests/trust.rs`, nine `#[ignore]` lines removed and
  nothing else; unit modules gained tests and lost `#[ignore]` lines only.
- Reviewer (`89e72e2`): `REVIEW.md` only; both parts done.
- Auditor: `docs/security/` only.

## Exceptions

EXC-18 (a few addresses hold an agent connection's data streams) and EXC-22 (128 MiB of
receive window per agent connection, about 12.8 GiB for one member at the defaults if it
fills) are proposed. EXC-22 is not measured yet (lead LR-40, T07).

## Not done

Listed in the ledger ("Not done or not checked", T06): the part of W6 that moves to T07;
SEC-053's test on Linux; a second local user for SEC-051; UDP flows; `agent/shell/` leads;
static-Linux benchmarks; Windows.

## Next

T07, W7 with the rest of W6: leads L31 (done by SEC-065), L32, L35 to L39, LR-26, LR-32, LR-34,
LR-38, LR-40 to LR-43; tests and fixes for SEC-064 to SEC-068 and the rest of SEC-048 and
SEC-049; EXC-07, EXC-19; the `lettre` STARTTLS advisories' reach.
