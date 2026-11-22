# MagicPipes security audit

A plan and a working area for a security audit that four agents run in a loop. **Nothing here has
been executed.** [LEDGER.md](LEDGER.md) says where the audit stands; at turn 0 it is only a plan.

MagicPipes exposes local services to the internet on purpose, so the aim is not "no risk". It is:
every boundary the product promises holds, tunnels stay isolated from each other in every
combination, and every risk the product accepts is written down as an explicit exception that the
owner signed.

## Start or resume

Open a session on **Fable 5.2** in this checkout, in a permission mode that lets agents run `cargo`
and commit locally, and send:

```text
You are the security auditor for MagicPipes. Read docs/security/README.md and
docs/security/roles/auditor.md, then run the audit loop from the turn that
docs/security/LEDGER.md records. Use a fresh subagent on Opus 5.5 for each of the
other three roles, one at a time. Stop when AUDIT-PLAN.md's completion criteria
are met, or after turn 10.
```

The same message resumes an interrupted audit. No role keeps anything in its head between runs:
state lives in `LEDGER.md`, `findings/` and `turns/`.

## The loop

| Role | Model | Reads | Writes | Never |
|---|---|---|---|---|
| **Auditor** (orchestrator) | Fable 5.2 | everything here | `LEDGER.md`, `findings/`, `EXCEPTIONS.md`, `turns/TNN/ASSIGNMENT.md` and `VERDICT.md` | product code, tests |
| **Trust test author** | Opus 5.5, no context | its role file, the assignment, `ISOLATION.md` | tests, `turns/TNN/TESTS.md` | product code outside `#[cfg(test)]` |
| **Fixer** | Opus 5.5, no context | its role file, the assignment, the findings assigned | product code, docs, `turns/TNN/FIXES.md` | weakening a trust test |
| **Security reviewer** | Opus 5.5, no context | its role file, the assignment, the turn's diff | `turns/TNN/REVIEW.md` | any other file |

One turn is: assignment, tests, fixes, review, verdict. At most ten turns
([AUDIT-PLAN.md](AUDIT-PLAN.md) "Turn schedule").

## Files

| File | What it is |
|---|---|
| [AUDIT-PLAN.md](AUDIT-PLAN.md) | Scope, trust zones, attackers, the eight workstreams, severity, completion criteria |
| [ISOLATION.md](ISOLATION.md) | The isolation invariants, the combinations they must hold in, and the cast every trust test uses |
| [OWASP-COVERAGE.md](OWASP-COVERAGE.md) | ASVS 5.0, Top 10:2025, API Top 10 and Proactive Controls mapped to workstreams; filled in as the audit runs |
| [EXCEPTIONS.md](EXCEPTIONS.md) | Risks accepted on purpose. Agents propose; only the owner accepts |
| [LEDGER.md](LEDGER.md) | The audit's state: turns, work items, findings, what is open |
| [roles/](roles/) | One brief per role, each complete on its own |
| `findings/SEC-NNN-*.md` | One file per finding, written by the auditor |
| `turns/TNN/` | A turn's assignment, the three reports, and the verdict |

## Rules for every role

1. **Local only.** Tests run against processes the test harness starts on loopback. No request
   goes to any deployed server, no scan to any host that isn't this machine.
2. **Nothing leaves the checkout.** Commit locally on the audit branch; never push, tag, publish,
   or touch release keys, registries or CI secrets.
3. **`CLAUDE.md` binds every change**: its architecture, security, UI and performance rules, the
   three commands before "done", no `cargo fmt` over files, wire compatibility, append-only
   migrations, and a benchmark for any data-path change.
4. **Duties stay separate.** Whoever writes a test doesn't write the fix; whoever writes the fix
   doesn't review it; only the auditor registers a finding or closes one.
5. **Evidence, not assertion.** A finding has a failing test or a reproduction against the local
   harness. A fix has that test passing. "Looks fine" closes nothing.
6. **A lead is not a finding.** The leads in `AUDIT-PLAN.md` come from reading the documentation
   and a few files while planning. Confirm each with evidence or dismiss it with a reason.
7. **Exceptions are the owner's.** An agent may propose one in `EXCEPTIONS.md`, with a test that
   pins its edges. It is not accepted until the owner says so.
8. **New dependencies, licenses, architecture rules and wire or schema changes are proposals**,
   written in the turn's report for the owner, unless the assignment says the owner approved.
9. **Write for a reader with no context.** Full paths, test names, commands, and what was not
   done or could not be checked.
