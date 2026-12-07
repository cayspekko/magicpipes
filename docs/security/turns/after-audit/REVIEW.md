# After-audit review: the eight commits built after the final report

Independent reviewer, 2026-12-07, macOS (arm64, debug builds, Rust 1.99.1). Reviewed: the local
branch `claude/vigorous-mahavira-2a8b99`, commits `8e54630..1690931` (tip `1690931`), which build
the owner's decisions 4 (6a), 5, 6, 7, 9 and 11 of `docs/security/LEDGER.md` ("Decided after the
final report"). I read every diff in full, ran the gates on the tip, and for every fix took the
fix out in a scratch copy to see its test fail. I wrote this file and nothing else: no product
code, test or other document changed, nothing was pushed, and nothing was sent to any deployed
server. The scratch copy, its reverts and the two reproduction tests below are in the session's
scratchpad, not in the repository.

A fix that "holds" here has had its independent review and the gates; registering that in the
findings and the ledger is the auditor's, not mine.

## Verdicts

| Commit | Finding | Verdict | In one line |
|---|---|---|---|
| `990e8ce` | SEC-091 | **holds, with remarks** | Both shares work and come back; behind a proxy that names no client, every visitor is one address (R-1) |
| `d6cafc8` | SEC-080, SEC-081, SEC-066 | **holds, with remarks** | All three limits do what was decided; two small edges where a limit is skipped or a list isn't trimmed |
| `8072ad6` | SEC-009 | **holds, with remarks** | The list, the removal and the deleted tokens are as decided and administrators-only; the API can lose the new password if listing fails (R-5) |
| `72b50e4` | SEC-007 (SEC-012's remainder) | **holds, with remarks** | The thief's remove-then-add-public is refused; a custom hostname's unnamed add can now be refused for a name nobody asked for (R-2), and a copied token can use up its owner's held names (R-3) |
| `1695463` | SEC-032 (6a) | **holds, with remarks** | 8 hours, never past the token; two confirmation dialogs now promise what no longer happens (R-4) |
| `7021010` | SEC-090 | **holds** | Raw connections and UDP flows end with the removal and survive an add over itself |
| `5ec90c6` | SEC-049 | **holds, with remarks** | Additive, old peers parse, the port is pinned after first contact; the write to `config.json` is read-modify-write without a lock (R-6) |
| `1690931` | the record | **holds, with remarks** | Documentation only; two sentences say more than the code does |

No commit **does not hold**. Five new problems are written as leads (R-1 to R-5, all Low) and one
as a note (R-6); none is a way around a boundary the product promises. R-1 and R-2 are reproduced
by a test on the unchanged tip; R-3 to R-5 are by reading. The two behaviour changes the builder
flagged are both real, both as described, and both the owner's to confirm: see "The two behaviour
changes".

**One gate fails today: `cargo deny check`**, on two `serde_json` advisories published on
2026-12-06, after the builder's work. No commit here touches `Cargo.lock`, `Cargo.toml` or
`deny.toml`, so the base has the same two advisories; it is lead R-7, not a verdict on any commit, and it
has to be settled before anything is released. Clippy and three full test runs pass, and every
ignored test passes or fails exactly as the record expects (see "Gates").

## What I checked for every commit

- **The decision**: the owner's words in the ledger against what the code does, no more and no
  less. Where the builder went past the words, it is named below.
- **`CLAUDE.md`**: access through `authz::authorize`; fail closed; every new map, queue and
  counter bounded; nothing blocking on the traffic threads; no `unwrap`, slicing or unchecked
  arithmetic on remote input; no secret logged or put in a URL; escaped HTML; `Posted` /
  `AdminPosted` on every state-changing form.
- **Wire and schema**: additive, and covered by an old-peer or old-database test.
- **The share itself**: whether one member, machine or client address can still take what the new
  limit is meant to share.
- **The tests**: whether each fails without its fix (table under "Tests"), and whether a commit
  changed an assertion in an existing trust test.

## The commits

### `990e8ce` SEC-091: shares of the port connections (holds, with remarks)

Decision 5: "a share of `[ports] max_connections` per member and a limit per visitor address,
both settings". Built: `max_connections_per_member` (unset: a quarter) and
`max_connections_per_client` (256), `crates/magicpipes-server/src/data/ports.rs` `Shares`.

- The member's count is keyed by the tunnel's owner from the published route
  (`route.access.authz`), so it spans a member's machines; a service agent has its own key, and
  the `user:` / `agent:` prefixes keep the two id spaces apart. No owner is compared for access.
- Bounds: each entry of both maps stands for at least one open connection that already holds a
  place of the pool, so neither map outgrows `max_connections`; an entry is removed at zero.
  Both locks are `std::sync::Mutex`, taken once on open and once on close, never across an
  `.await`. Refusals are logged through `listen::Refusals` (at most a line every 10 s).
- Settings are clamped to `1..=max_connections`, so no value turns a share into "nobody" or
  "everyone".
- What it leaves is documented (four members, or 40 addresses, at the defaults; `connect`
  connections under their own limit of 64 a person).

Remarks:

1. **R-1** (below): the limit per client address applies to the peer as the port listener sees
   it. `[public]`, `[management]` and `[ssh]` exempt a trusted proxy from their limit per client
   (`listen.rs:703` `client_slot`); the port listeners do not (`data/ports.rs:317`). ARCHITECTURE.md
   says "as on the listeners", which this is not.
2. A connection turned away for its **address** is not counted on any tunnel: the route isn't
   known yet (`data/ports.rs:317-322`; only the member's refusal calls `route.stats.refuse()`, at
   `:325`). README (the limits table), ARCHITECTURE.md and `findings/SEC-091` say "counted as
   refused on the tunnel" for both. It is in the server's log only.
3. The control of `one_members_port_tunnel_cannot_hold_every_port_connection` changed (Mallory
   holds her share, 2, not all 8). The old control was the finding itself; what the test asserts
   about Alice is unchanged. I agree with the change.

### `d6cafc8` SEC-080, SEC-081's rest, SEC-066's rest (holds, with remarks)

Decision 9: "a cap per member across their machines for public ports (and names and new
certificates); a share of the sign-in exchanges per provider that shrinks as more providers are
configured; a cap on a machine's registrations per minute. Each a new setting with a default."

- **SEC-080** (`control/registry.rs` `limited_member`, `tunnels_of_member`, `room_for_a_port`):
  tunnels, ports and new certificates are counted per member, under the registry lock, on a new
  tunnel only. A removed machine gives no certificate orders back (the member's list is its own).
  The check for an existing tunnel that gains a port goes through `room_for_a_port` too
  (`registry.rs:308`).
- **SEC-081** (`control/oidc.rs` `share_of`): `(exchanges / providers).clamp(1, exchanges / 2)`;
  with as many providers as places or fewer, the shares sum to no more than the total, so the last
  provider keeps its own. The provider's place is taken before the server-wide permit.
- **SEC-066** (`registry.rs` `Allowance`, `spend_registration`): a new tunnel, a changed one and a
  refused widening spend one each; an unchanged registration spends nothing; a removal spends but
  is never refused. Every agent action in `register` that writes an audit row is behind it, and a
  refused one writes nothing. The map is trimmed past 1,024 entries of anything a minute old
  (`registry.rs:39`); beyond that it holds only agents that changed something in the last minute,
  and agents are enrolled and limited in number.
- No new error code: `limit_reached` and `rate_limited` existed; only their comments changed in
  `magicpipes-core/src/error.rs`. No wire or schema change.

Remarks:

1. `limited_member` (`registry.rs:62`) treats an agent whose owner the directory does not know as
   unlimited, like an administrator's (`directory.rs:184` `member_owned` is false for an unknown
   user). Users cannot be deleted today, so I found no way to reach that state; if one appears,
   this quota fails open. Not an access decision, so not `authz`'s.
2. With `max_new_certificates_per_user_per_day = 0` a member's list of orders is still appended
   to (`registry.rs:442`) and trimmed only in the branch that is skipped: it grows by one
   `Instant` per new certificate while the member keeps ordering. Bounded by the limit per agent
   unless that is 0 too; a few bytes each.
3. What is left is documented and is the owner's number: 25 machines each have their own 60 a
   minute; four members take the port range.
4. Three existing tests now turn the rate off (`max_registrations_per_minute = 0`):
   `one_agents_flood_of_registrations_leaves_others_their_pings_and_pages` (trust),
   `one_agents_registration_churn_publishes_once_per_change` and
   `one_machines_registrations_cannot_push_an_administrators_entry_out_of_the_audit_log`
   (control). Each is about what a flood costs, so I agree; note that the flood test no longer
   runs against the default configuration. The control of
   `two_providers_that_never_answer_hold_up_no_third_providers_sign_in` waits for 5 at each
   stalled provider, the new share, where it waited for 8; what it asserts about Bob is unchanged.

### `8072ad6` SEC-009: a reset lists SSH keys and machines, and deletes unused enrollment tokens (holds, with remarks)

Decision 7: "after a reset, the account's SSH keys and machines are shown with when each was added
and a way to remove each; unused enrollment tokens are always deleted."

- `reset_password`, `left_after_reset` and `delete_ssh_key_of` (`control/users.rs:698-748`) each
  begin with `authz::authorize(who, Manage, Org)`. The page is behind `AdminUser`, its form behind
  `AdminPosted` (session and CSRF token), and the four routes have rows in the route x principal
  matrix (`tests/common/routes.rs`).
- A device login approved and not yet collected is an enrollment row (`control/device.rs:235`
  calls `create_enrollment`), so it goes with the others, as the commit says.
- The form revokes a machine only if it is in that user's list; a key is deleted only as its
  owner's (`store.delete_ssh_key(user_id, key_id)`).
- Every interpolated value on both pages is escaped (`mgmt/accounts.rs` `still_theirs`,
  `after_reset`): names, fingerprint, ids, email, the confirmation question, dates through
  `when`. The redirect after a change is built from the path's id only when the change succeeded,
  which needs a real id. The link from the password page opens with `rel="noopener noreferrer"`.
- The two tests of the strict reading stay ignored, with new reasons and unchanged assertions.

Remarks:

1. **R-5** (below): `POST /api/v1/users/{id}/password` resets first and lists second
   (`mgmt/api.rs:329-330`); if the listing fails, the answer is an error and the generated
   password is gone.
2. The tokens deleted are those that would make a machine of the user's, or that the user made
   (`store/mod.rs:672`, `owner_user_id` or `created_by`). The second half goes past the
   decision's words: an administrator whose own password is reset loses every unused token they
   made while signed in, those for other people and for service agents included. The builder
   lists this for the owner; I agree it is the conservative reading.
3. A reset still leaves an intruder's key and machine working until someone removes them from the
   list. That is the decision, not a defect; `docs/USERS.md` and the dialog say so.

### `72b50e4` SEC-007: a removed tunnel's name is kept 30 days, and a private one comes back only as private (holds, with remarks)

Decision 6: "a released name is held for its last owner for 30 days; an administrator can release
it sooner; after that it is free."

- **Every way a tunnel goes writes its hold first**, under the registry lock: the agent's
  `Unregister` (`registry.rs:608`), an administrator's delete (`:630`), a revoked machine
  (`control/mod.rs:573`), a removed hostname (`control/hostnames.rs:245`). I looked for others:
  users cannot be deleted, and nothing else removes from `st.tunnels` or deletes from `tunnels`.
- **Fail closed**: a hold that can't be read refuses the new tunnel (`held.rs:92`,
  `map_err(internal)?`); a hold that can't be written refuses the removal.
- **The thief's path is closed.** `Unregister` then `Register { visibility: Public }` with the
  machine's own token gets `public_not_allowed` (`held.rs:100`); so does the same from the
  owner's other machines; a TCP or UDP tunnel is covered the same way. In place it was refused
  already (SEC-003). The refusal to someone else is `name_taken` before the privacy of the name
  is looked at, so a stranger doesn't learn that a held name was private.
- **Migration 20** is a new entry at the end of `MIGRATIONS`, adds one table and three indexes,
  and touches no existing table. `a_database_from_before_held_names_gets_the_table_and_keeps_working`
  migrates a version-19 database and runs the previous release's statements on the result. A
  release before this one ignores the table: while it runs during an upgrade, a removed name is
  free at once, as it was (said in the migration's comment).
- No SQLite on the traffic threads: the hold is read and written by `register` and the removals
  only, on the control threads, where `insert_tunnel` already is.
- Release, the list and the count are behind `authz::authorize(who, Manage, Org)`; the page is
  `AdminUser` / `AdminPosted`, every value escaped, the question names the effect.

Remarks:

1. **R-2** (below): an add with a custom hostname and no name takes the hostname's first label
   as its name if no tunnel has it (`registry.rs:367`), and only then asks about holds (`:407`).
   If that label is held for someone else, the add is refused with `name_taken` for a name the
   user never typed, where it used to succeed.
2. **R-3** (below): whoever holds a copy of a machine's token can fill its owner's
   `max_held_names`; the owner then gets no new name for 30 days from any machine, and an
   administrator releases names one at a time.
3. Who may take a held name is decided by comparing ids in place (`held.rs:93`,
   `h.holder_user_id != user || h.holder_agent_id != agent`). `CLAUDE.md`: "every access decision
   ... goes through `authz::authorize` ...; never compare owners inline." The rule the hold needs
   (the same person from any machine) is wider than `authorize`'s Manage rule (the same agent),
   so it could not simply call it; but as built there is a second place that decides ownership.
   For the owner: either a resource for held names in `authz`, or a sentence in ARCHITECTURE.md
   saying why this one is apart.
4. The bound is `max_held_names` plus the holder's live tunnels, not `max_held_names`: the limit
   is asked only when a new name is taken, and removing a tunnel always adds its hold. A member
   reaches about 1,100 at the defaults. README and the finding say "at most".
5. The page shows the 500 names released latest (`held.rs:21`) and says so; an older one is
   released by name through the API only.
6. Tests that passed a removed name to another owner now have an administrator release it first
   (`release_name`, which asserts the name was held). I read each: what they check about the next
   holder is unchanged. `an_agents_removals_and_new_tunnels_are_in_the_audit_log` now asserts the
   refusal and looks for the audit entry of the private tunnel the thief can still make.

### `1695463` SEC-032 (6a): an 8-hour connect pass for an API token (holds, with remarks)

Decision 4: "6a: a longer pass for API tokens, 8 hours (option (b))."

- `connect_pass_for_token` (`control/device.rs:165`) checks the bearer token again
  (`store.api_token_expiry`, the same constant-time `secret::verify`, no use counted, nothing
  logged) and caps the pass at the token's own expiry; `.saturating_sub` and `.max(0)` on the
  arithmetic. The route takes API tokens only (`Caller` is bearer-only), so no session can trade
  for the long pass.
- `data/connect.rs` is unchanged: a connection still ends with its pass and at every revocation
  that ended it before.
- The CLI trades for a new pass after 15 minutes or with under 5 minutes left; against an older
  server (15-minute passes) it behaves as before. No wire change.

Remarks:

1. **R-4** (below): the two dialogs that delete tokens still say "Anything using it stops
   working" (`mgmt/accounts.rs:118`, `:325`). After this commit a `connect` pass already given
   works for up to 8 hours more, and `revoke_tokens` / `delete_token`
   (`control/users.rs:521`, `:530`) do nothing about it. README says so; the page where the
   action is taken does not.
2. No test pins the edge of this cost (a deleted token's pass: works until when, ends on what).
   If the owner accepts it, it is an exception in the audit's sense and wants such a test.

### `7021010` SEC-090: the agent ends a removed tunnel's raw connections (holds)

Decision 11: "the agent ends a removed tunnel's raw TCP connections itself."

- A second token per tunnel, `removed`, cancelled by `Tunnels::take` and `withdraw` and not by an
  add over itself (`agent/tunnels.rs`). `pipe` waits on `ended` for HTTP and on `removed` for
  everything else (`agent/forward.rs:117`), so SSH, RDP and VNC targets end with the removal too.
  A stream routed just before the removal ends at once: the token is already cancelled.
- The server still names a tunnel and nothing else; nothing new comes from the wire.
- Data path: one more token cloned per stream under a lock that was already taken. The builder's
  measurements are in the ledger; I did not repeat them.
- One step past the decision's words, listed by the builder: UDP flows end on removal too
  (`agent/udp.rs`). It is the same gap and the same answer; the owner confirms.

### `5ec90c6` SEC-049: the server says its public port, protocol 14 (holds, with remarks)

Decision 11: "add the optional field so the agent can check the port of the `add` check ... an
additive wire change, now approved."

- **Additive**: `EnrollResponse::public_port` is `#[serde(default, skip_serializing_if)]`; the
  header `X-MagicPipes-Public-Port` is one more header on the upgrade answer, which an older
  agent ignores. `PROTOCOL_VERSION` is 14 and its comment says what 14 adds. Nothing is sent that
  an older peer has to understand, so nothing needed a version check.
  `old_peers_still_parse` is extended both ways (an answer without the field, one with it and an
  unknown field beside it, unreadable header values).
- **No panic on remote input**: the header value is parsed with `parse().ok()`, 0 and anything
  unreadable are "not told" (`proto.rs` `public_port`); the stored value is an `AtomicU32` read
  back through `u16::try_from`.
- **Pinned after first contact**: `learn_public_port` (`agent/session.rs:171`) is a
  compare-and-swap from "not told"; a different value later is a warning in the agent's log and
  changes nothing. The check (`agent/ops.rs` `foreign_address`) compares the answer's port, or
  443 if it names none, and refuses with nothing probed.
- `config.json` written by an older version still loads (`#[serde(default)]`), and the file write
  is in `spawn_blocking`, not on the session's task.
- What it leaves is documented: the first value is the server's; an operator who changes the
  port clears `public_port` on every machine.

Remark: **R-6** (below), the unlocked read-modify-write of `config.json`.

### `1690931` the record (holds, with remarks)

Documentation only (13 files under `docs/`). Hashes and test names match the commits. Two
sentences say more than the code does, both noted above: "counted as refused on the tunnel" for a
connection past the share per address (SEC-091), and "at most `max_held_names`" (SEC-007). The
ledger still lists decisions 4 to 12 twice, as the builder noted.

## The two behaviour changes

**A private tunnel's name can no longer come back public, even for its owner** (`72b50e4`). This
is past the decision's words ("held for its last owner"), and it is what closes SEC-007: the
thief uses the owner's own token, so a hold for the last owner alone would have left the finding
open, and the ledger says SEC-007 stays open until the hold is built. I checked that it behaves
as written: in place refused (SEC-003, and the message now says what to do instead); removed and
added as public refused from any machine of the owner's (`public_not_allowed`, exit code 6); added
again as private works at once; after an administrator's release it may be public
(`a_held_private_name_comes_back_private_or_once_released_as_anything`, and `e2e`
`public_websockets_close_when_access_changes`). It applies to an administrator's own machines and
to service agents as well: on a server with one user, that user releases the name on the "Removed
names" page first. It is turned off with `name_hold_days = 0`. What the owner should weigh: a
member now needs an administrator to publish something that was private under the same name; and a
service agent that is enrolled again has a new id, so none of its former names is its own for 30
days.

**Deleting an API token no longer ends a connect pass for up to 8 hours** (`1695463`). True, and
it is the direct cost of the decision: before, a pass lasted 15 minutes and `connect` renewed it
with the token, so deleting the token cut `connect` within 15 minutes. Now a pass already given
opens new connections, and keeps open ones, until it expires, at most 8 hours later or at the
token's own expiry if sooner. "Revoke API tokens" in the Users menu and "Delete" on the account
page are the two actions people reach for when a token leaks, and neither ends the pass; "Sign out
everywhere", a password reset, disabling the account, taking the tag away and removing the tunnel
still do, at once (unchanged code, `data/connect.rs`). README says this. The dialogs do not (R-4).
Nothing shows that a pass is outstanding: passes are signed, not stored.

## Leads

R-1 to R-6 are new with these commits; R-7 is not, and is here because the gate found it. None was
registered: that is the auditor's.

### R-1 Behind a proxy that names no client, every visitor to the port tunnels is one address

Low · Who: any visitor, where the port listeners see one peer address for many clients: a TCP
proxy or load balancer that sends no PROXY header to the ports (`[ports] proxy_protocol = false`),
Docker's port publishing without host networking, or one NAT · Path:
`crates/magicpipes-server/src/data/ports.rs:317` takes the client's place for `peer.ip()` whoever
the peer is; `listen.rs:703` (`client_slot`) exempts `trusted_proxies` on the other listeners,
"which carries many clients" · What they get: 256 open connections from behind that address are
all there are for every port tunnel of the server (before this commit: 10,000 for the pool); one
visitor who holds 256 keeps everyone else behind that proxy out of every port tunnel, where the
share was meant to stop exactly that · Breaks: ISO-Q1 at the deployment's edge, CWE-770.

Reproduced in the scratch copy: with the tip's code unchanged and the test in "The two reproduction tests"
appended to `trust.rs`, three plain connections from 127.0.0.1 (a trusted proxy) to one TCP tunnel
gave `REPRO-A: [true, true, false]`; `one_address_holds_only_its_share_of_port_connections` passed
in the same run.

How to test: `trust`, a copy of `one_address_holds_only_its_share_of_port_connections` without
`proxy_protocol`: `trusted_proxies = ["127.0.0.1/32"]`, `[ports] max_connections_per_client = 2`,
three plain connections from 127.0.0.1 to an `--allow-any` TCP tunnel. Decide first what is
wanted: exempt a trusted proxy as the other listeners do (then a proxy that sends no header has
no limit per client at all, as on `[public]`), or keep it and say in README and the example
configurations that behind such a proxy the limit is for everyone together.

### R-2 An add by custom hostname alone is refused for a name its user never asked for

Low (a refusal, not an access) · Who: a member or service agent adding a tunnel on a hostname an
administrator assigned, without `--name` · Path: `control/registry.rs:362-370` picks the
hostname's first label as the tunnel's name when no tunnel has it and it isn't reserved, falling
back to a made-up name only if it is taken; holds are not asked. `:407` `check_holds` then finds
the label held for someone else and answers `name_taken` · What happens: `magicpipes add 8080
--hostname shop.example.org` fails with "the name 'shop' was released less than 30 days ago ..."
if anyone removed a tunnel named `shop` in the last 30 days; before `72b50e4` it succeeded as
`shop`, and with `shop` in use it still succeeds under a made-up name. Also tells the caller that
a tunnel of that name existed lately.

Reproduced in the scratch copy: with the tip's code unchanged and the test in "The two reproduction tests"
appended to `control/tests.rs`: the control (nothing held) registers as `shop`; after Bob's `shop`
is removed, Ann's unnamed add on her own hostname gives `REPRO-B: Err(ErrorBody { code:
"name_taken", message: "the name 'shop' was released less than 30 days ago and is kept for whoever
had it; choose another name, or ask an administrator to release it" })`.

How to test: `control/tests.rs`, beside `custom_hostnames_are_assigned_by_administrators`: Bob
adds and removes `shop`; an administrator registers `shop.app.t.example.test` for Ann; Ann's
machine registers with `hostname` and no `name`; expect a tunnel under another name.

### R-3 A copied machine token uses up its owner's held names

Low · Who: T4, a copy of a machine's token (or the member themself, to keep 1,000 names from
everyone else for 30 days at a time) · Path: each add and remove of a new name writes a hold for
the machine's owner (`control/held.rs:59`), and a new name is refused once `max_held_names`
(1,000) are held for them (`held.rs:117`). The rate is 60 registrations a minute per machine with
removals counted, so about half an hour from one machine · What they get: the owner, from every
machine of theirs, gets `limit_reached` for any name that isn't one of the 1,000, for 30 days
after the token is revoked; an administrator releases names one at a time (`DELETE
/api/v1/held-names/{name}`, or the page, which shows 500). The decision (refuse at the limit
rather than drop the oldest) is sound against early release; what is missing is a way back.

How to test: `control/tests.rs`, from
`names_kept_for_one_holder_have_a_limit_and_the_hold_can_be_turned_off`: with `max_held_names =
3`, Ann's first machine adds and removes three names; her second machine's new name is refused.
Then whatever the owner chooses as the way back (release all of one holder's names at once, say).

### R-4 Two dialogs say a deleted API token stops everything; a connect pass goes on for up to 8 hours

Low · Who: an administrator or a person acting on a leaked API token · Path:
`crates/magicpipes-server/src/mgmt/accounts.rs:118` ("Delete the API token {name}? Anything using
it stops working.") and `:325` ("Revoke every API token of {email}? Anything using them stops
working."); `control/users.rs:521` `revoke_tokens` and `:530` `delete_token` delete rows and end
nothing else; `control/device.rs:42` `API_PASS_SECS` is 8 hours · What an attacker gets: having
traded the token for a pass beforehand, `magicpipes connect` to every private TCP, SSH and
desktop tunnel the person may open, for up to 8 hours after the token was deleted, while the page
told whoever deleted it that its use had stopped · Breaks: `CLAUDE.md` "Ask before anything that
can't be undone, and name the effect"; ASVS 7.4 (termination) as the dialog states it.

How to test: `trust`, from
`a_connection_opened_with_an_api_token_has_eight_hours_and_never_longer_than_the_token`: trade
Alice's token for a pass, delete the token (`DELETE /api/v1/tokens/{id}`, and
`DELETE /api/v1/users/{id}/tokens` as an administrator), and assert whichever the owner decides:
that the dialogs name the 8 hours and point to "Sign out everywhere", or that revoking tokens
ends the passes made from them (which `revoke_tokens` could do by ending the person's passes as
"Sign out everywhere" does; that also signs their browsers out).

### R-5 The API's password reset can lose the password it just set

Low · Who: an administrator or a script using `POST /api/v1/users/{id}/password` · Path:
`crates/magicpipes-server/src/mgmt/api.rs:329` resets, `:330` lists what stays with
`.map_err(ApiError)?`; a store error in the listing returns the error, and the generated
password, which is shown once, is never returned · What happens: the account has a password
nobody knows and no sessions or tokens; the administrator resets again. The page does not have
this (`mgmt/accounts.rs:535`, `unwrap_or_default`).

How to test: `control` or `mgmt` unit test with a store that fails the second call; expect the
password in the answer with the lists absent or empty.

### R-6 (note) `config.json` is read, changed and written without a lock when the port is first learned

Info · `crates/magicpipes-cli/src/state.rs:160` `keep_public_port` loads `config.json`, sets one
field and saves. A `magicpipes login` or `--upgrade --allow-remote` that writes the file between
the load and the save is overwritten with the older content (the old agent id and token). The
window is the time between two file operations, once per machine (the first connection to a
server that says its port), and the load checks the agent id first. Not reproduced; I could not
make it happen by hand.

### R-7 `serde_json` 1.0.154 has two published advisories; `cargo deny check` fails

Low until someone shows a reachable path · Not from these commits (the lockfile is unchanged; the
advisories are dated 2026-12-06) · Path: `Cargo.lock` `serde_json 1.0.154`; `axum` turns on its
`raw_value` feature for the whole build (`cargo tree -e features -i serde_json`) ·
RUSTSEC-2026-0650: input that names `$serde_json::private::RawValue` gets past the parser's
nesting limit of 128 and can overflow the stack when parsed into `serde_json::Value`.
`crates/magicpipes-core/src/proto.rs:1003-1011` asserts that deep nesting "is refused, not
followed down the stack", for `Value` too, which is what the advisory says can be got around.
Product code that parses `Value` from another party, by a quick search only: the CLI's reading of
a server's answer (`crates/magicpipes-cli/src/https.rs:169`) and the agent's reading of the
Kubernetes API (`agent/kube.rs:110`, `:230`). I did not trace every type that holds a `Value` or
is reached through `axum`'s `Json`, and did not try the advisory's payload · Breaks: `CLAUDE.md`
"`cargo deny check` must pass"; possibly "No panics on remote input" · Like SEC-047 and SEC-086.

How to test: `cargo deny check` (fails today on the tip; the base has the same lockfile). For reach: the advisory's
`payload(400)` as the body of each request and answer above, in a test beside
`proto.rs`'s depth test and one against the CLI's `read_json`. The fix it names is `cargo update
-p serde_json` to 1.0.157 or later; a lockfile change, not a policy change.

## Unconfirmed

- **SEC-009, a token made while the reset runs.** A request authenticated with the person's API
  token just before `delete_api_tokens` could insert an enrollment after
  `delete_unused_enrollments` (`control/users.rs:709-714`; the two are one store call apart).
  Members' unused tokens count toward `max_agents_per_user`, so it can't be tried in a loop. What
  would settle it: one transaction for the reset's deletes, or a test that holds the registry of
  enrollments between the two calls.
- **`delete_hostname` for a name that isn't a registered hostname** (before these commits, seen
  while reading `control/hostnames.rs:236-253`): an administrator who calls
  `DELETE /api/v1/hostnames/<a tunnel's own hostname>` gets `false`, but
  `store/hostnames.rs:56-64` has by then deleted that tunnel's row in a committed transaction,
  while the registry still has the tunnel; since `72b50e4` a hold is written for it too. By
  reading only; administrators only. A test: register `web`, call `delete_hostname(admin,
  "web.<base>")`, restart from the same database, and see whether `web` is still there.

## Tests

"Fails without its fix": in a copy of the tip outside the repository I took each fix out (one
edit per fix, listed in "How the reverts were made") and ran the test. All of these pass on the
tip (three full runs, below).

| Test | Commit | Sound? | Fails without its fix |
|---|---|---|---|
| `data::ports` `a_members_share_spans_their_machines_and_comes_back` | `990e8ce` | yes, with controls for another member and a service agent | yes |
| `trust` `one_members_port_tunnel_cannot_hold_every_port_connection` | `990e8ce` | yes; control changed, see above | yes ("left: 8": her tunnel holds all 8) |
| `trust` `one_address_holds_only_its_share_of_port_connections` | `990e8ce` | yes, with another address as the control | yes ("a third connection from one address got through") |
| `control` `a_members_tunnels_are_counted_across_their_machines` | `d6cafc8` | yes; administrator and service agent as controls | yes |
| `trust` `one_member_cannot_take_every_public_port_with_several_machines` | `d6cafc8` | yes | yes (Mallory's 3 machines took 6 of the 8 ports; Alice got `limit_reached`) |
| `trust` `one_members_machines_order_at_most_their_share_of_new_certificates` | `d6cafc8` | yes; a machine enrolled afterwards is included | yes (a fourth new name was registered) |
| `control::oidc` `a_providers_share_of_the_exchanges_follows_how_many_there_are` | `d6cafc8` | yes | yes (shares all 8) |
| `trust` `two_providers_that_never_answer_hold_up_no_third_providers_sign_in` | `d6cafc8` | yes; control changed, see above | yes (Bob's sign-in through the third provider: 503, "The server is busy") |
| `control` `a_machines_registrations_have_a_rate` | `d6cafc8` | yes; needs no clock (the allowance's time is set back) | yes |
| `control` `a_password_reset_deletes_unused_enrollment_tokens_and_lists_what_stays` | `8072ad6` | yes; other people's and used tokens as controls | yes ("left: 0, right: 2") |
| `trust` `a_password_reset_lists_what_an_intruder_added_and_an_administrator_removes_it` | `8072ad6` | yes; Bob's laptop named on Alice's page stays | yes (the kept enrollment token "still enrolls a machine") |
| `trust` `an_ssh_key_listed_after_a_password_reset_ends_when_an_administrator_deletes_it` | `8072ad6` | yes (needs `sshd`; returns early without it) | not tried |
| `trust` `the_page_after_a_password_reset_lists_ssh_keys_and_machines_and_leads_to_removing_them` | `8072ad6` | yes | not tried |
| `control` `a_removed_tunnels_name_is_kept_for_whoever_had_it` | `72b50e4` | yes | yes |
| `trust` `a_private_name_stays_private_through_remove_and_add` | `72b50e4` | yes; un-ignored, unchanged | yes (Eve gets 200 "thief" at the private name) |
| `trust` `a_held_private_name_comes_back_private_or_once_released_as_anything` | `72b50e4` | yes | yes ("removed and added again as public") |
| `trust` `a_removed_name_is_kept_for_whoever_had_it_until_an_administrator_releases_it` | `72b50e4` | yes; members can't read or release | not tried (my revert left the holder's check in) |
| `store` `a_database_from_before_held_names_gets_the_table_and_keeps_working` | `72b50e4` | yes: the old-database test for migration 20 | not applicable |
| `control` `an_api_tokens_connect_pass_lasts_eight_hours_and_never_past_its_token` | `1695463` | yes | yes |
| `trust` `a_connection_opened_with_an_api_token_has_eight_hours_and_never_longer_than_the_token` | `1695463` | yes; the long pass's connection outlives the short one's | yes ("a pass ends no later than its token: 28800 s") |
| `trust` `a_kept_tcp_stream_reaches_nothing_once_its_tunnel_is_removed_and_added_again` | `7021010` | yes; un-ignored, unchanged | yes (the removed tunnel's target answered; not ended within 10 s) |
| `trust` `a_tcp_stream_outlasts_its_tunnel_being_added_again_and_ends_with_its_removal` | `7021010` | yes | yes ("a removed tunnel's connections went on") |
| `trust` `a_kept_udp_flow_reaches_nothing_once_its_tunnel_is_removed` | `7021010` | yes | yes (the removed tunnel's target answered `echo:after`) |
| `magicpipes` `a_removed_tunnels_raw_connections_end_and_one_added_again_over_itself_keeps_them` | `7021010` | yes; uses `put` and `take`, so it does not write `tunnels.json` | not tried (my revert was in `forward.rs`) |
| `trust` `the_add_probe_connects_only_at_the_servers_own_port` | `5ec90c6` | yes; un-ignored, test unchanged, the harness's `config.json` gained `public_port` | yes ("the probe connected to the bystander's port 10 time(s)") |
| `e2e` `the_agent_keeps_the_servers_public_port_and_its_add_check_goes_to_no_other` | `5ec90c6` | yes | yes: the add toward the other port succeeded (`"status": "ready"`), and the test stopped in its helper `last_json` (`e2e.rs:1083`) on that answer, one line before its own assertion of `protocol` |
| `core` `old_peers_still_parse` | `5ec90c6` | yes: the old-peer test for protocol 14 | not applicable |

**Assertions changed in existing trust tests.** The reviewer's brief calls any such change a
finding by itself, so here is each, with my reading. (1) SEC-091's control (8 held becomes the
share, 2): the old control was the finding. (2) SEC-081's control (8,000 becomes 5,000 token
requests, and a new assertion that each stalled provider holds 5). (3)
`an_agents_removals_and_new_tunnels_are_in_the_audit_log`: the thief's public registration is
now asserted refused, and the audit entry looked for is the private tunnel's. (4) The helper
`expire` became `expires_in` with a sign; its assertion is the same. No assertion about what an
attacker gets was weakened, and no test was made to pass by loosening it. The two SEC-009 tests of
the strict reading are still ignored and still fail (below), as they should under decision 7.

**How the reverts were made** (scratch copy only): `ports.rs` `Shares::member` never refuses and
the client's limit is `usize::MAX`; `registry.rs` `limited_member` is always none and
`spend_registration` always allows; `oidc.rs` `share_of` is half; `users.rs` deletes no
enrollment tokens; `held.rs` skips the private check; `device.rs` gives every token the 8 hours;
`forward.rs` gives raw connections and flows a token nobody cancels; `ops.rs` passes no port to
`foreign_address`.

## Gates

On `1690931`, with `HOME` set to an empty temporary directory and `CARGO_HOME` and `RUSTUP_HOME`
left at the real ones, because the unit test `the_server_hears_why_an_app_couldnt_be_reached`
(`crates/magicpipes-cli/src/agent/forward.rs`) writes `~/.magicpipes/tunnels.json`. It wrote the
temporary one; the real file's checksum and time were the same before and after.

| Gate | Result |
|---|---|
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | **passes** (`Finished`, exit 0, no warning) |
| `cargo test --locked --workspace --no-fail-fast` | **passes in three of three full runs**, each 691 passed, 0 failed, 22 ignored: server unit 349 passed / 3 ignored, `trust` 126 / 11, `flood` 1, `e2e` 88 / 8, CLI unit 70, core 54, bench 1 + 2. Each run took 5 to 6 minutes |
| `cargo deny check` | **fails**: `advisories FAILED, bans ok, licenses ok, sources ok`, exit 1 (below, R-7) |
| `cargo test --locked -p magicpipes-cli --test trust -- --ignored --test-threads 1` | 7 passed, 4 failed (exit 101), as expected: below |
| `cargo test --locked -p magicpipes-server --bin magicpipesd -- --ignored` | 0 passed, 3 failed (exit 101), the same three as in T10 |

Against T10 (`docs/security/turns/T10/VERDICT.md`: server unit 336 / 3, `trust` 110 / 17, `e2e`
87 / 8, CLI unit 67, core 54): 13 more server unit tests, 16 more `trust` tests of which 6 were
ignored before, 1 more `e2e`, 3 more CLI unit tests.

**`cargo deny check` fails, and not because of these commits.** Two advisories against
`serde_json 1.0.154`, both dated 2026-12-06, the day before this review and three days after the
builder's work: RUSTSEC-2026-0649 ("Deserializing RawValue from Map skips JSON validation")
and RUSTSEC-2026-0650 ("Parsing Value from untrusted input can overflow stack"); for both,
"Solution: Upgrade to >=1.0.157". `git diff 8e54630..1690931 -- Cargo.lock Cargo.toml deny.toml`
is empty, so the base has the same two (I did not run the gate on the base). Written as lead R-7. The other three checks
(bans, licenses, sources) pass; the twelve `duplicate` warnings are as before.

**The ignored `trust` tests** (T10: 17 ignored, 7 passed, 10 failed; now 11 ignored):

| Test | T10 | Now |
|---|---|---|
| `a_private_name_stays_private_through_remove_and_add` (SEC-007) | ignored, failed | **not ignored, passes** (`72b50e4`) |
| `the_add_probe_connects_only_at_the_servers_own_port` (SEC-049) | ignored, failed | **not ignored, passes** (`5ec90c6`) |
| `one_member_cannot_take_every_public_port_with_several_machines` (SEC-080) | ignored, failed | **not ignored, passes** (`d6cafc8`) |
| `two_providers_that_never_answer_hold_up_no_third_providers_sign_in` (SEC-081) | ignored, failed | **not ignored, passes** (`d6cafc8`) |
| `a_kept_tcp_stream_reaches_nothing_once_its_tunnel_is_removed_and_added_again` (SEC-090) | ignored, failed | **not ignored, passes** (`7021010`) |
| `one_members_port_tunnel_cannot_hold_every_port_connection` (SEC-091) | ignored, failed | **not ignored, passes** (`990e8ce`) |
| `a_password_reset_ends_what_an_intruder_added` (SEC-009, the strict reading) | ignored, failed | ignored, **fails**: "the intruder's SSH key is still hers", "laptop-x still connects with its token". Decision 7 keeps both; the reason on `#[ignore]` now says so |
| `a_password_reset_ends_an_ssh_key_an_intruder_added` (SEC-009, the strict reading) | ignored, failed | ignored, **fails**: "the intruder's open session outlived the reset" |
| `browser_a_sibling_cannot_plant_or_push_out_cookies` (SEC-014) | ignored, failed | ignored, **fails** (cookies set by a sibling reach another tunnel's app and push out the management session); no commit here is about it |
| `a_flooded_tunnel_leaves_its_sibling_on_the_same_agent_its_share` (SEC-055) | ignored, failed | ignored, **fails** (the sibling answered 503); no commit here is about it |
| five Chrome tests (`browser_a_cookie_from_the_names_earlier_tunnel_gives_a_worker_nothing`, `browser_a_names_previous_holder_gains_nothing_from_its_service_worker`, `browser_a_relaying_worker_does_not_keep_the_visitor_out`, `browser_a_sibling_cannot_act_on_another_tunnel`, `browser_a_sibling_reads_nothing_and_changes_nothing_on_the_management_host`) | ignored, passed | ignored, **pass** |
| two measurements (`every_buffer_full_holds_no_more_than_the_documented_bound`, `uploads_nobody_reads_hold_no_more_than_the_documented_bound`) | ignored, passed | ignored, **pass** |

So all ten that failed in T10 are accounted for: six pass and run with every `cargo test`, four
still fail and stay ignored, and the seven that passed still pass. Nothing that passed in T10
fails now.

**The ignored server tests**, all three failing as in T10:
`control::tests::a_panic_under_the_registry_lock_does_not_stop_every_registration` (SEC-062: "after
one panic under the registry's lock, every later registration panics"),
`control::oidc::tests::a_sign_in_refused_as_its_provider_goes_changes_nothing` (SEC-067: "the
stage: the provider went") and
`mgmt::tests::an_attempt_spent_as_it_opens_does_not_keep_an_innocent_client_out` (SEC-092's
original test: "in 60 openings (30 minutes) the innocent client never got to try").

Not part of the gates I was given, and not run: `e2e browser_ -- --ignored` (6 Chrome tests in
T10) and the other two ignored `e2e` tests.

## Not checked

- **Linux, Windows, CI.** Everything here ran on one Mac, debug builds. The Windows clippy check,
  the test suite on Linux and `scripts/smoke-test.sh` were not run; nothing is pushed, so CI has
  not seen these commits.
- **Benchmarks.** I did not run `scripts/bench`. The builder's figures (ledger, "Built after the
  final report") are theirs; two commits touch the data path once per connection (SEC-091,
  SEC-090). The server's 1 to 3 MB more at idle on Linux is unexplained there and I did not look
  for it.
- **The pages in a browser.** I read the markup and its escaping for the two SEC-009 pages and
  "Removed names"; I did not look at them in a browser, measure a table or check contrast.
  `browser_signs_in_to_private_tunnels` was not run (no commit changes sign-in, cookies,
  redirects or a CSP).
- **Revert checks not tried** are marked in the table. I took out one thing per fix, not every
  line of it.
- **R-3, R-4, R-5, R-6 and the two items under "Unconfirmed"** are by reading; only R-1 and R-2
  were run.
- **R-7's reach.** I did not try the advisories' payloads or trace where untrusted JSON becomes a
  `serde_json::Value`, and did not run `cargo deny check` on the base commit.
- **ASVS chapters and the exceptions table** of the reviewer's usual report: not done; this
  review had no assignment listing them. `EXCEPTIONS.md` was changed by two of the commits (EXC-25
  narrowed to what is left after the hold); I read the change and did not re-test the exception.
- **Upgrade with both releases running** (`ARCHITECTURE.md` "Upgrades without downtime") was
  checked by the store test only, not with two processes on one database.

## The two reproduction tests

Not in the repository's tests: a reviewer changes none. Each was appended to the named file in a
copy of the tip outside the repository and run there; both fail on the unchanged tip, which is the
lead. They are here so the auditor can run them.

R-1, appended to `crates/magicpipes-cli/tests/trust.rs`:

```rust
/// REVIEW repro (lead R-1): on the port listeners a trusted proxy that sends no PROXY header is
/// one client address, held to `max_connections_per_client` for everyone behind it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repro_a_trusted_proxy_is_one_client_address_on_the_ports() {
    let ports = "max_connections = 8\nmax_connections_per_member = 8\nmax_connections_per_client = 2\n";
    let env = Env::with_settings(Tls::DevCa, "trusted_proxies = [\"127.0.0.1/32\"]", ports).await;
    let cast = Cast::new(&env).await;
    let app = entry::CountingTcp::start().await;
    let port = cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--tcp", "--allow-any", "--name", "adb"]).await["public_port"].as_u64().unwrap() as u16;
    let mut held = Vec::new();
    for _ in 0..3 {
        held.push(echoed_port_connection(port).await);
    }
    let got: Vec<bool> = held.iter().map(Option::is_some).collect();
    println!("REPRO-A: {got:?}");
    assert_eq!(got, [true, true, true], "the third connection through the trusted proxy 127.0.0.1 was turned away");
}
```

R-2, appended to `crates/magicpipes-server/src/control/tests.rs`:

```rust
/// REVIEW repro (lead R-2): a custom hostname added without a name takes its first label as the
/// name; held for someone else, the add is refused instead of taking a made-up name.
#[tokio::test]
async fn repro_b_custom_hostnames_first_label_held_for_someone_else() {
    use magicpipes_core::proto::Visibility;

    use crate::authz::Role;
    use crate::control::EnrollmentOptions;
    let f = fixture();
    let admin = Principal::AdminToken;
    let (ann, _) = f.cp.create_user(&admin, "ann@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let (bob, _) = f.cp.create_user(&admin, "bob@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let laptop_of = |id: &str| EnrollmentOptions { owner_user_id: Some(id.to_string()), allow_public: Some(true), ..Default::default() };
    let enroll = |opts| f.cp.enroll(&EnrollRequest { enrollment_token: f.cp.create_enrollment(&admin, opts).unwrap(), agent_name: "m".into() }).unwrap().agent_id;
    let (anns, bobs) = (enroll(laptop_of(&ann.id)), enroll(laptop_of(&bob.id)));
    let shop = "shop.app.t.example.test";
    f.cp.create_hostname(&admin, shop, Some(&ann.id), None).unwrap();
    let unnamed = RegisterTunnel { name: None, hostname: Some(shop.into()), visibility: Some(Visibility::Public), ..http("x") };
    // The control: with nothing held, it takes the name `shop`; removed, the name is hers again.
    let t = f.cp.register(&anns, None, &unnamed).unwrap();
    assert_eq!(t.name, "shop");
    f.cp.unregister(&anns, None, &t.id).unwrap();
    assert!(f.cp.release_name(&admin, "shop").unwrap());
    // Bob had a tunnel named shop (at shop.t.example.test) and removed it.
    let b = f.cp.register(&bobs, None, &RegisterTunnel { visibility: Some(Visibility::Public), ..http("shop") }).unwrap();
    f.cp.unregister(&bobs, None, &b.id).unwrap();
    let r = f.cp.register(&anns, None, &unnamed);
    println!("REPRO-B: {:?}", r.as_ref().map(|t| t.name.clone()));
    assert!(r.is_ok(), "Ann named no name, and her own hostname was refused for a name she didn't ask for: {r:?}");
}
```
