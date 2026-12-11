# SEC-084 Since SEC-082's fix a request's head is dependably served only up to 64 KiB, so about 16 cookies set by one tunnel's page can lock a browser out of the management host and the other tunnels

- **Severity**: Low (it lowers the cost of a risk already proposed as an exception: before SEC-082's fix it took about 100 cookies. One visitor's browser, until the cookies expire or are cleared; no data is read)
- **Status**: open; proposed under EXC-13. **Corrected 2026-12-09**: a head of up to 64 KiB is always served, one of 128 KiB or more is always refused, and in between it depends on how the bytes arrive, so about 16 cookies of 4 KiB can be enough and about 32 always are (pinned by `trust` `a_requests_head_may_carry_60_kib_of_cookies_and_not_128`). T09 had measured "between 110 and 120 KiB, about 28 cookies" on a fast loopback and the test asserted 100 KiB served; that test failed in CI on Linux, where 100 KiB got 431; documented in the README since T09. Before SEC-082's fix it took about 100
- **Found**: T08, by the reviewer (candidate T08-R-2, on SEC-082's fix `3c1ed58`)
- **Breaks**: ISO-B4 (excepted for cookies set by script: EXC-13, SEC-014) · CWE-770
- **Attacker**: T3, a hostile application on any tunnel whose name shares the registrable domain with the management host
- **Where**: `crates/magicpipes-server/src/listen.rs:711` `max_buf_size(CONN_BUFFER)`: a request's head over 64 KiB is answered 431

## What happens

A page on a tunnel sets cookies for the whole base domain (`document.cookie` with `Domain=`): 16 cookies of 4 KiB. Every later request from that browser to the management host or to any other tunnel carries over 64 KiB of `Cookie` and is refused with 431 until the cookies expire or the visitor clears them.

## How to see it

No test yet. By reading. Proposed: the ignored browser test `browser_a_sibling_cannot_plant_or_push_out_cookies` with 16 cookies of 4 KiB, then a request to the management host.

## What it should do

Either the limit for a request's head goes back up while the buffers that hold response bodies stay at 64 KiB (if hyper allows the two to differ), or EXC-13 states the count. The cure for the whole class is SEC-013's and SEC-014's (separate sites per tunnel: a Public Suffix List entry, or a rule at the edge), the owner's.

## Fix

## Verification

T09: the edge was measured without a browser: 100 and 110 KiB of `Cookie` are served by the management host and by a tunnel; 120 KiB and more get 431. `trust` `a_requests_head_may_carry_100_kib_of_cookies_and_not_128` passes and pins it (auditor's runs on `30e2e01`). Not tried in Chrome with 28 cookies; the existing ignored browser test sets 30, which is past the edge.

**2026-12-09, corrected after CI.** `a_requests_head_may_carry_100_kib_of_cookies_and_not_128` failed on GitHub's Linux machine ("the management host: 100 KiB of cookies got Some(431), not 200", run 48374266296) and once in the auditor's Linux virtual machine. hyper refuses a head when its buffer already holds `max_buf_size` (64 KiB here) and the head is incomplete, but one read may add up to as much again (hyper 1.12.0 `proto/h1/io.rs`, `Buffered::parse` and `poll_read_from_io`; read by a fixer). So T09's edge was that machine's timing, not the limit. The test now asserts 60 KiB served and 128 KiB refused (`af4b75d`), and the README and ARCHITECTURE.md say 64 KiB and about 16 cookies, which is the figure this finding began with. The exception the owner accepted (EXC-13) said about 28: the owner is told.

**2026-12-11.** The refusal is not always seen as a 431: the server answers and closes while the rest of the head is still arriving, the close resets the connection, and a client that reads only after its write is done gets the reset in place of the answer (lead LR-76; found when the test above did exactly that in CI). The test now reads while it writes. Not tried in a browser.
