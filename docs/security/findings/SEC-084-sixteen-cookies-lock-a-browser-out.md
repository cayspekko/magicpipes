# SEC-084 With heads limited to 64 KiB, about 16 cookies set by one tunnel's page lock a browser out of the management host and the other tunnels

- **Severity**: Low (it lowers the cost of a risk already proposed as an exception: before SEC-082's fix it took about 100 cookies. One visitor's browser, until the cookies expire or are cleared; no data is read)
- **Status**: open (T08 review); proposed under EXC-13, whose text now states the limit and the count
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
