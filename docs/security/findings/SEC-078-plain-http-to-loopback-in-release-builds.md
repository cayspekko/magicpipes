# SEC-078 An administrator can make the server post to any port and path on its own loopback, in release builds too

- **Severity**: Low (an administrator, or someone with an administrator's session, reaches services bound to the server's loopback: local admin endpoints, a container runtime's TCP API, with the answer's status shown)
- **Status**: excepted (EXC-19, proposed in T07 with its text corrected: it is not only for tests); the alternative, plain HTTP to loopback only in debug builds or behind a setting, is the owner's (it would break receivers on the server's own machine)
- **Found**: T07, by test and review (candidate T07-R-3; lead L36)
- **Breaks**: API Security API7 · Proactive Controls C10 · ASVS 13.2.x (an allow-list of outbound destinations) · CWE-918
- **Attacker**: an administrator's session
- **Where**: `crates/magicpipes-server/src/oidc.rs:58` (`allowed_url` allows `http://127.0.0.1`, `localhost` and `[::1]` with any port and path, in every build); `control/notify.rs:245` (`check_url`), `post_json`; provider discovery and the token endpoint use the same function. HTTPS goes to any address, private ranges included

## What happens

A webhook to `http://127.0.0.1:<any port>/internal/admin/shutdown` is accepted and posted, and the status is shown.

## How to see it

```bash
cargo test --locked -p magicpipes-server --bin magicpipesd a_webhook_reaches_any_port_and_path
```

Passes: it pins today's behaviour.

## What it should do

Either as documented under EXC-19, or plain HTTP to this machine only behind a setting.

## Fix

## Verification
