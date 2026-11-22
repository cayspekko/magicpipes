# SEC-076 The Kubernetes examples leave out the usual restrictions

- **Severity**: Low (a missing layer of defence in documentation people copy)
- **Status**: verified (T07) by reading; no cluster to apply them to. The NetworkPolicy example's first egress rule has no `to`, so it allows port 443 anywhere, the cluster's own API included (T08)
- **Found**: T07, by reading (the Kubernetes Top 10 and the Docker cheat sheet against `docs/KUBERNETES.md`)
- **Breaks**: OWASP Kubernetes Top 10: K01 (insecure workload configuration), K07 (network segmentation) · Top 10:2025 A02 · ASVS 13.x
- **Attacker**: whoever compromises the agent's or the server's pod
- **Where**: `docs/KUBERNETES.md:152-300`: no `seccompProfile`; the default service account's token is mounted where the pod doesn't use the API; the sidecar example has no `securityContext` or resources; no memory or process limits; no NetworkPolicy example; Ingress mode's ClusterRole is cluster-wide in the main example (the namespaced option is named). `docker-compose.yml` is read-only with `cap_drop: [ALL]` and `no-new-privileges`, and has no memory or pids limit

## What happens

By reading only.

## How to see it

By reading.

## What it should do

The examples carry `seccompProfile: RuntimeDefault`, `automountServiceAccountToken: false` where the API isn't used, a `securityContext` and resource limits on every container shown, a NetworkPolicy for the gateway's pod, and the namespaced Role first where one namespace is watched.

## Fix

`e16e8cb`: the examples carry `seccompProfile`, no service account token where unused, limits on the sidecar, a NetworkPolicy, and the namespaced Role first.

## Verification

T07: reviewer verified (`turns/T07/REVIEW.md`); the auditor reran this finding's test on `c3310ae` (`turns/T07/VERDICT.md`).
