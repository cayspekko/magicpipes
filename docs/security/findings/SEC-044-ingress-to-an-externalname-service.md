# SEC-044 An Ingress to an `ExternalName` Service makes the gateway serve any DNS name its author chose

- **Severity**: Medium (someone who may create Services and Ingresses in one watched namespace publishes, through the shared gateway, another team's Service or any host the gateway's network reaches by name, a cloud metadata address behind a DNS name included)
- **Status**: open
- **Found**: T05, by test (candidate T05-5; lead L24)
- **Breaks**: ISO-A5, scenario S9 · API Security API7 (server-side request forgery), API10 · ASVS 15.3.x · CWE-918, CWE-441
- **Attacker**: an Ingress author in a namespace a shared gateway agent watches, who can create Services there
- **Where**: `crates/magicpipes-cli/src/agent/ingress.rs:172-176` (`words`): a Service with no cluster IP is reached as `<service>.<namespace>.svc`; `spec.type` isn't read (`Service` in `agent/kube.rs` has no `type`)

## What happens

An Ingress in `web` whose backend is `web/ext`, a Service of `type: ExternalName` with `externalName: secret.team-b.svc.cluster.local`, becomes a tunnel to `http://ext.web.svc:<port>`. In a cluster, DNS answers that name with a CNAME to the `externalName`, so the gateway reaches another namespace's Service, or any name inside or outside the cluster. Naming another namespace's Service directly is refused (`an_ingress_publishes_only_services_of_its_own_namespace` passes). A selector-less Service with its own EndpointSlice already names cluster addresses (Kubernetes refuses loopback and link-local ones there); `ExternalName` adds any DNS name and what it resolves to.

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust an_ingress_to_an_external_name -- --ignored
```

## What it should do

An Ingress whose backend is an `ExternalName` Service is refused, with a reason in the Ingress's status or the agent's log as for other refusals, and nothing is published. If the owner wants them back, an opt-in for the gateway's operator is a proposal. The README's Kubernetes section says what a Service can make the gateway reach (selector-less Services with their own endpoints), since that part is Kubernetes' own.

## Fix

## Verification
