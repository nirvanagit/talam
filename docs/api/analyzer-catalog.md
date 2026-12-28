# Analyzer catalog (v0.1 scope)

**Related:** reads [`../concepts/analyzer-interface.md`](../concepts/analyzer-interface.md); read by [`../components/agent/README.md`](../components/agent/README.md), [`crds.md`](crds.md)

Ships with a focused set of high-signal Istio checks rather than broad shallow coverage — each one maps to a failure mode that's genuinely hard to spot by eye across dozens of CRDs. Each row is a concrete implementation of the [`Analyzer` interface](../concepts/analyzer-interface.md).

| Analyzer ID | Detects | Default severity | Status |
|---|---|---|---|
| `destinationrule.orphaned-subset` | Subset selector matches no live pod (pods that are starting count as live, so rollouts don't trigger it). | Critical | Implemented |
| `virtualservice.dangling-host` | Host referenced has no backing Service/ServiceEntry in the mesh. | Critical | Implemented |
| `virtualservice.missing-subset` | A route names a subset no DestinationRule for that host defines. Every request on the route fails with 503 `NR`. | Critical | Implemented |
| `virtualservice.host-conflict` | Several VirtualServices claim one host for in-mesh traffic. Istio applies one (in practice the oldest) and silently ignores the rest. Other analyzers skip the ignored ones. | Warning | Implemented |
| `peerauth.mtls-mismatch` | A DestinationRule makes clients send plaintext or their own TLS (`tls.mode` `DISABLE`, `SIMPLE`, `MUTUAL`) to injected workloads whose PeerAuthentication resolves to STRICT. Connections are reset. Checks rule-level, port-level and subset-level TLS against the per-pod, per-port mTLS mode. | Critical | Implemented |
| `gateway.unbound-selector` | Gateway selector matches no ingress workload. | Warning | Implemented |
| `authz.deny-all-shadow` | An enforced DENY AuthorizationPolicy has a rule with no conditions, so it matches every request and overrides ALLOW policies for the same workloads (403 `RBAC: access denied`). A lone deny-everything policy isn't reported, since it may be deliberate. | Critical | Implemented |
| `sidecar.injection-skew` | Namespace labeled for injection, but running pods have no proxy because they predate the label. One finding per namespace. | Warning | Implemented (proxy version skew vs. istiod: planned) |
| `sidecar.xds-drift` | Envoy's live xDS config diverges from istiod's last-pushed config. | Warning | Planned: needs istiod debug access |
| `serviceentry.unused` | ServiceEntry defined but no traffic observed. | Info | Planned: needs traffic telemetry. ServiceEntries legitimately stand alone to permit egress, so "nothing references it" is not a usable signal |

Limits shared by these analyzers: the mesh root namespace is assumed to be `istio-system`, and policies attached with `targetRef` aren't resolved (the authorization analyzer skips them rather than guess).

Adding an analyzer means adding a row here plus an implementation registered with the [agent](../components/agent/README.md)'s engine — the catalog is the contract, the Go type is the implementation.
