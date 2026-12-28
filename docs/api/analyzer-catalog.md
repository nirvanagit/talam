# Analyzer catalog (v0.1 scope)

**Related:** reads [`../concepts/analyzer-interface.md`](../concepts/analyzer-interface.md); read by [`../components/agent/README.md`](../components/agent/README.md), [`crds.md`](crds.md)

Ships with a focused set of high-signal Istio checks rather than broad shallow coverage — each one maps to a failure mode that's genuinely hard to spot by eye across dozens of CRDs. Each row is a concrete implementation of the [`Analyzer` interface](../concepts/analyzer-interface.md).

| Analyzer ID | Detects | Default severity | Status |
|---|---|---|---|
| `destinationrule.orphaned-subset` | Subset selector matches no Running or Pending pod (pods that are starting count, so rollouts don't trigger it). A subset whose pods all exist but none are ready isn't reported yet: that needs pod age to tell a rollout from an outage. | Critical | Implemented |
| `virtualservice.dangling-host` | Host referenced has no backing Service/ServiceEntry in the mesh. | Critical | Implemented |
| `virtualservice.missing-subset` | A route names a subset that the DestinationRule in effect doesn't define (rules in the client's namespace first, then the Service's, then the root namespace, as istiod chooses). Every request on the route fails with 503 `NC` (`cluster_not_found`). | Critical | Implemented |
| `virtualservice.host-conflict` | VirtualServices in one namespace, with the same `exportTo`, claim one host for in-mesh traffic. istiod applies the oldest and silently ignores the rest. Other analyzers skip the ignored ones. Cross-namespace overlaps aren't reported: istiod prefers the client's own namespace, so each applies to some clients. | Warning | Implemented |
| `peerauth.mtls-mismatch` | A DestinationRule makes clients send plaintext or their own TLS (`tls.mode` `DISABLE`, `SIMPLE`, `MUTUAL`) to injected workloads whose PeerAuthentication resolves to STRICT. Connections are reset. Worked out per Service port: the client mode from port-level, subset or rule TLS, and the server mode per pod at the port's `targetPort` (what PeerAuthentication port-level settings are keyed by). Wildcard hosts such as `*.local` apply to Services no rule names exactly. Gateway pods are skipped. | Critical | Implemented |
| `gateway.unbound-selector` | Gateway selector matches no ingress workload. | Warning | Implemented |
| `authz.deny-all-shadow` | An enforced DENY AuthorizationPolicy has a rule with no conditions, so it matches every request and overrides ALLOW policies for the same workloads (403 `RBAC: access denied`). Reported only when a running sidecar pod is covered by both policies; root-namespace policies apply mesh-wide. A lone deny-everything policy isn't reported, since it may be deliberate. | Critical | Implemented |
| `sidecar.injection-skew` | Namespace labeled for injection, but running pods have no proxy because they predate the label. One finding per namespace. Pods opted out (label or annotation) and `hostNetwork` pods are skipped; when the namespace's `istio.io/rev` has no running istiod, the fix says to check the revision or tag first. | Warning | Implemented (proxy version skew vs. istiod: planned) |
| `sidecar.xds-drift` | Envoy's live xDS config diverges from istiod's last-pushed config. | Warning | Planned: needs istiod debug access |
| `serviceentry.unused` | ServiceEntry defined but no traffic observed. | Info | Planned: needs traffic telemetry. ServiceEntries legitimately stand alone to permit egress, so "nothing references it" is not a usable signal |

Limits shared by these analyzers: the mesh root namespace is assumed to be `istio-system`; policies attached with `targetRef` aren't resolved (the authorization analyzer skips them rather than guess); ambient workloads (enforced by ztunnel, with no `istio-proxy` container) aren't evaluated by the mTLS analyzer; a named `targetPort` isn't resolved to a number, so a PeerAuthentication port-level override for it is ignored; and the injector's `neverInjectSelector` isn't known.

Adding an analyzer means adding a row here plus an implementation registered with the [agent](../components/agent/README.md)'s engine — the catalog is the contract, the Go type is the implementation.
