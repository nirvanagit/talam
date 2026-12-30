# Policy check catalog

_Read this page on the [talam website](https://nirvanagit.github.io/talam/docs/api/policy-catalog/)._

**Related:** reads [`../concepts/policy-and-compliance.md`](../concepts/policy-and-compliance.md), [ADR-0011](../decisions/0011-mesh-policies-and-compliance.md), [ADR-0014](../decisions/0014-blast-radius.md); read by [`crds.md`](crds.md#talampolicy), [`../components/agent/README.md`](../components/agent/README.md)

Each row is one built-in implementation of `policy.Check` ([`internal/policy/istio`](../../internal/policy/istio/checks.go)), referenced from a `TalamPolicy` as `spec.check.id`. Adding a check means adding a row here plus an implementation registered in [`policyistio.All()`](../../internal/policy/istio/checks.go), with fixture tests.

| Check ID | Requires | Params | Results |
|---|---|---|---|
| [`istio.mtls.strict`](#istiomtlsstrict) | Every in-scope namespace, and every workload in it, resolves to STRICT mutual TLS | `rootNamespace` (default `istio-system`) | One per namespace, plus one per workload-level PeerAuthentication that applies to at least one running pod |
| [`istio.workload.in-mesh`](#istioworkloadin-mesh) | Every in-scope namespace is enrolled in the mesh, and every running pod in it is actually captured | none | One per namespace, plus one per running pod that is *not* in the mesh |
| [`istio.authz.default-deny`](#istioauthzdefault-deny) | Every in-scope namespace denies requests that no policy allows | `rootNamespace` (default `istio-system`) | One per namespace |
| [`istio.authz.no-allow-all`](#istioauthzno-allow-all) | No enforced ALLOW rule covers every caller and every request | none | One per policy that has such a rule, or one per namespace if none does |
| [`istio.proxy.no-bypass`](#istioproxyno-bypass) | No annotation takes traffic away from a sidecar | none | One per workload that fails, or one per namespace if none does |
| [`network.egress.restricted`](#networkegressrestricted) | NetworkPolicies keep workloads from arbitrary internet addresses | none | One per workload that fails, or one per namespace if none does |
| [`network.metadata.blocked`](#networkmetadatablocked) | NetworkPolicies keep workloads from the cloud's metadata address | none | One per workload that fails, or one per namespace if none does |

## istio.mtls.strict

Resolves PeerAuthentication the way Istio does:

1. **Mesh-wide:** the selector-less PeerAuthentication in the root namespace. If there is none, or its mode is `UNSET`, Istio's default is `PERMISSIVE`.
2. **Namespace-wide:** the selector-less PeerAuthentication in the namespace overrides the mesh-wide mode unless it is `UNSET`. If several exist, Istio uses the oldest, and so does this check; the result's evidence notes the duplicates.
3. **Workload:** a PeerAuthentication with a selector overrides the namespace mode for the pods it selects, unless it is `UNSET`. `portLevelMtls` entries override it per port. Like istiod, the check applies **one** workload policy per pod: the oldest selector policy matching it. Selector policies in the root namespace are ignored, as Istio ignores them.

A namespace is non-compliant if it resolves to anything but `STRICT`. A workload policy is non-compliant if it resolves to anything but `STRICT`, or sets any port to `PERMISSIVE` or `DISABLE`, for the running pods it actually applies to (listed in the result's `appliesToPods`). A workload policy that applies to no running pod, because it matches none or an older policy wins for every pod it matches, changes nothing and is not reported.

STRICT is enforced by the proxy. A pod without one accepts plaintext whatever this check reports, so use it together with `istio.workload.in-mesh`.

Reads: namespaces, pods, PeerAuthentications.

## istio.workload.in-mesh

- **Namespace:** compliant if it has `istio-injection=enabled`, an `istio.io/rev` label (without `istio-injection=disabled`), or `istio.io/dataplane-mode=ambient`.
- **Pod:** only pods in phase `Running` are checked. A pod is in the mesh if it has an `istio-proxy` container (including native-sidecar init containers), or it is covered by ambient mode: its namespace is ambient and the pod isn't labelled `istio.io/dataplane-mode=none`, or the pod itself is labelled `istio.io/dataplane-mode=ambient`.

Pods are checked separately because an injection label only affects pods created after it was set. Compliant pods are counted in the namespace result's evidence (`runningPods`, `podsInMesh`) rather than listed, to keep reports small.

The collector reads container **names** only, never images, environment variables or arguments.

Reads: namespaces, pods.

## istio.authz.default-deny

A namespace is compliant if an enforced **allow-nothing** AuthorizationPolicy applies to all of it: `action` `ALLOW` (or unset), no `rules`, no `selector.matchLabels` (an empty selector still covers the namespace), and no `targetRef` or `targetRefs`. Such a policy can be in the namespace itself, or in the root namespace, where it applies mesh-wide. Other ALLOW policies then open specific paths.

These do **not** count:

- a policy annotated `istio.io/dry-run: "true"`, which Istio evaluates and logs but doesn't enforce (typical while rolling out default-deny);
- a policy with selector labels or a targetRef, which covers only some workloads;
- a policy with rules, which allows whatever they match;
- a `DENY` policy with no rules, which matches and denies nothing.

Reads: namespaces, AuthorizationPolicies.

## istio.authz.no-allow-all

Fails for each `ALLOW` AuthorizationPolicy with a rule that puts no limit on the request and lets in either every caller (a rule with no conditions, `- {}`) or every workload in the mesh (`principals: ["*"]` or `namespaces: ["*"]` alone). Such a rule undoes default-deny for the workloads the policy covers. A policy in `istio-system` applies to the whole mesh, so it fails every namespace it covers. A rule limited to a path, method, port or condition passes, and so does a dry-run policy. A public entry point may need such a rule: exempt it by name.

Reads: namespaces, AuthorizationPolicies.

## istio.proxy.no-bypass

Fails for each workload with a sidecar and one of these `traffic.sidecar.istio.io/` annotations: `excludeInboundPorts`, `excludeOutboundPorts`, `excludeOutboundIPRanges` or `excludeInterfaces` with any value, or `includeInboundPorts` or `includeOutboundIPRanges` with anything but `*`. So does `sidecar.istio.io/interceptionMode: NONE`, also when `proxy.istio.io/config` sets it. Istio's policies don't see traffic that skips the sidecar. Mesh-wide settings with the same effect aren't read.

Reads: namespaces, pods.

## network.egress.restricted

Fails for each workload that NetworkPolicies let connect to a public address range wider than /16 (IPv4) or /32 (IPv6), on any port but 53. Naming narrow ranges passes. Istio's `REGISTRY_ONLY` doesn't count, because a taken-over pod can skip its own sidecar ([ADR-0014](../decisions/0014-blast-radius.md)). A pod on the node's network fails, because NetworkPolicies don't apply to it.

talam can't tell whether the cluster's network plugin enforces NetworkPolicies, and doesn't read a plugin's own policy types.

Reads: namespaces, pods, NetworkPolicies.

## network.metadata.blocked

Fails for each workload that NetworkPolicies let connect to `169.254.169.254:80`, where AWS, Google Cloud and Azure serve instance metadata, often with the node's credentials. The limits of `network.egress.restricted` apply. A cloud's own protection, such as a hop limit or workload identity, isn't visible to talam: exempt workloads that rely on it.

Reads: namespaces, pods, NetworkPolicies.

## Planned

- `istio.egress.registry-only`: `outboundTrafficPolicy` is `REGISTRY_ONLY`. Useful against mistakes; `network.egress.restricted` is the one against attackers.
- `istio.proxy.min-version`: no proxy older than a given version.
- `istio.gateway.min-tls`: gateway servers require TLS 1.2 or later.
- `cel`: admin-written expressions over redacted projections, with a cost limit. Its own ADR first; see [ADR-0011](../decisions/0011-mesh-policies-and-compliance.md#checks-are-built-in-deterministic-and-evaluate-effective-configuration).
