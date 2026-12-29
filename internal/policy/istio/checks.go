// Package istio holds talam's built-in Istio policy checks. Each type here is
// one row of docs/api/policy-catalog.md and one implementation of
// policy.Check. Checks read configuration as Istio would resolve it
// (precedence, inheritance, which workloads a selector matches), because that
// is what decides whether a policy is actually enforced; the mere existence
// of an object proves little.
package istio

import (
	"context"
	"fmt"
	"sort"

	"github.com/nirvanagit/talam/internal/istiostate"
	"github.com/nirvanagit/talam/pkg/mesh"
	"github.com/nirvanagit/talam/pkg/policy"
)

// All returns every built-in Istio check.
func All() []policy.Check {
	return []policy.Check{MTLSStrict{}, WorkloadInMesh{}, AuthzDefaultDeny{}, AuthzNoAllowAll{}, ProxyNoBypass{}, EgressRestricted{}, MetadataBlocked{}}
}

const defaultRootNamespace = "istio-system"

func istioState(snap *mesh.MeshSnapshot) (*istiostate.State, error) {
	st, ok := snap.BackendState.(*istiostate.State)
	if !ok || st == nil {
		return nil, fmt.Errorf("snapshot has no istio state (backend=%q)", snap.Backend)
	}
	return st, nil
}

// rootNamespaceParams validates a params map whose only allowed key is
// rootNamespace (a string).
func rootNamespaceParams(params map[string]any) error {
	for k, v := range params {
		if k != "rootNamespace" {
			return fmt.Errorf("unknown param %q", k)
		}
		if s, ok := v.(string); !ok || s == "" {
			return fmt.Errorf("rootNamespace must be a non-empty string")
		}
	}
	return nil
}

func rootNamespace(params map[string]any) string {
	if s, ok := params["rootNamespace"].(string); ok && s != "" {
		return s
	}
	return defaultRootNamespace
}

func noParams(params map[string]any) error {
	for k := range params {
		return fmt.Errorf("unknown param %q", k)
	}
	return nil
}

func nsRef(ns string) mesh.ResourceRef {
	return mesh.ResourceRef{Kind: "Namespace", Namespace: ns, Name: ns}
}

func selects(selector, labels map[string]string) bool {
	if len(selector) == 0 {
		return false
	}
	for k, v := range selector {
		if labels[k] != v {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------

// MTLSStrict checks that every in-scope namespace, and every workload in it,
// resolves to STRICT mutual TLS under Istio's PeerAuthentication precedence:
// workload (selector) over namespace-wide over mesh-wide (root namespace),
// with UNSET inheriting from the level above and PERMISSIVE as Istio's
// default when nothing is set. Like istiod, it applies one workload policy
// per pod (the oldest matching one), ignores selector policies in the root
// namespace, and checks port-level overrides.
//
// STRICT is enforced by the proxy, so a pod with no proxy accepts plaintext
// whatever this check says; pair it with istio.workload.in-mesh.
type MTLSStrict struct{}

func (MTLSStrict) ID() string                                 { return "istio.mtls.strict" }
func (MTLSStrict) Backend() mesh.MeshBackend                  { return mesh.BackendIstio }
func (MTLSStrict) ValidateParams(params map[string]any) error { return rootNamespaceParams(params) }
func (MTLSStrict) Requires() []string                         { return []string{"pods", "peerauthentications"} }

func (c MTLSStrict) Evaluate(_ context.Context, snap *mesh.MeshSnapshot, scope policy.Scope, params map[string]any) ([]policy.Result, error) {
	st, err := istioState(snap)
	if err != nil {
		return nil, err
	}
	root := rootNamespace(params)

	meshMode, meshSource, _ := namespaceWideMode(st, root)
	if meshMode == "" {
		meshMode, meshSource = "PERMISSIVE", "Istio default (no mesh-wide PeerAuthentication)"
	}

	var results []policy.Result
	for _, ns := range scope.Namespaces {
		effective, source := meshMode, "mesh-wide: "+meshSource
		nsMode, nsSource, count := namespaceWideMode(st, ns.Name)
		if ns.Name != root && nsMode != "" {
			effective, source = nsMode, "namespace-wide: "+nsSource
		}
		evidence := map[string]any{"effectiveMode": effective, "source": source}
		if count > 1 {
			evidence["namespaceWidePolicies"] = count
			evidence["note"] = "more than one namespace-wide PeerAuthentication; Istio uses the oldest"
		}
		r := policy.Result{Target: nsRef(ns.Name), Evidence: evidence}
		if effective == "STRICT" {
			r.Status, r.Message = policy.StatusCompliant, "namespace resolves to STRICT mTLS"
		} else {
			r.Status, r.Message = policy.StatusNonCompliant, fmt.Sprintf("namespace resolves to %s mTLS (%s)", effective, source)
		}
		results = append(results, r)

		// Istio ignores selector policies in the root namespace.
		if ns.Name == root {
			continue
		}
		for _, w := range workloadPolicies(st, snap, ns.Name) {
			pa := w.policy
			workload := effective
			if m := normalizeMode(pa.Mode); m != "" {
				workload = m
			}
			var weak []string
			if workload != "STRICT" {
				weak = append(weak, fmt.Sprintf("workload mode %s", workload))
			}
			ports := make([]string, 0, len(pa.PortModes))
			for p := range pa.PortModes {
				ports = append(ports, p)
			}
			sort.Strings(ports)
			for _, p := range ports {
				if m := normalizeMode(pa.PortModes[p]); m != "" && m != "STRICT" {
					weak = append(weak, fmt.Sprintf("port %s mode %s", p, m))
				}
			}
			wr := policy.Result{
				Target: mesh.ResourceRef{Kind: "PeerAuthentication", Namespace: pa.Namespace, Name: pa.Name},
				Evidence: map[string]any{
					"selector": pa.Selector, "mode": pa.Mode, "portModes": pa.PortModes,
					"appliesToPods": w.pods, "resourceVersion": pa.ResourceVersion,
				},
			}
			if len(weak) == 0 {
				wr.Status, wr.Message = policy.StatusCompliant, "workload PeerAuthentication resolves to STRICT"
			} else {
				wr.Status = policy.StatusNonCompliant
				wr.Message = fmt.Sprintf("workload PeerAuthentication weakens mTLS for %d running pod(s): %v", len(w.pods), weak)
			}
			results = append(results, wr)
		}
	}
	return results, nil
}

// namespaceWideMode returns the mode set by the namespace-wide (no selector)
// PeerAuthentication in ns, "" if none sets one, which object it came from,
// and how many namespace-wide policies exist. With several, Istio uses the
// oldest; ties break by name.
func namespaceWideMode(st *istiostate.State, ns string) (mode, source string, count int) {
	var chosen *istiostate.PeerAuthentication
	for i := range st.PeerAuthentications {
		pa := &st.PeerAuthentications[i]
		if pa.Namespace != ns || len(pa.Selector) != 0 {
			continue
		}
		count++
		if chosen == nil || pa.CreatedAt < chosen.CreatedAt || (pa.CreatedAt == chosen.CreatedAt && pa.Name < chosen.Name) {
			chosen = pa
		}
	}
	if chosen == nil {
		return "", "", 0
	}
	return normalizeMode(chosen.Mode), "PeerAuthentication " + chosen.Namespace + "/" + chosen.Name, count
}

// normalizeMode maps UNSET and "" to "" (inherit).
func normalizeMode(m string) string {
	if m == "UNSET" {
		return ""
	}
	return m
}

// workloadPolicy is a selector PeerAuthentication and the running pods it
// actually applies to.
type workloadPolicy struct {
	policy *istiostate.PeerAuthentication
	pods   []string
}

// workloadPolicies resolves, per running pod in ns, the one workload-level
// PeerAuthentication Istio applies to it: the oldest selector policy that
// matches the pod (ties broken by name). A policy shadowed by an older one
// for all its pods, or matching no running pod, applies to nothing and is
// left out.
func workloadPolicies(st *istiostate.State, snap *mesh.MeshSnapshot, ns string) []workloadPolicy {
	var candidates []*istiostate.PeerAuthentication
	for i := range st.PeerAuthentications {
		pa := &st.PeerAuthentications[i]
		if pa.Namespace == ns && len(pa.Selector) > 0 {
			candidates = append(candidates, pa)
		}
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].CreatedAt != candidates[j].CreatedAt {
			return candidates[i].CreatedAt < candidates[j].CreatedAt
		}
		return candidates[i].Name < candidates[j].Name
	})
	pods := map[*istiostate.PeerAuthentication][]string{}
	for _, p := range snap.Core.Pods {
		if p.Namespace != ns || p.Phase != "Running" {
			continue
		}
		for _, pa := range candidates {
			if selects(pa.Selector, p.Labels) {
				pods[pa] = append(pods[pa], p.Name)
				break
			}
		}
	}
	var out []workloadPolicy
	for _, pa := range candidates {
		if len(pods[pa]) > 0 {
			out = append(out, workloadPolicy{policy: pa, pods: pods[pa]})
		}
	}
	return out
}

// ---------------------------------------------------------------------------

// WorkloadInMesh checks that every in-scope namespace is enrolled in the mesh
// (sidecar injection via istio-injection=enabled or an istio.io/rev label, or
// ambient via istio.io/dataplane-mode=ambient) and that every running pod in
// it actually is in the mesh: it has an istio-proxy container, or it is
// covered by ambient mode. A namespace label only affects pods created after
// it was set, so both are checked.
type WorkloadInMesh struct{}

func (WorkloadInMesh) ID() string                                 { return "istio.workload.in-mesh" }
func (WorkloadInMesh) Backend() mesh.MeshBackend                  { return mesh.BackendIstio }
func (WorkloadInMesh) ValidateParams(params map[string]any) error { return noParams(params) }
func (WorkloadInMesh) Requires() []string                         { return []string{"pods"} }

const (
	labelInjection     = "istio-injection"
	labelRevision      = "istio.io/rev"
	labelDataplaneMode = "istio.io/dataplane-mode"
	proxyContainer     = "istio-proxy"
)

func (c WorkloadInMesh) Evaluate(_ context.Context, snap *mesh.MeshSnapshot, scope policy.Scope, _ map[string]any) ([]policy.Result, error) {
	if _, err := istioState(snap); err != nil {
		return nil, err
	}
	var results []policy.Result
	for _, ns := range scope.Namespaces {
		ambient := ns.Labels[labelDataplaneMode] == "ambient"
		injected := ns.Labels[labelInjection] == "enabled" ||
			(ns.Labels[labelRevision] != "" && ns.Labels[labelInjection] != "disabled")

		total, inMesh := 0, 0
		for _, p := range snap.Core.Pods {
			if p.Namespace != ns.Name || p.Phase != "Running" {
				continue
			}
			total++
			if podInMesh(p, ambient) {
				inMesh++
				continue
			}
			results = append(results, policy.Result{
				Status:   policy.StatusNonCompliant,
				Target:   mesh.ResourceRef{Kind: "Pod", Namespace: p.Namespace, Name: p.Name},
				Message:  "running pod has no istio-proxy container and is not covered by ambient mode",
				Evidence: map[string]any{"containers": p.Containers, "namespaceAmbient": ambient},
			})
		}

		r := policy.Result{
			Target:   nsRef(ns.Name),
			Evidence: map[string]any{"injectionEnabled": injected, "ambient": ambient, "runningPods": total, "podsInMesh": inMesh},
		}
		switch {
		case injected || ambient:
			r.Status, r.Message = policy.StatusCompliant, "namespace is enrolled in the mesh"
		default:
			r.Status = policy.StatusNonCompliant
			r.Message = "namespace has no istio-injection=enabled, istio.io/rev or istio.io/dataplane-mode=ambient label, so new pods won't join the mesh"
		}
		results = append(results, r)
	}
	return results, nil
}

func podInMesh(p mesh.Pod, nsAmbient bool) bool {
	for _, c := range p.Containers {
		if c == proxyContainer {
			return true
		}
	}
	switch p.Labels[labelDataplaneMode] {
	case "ambient":
		return true
	case "none":
		return false
	}
	return nsAmbient
}

// ---------------------------------------------------------------------------

// AuthzDefaultDeny checks that every in-scope namespace denies requests by
// default: an ALLOW AuthorizationPolicy with no rules and no selector or
// targetRef ("allow-nothing") in the namespace, or one in the root namespace
// covering the whole mesh. Other ALLOW policies then open specific paths.
type AuthzDefaultDeny struct{}

func (AuthzDefaultDeny) ID() string                { return "istio.authz.default-deny" }
func (AuthzDefaultDeny) Backend() mesh.MeshBackend { return mesh.BackendIstio }
func (AuthzDefaultDeny) Requires() []string        { return []string{"authorizationpolicies"} }
func (AuthzDefaultDeny) ValidateParams(params map[string]any) error {
	return rootNamespaceParams(params)
}

func (c AuthzDefaultDeny) Evaluate(_ context.Context, snap *mesh.MeshSnapshot, scope policy.Scope, params map[string]any) ([]policy.Result, error) {
	st, err := istioState(snap)
	if err != nil {
		return nil, err
	}
	root := rootNamespace(params)
	meshWide := allowNothing(st, root)

	var results []policy.Result
	for _, ns := range scope.Namespaces {
		r := policy.Result{Target: nsRef(ns.Name)}
		switch local := allowNothing(st, ns.Name); {
		case local != "":
			r.Status, r.Message = policy.StatusCompliant, "namespace has allow-nothing AuthorizationPolicy "+local
		case meshWide != "":
			r.Status, r.Message = policy.StatusCompliant, "mesh-wide allow-nothing AuthorizationPolicy "+root+"/"+meshWide+" applies"
		default:
			r.Status = policy.StatusNonCompliant
			r.Message = "no allow-nothing AuthorizationPolicy in the namespace or mesh-wide, so requests not matched by any policy are allowed"
		}
		results = append(results, r)
	}
	return results, nil
}

// allowNothing returns the name of an enforced, namespace-wide ALLOW policy
// with no rules in ns, or "". A dry-run policy is only logged by Istio, never
// enforced, so it doesn't count.
func allowNothing(st *istiostate.State, ns string) string {
	for _, ap := range st.AuthorizationPolicies {
		if ap.Namespace == ns && !ap.Targeted && !ap.DryRun && (ap.Action == "" || ap.Action == "ALLOW") && ap.RuleCount == 0 {
			return ap.Name
		}
	}
	return ""
}
