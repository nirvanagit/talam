package istio

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/nirvanagit/talam/internal/istiostate"
	"github.com/nirvanagit/talam/internal/reach"
	"github.com/nirvanagit/talam/pkg/mesh"
	"github.com/nirvanagit/talam/pkg/policy"
)

// The checks on what a taken-over workload could do (ADR-0014).

// perWorkload evaluates every workload in scope. A namespace gets one
// Compliant result if all its workloads pass, and otherwise one NonCompliant
// result per workload that doesn't, so each can be exempted on its own.
func perWorkload(snap *mesh.MeshSnapshot, scope policy.Scope, pass string, check func(*reach.Map, *reach.Workload) (ok bool, msg string, evidence map[string]any, err error)) ([]policy.Result, error) {
	m, err := reach.NewIn(snap, scope.Contains)
	if err != nil {
		return nil, err
	}
	checked, failed := map[string]int{}, map[string]bool{}
	var results []policy.Result
	for _, w := range m.Workloads {
		checked[w.Namespace]++
		ok, msg, evidence, err := check(m, w)
		if err != nil {
			return nil, err
		}
		if ok {
			continue
		}
		failed[w.Namespace] = true
		results = append(results, policy.Result{Status: policy.StatusNonCompliant, Message: msg, Evidence: evidence,
			Target: mesh.ResourceRef{Kind: w.Kind, Namespace: w.Namespace, Name: w.Name}})
	}
	for _, ns := range scope.Namespaces {
		if checked[ns.Name] > 0 && !failed[ns.Name] {
			results = append(results, policy.Result{Status: policy.StatusCompliant, Target: nsRef(ns.Name),
				Message: pass, Evidence: map[string]any{"workloads": checked[ns.Name]}})
		}
	}
	return results, nil
}

// access turns what talam worked out into a result; what it couldn't work
// out is an error, never a pass.
func access(a mesh.Access, bad string, passes ...string) (bool, string, map[string]any, error) {
	if a.Verdict == mesh.AccessUnknown {
		return false, "", nil, fmt.Errorf("%s", a.Why)
	}
	return slices.Contains(passes, a.Verdict), bad + ": " + a.Why, map[string]any{"why": a.Why}, nil
}

// EgressRestricted checks that NetworkPolicies keep every workload from
// connecting to arbitrary internet addresses. Istio's REGISTRY_ONLY setting
// doesn't count: a taken-over pod can skip its own proxy.
type EgressRestricted struct{}

func (EgressRestricted) ID() string                            { return "network.egress.restricted" }
func (EgressRestricted) Backend() mesh.MeshBackend             { return mesh.BackendIstio }
func (EgressRestricted) ValidateParams(p map[string]any) error { return noParams(p) }
func (EgressRestricted) Requires() []string                    { return []string{"networkpolicies"} }

func (EgressRestricted) Evaluate(_ context.Context, snap *mesh.MeshSnapshot, scope policy.Scope, _ map[string]any) ([]policy.Result, error) {
	return perWorkload(snap, scope, "NetworkPolicies keep every workload from connecting to arbitrary internet addresses",
		func(m *reach.Map, w *reach.Workload) (bool, string, map[string]any, error) {
			return access(m.Internet(w), "can connect to any internet address", mesh.AccessBlocked, mesh.AccessLimited)
		})
}

// MetadataBlocked checks that NetworkPolicies keep every workload from the
// cloud's metadata address, where a pod can often get the node's credentials.
type MetadataBlocked struct{}

func (MetadataBlocked) ID() string                            { return "network.metadata.blocked" }
func (MetadataBlocked) Backend() mesh.MeshBackend             { return mesh.BackendIstio }
func (MetadataBlocked) ValidateParams(p map[string]any) error { return noParams(p) }
func (MetadataBlocked) Requires() []string                    { return []string{"networkpolicies"} }

func (MetadataBlocked) Evaluate(_ context.Context, snap *mesh.MeshSnapshot, scope policy.Scope, _ map[string]any) ([]policy.Result, error) {
	return perWorkload(snap, scope, "NetworkPolicies keep every workload from "+reach.MetadataAddress.String(),
		func(m *reach.Map, w *reach.Workload) (bool, string, map[string]any, error) {
			return access(m.Metadata(w), "nothing blocks "+reach.MetadataAddress.String()+", the cloud's metadata address", mesh.AccessBlocked)
		})
}

// ProxyNoBypass checks that no running pod has an annotation that takes
// traffic away from its sidecar.
type ProxyNoBypass struct{}

func (ProxyNoBypass) ID() string                            { return "istio.proxy.no-bypass" }
func (ProxyNoBypass) Backend() mesh.MeshBackend             { return mesh.BackendIstio }
func (ProxyNoBypass) ValidateParams(p map[string]any) error { return noParams(p) }
func (ProxyNoBypass) Requires() []string                    { return nil }

func (ProxyNoBypass) Evaluate(_ context.Context, snap *mesh.MeshSnapshot, scope policy.Scope, _ map[string]any) ([]policy.Result, error) {
	return perWorkload(snap, scope, "no annotation takes traffic away from a sidecar",
		func(_ *reach.Map, w *reach.Workload) (bool, string, map[string]any, error) {
			found := map[string]any{}
			for _, a := range w.CaptureAnnotations() {
				for k, v := range a {
					if skipsProxy(k, v) {
						if len(v) > maxShown {
							v = v[:maxShown] + "…"
						}
						found[k] = v
					}
				}
			}
			if len(found) == 0 {
				return true, "", nil, nil
			}
			names := make([]string, 0, len(found))
			for k := range found {
				names = append(names, fmt.Sprintf("%s: %q", k, found[k]))
			}
			sort.Strings(names)
			return false, "traffic skips the sidecar, so Istio's policies don't see it: " + strings.Join(names, "; "), found, nil
		})
}

// maxShown bounds how much of an annotation goes in a report.
const maxShown = 200

func skipsProxy(name, value string) bool {
	value = strings.TrimSpace(value)
	switch name {
	case "excludeInboundPorts", "excludeOutboundPorts", "excludeOutboundIPRanges", "excludeInterfaces":
		return value != ""
	case "includeInboundPorts", "includeOutboundIPRanges":
		return value != "*" // only what is listed goes through the sidecar
	case "sidecar.istio.io/interceptionMode":
		return value == "NONE"
	}
	return false
}

// AuthzNoAllowAll checks that no ALLOW AuthorizationPolicy has a rule that
// lets every caller make every request. Such a rule undoes default-deny for
// the workloads it covers.
type AuthzNoAllowAll struct{}

func (AuthzNoAllowAll) ID() string                            { return "istio.authz.no-allow-all" }
func (AuthzNoAllowAll) Backend() mesh.MeshBackend             { return mesh.BackendIstio }
func (AuthzNoAllowAll) ValidateParams(p map[string]any) error { return noParams(p) }
func (AuthzNoAllowAll) Requires() []string                    { return []string{"authorizationpolicies"} }

func (AuthzNoAllowAll) Evaluate(_ context.Context, snap *mesh.MeshSnapshot, scope policy.Scope, _ map[string]any) ([]policy.Result, error) {
	st, err := istioState(snap)
	if err != nil {
		return nil, err
	}
	var results []policy.Result
	for _, ns := range scope.Namespaces {
		bad, count := 0, 0
		if root := rootAllowsAll(snap, st, ns.Name); root != "" {
			bad++
			results = append(results, policy.Result{Status: policy.StatusNonCompliant, Target: nsRef(ns.Name),
				Message: "AuthorizationPolicy " + root + " applies here too", Evidence: map[string]any{"policy": root}})
		}
		for i := range st.AuthorizationPolicies {
			ap := &st.AuthorizationPolicies[i]
			if ap.Namespace != ns.Name || ap.DryRun || ap.Action != "" && ap.Action != "ALLOW" {
				continue
			}
			count++
			if who := allowsAll(ap); who != "" {
				bad++
				results = append(results, policy.Result{Status: policy.StatusNonCompliant,
					Target:   mesh.ResourceRef{Kind: "AuthorizationPolicy", Namespace: ap.Namespace, Name: ap.Name},
					Message:  "an ALLOW rule lets " + who + " make every request",
					Evidence: map[string]any{"allows": who, "selector": ap.Selector, "resourceVersion": ap.ResourceVersion}})
			}
		}
		if bad == 0 {
			results = append(results, policy.Result{Status: policy.StatusCompliant, Target: nsRef(ns.Name),
				Message: "no ALLOW rule covers every caller and every request", Evidence: map[string]any{"allowPolicies": count}})
		}
	}
	return results, nil
}

// rootAllowsAll finds a policy of Istio's root namespace, which applies to
// every namespace, that lets everyone make every request in ns.
func rootAllowsAll(snap *mesh.MeshSnapshot, st *istiostate.State, ns string) string {
	if ns == defaultRootNamespace {
		return "" // reported as its own policy
	}
	for i := range st.AuthorizationPolicies {
		ap := &st.AuthorizationPolicies[i]
		if ap.Namespace != defaultRootNamespace || ap.DryRun || ap.TargetRef || ap.Action != "" && ap.Action != "ALLOW" {
			continue
		}
		who := allowsAll(ap)
		if who == "" || len(ap.Selector) > 0 && !slices.ContainsFunc(snap.Core.Pods, func(p mesh.Pod) bool {
			return p.Namespace == ns && matches(ap.Selector, p.Labels)
		}) {
			continue
		}
		return ap.Namespace + "/" + ap.Name + ", which lets " + who + " make every request,"
	}
	return ""
}

func matches(selector, labels map[string]string) bool {
	for k, v := range selector {
		if labels[k] != v {
			return false
		}
	}
	return true
}

// allowsAll says who a rule without any limit on the request lets in: "" if
// no such rule covers everyone.
func allowsAll(ap *istiostate.AuthorizationPolicy) string {
	if ap.MatchesAll {
		return "every caller"
	}
	for _, r := range ap.Rules {
		if len(r.WhenHTTPOnly) > 0 || len(r.To) > 0 || len(r.WhenTCP) > 0 || len(r.WhenPort.Ports)+len(r.WhenPort.NotPorts) > 0 {
			continue
		}
		for _, s := range r.From {
			if len(s.HTTPOnly)+len(s.Other)+len(s.NotPrincipals)+len(s.NotNamespaces)+len(s.ServiceAccounts)+len(s.NotServiceAccounts) > 0 {
				continue
			}
			everyone := func(l []string) bool { return len(l) == 0 || slices.Contains(l, "*") }
			if len(s.Principals)+len(s.Namespaces) > 0 && everyone(s.Principals) && everyone(s.Namespaces) {
				return "every workload in the mesh"
			}
		}
	}
	return ""
}
