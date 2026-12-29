package istio

import (
	"context"
	"sort"

	"github.com/nirvanagit/talam/internal/istiostate"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// DenyAllShadow detects an enforced DENY AuthorizationPolicy with a rule
// that has no conditions (no from, to or when). Such a rule matches every
// request, and Istio evaluates DENY before ALLOW, so ALLOW policies for the
// same workloads are dead: requests get 403 "RBAC: access denied" no matter
// what the ALLOW policies say. A common cause is an empty rule left in a
// list ("rules: [{}]") while editing a narrower DENY.
//
// It reports only when a running sidecar pod is actually covered by both
// policies. Policies in the root namespace apply mesh-wide (with or without
// a selector). A lone deny-everything policy isn't reported, since it may
// be deliberate.
type DenyAllShadow struct{}

func (DenyAllShadow) ID() string                { return "istio.authz.deny-all-shadow" }
func (DenyAllShadow) Backend() mesh.MeshBackend { return mesh.BackendIstio }
func (DenyAllShadow) Trigger() mesh.TriggerKind { return mesh.TriggerOnChange }

func (a DenyAllShadow) Analyze(_ context.Context, snap *mesh.MeshSnapshot) ([]mesh.Finding, error) {
	st, err := istioState(snap)
	if err != nil {
		return nil, err
	}
	var findings []mesh.Finding
	for _, deny := range st.AuthorizationPolicies {
		if deny.Action != "DENY" || deny.DryRun || !deny.MatchesAll || unresolvableScope(deny) {
			continue
		}
		var shadowed []mesh.ResourceRef
		affected := map[string]bool{}
		for _, allow := range st.AuthorizationPolicies {
			if (allow.Action != "" && allow.Action != "ALLOW") || allow.DryRun || allow.RuleCount == 0 || unresolvableScope(allow) {
				continue
			}
			both := false
			for _, p := range snap.Core.Pods {
				if p.Phase == "Running" && hasProxy(p) && covers(deny, p) && covers(allow, p) {
					both = true
					affected[p.Namespace+"/"+p.Name] = true
				}
			}
			if both {
				shadowed = append(shadowed, mesh.ResourceRef{Kind: "AuthorizationPolicy", Namespace: allow.Namespace, Name: allow.Name})
			}
		}
		if len(shadowed) == 0 {
			continue
		}
		unconditional := []int{}
		for i, r := range deny.Rules {
			if r.Unconditional {
				unconditional = append(unconditional, i)
			}
		}
		pods := make([]string, 0, len(affected))
		for p := range affected {
			pods = append(pods, p)
		}
		sort.Strings(pods)
		findings = append(findings, mesh.Finding{
			AnalyzerID:  a.ID(),
			Severity:    mesh.SeverityCritical,
			Resource:    mesh.ResourceRef{Kind: "AuthorizationPolicy", Namespace: deny.Namespace, Name: deny.Name},
			RelatedRefs: shadowed,
			RawEvidence: map[string]any{
				"action": "DENY", "ruleCount": deny.RuleCount, "rulesWithoutConditions": unconditional,
				"selector": deny.Selector, "meshWide": deny.Namespace == istiostate.DefaultRootNamespace,
				"shadowedAllowPolicies": len(shadowed), "affectedPods": pods,
				"resourceVersion": deny.ResourceVersion,
			},
			DetectedAt: snap.CollectedAt,
			Cluster:    snap.Cluster,
		})
	}
	return findings, nil
}

// unresolvableScope: targetRef policies attach to Gateways or Services,
// which this analyzer doesn't resolve, so it leaves them out rather than
// guess.
func unresolvableScope(ap istiostate.AuthorizationPolicy) bool {
	return ap.Targeted && len(ap.Selector) == 0
}

// covers reports whether an AuthorizationPolicy applies to a pod: same
// namespace, or any namespace for root-namespace policies, and a selector
// that matches (an empty selector matches every pod in scope).
func covers(ap istiostate.AuthorizationPolicy, p mesh.Pod) bool {
	if ap.Namespace != p.Namespace && ap.Namespace != istiostate.DefaultRootNamespace {
		return false
	}
	for k, v := range ap.Selector {
		if p.Labels[k] != v {
			return false
		}
	}
	return true
}
