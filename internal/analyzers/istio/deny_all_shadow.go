package istio

import (
	"context"

	"github.com/nirvanagit/talam/internal/istiostate"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// DenyAllShadow detects an enforced DENY AuthorizationPolicy with a rule
// that has no conditions (no from, to or when). Such a rule matches every
// request, and Istio evaluates DENY before ALLOW, so every ALLOW policy for
// the same workloads is dead: requests get 403 "RBAC: access denied" no
// matter what the ALLOW policies say. A common cause is an empty rule left
// in a list ("rules: [{}]") while editing a narrower DENY.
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
		for _, allow := range st.AuthorizationPolicies {
			if (allow.Action != "" && allow.Action != "ALLOW") || allow.DryRun || allow.RuleCount == 0 || unresolvableScope(allow) {
				continue
			}
			if scopesOverlap(deny, allow) {
				shadowed = append(shadowed, mesh.ResourceRef{Kind: "AuthorizationPolicy", Namespace: allow.Namespace, Name: allow.Name})
			}
		}
		if len(shadowed) == 0 {
			continue // a lone deny-everything policy may be deliberate
		}
		findings = append(findings, mesh.Finding{
			AnalyzerID:  a.ID(),
			Severity:    mesh.SeverityCritical,
			Resource:    mesh.ResourceRef{Kind: "AuthorizationPolicy", Namespace: deny.Namespace, Name: deny.Name},
			RelatedRefs: shadowed,
			RawEvidence: map[string]any{
				"selector": deny.Selector, "meshWide": deny.Namespace == istiostate.DefaultRootNamespace && len(deny.Selector) == 0,
				"shadowedAllowPolicies": len(shadowed), "resourceVersion": deny.ResourceVersion,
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

// scopesOverlap reports whether some workload could be covered by both
// policies. A selectorless policy in the root namespace covers the mesh; a
// selectorless policy covers its namespace; two selectors can both match a
// workload unless they require different values for the same label.
func scopesOverlap(deny, allow istiostate.AuthorizationPolicy) bool {
	denyMesh := deny.Namespace == istiostate.DefaultRootNamespace && len(deny.Selector) == 0
	if !denyMesh && deny.Namespace != allow.Namespace {
		return false
	}
	for k, v := range deny.Selector {
		if w, ok := allow.Selector[k]; ok && w != v {
			return false
		}
	}
	return true
}
