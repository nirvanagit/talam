package istio

import (
	"context"
	"fmt"

	"github.com/nirvanagit/talam/internal/istiostate"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// MissingSubset detects VirtualService routes to a subset that no
// DestinationRule for that host defines. Envoy has no cluster for the
// subset, so every request on the route fails with 503 and the NR
// ("no route") response flag, while the Service and its pods look healthy.
// It's the most common cause of Istio 503s after a rollout, typically from
// adding a subset to a route before (or without) adding it to the rule.
type MissingSubset struct{}

func (MissingSubset) ID() string                { return "istio.virtualservice.missing-subset" }
func (MissingSubset) Backend() mesh.MeshBackend { return mesh.BackendIstio }
func (MissingSubset) Trigger() mesh.TriggerKind { return mesh.TriggerOnChange }

func (a MissingSubset) Analyze(_ context.Context, snap *mesh.MeshSnapshot) ([]mesh.Finding, error) {
	st, err := istioState(snap)
	if err != nil {
		return nil, err
	}
	var findings []mesh.Finding
	ignored := ignoredForMesh(st)
	for i := range st.VirtualServices {
		vs := &st.VirtualServices[i]
		if ignored[vs] {
			continue // Istio doesn't apply it; host-conflict reports that
		}
		seen := map[string]bool{}
		for _, d := range vs.Destinations {
			if d.Subset == "" || seen[d.Host+"/"+d.Subset] {
				continue
			}
			seen[d.Host+"/"+d.Subset] = true
			rules, defined := subsetDefined(st, d.Host, vs.Namespace, d.Subset)
			if defined {
				continue
			}
			related := make([]mesh.ResourceRef, 0, len(rules))
			for _, r := range rules {
				related = append(related, mesh.ResourceRef{Kind: "DestinationRule", Namespace: r.Namespace, Name: r.Name})
			}
			why := fmt.Sprintf("no DestinationRule for host %q exists", d.Host)
			if len(rules) > 0 {
				why = fmt.Sprintf("the DestinationRule(s) for host %q don't define subset %q", d.Host, d.Subset)
			}
			findings = append(findings, mesh.Finding{
				AnalyzerID:  a.ID(),
				Severity:    mesh.SeverityCritical,
				Resource:    mesh.ResourceRef{Kind: "VirtualService", Namespace: vs.Namespace, Name: vs.Name},
				RelatedRefs: related,
				RawEvidence: map[string]any{
					"host": d.Host, "subset": d.Subset, "reason": why,
					"destinationRules": len(rules), "resourceVersion": vs.ResourceVersion,
				},
				DetectedAt: snap.CollectedAt,
				Cluster:    snap.Cluster,
			})
		}
	}
	return findings, nil
}

// subsetDefined returns the DestinationRules whose host is the same service
// as host (resolved relative to the VirtualService's namespace) and whether
// any of them defines subset.
func subsetDefined(st *istiostate.State, host, vsNamespace, subset string) ([]istiostate.DestinationRule, bool) {
	svc, ns, inCluster := parseHost(host, vsNamespace)
	var rules []istiostate.DestinationRule
	for _, dr := range st.DestinationRules {
		same := dr.Host == host
		if inCluster {
			s, n, ok := parseHost(dr.Host, dr.Namespace)
			same = ok && s == svc && n == ns
		}
		if !same {
			continue
		}
		rules = append(rules, dr)
		for _, s := range dr.Subsets {
			if s.Name == subset {
				return rules, true
			}
		}
	}
	return rules, false
}
