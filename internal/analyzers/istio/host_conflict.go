package istio

import (
	"context"
	"sort"
	"strings"

	"github.com/nirvanagit/talam/internal/istiostate"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// HostConflict detects VirtualServices that claim the same host for in-mesh
// (sidecar) traffic. Istio applies only one of them, in practice the oldest,
// and silently ignores the rest: routes, retries, timeouts and fault
// injection in the ignored ones never take effect. Istio documents the
// result as undefined. One finding per ignored VirtualService, naming the
// one that wins. Gateway-bound VirtualServices are merged by Istio and
// aren't affected.
type HostConflict struct{}

func (HostConflict) ID() string                { return "istio.virtualservice.host-conflict" }
func (HostConflict) Backend() mesh.MeshBackend { return mesh.BackendIstio }
func (HostConflict) Trigger() mesh.TriggerKind { return mesh.TriggerOnChange }

func (a HostConflict) Analyze(_ context.Context, snap *mesh.MeshSnapshot) ([]mesh.Finding, error) {
	st, err := istioState(snap)
	if err != nil {
		return nil, err
	}
	var findings []mesh.Finding
	for _, c := range meshHostClaims(st) {
		winner := c.services[0]
		for _, lost := range c.services[1:] {
			findings = append(findings, mesh.Finding{
				AnalyzerID:  a.ID(),
				Severity:    mesh.SeverityWarning,
				Resource:    mesh.ResourceRef{Kind: "VirtualService", Namespace: lost.Namespace, Name: lost.Name},
				RelatedRefs: []mesh.ResourceRef{{Kind: "VirtualService", Namespace: winner.Namespace, Name: winner.Name}},
				RawEvidence: map[string]any{
					"host": c.host, "appliedVirtualService": winner.Namespace + "/" + winner.Name,
					"fix":             "merge the routes into one VirtualService per host, or use delegation",
					"resourceVersion": lost.ResourceVersion,
				},
				DetectedAt: snap.CollectedAt,
				Cluster:    snap.Cluster,
			})
		}
	}
	return findings, nil
}

type hostClaim struct {
	host     string
	services []*istiostate.VirtualService // oldest first: [0] is applied
}

// meshHostClaims groups mesh-bound VirtualServices by the fully qualified
// host they claim, keeping only hosts claimed more than once.
func meshHostClaims(st *istiostate.State) []hostClaim {
	byHost := map[string][]*istiostate.VirtualService{}
	for i := range st.VirtualServices {
		vs := &st.VirtualServices[i]
		if !boundToMesh(vs) {
			continue
		}
		seen := map[string]bool{}
		for _, h := range vs.Hosts {
			fq := fqdn(h, vs.Namespace)
			if !seen[fq] {
				seen[fq] = true
				byHost[fq] = append(byHost[fq], vs)
			}
		}
	}
	var claims []hostClaim
	for host, vss := range byHost {
		if len(vss) < 2 {
			continue
		}
		sort.Slice(vss, func(i, j int) bool {
			if vss[i].CreatedAt != vss[j].CreatedAt {
				return vss[i].CreatedAt < vss[j].CreatedAt
			}
			return vss[i].Namespace+"/"+vss[i].Name < vss[j].Namespace+"/"+vss[j].Name
		})
		claims = append(claims, hostClaim{host: host, services: vss})
	}
	sort.Slice(claims, func(i, j int) bool { return claims[i].host < claims[j].host })
	return claims
}

// ignoredForMesh returns the VirtualServices that lose every host they
// claim for in-mesh traffic and aren't bound to any gateway, so nothing
// they say takes effect. Other analyzers skip them.
func ignoredForMesh(st *istiostate.State) map[*istiostate.VirtualService]bool {
	won := map[*istiostate.VirtualService]bool{}
	lost := map[*istiostate.VirtualService]bool{}
	for _, c := range meshHostClaims(st) {
		won[c.services[0]] = true
		for _, vs := range c.services[1:] {
			lost[vs] = true
		}
	}
	out := map[*istiostate.VirtualService]bool{}
	for vs := range lost {
		if !won[vs] && onlyMesh(vs) && !claimsUncontestedHost(st, vs) {
			out[vs] = true
		}
	}
	return out
}

func claimsUncontestedHost(st *istiostate.State, vs *istiostate.VirtualService) bool {
	contested := map[string]bool{}
	for _, c := range meshHostClaims(st) {
		contested[c.host] = true
	}
	for _, h := range vs.Hosts {
		if !contested[fqdn(h, vs.Namespace)] {
			return true
		}
	}
	return false
}

func boundToMesh(vs *istiostate.VirtualService) bool {
	if len(vs.Gateways) == 0 {
		return true
	}
	for _, g := range vs.Gateways {
		if g == "mesh" {
			return true
		}
	}
	return false
}

func onlyMesh(vs *istiostate.VirtualService) bool {
	for _, g := range vs.Gateways {
		if g != "mesh" {
			return false
		}
	}
	return true
}

// fqdn qualifies a short in-cluster host relative to a namespace:
// "api" in shop and "api.shop" both become "api.shop.svc.cluster.local".
func fqdn(host, ns string) string {
	if svc, n, ok := parseHost(host, ns); ok {
		return svc + "." + n + ".svc.cluster.local"
	}
	return strings.ToLower(host)
}
