package istio

import (
	"context"

	"github.com/nirvanagit/talam/internal/istiostate"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// DanglingHost detects VirtualService route destinations that reference a host
// with no backing Service or ServiceEntry in the mesh — requests matching that
// route black-hole with a 503 while the VirtualService itself looks valid.
type DanglingHost struct{}

func (DanglingHost) ID() string                { return "istio.virtualservice.dangling-host" }
func (DanglingHost) Backend() mesh.MeshBackend { return mesh.BackendIstio }
func (DanglingHost) Trigger() mesh.TriggerKind { return mesh.TriggerOnChange }

// hostExists reports whether a Service or a ServiceEntry has host.
func hostExists(st *istiostate.State, core *mesh.CoreState, host, vsNS string) bool {
	if name, ns, ok := parseHost(host, vsNS); ok && findService(core, name, ns) != nil {
		return true
	}
	return serviceEntryCovers(st, host)
}

func (a DanglingHost) Analyze(ctx context.Context, snap *mesh.MeshSnapshot) ([]mesh.Finding, error) {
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
		for _, dest := range vs.DestinationHosts {
			if hostExists(st, &snap.Core, dest, vs.Namespace) {
				continue
			}
			_, _, inCluster := parseHost(dest, vs.Namespace)
			routes, others := routesTo(vs, func(d istiostate.Destination) bool { return d.Host == dest })
			findings = append(findings, mesh.Finding{
				AnalyzerID: a.ID(),
				Severity:   mesh.SeverityCritical,
				Resource:   mesh.ResourceRef{Kind: "VirtualService", Namespace: vs.Namespace, Name: vs.Name},
				RawEvidence: map[string]any{
					"destinationHost":   dest,
					"parsedAsInCluster": inCluster,
					"vsHosts":           vs.Hosts,
					"routes":            capped(routes),
					"routeCount":        len(routes),
					"otherRoutes":       others,
					"resourceVersion":   vs.ResourceVersion,
				},
				DetectedAt: snap.CollectedAt,
				Cluster:    snap.Cluster,
			})
		}
	}
	return findings, nil
}
