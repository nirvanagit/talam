package istio

import (
	"context"
	"sort"

	"github.com/nirvanagit/talam/pkg/mesh"
)

// InjectionSkew detects namespaces labeled for sidecar injection whose
// running pods have no proxy. Injection happens only when a pod is created,
// so labeling a namespace does nothing for pods already running: they stay
// outside the mesh until restarted, bypassing mTLS, authorization and
// telemetry, and fail outright once STRICT mTLS is enforced for their
// callers. One finding per namespace lists the affected pods.
//
// Pods that opt out with the sidecar.istio.io/inject=false label are
// skipped, as are namespaces using ambient mode.
type InjectionSkew struct{}

func (InjectionSkew) ID() string                { return "istio.sidecar.injection-skew" }
func (InjectionSkew) Backend() mesh.MeshBackend { return mesh.BackendIstio }
func (InjectionSkew) Trigger() mesh.TriggerKind { return mesh.TriggerOnChange }

func (a InjectionSkew) Analyze(_ context.Context, snap *mesh.MeshSnapshot) ([]mesh.Finding, error) {
	var findings []mesh.Finding
	for _, ns := range snap.Core.Namespaces {
		injected := ns.Labels["istio-injection"] == "enabled" || (ns.Labels["istio.io/rev"] != "" && ns.Labels["istio-injection"] != "disabled")
		if !injected || ns.Labels["istio.io/dataplane-mode"] == "ambient" {
			continue
		}
		var pods []string
		for _, p := range snap.Core.Pods {
			if p.Namespace != ns.Name || p.Phase != "Running" || hasProxy(p) || p.Labels["sidecar.istio.io/inject"] == "false" {
				continue
			}
			pods = append(pods, p.Name)
		}
		if len(pods) == 0 {
			continue
		}
		sort.Strings(pods)
		findings = append(findings, mesh.Finding{
			AnalyzerID: a.ID(),
			Severity:   mesh.SeverityWarning,
			Resource:   mesh.ResourceRef{Kind: "Namespace", Namespace: ns.Name, Name: ns.Name},
			RawEvidence: map[string]any{
				"injectionLabels":  map[string]string{"istio-injection": ns.Labels["istio-injection"], "istio.io/rev": ns.Labels["istio.io/rev"]},
				"podsWithoutProxy": pods,
				"fix":              "restart the workloads that own these pods (e.g. kubectl rollout restart) so they're re-created with a sidecar",
			},
			DetectedAt: snap.CollectedAt,
			Cluster:    snap.Cluster,
		})
	}
	return findings, nil
}
