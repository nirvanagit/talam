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
// Skipped: pods that opt out (sidecar.istio.io/inject "false" as a label or
// annotation), hostNetwork pods, and ambient namespaces. Pods excluded by
// the injector's neverInjectSelector aren't known to talam and would be
// reported.
type InjectionSkew struct{}

func (InjectionSkew) ID() string                { return "istio.sidecar.injection-skew" }
func (InjectionSkew) Backend() mesh.MeshBackend { return mesh.BackendIstio }
func (InjectionSkew) Trigger() mesh.TriggerKind { return mesh.TriggerOnChange }

func (a InjectionSkew) Analyze(_ context.Context, snap *mesh.MeshSnapshot) ([]mesh.Finding, error) {
	var findings []mesh.Finding
	for _, ns := range snap.Core.Namespaces {
		rev := ns.Labels["istio.io/rev"]
		legacy := ns.Labels["istio-injection"] == "enabled"
		if !(legacy || (rev != "" && ns.Labels["istio-injection"] != "disabled")) || ns.Labels["istio.io/dataplane-mode"] == "ambient" {
			continue
		}
		var pods []string
		for _, p := range snap.Core.Pods {
			if p.Namespace != ns.Name || p.Phase != "Running" || hasProxy(p) || p.HostNetwork ||
				p.Labels["sidecar.istio.io/inject"] == "false" || p.InjectAnnotation == "false" {
				continue
			}
			pods = append(pods, p.Name)
		}
		if len(pods) == 0 {
			continue
		}
		sort.Strings(pods)
		evidence := map[string]any{
			"injectionLabels":  map[string]string{"istio-injection": ns.Labels["istio-injection"], "istio.io/rev": rev},
			"podsWithoutProxy": pods,
			"fix":              "restart the workloads that own these pods (e.g. kubectl rollout restart) so they're re-created with a sidecar",
		}
		// istio-injection=enabled wins over istio.io/rev; otherwise the
		// revision must exist for a restart to inject anything. Revision
		// tags aren't visible to talam, so a missing istiod is a hint only.
		if !legacy && !istiodRevisionRunning(&snap.Core, rev) {
			evidence["revisionFound"] = false
			evidence["fix"] = "no istiod with revision " + rev + " is running: check that the revision or tag exists (istioctl tag list) before restarting, or nothing will be injected"
		}
		findings = append(findings, mesh.Finding{
			AnalyzerID:  a.ID(),
			Severity:    mesh.SeverityWarning,
			Resource:    mesh.ResourceRef{Kind: "Namespace", Namespace: ns.Name, Name: ns.Name},
			RawEvidence: evidence,
			DetectedAt:  snap.CollectedAt,
			Cluster:     snap.Cluster,
		})
	}
	return findings, nil
}

func istiodRevisionRunning(core *mesh.CoreState, rev string) bool {
	for _, p := range core.Pods {
		if p.Labels["app"] == "istiod" && p.Labels["istio.io/rev"] == rev && p.Phase == "Running" {
			return true
		}
	}
	return false
}
