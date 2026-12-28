package istio

import (
	"context"
	"sort"
	"time"

	"github.com/nirvanagit/talam/internal/istiostate"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// DefaultReadyGrace is how long every pod behind a Service or routed subset
// must have been continuously not ready before NoReadyEndpoints reports it.
// It matches the default progressDeadlineSeconds of a Deployment (600s),
// the point at which Kubernetes itself declares a rollout failed: a pod
// still not ready after that is not "starting", so a first deploy or a
// rollout that Kubernetes still considers progressing is never reported.
// It's measured per pod from the Ready condition's last transition, so a
// readiness blip on long-running pods doesn't count either.
const DefaultReadyGrace = 10 * time.Minute

// NoReadyEndpoints detects a Service, or a DestinationRule subset that a
// VirtualService routes to, whose pods all exist but none has been ready
// for longer than the grace period: failing readiness probes, crash loops
// whose probe never passes, a dependency that's down, or pods stuck Pending
// (unschedulable, image pull failures). Envoy has no healthy endpoint for
// the cluster, so clients get 503 "no healthy upstream" with the UH
// response flag, while the routing config itself is fine.
//
// A Running pod counts from its Ready condition's last transition, a
// Pending pod from its creation. It's quiet while any matching pod is
// ready, or became not ready (or was created) within the grace period, so
// rollouts and first deploys don't open incidents, while a rollout that is
// still stuck after Kubernetes' own deadline is reported as the outage it
// is. Terminating pods are ignored. A crash loop whose probe passes between
// crashes resets the Ready transition every cycle and isn't reported:
// telling it from a recovered pod needs restart history across scans. Subsets are reported only when the
// Service as a whole still has ready pods (otherwise the Service finding
// covers them), only when some VirtualService routes to them, and once per
// subset even when several rules define it. Services
// are reported when they're part of the mesh: a pod has a sidecar, or a
// VirtualService or DestinationRule names the host.
type NoReadyEndpoints struct {
	// Grace overrides DefaultReadyGrace (tests).
	Grace time.Duration
}

func (NoReadyEndpoints) ID() string                { return "istio.service.no-ready-endpoints" }
func (NoReadyEndpoints) Backend() mesh.MeshBackend { return mesh.BackendIstio }
func (NoReadyEndpoints) Trigger() mesh.TriggerKind { return mesh.TriggerInterval }

func (a NoReadyEndpoints) Analyze(_ context.Context, snap *mesh.MeshSnapshot) ([]mesh.Finding, error) {
	st, err := istioState(snap)
	if err != nil {
		return nil, err
	}
	grace := a.Grace
	if grace == 0 {
		grace = DefaultReadyGrace
	}
	cutoff := snap.CollectedAt.Add(-grace)
	var findings []mesh.Finding
	down := map[*mesh.Service]bool{}
	for i := range snap.Core.Services {
		svc := &snap.Core.Services[i]
		if len(svc.Selector) == 0 {
			continue
		}
		pods := podsFor(&snap.Core, svc.Namespace, svc.Selector)
		since, ok := notReadyThroughout(pods, cutoff)
		if !ok || !inMesh(st, svc, pods) {
			continue
		}
		down[svc] = true
		findings = append(findings, mesh.Finding{
			AnalyzerID: a.ID(),
			Severity:   mesh.SeverityCritical,
			Resource:   mesh.ResourceRef{Kind: "Service", Namespace: svc.Namespace, Name: svc.Name},
			RawEvidence: map[string]any{
				"service": svc.Namespace + "/" + svc.Name, "readyPods": 0, "pods": capped(podNames(pods)), "podCount": len(pods),
				"notReadySince": since.Format(time.RFC3339), "graceSeconds": int(grace.Seconds()),
			},
			DetectedAt: snap.CollectedAt,
			Cluster:    snap.Cluster,
		})
	}

	ignored := ignoredForMesh(st)
	reported := map[string]bool{} // service/subset, when several rules define it
	for _, dr := range st.DestinationRules {
		name, ns, ok := parseHost(dr.Host, dr.Namespace)
		if !ok {
			continue
		}
		svc := findService(&snap.Core, name, ns)
		if svc == nil || len(svc.Selector) == 0 || down[svc] {
			continue
		}
		var subsets []string
		var routes []mesh.ResourceRef
		var latest time.Time
		var pods []string
		for _, s := range dr.Subsets {
			key := svc.Namespace + "/" + svc.Name + "/" + s.Name
			vss := routedBy(st, ignored, svc, s.Name)
			if len(vss) == 0 || reported[key] {
				continue
			}
			matched := podsFor(&snap.Core, svc.Namespace, merged(svc.Selector, s.Labels))
			since, ok := notReadyThroughout(matched, cutoff)
			if !ok {
				continue
			}
			reported[key] = true
			subsets = append(subsets, s.Name)
			routes = appendRefs(routes, vss)
			pods = append(pods, podNames(matched)...)
			if since.After(latest) {
				latest = since
			}
		}
		if len(subsets) == 0 {
			continue
		}
		findings = append(findings, mesh.Finding{
			AnalyzerID:  a.ID(),
			Severity:    mesh.SeverityCritical,
			Resource:    mesh.ResourceRef{Kind: "DestinationRule", Namespace: dr.Namespace, Name: dr.Name},
			RelatedRefs: append([]mesh.ResourceRef{{Kind: "Service", Namespace: svc.Namespace, Name: svc.Name}}, routes...),
			RawEvidence: map[string]any{
				"host": dr.Host, "service": svc.Namespace + "/" + svc.Name, "subsets": subsets,
				"readyPods": 0, "pods": capped(pods), "podCount": len(pods),
				"notReadySince": latest.Format(time.RFC3339), "graceSeconds": int(grace.Seconds()),
				"resourceVersion": dr.ResourceVersion,
			},
			DetectedAt: snap.CollectedAt,
			Cluster:    snap.Cluster,
		})
	}
	return findings, nil
}

// podsFor returns the non-terminating pods in ns matching selector that are
// Running or Pending.
func podsFor(core *mesh.CoreState, ns string, selector map[string]string) []mesh.Pod {
	var out []mesh.Pod
	for _, p := range core.Pods {
		if p.Namespace == ns && !p.Terminating && (p.Phase == "Running" || p.Phase == "Pending") && labelsMatch(selector, p.Labels) {
			out = append(out, p)
		}
	}
	return out
}

// notReadyThroughout reports whether there is at least one pod, none ready,
// and each not ready since before cutoff; since is the most recent of those
// times. A pod whose timing isn't known means talam can't tell, so it
// reports false.
func notReadyThroughout(pods []mesh.Pod, cutoff time.Time) (since time.Time, ok bool) {
	if len(pods) == 0 {
		return time.Time{}, false
	}
	for _, p := range pods {
		if p.Ready {
			return time.Time{}, false
		}
		t, known := notReadySince(p)
		if !known || t.After(cutoff) {
			return time.Time{}, false
		}
		if t.After(since) {
			since = t
		}
	}
	return since, true
}

// notReadySince is when the pod last became not ready. For a Running pod:
// the Ready condition's last transition, else when it started, else when
// it was created. A Pending pod has never run, so: when it was created.
func notReadySince(p mesh.Pod) (time.Time, bool) {
	order := []string{p.ReadyChangedAt, p.StartedAt, p.CreatedAt}
	if p.Phase == "Pending" {
		order = []string{p.CreatedAt, p.StartedAt}
	}
	for _, s := range order {
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// inMesh: a pod behind the Service has a sidecar, or Istio config names it.
func inMesh(st *istiostate.State, svc *mesh.Service, pods []mesh.Pod) bool {
	for _, p := range pods {
		if hasProxy(p) {
			return true
		}
	}
	names := func(host, ns string) bool {
		n, s, ok := parseHost(host, ns)
		return ok && n == svc.Name && s == svc.Namespace
	}
	for _, dr := range st.DestinationRules {
		if names(dr.Host, dr.Namespace) {
			return true
		}
	}
	for _, vs := range st.VirtualServices {
		for _, d := range vs.Destinations {
			if names(d.Host, vs.Namespace) {
				return true
			}
		}
	}
	return false
}

// routedBy returns the applied VirtualServices with a route to subset of
// svc.
func routedBy(st *istiostate.State, ignored map[*istiostate.VirtualService]bool, svc *mesh.Service, subset string) []mesh.ResourceRef {
	var out []mesh.ResourceRef
	for i := range st.VirtualServices {
		vs := &st.VirtualServices[i]
		if ignored[vs] {
			continue
		}
		for _, d := range vs.Destinations {
			if n, ns, ok := parseHost(d.Host, vs.Namespace); ok && d.Subset == subset && n == svc.Name && ns == svc.Namespace {
				out = append(out, mesh.ResourceRef{Kind: "VirtualService", Namespace: vs.Namespace, Name: vs.Name})
				break
			}
		}
	}
	return out
}

func appendRefs(list, add []mesh.ResourceRef) []mesh.ResourceRef {
	for _, r := range add {
		dup := false
		for _, x := range list {
			dup = dup || x == r
		}
		if !dup {
			list = append(list, r)
		}
	}
	return list
}

func podNames(pods []mesh.Pod) []string {
	out := make([]string, 0, len(pods))
	for _, p := range pods {
		out = append(out, p.Namespace+"/"+p.Name)
	}
	sort.Strings(out)
	return out
}
