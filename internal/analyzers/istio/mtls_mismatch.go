package istio

import (
	"context"
	"sort"
	"strings"

	"github.com/nirvanagit/talam/internal/istiostate"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// MTLSMismatch detects DestinationRules that make clients send something
// other than Istio mTLS (tls.mode DISABLE, SIMPLE or MUTUAL) to workloads
// whose PeerAuthentication resolves to STRICT. The server-side proxy only
// accepts Istio mTLS, so those connections are reset: clients see 503s with
// "upstream connect error or disconnect/reset before headers" while both
// sides look healthy. It typically appears when STRICT is rolled out
// mesh-wide over an old DestinationRule written to turn mTLS off.
type MTLSMismatch struct{}

func (MTLSMismatch) ID() string                { return "istio.peerauth.mtls-mismatch" }
func (MTLSMismatch) Backend() mesh.MeshBackend { return mesh.BackendIstio }
func (MTLSMismatch) Trigger() mesh.TriggerKind { return mesh.TriggerOnChange }

func (a MTLSMismatch) Analyze(_ context.Context, snap *mesh.MeshSnapshot) ([]mesh.Finding, error) {
	st, err := istioState(snap)
	if err != nil {
		return nil, err
	}
	var findings []mesh.Finding
	for _, dr := range st.DestinationRules {
		svcName, svcNS, ok := parseHost(dr.Host, dr.Namespace)
		if !ok {
			continue
		}
		svc := findService(&snap.Core, svcName, svcNS)
		if svc == nil || len(svc.Selector) == 0 {
			continue
		}
		// Each (TLS setting, pods it applies to) pair: the rule-level mode
		// and per-port overrides for all the service's pods, and each
		// subset's own mode for the pods that subset selects.
		type scope struct {
			where, mode, port string
			selector          map[string]string
		}
		var scopes []scope
		if dr.TLSMode != "" {
			scopes = append(scopes, scope{"trafficPolicy.tls", dr.TLSMode, "", svc.Selector})
		}
		for port, mode := range dr.PortTLSModes {
			scopes = append(scopes, scope{"portLevelSettings[port " + port + "].tls", mode, port, svc.Selector})
		}
		for _, s := range dr.Subsets {
			if s.TLSMode != "" {
				scopes = append(scopes, scope{"subsets[" + s.Name + "].trafficPolicy.tls", s.TLSMode, "", merged(svc.Selector, s.Labels)})
			}
		}
		sort.Slice(scopes, func(i, j int) bool { return scopes[i].where < scopes[j].where })
		for _, sc := range scopes {
			mode := strings.ToUpper(sc.mode)
			if mode == "ISTIO_MUTUAL" {
				continue
			}
			strict, source := strictPods(st, &snap.Core, svcNS, sc.selector, sc.port)
			if len(strict) == 0 {
				continue
			}
			findings = append(findings, mesh.Finding{
				AnalyzerID:  a.ID(),
				Severity:    mesh.SeverityCritical,
				Resource:    mesh.ResourceRef{Kind: "DestinationRule", Namespace: dr.Namespace, Name: dr.Name},
				RelatedRefs: []mesh.ResourceRef{{Kind: "Service", Namespace: svcNS, Name: svcName}},
				RawEvidence: map[string]any{
					"host": dr.Host, "setting": sc.where, "clientTlsMode": mode,
					"serverMode": "STRICT", "decidedBy": source, "strictPods": strict,
					"resourceVersion": dr.ResourceVersion,
				},
				DetectedAt: snap.CollectedAt,
				Cluster:    snap.Cluster,
			})
		}
	}
	return findings, nil
}

// strictPods returns the running, sidecar-injected pods in ns matching
// selector whose inbound mTLS resolves to STRICT, and what decided it for
// the first one. Pods without a proxy don't enforce STRICT, so they're not
// affected by this mismatch.
func strictPods(st *istiostate.State, core *mesh.CoreState, ns string, selector map[string]string, port string) ([]string, string) {
	var names []string
	var source string
	for _, p := range core.Pods {
		if p.Namespace != ns || p.Phase != "Running" || !labelsMatch(selector, p.Labels) || !hasProxy(p) {
			continue
		}
		mode, src := st.EffectiveMTLS(istiostate.DefaultRootNamespace, ns, p.Labels, port)
		if mode == "STRICT" {
			names = append(names, p.Name)
			if source == "" {
				source = src
			}
		}
	}
	return names, source
}

func hasProxy(p mesh.Pod) bool {
	for _, c := range p.Containers {
		if c == "istio-proxy" {
			return true
		}
	}
	return false
}
