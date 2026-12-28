package istio

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/nirvanagit/talam/internal/istiostate"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// MTLSMismatch detects DestinationRules that make clients send something
// other than Istio mTLS (tls.mode DISABLE, SIMPLE or MUTUAL) to sidecar
// workloads whose PeerAuthentication resolves to STRICT. The server-side
// proxy only accepts Istio mTLS, so those connections are reset: clients see
// 503s with "upstream connect error or disconnect/reset before headers"
// while both sides look healthy. It typically appears when STRICT is rolled
// out over an old DestinationRule written to turn mTLS off, often a
// wildcard one such as host "*.local".
//
// The client mode is worked out per Service port the way istiod merges
// traffic policies (a subset's port-level settings, then its own TLS, then
// the rule's port-level settings, then the rule's TLS; a matching
// port-level entry replaces TLS even when it sets none), and the server
// mode per pod at that port's targetPort, resolved through the pod's named
// container ports when the Service names it, which is what
// PeerAuthentication port-level settings are keyed by. Of several wildcard
// rules matching a Service, only the most specific applies. Gateway pods
// are skipped: PeerAuthentication doesn't govern their listeners.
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
		for _, svc := range ruleTargets(st, &snap.Core, dr) {
			type hit struct {
				setting, mode, source string
				ports, pods           []string
			}
			hits := map[string]*hit{}
			ports := svc.Ports
			if len(ports) == 0 {
				ports = []mesh.ServicePort{{}}
			}
			// The rule's own clusters cover every pod of the service; a
			// subset with its own TLS setting covers the pods it selects.
			clusters := []istiostate.Subset{{}}
			for _, s := range dr.Subsets {
				if s.TLSMode != "" || len(s.PortTLSModes) > 0 {
					clusters = append(clusters, s)
				}
			}
			for _, c := range clusters {
				selector := svc.Selector
				if c.Name != "" {
					selector = merged(svc.Selector, c.Labels)
				}
				for _, sp := range ports {
					mode, setting := clientTLS(dr, c, sp.Port)
					if mode == "" || mode == "ISTIO_MUTUAL" {
						continue
					}
					pods, source := strictPods(st, &snap.Core, svc.Namespace, selector, sp)
					if len(pods) == 0 {
						continue
					}
					h := hits[setting]
					if h == nil {
						h = &hit{setting: setting, mode: mode, source: source}
						hits[setting] = h
					}
					if sp.Port != 0 {
						h.ports = appendNew(h.ports, fmt.Sprintf("%d->%s", sp.Port, sp.TargetPort))
					}
					for _, p := range pods {
						h.pods = appendNew(h.pods, p)
					}
				}
			}
			settings := make([]string, 0, len(hits))
			for s := range hits {
				settings = append(settings, s)
			}
			sort.Strings(settings)
			for _, s := range settings {
				h := hits[s]
				findings = append(findings, mesh.Finding{
					AnalyzerID:  a.ID(),
					Severity:    mesh.SeverityCritical,
					Resource:    mesh.ResourceRef{Kind: "DestinationRule", Namespace: dr.Namespace, Name: dr.Name},
					RelatedRefs: []mesh.ResourceRef{{Kind: "Service", Namespace: svc.Namespace, Name: svc.Name}},
					RawEvidence: map[string]any{
						"host": dr.Host, "service": svc.Namespace + "/" + svc.Name,
						"setting": h.setting, "clientTlsMode": h.mode,
						"serverMode": "STRICT", "decidedBy": h.source,
						"servicePorts": h.ports, "strictPods": h.pods,
						"resourceVersion": dr.ResourceVersion,
					},
					DetectedAt: snap.CollectedAt,
					Cluster:    snap.Cluster,
				})
			}
		}
	}
	return findings, nil
}

// clientTLS returns the TLS mode a client uses toward one Service port
// through cluster c (the rule itself when c.Name is ""), and which field set
// it, following istiod's MergeSubsetTrafficPolicy. "" means no TLS is set
// for that port, so Istio's auto mTLS applies.
func clientTLS(dr istiostate.DestinationRule, c istiostate.Subset, port int32) (mode, setting string) {
	key := fmt.Sprint(port)
	if m, ok := c.PortTLSModes[key]; c.Name != "" && port != 0 && ok {
		return strings.ToUpper(m), fmt.Sprintf("subsets[%s].trafficPolicy.portLevelSettings[port %d].tls", c.Name, port)
	}
	if c.Name != "" && c.TLSMode != "" {
		return strings.ToUpper(c.TLSMode), "subsets[" + c.Name + "].trafficPolicy.tls"
	}
	if m, ok := dr.PortTLSModes[key]; port != 0 && ok {
		return strings.ToUpper(m), fmt.Sprintf("trafficPolicy.portLevelSettings[port %d].tls", port)
	}
	if dr.TLSMode != "" {
		return strings.ToUpper(dr.TLSMode), "trafficPolicy.tls"
	}
	return "", ""
}

// ruleTargets returns the in-cluster Services a DestinationRule configures:
// the one its host names, or for a wildcard host ("*.local",
// "*.shop.svc.cluster.local", "*") every matching Service that no rule
// names exactly and no longer wildcard matches, since Istio uses the most
// specific host match. A wildcard rule outside the root namespace reaches
// only Services in its own namespace, unless sidecar clients in its
// namespace use it (exportTo keeps it local), in which case it applies to
// whatever they call.
func ruleTargets(st *istiostate.State, core *mesh.CoreState, dr istiostate.DestinationRule) []*mesh.Service {
	if !strings.HasPrefix(dr.Host, "*") {
		name, ns, ok := parseHost(dr.Host, dr.Namespace)
		if !ok {
			return nil
		}
		if svc := findService(core, name, ns); svc != nil && len(svc.Selector) > 0 {
			return []*mesh.Service{svc}
		}
		return nil
	}
	suffix := strings.ToLower(strings.TrimPrefix(dr.Host, "*"))
	meshWide := dr.Namespace == istiostate.DefaultRootNamespace ||
		(localToNamespace(dr) && len(sidecarPods(core, dr.Namespace)) > 0)
	var out []*mesh.Service
	for i := range core.Services {
		svc := &core.Services[i]
		fqdn := svc.Name + "." + svc.Namespace + ".svc.cluster.local"
		if len(svc.Selector) == 0 || !strings.HasSuffix(fqdn, suffix) || namedExactly(st, svc) || moreSpecificWildcard(st, fqdn, dr.Host) {
			continue
		}
		if !meshWide && svc.Namespace != dr.Namespace {
			continue
		}
		out = append(out, svc)
	}
	return out
}

func namedExactly(st *istiostate.State, svc *mesh.Service) bool {
	for _, dr := range st.DestinationRules {
		if strings.HasPrefix(dr.Host, "*") {
			continue
		}
		if name, ns, ok := parseHost(dr.Host, dr.Namespace); ok && name == svc.Name && ns == svc.Namespace {
			return true
		}
	}
	return false
}

// localToNamespace: clients in the rule's own namespace consider it (istiod's
// namespace-local index), i.e. exportTo is unset or includes "*", "." or
// the namespace itself.
func localToNamespace(dr istiostate.DestinationRule) bool {
	if len(dr.ExportTo) == 0 || len(dr.WorkloadSelector) > 0 {
		return true
	}
	for _, e := range dr.ExportTo {
		if e == "*" || e == "." || e == dr.Namespace {
			return true
		}
	}
	return false
}

// moreSpecificWildcard reports whether some wildcard rule other than host
// matches fqdn with a longer suffix, which istiod would pick instead.
func moreSpecificWildcard(st *istiostate.State, fqdn, host string) bool {
	for _, dr := range st.DestinationRules {
		h := dr.Host
		if strings.HasPrefix(h, "*") && len(h) > len(host) && strings.HasSuffix(fqdn, strings.ToLower(h[1:])) {
			return true
		}
	}
	return false
}

// strictPods returns the running sidecar pods in ns matching selector whose
// inbound mTLS at the Service port's targetPort resolves to STRICT, and
// what decided it for the first one. A named targetPort is resolved per
// pod; a pod without that port gets no traffic on it and is skipped. Pods
// without a sidecar, and gateways, don't enforce PeerAuthentication on
// these ports, so this mismatch doesn't affect them.
func strictPods(st *istiostate.State, core *mesh.CoreState, ns string, selector map[string]string, sp mesh.ServicePort) ([]string, string) {
	var names []string
	var source string
	for _, p := range core.Pods {
		if p.Namespace != ns || p.Phase != "Running" || !labelsMatch(selector, p.Labels) || !hasProxy(p) || isGateway(p) {
			continue
		}
		targetPort, ok := podPort(p, sp)
		if !ok {
			continue
		}
		mode, src := st.EffectiveMTLS(istiostate.DefaultRootNamespace, ns, p.Labels, targetPort)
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

// isGateway: a gateway pod runs the proxy as its only container, or carries
// the labels Istio's gateway installs and Gateway API deployments use.
func isGateway(p mesh.Pod) bool {
	if len(p.Containers) == 1 && p.Containers[0] == "istio-proxy" {
		return true
	}
	switch p.Labels["istio"] {
	case "ingressgateway", "egressgateway", "eastwestgateway":
		return true
	}
	return p.Labels["gateway.networking.k8s.io/gateway-name"] != ""
}

func appendNew(list []string, s string) []string {
	for _, x := range list {
		if x == s {
			return list
		}
	}
	return append(list, s)
}
