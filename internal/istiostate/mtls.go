package istiostate

import (
	"sort"
	"strings"
)

// DefaultRootNamespace is Istio's default meshConfig.rootNamespace.
const DefaultRootNamespace = "istio-system"

// EffectiveMTLS resolves the mTLS mode Istio applies to a workload's inbound
// traffic on a port, and which PeerAuthentication decided it:
//
//   - workload: the oldest selector policy in the workload's namespace that
//     matches its labels (ignored in the root namespace, as Istio does), with
//     its port-level override for this port;
//   - namespace: the oldest selectorless policy in the namespace;
//   - mesh: the oldest selectorless policy in the root namespace;
//   - otherwise PERMISSIVE.
//
// UNSET (or no mode) at a level inherits from the level above. port may be
// "" to ignore port-level overrides.
func (st *State) EffectiveMTLS(root, ns string, labels map[string]string, port string) (mode, source string) {
	mode, source = "PERMISSIVE", "Istio default (no PeerAuthentication)"
	if pa := oldest(st.PeerAuthentications, func(pa *PeerAuthentication) bool {
		return pa.Namespace == root && len(pa.Selector) == 0
	}); pa != nil && settable(pa.Mode) {
		mode, source = norm(pa.Mode), "mesh-wide PeerAuthentication "+pa.Namespace+"/"+pa.Name
	}
	if pa := oldest(st.PeerAuthentications, func(pa *PeerAuthentication) bool {
		return pa.Namespace == ns && len(pa.Selector) == 0
	}); pa != nil && settable(pa.Mode) {
		mode, source = norm(pa.Mode), "namespace PeerAuthentication "+pa.Namespace+"/"+pa.Name
	}
	if ns == root {
		return mode, source
	}
	pa := oldest(st.PeerAuthentications, func(pa *PeerAuthentication) bool {
		return pa.Namespace == ns && len(pa.Selector) > 0 && selects(pa.Selector, labels)
	})
	if pa == nil {
		return mode, source
	}
	if settable(pa.Mode) {
		mode, source = norm(pa.Mode), "workload PeerAuthentication "+pa.Namespace+"/"+pa.Name
	}
	if m := pa.PortModes[port]; port != "" && settable(m) {
		mode, source = norm(m), "port "+port+" of workload PeerAuthentication "+pa.Namespace+"/"+pa.Name
	}
	return mode, source
}

func oldest(pas []PeerAuthentication, match func(*PeerAuthentication) bool) *PeerAuthentication {
	var c []*PeerAuthentication
	for i := range pas {
		if match(&pas[i]) {
			c = append(c, &pas[i])
		}
	}
	if len(c) == 0 {
		return nil
	}
	sort.Slice(c, func(i, j int) bool {
		if c[i].CreatedAt != c[j].CreatedAt {
			return c[i].CreatedAt < c[j].CreatedAt
		}
		return c[i].Name < c[j].Name
	})
	return c[0]
}

func norm(m string) string   { return strings.ToUpper(strings.TrimSpace(m)) }
func settable(m string) bool { return norm(m) != "" && norm(m) != "UNSET" }
func selects(sel, labels map[string]string) bool {
	for k, v := range sel {
		if labels[k] != v {
			return false
		}
	}
	return true
}
