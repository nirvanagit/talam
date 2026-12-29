// Package reach works out what each workload could reach if it were taken
// over (ADR-0014): other workloads, the internet, the cloud's metadata
// address and the Kubernetes API. It reads configuration only, from the same
// snapshot the analyzers read, and is pure: no network and no LLM calls.
//
// It assumes the attacker controls everything in the pod, including which
// traffic goes through the pod's own proxy. So only what is enforced outside
// the pod counts: Kubernetes NetworkPolicies, and Istio's checks in the
// receiving workload's proxy.
package reach

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	analyzers "github.com/nirvanagit/talam/internal/analyzers/istio"
	"github.com/nirvanagit/talam/internal/istiostate"
	"github.com/nirvanagit/talam/internal/netpol"
	"github.com/nirvanagit/talam/pkg/mesh"
	"github.com/nirvanagit/talam/pkg/policy"
)

// MetadataAddress is where AWS, Google Cloud and Azure serve instance
// metadata, which can include cloud credentials.
var MetadataAddress = netip.MustParseAddrPort("169.254.169.254:80")

// maxTargets bounds the targets named per workload; the counts are complete.
const maxTargets = 100

// Workload is the running pods of one Deployment, StatefulSet or similar.
type Workload struct {
	Namespace, Kind, Name string
	Pods                  int
	variants              []*pod // pods that policies could treat differently
}

type pod struct {
	mesh.Pod
	net     netpol.Pod
	sidecar bool
	ambient bool // Istio's node proxy receives its traffic
	gateway bool // an Istio gateway, which PeerAuthentication doesn't govern
	ports   []targetPort
}

// targetPort is a port some Service sends to a pod.
type targetPort struct {
	number   int32
	name     string // number, as Istio's policies write it
	overTCP  bool
	captured bool // the pod's proxy sees it
	policies []*istiostate.AuthorizationPolicy
	strict   bool
	noMTLS   bool
}

// hbonePort is where a pod in ambient mode receives traffic from the mesh,
// whatever port it is for.
const hbonePort = 15008

// proxyPorts are the sidecar's own, for health and metrics. Istio never sends
// traffic to them through its policies.
var proxyPorts = []string{"15020", "15021", "15090"}

// labels that differ between pods of one workload, and mean nothing to
// policies unless one selects by them.
var perPodLabels = []string{"pod-template-hash", "rollouts-pod-template-hash", "job-name", "batch.kubernetes.io/job-name", "controller-revision-hash", "statefulset.kubernetes.io/pod-name",
	"apps.kubernetes.io/pod-index", "controller-uid", "batch.kubernetes.io/controller-uid", "batch.kubernetes.io/job-completion-index"}

// Map is a cluster's workloads and the policies between them.
type Map struct {
	Workloads []*Workload
	snap      *mesh.MeshSnapshot
	st        *istiostate.State
	net       *netpol.Set
	netErr    string // why NetworkPolicies are unknown
	authzErr  string // why Istio's policies are unknown
}

// New reads a snapshot. Workloads of Kubernetes itself and of Istio's root
// namespace are left out.
func New(snap *mesh.MeshSnapshot) (*Map, error) {
	return NewIn(snap, func(ns string) bool {
		return ns != istiostate.DefaultRootNamespace && !slices.Contains(policy.DefaultExcludedNamespaces, ns)
	})
}

// NewIn is New for the workloads of the namespaces that include picks.
func NewIn(snap *mesh.MeshSnapshot, include func(namespace string) bool) (*Map, error) {
	st, ok := snap.BackendState.(*istiostate.State)
	if !ok || st == nil {
		return nil, fmt.Errorf("snapshot has no istio state (backend=%q)", snap.Backend)
	}
	m := &Map{snap: snap, st: st}
	if why, missing := snap.Unavailable["networkpolicies"]; missing {
		m.netErr = "talam can't read NetworkPolicies: " + why
	} else if why, missing := snap.Unavailable["namespaces"]; missing {
		m.netErr = "talam can't read Namespaces: " + why
	} else if set, err := netpol.Compile(snap.Core.NetworkPolicies); err != nil {
		m.netErr = err.Error()
	} else {
		m.net = set
	}
	for _, r := range []string{"authorizationpolicies", "peerauthentications", "namespaces"} {
		if why, missing := snap.Unavailable[r]; missing && m.authzErr == "" {
			m.authzErr = "talam can't read " + r + ": " + why
		}
	}
	m.group(include)
	return m, nil
}

// meaningless are the perPodLabels that nothing selects pods of ns by.
func (m *Map) meaningless(ns string) []string {
	used := map[string]bool{}
	add := func(from string, selector map[string]string) {
		if from != ns && from != istiostate.DefaultRootNamespace {
			return
		}
		for k := range selector {
			used[k] = true
		}
	}
	for _, s := range m.snap.Core.Services {
		add(s.Namespace, s.Selector)
	}
	for _, p := range m.st.AuthorizationPolicies {
		add(p.Namespace, p.Selector)
	}
	for _, p := range m.st.PeerAuthentications {
		add(p.Namespace, p.Selector)
	}
	for _, g := range m.st.Gateways {
		add(ns, g.Selector) // from any namespace
	}
	return slices.DeleteFunc(slices.Clone(perPodLabels), func(k string) bool {
		return used[k] || m.net != nil && m.net.UsesLabel(k)
	})
}

func (m *Map) isGateway(labels map[string]string) bool {
	return labels["gateway.networking.k8s.io/gateway-name"] != "" ||
		slices.ContainsFunc(m.st.Gateways, func(g istiostate.Gateway) bool { return len(g.Selector) > 0 && selects(g.Selector, labels) })
}

func (m *Map) group(include func(string) bool) {
	ignores := map[string][]string{}
	nsLabels := map[string]map[string]string{}
	for _, ns := range m.snap.Core.Namespaces {
		nsLabels[ns.Name] = ns.Labels
	}
	services := map[string][]*mesh.Service{}
	for i := range m.snap.Core.Services {
		s := &m.snap.Core.Services[i]
		if len(s.Selector) > 0 {
			services[s.Namespace] = append(services[s.Namespace], s)
		}
	}
	policies := map[string][]*istiostate.AuthorizationPolicy{}
	for i := range m.st.AuthorizationPolicies {
		ap := &m.st.AuthorizationPolicies[i]
		if !ap.DryRun && !ap.TargetRef {
			policies[ap.Namespace] = append(policies[ap.Namespace], ap)
		}
	}

	byName := map[[3]string]*Workload{}
	seen := map[string]bool{}
	pods := slices.Clone(m.snap.Core.Pods)
	slices.SortFunc(pods, func(a, b mesh.Pod) int {
		return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
	})
	for _, p := range pods {
		if p.Phase != "Running" || p.Terminating || !include(p.Namespace) {
			continue
		}
		kind, name := p.OwnerKind, p.OwnerName
		if name == "" {
			kind, name = "Pod", p.Name
		}
		key := [3]string{p.Namespace, kind, name}
		w := byName[key]
		if w == nil {
			w = &Workload{Namespace: p.Namespace, Kind: kind, Name: name}
			byName[key] = w
			m.Workloads = append(m.Workloads, w)
		}
		w.Pods++
		ignore, ok := ignores[p.Namespace]
		if !ok {
			ignore = m.meaningless(p.Namespace)
			ignores[p.Namespace] = ignore
		}
		blocks := ""
		if m.net != nil {
			blocks = m.net.Blocks(p.IPs)
		}
		if v := fmt.Sprint(key, variantLabels(p.Labels, ignore), blocks, p.ServiceAccount, p.HostNetwork, p.Containers, p.CaptureAnnotations, p.NamedPorts, p.APIToken); seen[v] {
			continue
		} else {
			seen[v] = true
		}
		v := &pod{Pod: p, sidecar: slices.Contains(p.Containers, "istio-proxy"), gateway: m.isGateway(p.Labels)}
		// The namespace's label only asks for ambient mode. Istio adds this
		// annotation once the pod's traffic does go through the node proxy.
		v.ambient = !v.sidecar && p.CaptureAnnotations["ambient.istio.io/redirection"] == "enabled"
		v.net = netpol.Pod{Namespace: p.Namespace, NamespaceLabels: nsLabels[p.Namespace], Labels: p.Labels,
			IPs: p.IPs, HostNetwork: p.HostNetwork, NamedPorts: p.NamedPorts}
		var applied []*istiostate.AuthorizationPolicy
		for _, ns := range []string{istiostate.DefaultRootNamespace, p.Namespace} {
			for _, ap := range policies[ns] {
				if len(ap.Selector) == 0 || selects(ap.Selector, p.Labels) {
					applied = append(applied, ap)
				}
			}
		}
		for _, s := range services[p.Namespace] {
			if selects(s.Selector, p.Labels) {
				m.addPorts(v, s, applied)
			}
		}
		w.variants = append(w.variants, v)
	}
	slices.SortFunc(m.Workloads, func(a, b *Workload) int {
		return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Kind, b.Kind))
	})
}

func (m *Map) addPorts(v *pod, s *mesh.Service, applied []*istiostate.AuthorizationPolicy) {
	for _, sp := range s.Ports {
		if sp.Protocol != "" && !strings.EqualFold(sp.Protocol, "TCP") {
			continue
		}
		port, ok := analyzers.PodPort(v.Pod, sp)
		n, err := strconv.ParseInt(port, 10, 32)
		if !ok || err != nil {
			continue
		}
		// A gateway's port name says nothing about where TLS ends, so rules on
		// HTTP attributes may apply there.
		overTCP := analyzers.ServedOverTCP(sp) && !v.gateway
		// If Services disagree on a port's protocol, assume the one that lets
		// more through: rules on HTTP attributes then count as Limited.
		if i := slices.IndexFunc(v.ports, func(t targetPort) bool { return t.number == int32(n) }); i >= 0 {
			v.ports[i].overTCP = v.ports[i].overTCP && overTCP
			continue
		}
		mode, _ := m.st.EffectiveMTLS(istiostate.DefaultRootNamespace, v.Namespace, v.Labels, port)
		v.ports = append(v.ports, targetPort{number: int32(n), name: port, overTCP: overTCP,
			captured: inboundCaptured(v.CaptureAnnotations, port), policies: applied,
			strict: mode == "STRICT" && !v.gateway, noMTLS: mode == "DISABLE" && !v.gateway})
	}
}

// inboundCaptured reports whether a sidecar sees traffic to port.
func inboundCaptured(annotations map[string]string, port string) bool {
	if slices.Contains(proxyPorts, port) || strings.TrimSpace(annotations["excludeInterfaces"]) != "" ||
		annotations["sidecar.istio.io/interceptionMode"] == "NONE" || annotations["ambient.istio.io/bypass-inbound-capture"] == "true" {
		return false
	}
	if in, ok := annotations["includeInboundPorts"]; ok && strings.TrimSpace(in) != "*" && !listed(in, port) {
		return false
	}
	return !listed(annotations["excludeInboundPorts"], port)
}

func listed(list, port string) bool {
	for _, p := range strings.Split(list, ",") {
		if strings.TrimSpace(p) == port {
			return true
		}
	}
	return false
}

func variantLabels(l map[string]string, ignore []string) string {
	keys := make([]string, 0, len(l))
	for k := range l {
		if !slices.Contains(ignore, k) {
			keys = append(keys, k+"="+l[k])
		}
	}
	slices.Sort(keys)
	return strings.Join(keys, ",")
}

func selects(selector, labels map[string]string) bool {
	for k, v := range selector {
		if labels[k] != v {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------

var severity = map[string]int{mesh.AccessBlocked: 0, mesh.AccessUnknown: 1, mesh.AccessLimited: 2, mesh.AccessOpen: 3}

func worse(a, b mesh.Access) mesh.Access {
	if a.Verdict == "" || severity[b.Verdict] > severity[a.Verdict] {
		return b
	}
	return a
}

// Internet is how much of the internet w can connect to.
func (m *Map) Internet(w *Workload) mesh.Access {
	return m.worst(w, func(p netpol.Pod) mesh.Access {
		level, why := m.net.Internet(p)
		return mesh.Access{Verdict: map[netpol.Internet]string{netpol.InternetBlocked: mesh.AccessBlocked,
			netpol.InternetLimited: mesh.AccessLimited, netpol.InternetOpen: mesh.AccessOpen}[level], Why: why}
	})
}

// Metadata is whether w can connect to the cloud's metadata address.
func (m *Map) Metadata(w *Workload) mesh.Access { return m.address(w, MetadataAddress) }

// KubeAPI is whether w can connect to the Kubernetes API.
func (m *Map) KubeAPI(w *Workload) mesh.Access {
	out := mesh.Access{Verdict: mesh.AccessUnknown, Why: "talam can't read the API server's address"}
	for i, a := range m.snap.Core.APIServers {
		if x := m.address(w, a); i == 0 {
			out = x
		} else {
			out = worse(out, x)
		}
	}
	if out.Verdict == mesh.AccessBlocked {
		for _, a := range m.snap.Core.APIService {
			if x := m.address(w, a); x.Verdict == mesh.AccessOpen {
				return mesh.Access{Verdict: mesh.AccessUnknown, Why: x.Why + ", which is the Service's address; whether that is enough depends on the network plugin"}
			}
		}
	}
	return out
}

func (m *Map) address(w *Workload, to netip.AddrPort) mesh.Access {
	return m.worst(w, func(p netpol.Pod) mesh.Access {
		ok, why := m.net.AllowsAddress(p, to)
		if ok {
			return mesh.Access{Verdict: mesh.AccessOpen, Why: why}
		}
		return mesh.Access{Verdict: mesh.AccessBlocked, Why: why}
	})
}

func (m *Map) worst(w *Workload, f func(netpol.Pod) mesh.Access) (out mesh.Access) {
	if m.net == nil {
		return mesh.Access{Verdict: mesh.AccessUnknown, Why: m.netErr}
	}
	for _, v := range w.variants {
		out = worse(out, f(v.net))
	}
	return out
}

// to is how w reaches another workload at best, and on which ports. It is
// the zero Access if no Service leads there.
func (m *Map) to(w, target *Workload) (worst mesh.Access, ports []int32) {
	for _, dst := range target.variants {
		for i := range dst.ports {
			t := &dst.ports[i]
			for _, src := range w.variants {
				a := m.call(src, dst, t)
				if worst.Verdict == "" || severity[a.Verdict] > severity[worst.Verdict] {
					worst, ports = a, ports[:0]
				}
				if a.Verdict == worst.Verdict && a.Verdict != mesh.AccessBlocked && !slices.Contains(ports, t.number) {
					ports = append(ports, t.number)
				}
			}
		}
	}
	slices.Sort(ports)
	return worst, ports
}

func (m *Map) call(src, dst *pod, t *targetPort) mesh.Access {
	if m.net != nil && !m.net.Allows(src.net, dst.net, t.number) && !(dst.ambient && m.net.Allows(src.net, dst.net, hbonePort)) {
		if src.HostNetwork || dst.HostNetwork {
			return mesh.Access{Verdict: mesh.AccessUnknown, Why: "one of them uses the node's network, and whether NetworkPolicies apply there depends on the network plugin"}
		}
		if dst.sidecar && m.net.Allows(src.net, dst.net, hbonePort) {
			return mesh.Access{Verdict: mesh.AccessUnknown, Why: "NetworkPolicy allows only port 15008, where a sidecar may also accept mesh traffic"}
		}
		return mesh.Access{Verdict: mesh.AccessBlocked, Why: "NetworkPolicy doesn't allow it"}
	}
	a := m.mesh(src, dst, t)
	if m.net == nil && a.Verdict != mesh.AccessBlocked {
		return mesh.Access{Verdict: mesh.AccessUnknown, Why: m.netErr}
	}
	return a
}

// mesh is what Istio's proxy at the receiving end decides.
func (m *Map) mesh(src, dst *pod, t *targetPort) mesh.Access {
	switch {
	case !dst.sidecar && !dst.ambient:
		return mesh.Access{Verdict: mesh.AccessOpen, Why: "it has no proxy, so Istio's policies don't protect it"}
	case !t.captured:
		return mesh.Access{Verdict: mesh.AccessOpen, Why: "traffic to this port doesn't go through its proxy, so Istio's policies don't protect it"}
	case m.authzErr != "":
		return mesh.Access{Verdict: mesh.AccessUnknown, Why: m.authzErr}
	case dst.ambient && len(t.policies) > 0:
		return mesh.Access{Verdict: mesh.AccessUnknown, Why: "talam doesn't work out AuthorizationPolicies in ambient mode yet"}
	}
	inMesh := src.sidecar || src.ambient
	out := mesh.Access{Verdict: mesh.AccessBlocked, Why: "it accepts only mutual TLS, and the caller has no mesh identity"}
	if inMesh && !t.noMTLS {
		out = authorize(t.policies, caller{src.Namespace, src.ServiceAccount, true}, t.name, t.overTCP)
	}
	// Whoever controls a pod can skip its own sidecar and call without an
	// identity, which gets past rules that deny by identity. In ambient mode
	// the redirection also happens inside the pod, and a process allowed to
	// mark its packets can avoid it.
	if !t.strict && out.Verdict != mesh.AccessOpen {
		plain := authorize(t.policies, caller{}, t.name, t.overTCP)
		if !inMesh || t.noMTLS {
			return plain
		}
		if severity[plain.Verdict] > severity[out.Verdict] {
			plain.Why = "by skipping its own proxy and calling without an identity, because the target accepts plaintext (" + plain.Why + ")"
			return plain
		}
	}
	return out
}

// Report is the blast radius of every workload.
func (m *Map) Report() []mesh.WorkloadReach {
	exposed := m.exposure()
	out := make([]mesh.WorkloadReach, 0, len(m.Workloads))
	for _, w := range m.Workloads {
		r := mesh.WorkloadReach{Namespace: w.Namespace, Kind: w.Kind, Name: w.Name, Pods: w.Pods, InMesh: true,
			ServiceAccount: w.variants[0].ServiceAccount, ExposedBy: exposed[w],
			Internet: m.Internet(w), Metadata: m.Metadata(w), KubeAPI: m.KubeAPI(w)}
		for _, v := range w.variants {
			r.APIToken = r.APIToken || v.APIToken
			r.InMesh = r.InMesh && (v.sidecar || v.ambient)
		}
		for _, t := range m.Workloads {
			if t == w {
				continue
			}
			m.addTarget(&r, w, t)
		}
		slices.SortStableFunc(r.Targets, func(a, b mesh.ReachTarget) int { return severity[b.Verdict] - severity[a.Verdict] })
		if len(r.Targets) > maxTargets {
			r.Targets = r.Targets[:maxTargets:maxTargets]
		}
		out = append(out, r)
	}
	return out
}

func (m *Map) addTarget(r *mesh.WorkloadReach, w, t *Workload) {
	worst, numbers := m.to(w, t)
	switch worst.Verdict {
	case "":
		return // no Service leads to it
	case mesh.AccessOpen:
		r.Open++
	case mesh.AccessLimited:
		r.Limited++
	case mesh.AccessUnknown:
		r.Unknown++
	default:
		r.Blocked++
		return
	}
	ports := make([]string, 0, len(numbers))
	for _, n := range numbers {
		ports = append(ports, strconv.Itoa(int(n)))
	}
	if len(ports) > 10 {
		ports = append(ports[:10], fmt.Sprintf("and %d more", len(ports)-10))
	}
	r.Targets = append(r.Targets, mesh.ReachTarget{Namespace: t.Namespace, Name: t.Name, Ports: strings.Join(ports, ", "), Access: worst})
}

// exposure finds what makes each workload reachable from outside: NodePort
// and LoadBalancer Services, and VirtualServices on a gateway. It doesn't
// read Kubernetes Ingresses or Gateway API routes.
func (m *Map) exposure() map[*Workload][]string {
	type svc struct{ ns, name string }
	by := map[svc][]string{}
	for _, s := range m.snap.Core.Services {
		if s.Type == "NodePort" || s.Type == "LoadBalancer" {
			by[svc{s.Namespace, s.Name}] = append(by[svc{s.Namespace, s.Name}], s.Type+" Service "+s.Namespace+"/"+s.Name)
		}
	}
	for _, vs := range m.st.VirtualServices {
		if !slices.ContainsFunc(vs.Gateways, func(g string) bool { return g != "mesh" }) {
			continue
		}
		for _, h := range vs.DestinationHosts {
			if name, ns, ok := analyzers.ParseHost(h, vs.Namespace); ok {
				k, what := svc{ns, name}, "VirtualService "+vs.Namespace+"/"+vs.Name
				if !slices.Contains(by[k], what) {
					by[k] = append(by[k], what)
				}
			}
		}
	}
	out := map[*Workload][]string{}
	for _, s := range m.snap.Core.Services {
		what := by[svc{s.Namespace, s.Name}]
		if len(what) == 0 || len(s.Selector) == 0 {
			continue
		}
		for _, w := range m.Workloads {
			if w.Namespace == s.Namespace && slices.ContainsFunc(w.variants, func(v *pod) bool { return selects(s.Selector, v.Labels) }) {
				out[w] = append(out[w], what...)
			}
		}
	}
	for w := range out {
		slices.Sort(out[w])
		out[w] = slices.Compact(out[w])
		if len(out[w]) > 10 {
			out[w] = out[w][:10]
		}
	}
	return out
}

// CaptureAnnotations are the annotations of w's pods that change which
// traffic goes through the sidecar, for pods that have one.
func (w *Workload) CaptureAnnotations() (out []map[string]string) {
	for _, v := range w.variants {
		if v.sidecar && len(v.Pod.CaptureAnnotations) > 0 {
			out = append(out, v.Pod.CaptureAnnotations)
		}
	}
	return out
}
