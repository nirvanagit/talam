// Package istio collects the cluster state the Istio analyzer set needs and
// projects it into a mesh.MeshSnapshot. Collection uses the dynamic client
// against both core and networking.istio.io API groups, so talam carries no
// dependency on istio/client-go.
//
// Per the security model, only config shape and metadata are collected —
// no Secrets, no request payloads.
package istio

import (
	"context"
	"fmt"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/nirvanagit/talam/internal/istiostate"
	"github.com/nirvanagit/talam/pkg/mesh"
)

var (
	gvrNamespaces       = schema.GroupVersionResource{Version: "v1", Resource: "namespaces"}
	gvrServices         = schema.GroupVersionResource{Version: "v1", Resource: "services"}
	gvrNetworkPolicies  = schema.GroupVersionResource{Group: "networking.k8s.io", Version: "v1", Resource: "networkpolicies"}
	gvrEndpointSlices   = schema.GroupVersionResource{Group: "discovery.k8s.io", Version: "v1", Resource: "endpointslices"}
	gvrNodes            = schema.GroupVersionResource{Version: "v1", Resource: "nodes"}
	gvrPods             = schema.GroupVersionResource{Version: "v1", Resource: "pods"}
	gvrDestinationRules = schema.GroupVersionResource{Group: "networking.istio.io", Version: "v1", Resource: "destinationrules"}
	gvrVirtualServices  = schema.GroupVersionResource{Group: "networking.istio.io", Version: "v1", Resource: "virtualservices"}
	gvrGateways         = schema.GroupVersionResource{Group: "networking.istio.io", Version: "v1", Resource: "gateways"}
	gvrServiceEntries   = schema.GroupVersionResource{Group: "networking.istio.io", Version: "v1", Resource: "serviceentries"}
	gvrPeerAuths        = schema.GroupVersionResource{Group: "security.istio.io", Version: "v1", Resource: "peerauthentications"}
	gvrAuthzPolicies    = schema.GroupVersionResource{Group: "security.istio.io", Version: "v1", Resource: "authorizationpolicies"}
)

// Collector builds MeshSnapshots from a live cluster.
type Collector struct {
	client  dynamic.Interface
	cluster string
	// ServerVersion asks the API server for its version, which the dynamic
	// client can't. Without it the version isn't reported.
	ServerVersion func() (string, error)
}

func NewCollector(client dynamic.Interface, clusterName string) *Collector {
	return &Collector{client: client, cluster: clusterName}
}

// Proxies lists only the mesh's proxies, as in a snapshot.
func (c *Collector) Proxies(ctx context.Context) ([]mesh.Proxy, error) {
	var out []mesh.Proxy
	err := c.each(ctx, gvrPods, func(u *unstructured.Unstructured) {
		if p, ok := proxy(u, meshComponents(u)); ok {
			out = append(out, p)
		}
	})
	return out, err
}

// Snapshot lists all relevant resources and projects them into a snapshot.
func (c *Collector) Snapshot(ctx context.Context) (*mesh.MeshSnapshot, error) {
	snap := &mesh.MeshSnapshot{
		Backend:     mesh.BackendIstio,
		Cluster:     c.cluster,
		CollectedAt: time.Now().UTC(),
	}
	st := &istiostate.State{}
	snap.BackendState = st

	// Namespaces, PeerAuthentications and AuthorizationPolicies feed only
	// the policy checks. A failure to list them (typically RBAC lagging an
	// upgrade) is recorded on the snapshot, where the affected checks report
	// Error, instead of stopping the analyzers too.
	c.optional(ctx, snap, gvrNamespaces, func(u *unstructured.Unstructured) {
		snap.Core.Namespaces = append(snap.Core.Namespaces, mesh.Namespace{Name: u.GetName(), Labels: u.GetLabels()})
	})

	if err := c.each(ctx, gvrServices, func(u *unstructured.Unstructured) {
		selector, _, _ := unstructured.NestedStringMap(u.Object, "spec", "selector")
		snap.Core.Services = append(snap.Core.Services, mesh.Service{
			Namespace: u.GetNamespace(), Name: u.GetName(), Selector: selector,
			Ports: servicePorts(u), Type: nestedString(u, "spec", "type"),
		})
	}); err != nil {
		return nil, err
	}

	components := map[mesh.MeshComponent]int{}
	if err := c.each(ctx, gvrPods, func(u *unstructured.Unstructured) {
		comps := meshComponents(u)
		for _, comp := range comps {
			components[comp]++
		}
		ownerKind, ownerName := workload(u)
		if p, ok := proxy(u, comps); ok {
			snap.Proxies = append(snap.Proxies, p)
		}
		snap.Core.Pods = append(snap.Core.Pods, mesh.Pod{
			CaptureAnnotations: captureAnnotations(u),
			ServiceAccount:     nestedString(u, "spec", "serviceAccountName"),
			APIToken:           mountsAPIToken(u),
			OwnerKind:          ownerKind, OwnerName: ownerName,
			IPs:       podIPs(u),
			Namespace: u.GetNamespace(), Name: u.GetName(),
			Labels: u.GetLabels(), Ready: podReady(u),
			Phase:            podPhase(u),
			Containers:       containerNames(u),
			InjectAnnotation: u.GetAnnotations()["sidecar.istio.io/inject"],
			HostNetwork:      hostNetwork(u),
			NamedPorts:       namedPorts(u),
			CreatedAt:        timestamp(u.GetCreationTimestamp()),
			StartedAt:        nestedString(u, "status", "startTime"),
			ReadyChangedAt:   readyChangedAt(u),
			Terminating:      u.GetDeletionTimestamp() != nil,
		})
	}); err != nil {
		return nil, err
	}

	// Which Kubernetes versions run (ADR-0017). Of a node, only its kubelet's
	// version is kept.
	c.optional(ctx, snap, gvrNodes, func(u *unstructured.Unstructured) {
		components[mesh.MeshComponent{Component: mesh.ComponentKubelet, ImageTag: versionTag(nestedString(u, "status", "nodeInfo", "kubeletVersion"))}]++
	})
	if c.ServerVersion != nil {
		if v, err := c.ServerVersion(); err != nil {
			c.unavailable(snap, "version", err)
		} else {
			components[mesh.MeshComponent{Component: mesh.ComponentKubernetes, ImageTag: versionTag(v)}]++
		}
	}
	snap.Components = sortedComponents(components)

	if err := c.each(ctx, gvrDestinationRules, func(u *unstructured.Unstructured) {
		host, _, _ := unstructured.NestedString(u.Object, "spec", "host")
		dr := istiostate.DestinationRule{
			Namespace: u.GetNamespace(), Name: u.GetName(), Host: host, ResourceVersion: u.GetResourceVersion(),
			CreatedAt: timestamp(u.GetCreationTimestamp()),
		}
		dr.ExportTo, _, _ = unstructured.NestedStringSlice(u.Object, "spec", "exportTo")
		dr.WorkloadSelector, _, _ = unstructured.NestedStringMap(u.Object, "spec", "workloadSelector", "matchLabels")
		subsets, _, _ := unstructured.NestedSlice(u.Object, "spec", "subsets")
		for _, s := range subsets {
			sm, ok := s.(map[string]any)
			if !ok {
				continue
			}
			name, _, _ := unstructured.NestedString(sm, "name")
			labels, _, _ := unstructured.NestedStringMap(sm, "labels")
			tls := tlsMode(sm, "trafficPolicy", "tls")
			dr.Subsets = append(dr.Subsets, istiostate.Subset{Name: name, Labels: labels, TLSMode: tls,
				PortTLSModes: portTLSModes(sm, "trafficPolicy", "portLevelSettings")})
		}
		dr.TLSMode = tlsMode(u.Object, "spec", "trafficPolicy", "tls")
		dr.PortTLSModes = portTLSModes(u.Object, "spec", "trafficPolicy", "portLevelSettings")
		st.DestinationRules = append(st.DestinationRules, dr)
	}); err != nil {
		return nil, err
	}

	if err := c.each(ctx, gvrVirtualServices, func(u *unstructured.Unstructured) {
		vs := istiostate.VirtualService{
			Namespace: u.GetNamespace(), Name: u.GetName(), ResourceVersion: u.GetResourceVersion(),
			CreatedAt: u.GetCreationTimestamp().UTC().Format(time.RFC3339),
		}
		vs.Hosts, _, _ = unstructured.NestedStringSlice(u.Object, "spec", "hosts")
		vs.Gateways, _, _ = unstructured.NestedStringSlice(u.Object, "spec", "gateways")
		vs.ExportTo, _, _ = unstructured.NestedStringSlice(u.Object, "spec", "exportTo")
		for _, proto := range []string{"http", "tcp", "tls"} {
			routes, _, _ := unstructured.NestedSlice(u.Object, "spec", proto)
			for i, r := range routes {
				rm, ok := r.(map[string]any)
				if !ok {
					continue
				}
				dests, _, _ := unstructured.NestedSlice(rm, "route")
				match, _, _ := unstructured.NestedSlice(rm, "match")
				route := istiostate.Route{
					Path:  fmt.Sprintf("/spec/%s/%d", proto, i),
					Match: istiostate.MatchConditions(match), Destinations: len(dests),
				}
				vs.Routes = append(vs.Routes, route)
				for j, d := range dests {
					dm, ok := d.(map[string]any)
					if !ok {
						continue
					}
					if host, _, _ := unstructured.NestedString(dm, "destination", "host"); host != "" {
						vs.DestinationHosts = append(vs.DestinationHosts, host)
						d := istiostate.Destination{Host: host, Route: route.Path, Path: fmt.Sprintf("%s/route/%d", route.Path, j)}
						d.Weight, _, _ = unstructured.NestedInt64(dm, "weight")
						d.Subset, _, _ = unstructured.NestedString(dm, "destination", "subset")
						d.Port, _, _ = unstructured.NestedInt64(dm, "destination", "port", "number")
						vs.Destinations = append(vs.Destinations, d)
					}
				}
			}
		}
		st.VirtualServices = append(st.VirtualServices, vs)
	}); err != nil {
		return nil, err
	}

	if err := c.each(ctx, gvrGateways, func(u *unstructured.Unstructured) {
		selector, _, _ := unstructured.NestedStringMap(u.Object, "spec", "selector")
		st.Gateways = append(st.Gateways, istiostate.Gateway{
			Namespace: u.GetNamespace(), Name: u.GetName(), Selector: selector, ResourceVersion: u.GetResourceVersion(),
		})
	}); err != nil {
		return nil, err
	}

	if err := c.each(ctx, gvrServiceEntries, func(u *unstructured.Unstructured) {
		hosts, _, _ := unstructured.NestedStringSlice(u.Object, "spec", "hosts")
		exportTo, _, _ := unstructured.NestedStringSlice(u.Object, "spec", "exportTo")
		st.ServiceEntries = append(st.ServiceEntries, istiostate.ServiceEntry{
			Namespace: u.GetNamespace(), Name: u.GetName(), Hosts: hosts, ExportTo: exportTo, ResourceVersion: u.GetResourceVersion(),
		})
	}); err != nil {
		return nil, err
	}

	c.networkPolicies(ctx, snap)
	c.apiServers(ctx, snap)

	c.optional(ctx, snap, gvrPeerAuths, func(u *unstructured.Unstructured) {
		pa := istiostate.PeerAuthentication{
			Namespace: u.GetNamespace(), Name: u.GetName(),
			CreatedAt:       u.GetCreationTimestamp().UTC().Format(time.RFC3339),
			ResourceVersion: u.GetResourceVersion(),
		}
		pa.Selector, _, _ = unstructured.NestedStringMap(u.Object, "spec", "selector", "matchLabels")
		pa.Mode, _, _ = unstructured.NestedString(u.Object, "spec", "mtls", "mode")
		ports, _, _ := unstructured.NestedMap(u.Object, "spec", "portLevelMtls")
		for port, v := range ports {
			vm, ok := v.(map[string]any)
			if !ok {
				continue
			}
			mode, _, _ := unstructured.NestedString(vm, "mode")
			if pa.PortModes == nil {
				pa.PortModes = map[string]string{}
			}
			pa.PortModes[port] = mode
		}
		st.PeerAuthentications = append(st.PeerAuthentications, pa)
	})

	c.optional(ctx, snap, gvrAuthzPolicies, func(u *unstructured.Unstructured) {
		ap := istiostate.AuthorizationPolicy{
			Namespace: u.GetNamespace(), Name: u.GetName(), ResourceVersion: u.GetResourceVersion(),
			DryRun: u.GetAnnotations()["istio.io/dry-run"] == "true",
		}
		// Istio selects workloads by selector.matchLabels: an empty or
		// absent matchLabels (e.g. selector: {}) still covers the whole
		// namespace. Any targetRef narrows it.
		if labels, _, _ := unstructured.NestedStringMap(u.Object, "spec", "selector", "matchLabels"); len(labels) > 0 {
			ap.Targeted = true
			ap.Selector = labels
		}
		for _, field := range []string{"targetRef", "targetRefs"} {
			if _, found, _ := unstructured.NestedFieldNoCopy(u.Object, "spec", field); found {
				ap.Targeted, ap.TargetRef = true, true
			}
		}
		ap.Action, _, _ = unstructured.NestedString(u.Object, "spec", "action")
		rules, _, _ := unstructured.NestedSlice(u.Object, "spec", "rules")
		ap.RuleCount = len(rules)
		for _, r := range rules {
			rm, _ := r.(map[string]any)
			rule := authzRule(rm)
			if isEmptyList(rm["from"]) && isEmptyList(rm["to"]) && isEmptyList(rm["when"]) {
				ap.MatchesAll, rule.Unconditional = true, true // it matches every request
			}
			ap.Rules = append(ap.Rules, rule)
		}
		st.AuthorizationPolicies = append(st.AuthorizationPolicies, ap)
	})

	return snap, nil
}

func (c *Collector) each(ctx context.Context, gvr schema.GroupVersionResource, fn func(*unstructured.Unstructured)) error {
	list, err := c.client.Resource(gvr).List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("listing %s: %w", gvr.Resource, err)
	}
	for i := range list.Items {
		fn(&list.Items[i])
	}
	return nil
}

// optional lists a resource that only the policy checks need; a failure is
// recorded in snap.Unavailable rather than returned.
func (c *Collector) optional(ctx context.Context, snap *mesh.MeshSnapshot, gvr schema.GroupVersionResource, fn func(*unstructured.Unstructured)) {
	if err := c.each(ctx, gvr, fn); err != nil {
		c.unavailable(snap, gvr.Resource, err)
	}
}

func (c *Collector) unavailable(snap *mesh.MeshSnapshot, what string, err error) {
	if snap.Unavailable == nil {
		snap.Unavailable = map[string]string{}
	}
	snap.Unavailable[what] = err.Error()
}

// isEmptyList reports whether a decoded YAML field is absent or an empty list.
func isEmptyList(v any) bool {
	l, _ := v.([]any)
	return len(l) == 0
}

func podPhase(u *unstructured.Unstructured) string {
	phase, _, _ := unstructured.NestedString(u.Object, "status", "phase")
	return phase
}

func servicePorts(u *unstructured.Unstructured) []mesh.ServicePort {
	list, _, _ := unstructured.NestedSlice(u.Object, "spec", "ports")
	var out []mesh.ServicePort
	for _, p := range list {
		pm, ok := p.(map[string]any)
		if !ok {
			continue
		}
		port, _, _ := unstructured.NestedInt64(pm, "port")
		sp := mesh.ServicePort{Port: int32(port), TargetPort: fmt.Sprint(port)}
		sp.Name, _, _ = unstructured.NestedString(pm, "name")
		sp.AppProtocol, _, _ = unstructured.NestedString(pm, "appProtocol")
		if proto, _, _ := unstructured.NestedString(pm, "protocol"); proto != "TCP" {
			sp.Protocol = proto
		}
		switch t := pm["targetPort"].(type) {
		case int64:
			sp.TargetPort = fmt.Sprint(t)
		case float64:
			sp.TargetPort = fmt.Sprint(int64(t))
		case string:
			if t != "" {
				sp.TargetPort = t
			}
		}
		out = append(out, sp)
	}
	return out
}

func hostNetwork(u *unstructured.Unstructured) bool {
	v, _, _ := unstructured.NestedBool(u.Object, "spec", "hostNetwork")
	return v
}

// containerNames returns container and init-container names only — never
// images, env or args, per the security model.
func containerNames(u *unstructured.Unstructured) []string {
	var names []string
	for _, field := range []string{"initContainers", "containers"} {
		list, _, _ := unstructured.NestedSlice(u.Object, "spec", field)
		for _, c := range list {
			if cm, ok := c.(map[string]any); ok {
				if name, _, _ := unstructured.NestedString(cm, "name"); name != "" {
					names = append(names, name)
				}
			}
		}
	}
	return names
}

func podReady(u *unstructured.Unstructured) bool {
	phase, _, _ := unstructured.NestedString(u.Object, "status", "phase")
	if phase != "Running" {
		return false
	}
	conditions, _, _ := unstructured.NestedSlice(u.Object, "status", "conditions")
	for _, c := range conditions {
		cm, ok := c.(map[string]any)
		if !ok {
			continue
		}
		typ, _, _ := unstructured.NestedString(cm, "type")
		status, _, _ := unstructured.NestedString(cm, "status")
		if typ == "Ready" {
			return status == "True"
		}
	}
	return false
}

// namedPorts maps the names of the pod's container ports to their numbers,
// which is how Kubernetes resolves a Service's named targetPort per pod.
func namedPorts(u *unstructured.Unstructured) map[string]int32 {
	var out map[string]int32
	list, _, _ := unstructured.NestedSlice(u.Object, "spec", "containers")
	for _, c := range list {
		cm, ok := c.(map[string]any)
		if !ok {
			continue
		}
		ports, _, _ := unstructured.NestedSlice(cm, "ports")
		for _, p := range ports {
			pm, ok := p.(map[string]any)
			if !ok {
				continue
			}
			name, _, _ := unstructured.NestedString(pm, "name")
			number, _, _ := unstructured.NestedInt64(pm, "containerPort")
			if name == "" || number == 0 {
				continue
			}
			if out == nil {
				out = map[string]int32{}
			}
			if _, dup := out[name]; !dup {
				out[name] = int32(number)
			}
		}
	}
	return out
}

// readyChangedAt is the lastTransitionTime of the pod's Ready condition.
func readyChangedAt(u *unstructured.Unstructured) string {
	conditions, _, _ := unstructured.NestedSlice(u.Object, "status", "conditions")
	for _, c := range conditions {
		cm, ok := c.(map[string]any)
		if !ok {
			continue
		}
		if typ, _, _ := unstructured.NestedString(cm, "type"); typ == "Ready" {
			at, _, _ := unstructured.NestedString(cm, "lastTransitionTime")
			return at
		}
	}
	return ""
}

func timestamp(t metav1.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func nestedString(u *unstructured.Unstructured, fields ...string) string {
	v, _, _ := unstructured.NestedString(u.Object, fields...)
	return v
}

// tlsMode returns the mode of a client TLS setting, or "" when there is no
// such setting. DISABLE is the default of the mode field, so a setting
// without one turns mTLS off.
func tlsMode(obj map[string]any, fields ...string) string {
	if v, found, _ := unstructured.NestedFieldNoCopy(obj, fields...); !found || v == nil {
		return ""
	}
	mode, _, _ := unstructured.NestedString(obj, append(fields[:len(fields):len(fields)], "mode")...)
	if mode == "" {
		return "DISABLE"
	}
	return mode
}

// portTLSModes reads a portLevelSettings list into port number -> TLS mode,
// keeping the first entry per port (istiod uses the first match) and
// recording entries that set no TLS as "", since they still replace the
// TLS setting above them for that port.
func portTLSModes(obj map[string]any, fields ...string) map[string]string {
	list, _, _ := unstructured.NestedSlice(obj, fields...)
	var out map[string]string
	for _, p := range list {
		pm, ok := p.(map[string]any)
		if !ok {
			continue
		}
		number, found, _ := unstructured.NestedFieldNoCopy(pm, "port", "number")
		if !found {
			continue
		}
		key := fmt.Sprint(number)
		if out == nil {
			out = map[string]string{}
		}
		if _, dup := out[key]; dup {
			continue
		}
		out[key] = tlsMode(pm, "tls")
	}
	return out
}

// HTTP-only AuthorizationPolicy attributes, as istiod's authz model treats
// them (pilot/pkg/security/authz/model): they can't be evaluated on a TCP
// filter chain.
var (
	httpOnlySource    = []string{"requestPrincipals", "notRequestPrincipals"}
	tcpSource         = []string{"principals", "notPrincipals", "namespaces", "notNamespaces", "ipBlocks", "notIpBlocks", "remoteIpBlocks", "notRemoteIpBlocks", "serviceAccounts", "notServiceAccounts", "trustDomains", "notTrustDomains"}
	httpOnlyOperation = []string{"hosts", "notHosts", "methods", "notMethods", "paths", "notPaths"}
	httpOnlyWhenKeys  = []string{"request.headers", "request.auth.principal", "request.auth.audiences", "request.auth.presenter", "request.auth.claims"}
)

// authzRule summarizes one AuthorizationPolicy rule for the TCP checks:
// which HTTP-only attributes it uses, and which of its conditions still
// apply to TCP traffic. Only attribute names and ports are kept.
func authzRule(rm map[string]any) istiostate.AuthzRule {
	var r istiostate.AuthzRule
	httpOnly := func(attr string) string {
		for _, a := range r.HTTPOnly {
			if a == attr {
				return attr
			}
		}
		r.HTTPOnly = append(r.HTTPOnly, attr)
		return attr
	}
	from, _, _ := unstructured.NestedSlice(rm, "from")
	for _, f := range from {
		src, _, _ := unstructured.NestedMap(asMap(f), "source")
		source := authzSource(src)
		for _, k := range httpOnlySource {
			if !isEmptyList(src[k]) {
				source.HTTPOnly = append(source.HTTPOnly, httpOnly("from.source."+k))
			}
		}
		tcp := []string{}
		for _, k := range tcpSource {
			if !isEmptyList(src[k]) {
				tcp = append(tcp, "from.source."+k)
			}
		}
		r.FromTCP = append(r.FromTCP, tcp)
		r.From = append(r.From, source)
	}
	to, _, _ := unstructured.NestedSlice(rm, "to")
	for _, t := range to {
		op, _, _ := unstructured.NestedMap(asMap(t), "operation")
		var http []string
		for _, k := range httpOnlyOperation {
			if !isEmptyList(op[k]) {
				http = append(http, httpOnly("to.operation."+k))
			}
		}
		var pc istiostate.PortCondition
		pc.Ports, _, _ = unstructured.NestedStringSlice(op, "ports")
		pc.NotPorts, _, _ = unstructured.NestedStringSlice(op, "notPorts")
		r.To = append(r.To, pc)
		r.ToHTTPOnly = append(r.ToHTTPOnly, http)
	}
	when, _, _ := unstructured.NestedSlice(rm, "when")
	for _, w := range when {
		wm := asMap(w)
		key, _, _ := unstructured.NestedString(wm, "key")
		values, _, _ := unstructured.NestedStringSlice(wm, "values")
		notValues, _, _ := unstructured.NestedStringSlice(wm, "notValues")
		if len(values) == 0 && len(notValues) == 0 {
			continue // istiod ignores a condition with neither
		}
		switch {
		case isHTTPOnlyKey(key):
			r.WhenHTTPOnly = append(r.WhenHTTPOnly, httpOnly("when "+key))
		case key == "destination.port" && len(r.WhenPort.Ports)+len(r.WhenPort.NotPorts) == 0:
			r.WhenPort = istiostate.PortCondition{Ports: values, NotPorts: notValues}
		default:
			// Any other key applies to TCP (or is invalid, and istiod
			// skips the rule): either way the rule isn't reduced to
			// "every request" on TCP.
			r.WhenTCP = append(r.WhenTCP, key)
			if s, ok := whenSource(key, values, notValues); ok {
				r.WhenSource = append(r.WhenSource, s)
			} else {
				r.WhenOther = append(r.WhenOther, "when "+key)
			}
		}
	}
	return r
}

func isHTTPOnlyKey(key string) bool {
	for _, k := range httpOnlyWhenKeys {
		if key == k || strings.HasPrefix(key, k+"[") {
			return true
		}
	}
	return false
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}
