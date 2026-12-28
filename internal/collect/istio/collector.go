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
}

func NewCollector(client dynamic.Interface, clusterName string) *Collector {
	return &Collector{client: client, cluster: clusterName}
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
			Ports: servicePorts(u),
		})
	}); err != nil {
		return nil, err
	}

	if err := c.each(ctx, gvrPods, func(u *unstructured.Unstructured) {
		snap.Core.Pods = append(snap.Core.Pods, mesh.Pod{
			Namespace: u.GetNamespace(), Name: u.GetName(),
			Labels: u.GetLabels(), Ready: podReady(u),
			Phase:            podPhase(u),
			Containers:       containerNames(u),
			InjectAnnotation: u.GetAnnotations()["sidecar.istio.io/inject"],
			HostNetwork:      hostNetwork(u),
		})
	}); err != nil {
		return nil, err
	}

	if err := c.each(ctx, gvrDestinationRules, func(u *unstructured.Unstructured) {
		host, _, _ := unstructured.NestedString(u.Object, "spec", "host")
		dr := istiostate.DestinationRule{Namespace: u.GetNamespace(), Name: u.GetName(), Host: host, ResourceVersion: u.GetResourceVersion()}
		subsets, _, _ := unstructured.NestedSlice(u.Object, "spec", "subsets")
		for _, s := range subsets {
			sm, ok := s.(map[string]any)
			if !ok {
				continue
			}
			name, _, _ := unstructured.NestedString(sm, "name")
			labels, _, _ := unstructured.NestedStringMap(sm, "labels")
			tls, _, _ := unstructured.NestedString(sm, "trafficPolicy", "tls", "mode")
			dr.Subsets = append(dr.Subsets, istiostate.Subset{Name: name, Labels: labels, TLSMode: tls})
		}
		dr.TLSMode, _, _ = unstructured.NestedString(u.Object, "spec", "trafficPolicy", "tls", "mode")
		ports, _, _ := unstructured.NestedSlice(u.Object, "spec", "trafficPolicy", "portLevelSettings")
		for _, p := range ports {
			pm, ok := p.(map[string]any)
			if !ok {
				continue
			}
			number, found, _ := unstructured.NestedFieldNoCopy(pm, "port", "number")
			mode, _, _ := unstructured.NestedString(pm, "tls", "mode")
			if !found || mode == "" {
				continue
			}
			if dr.PortTLSModes == nil {
				dr.PortTLSModes = map[string]string{}
			}
			dr.PortTLSModes[fmt.Sprint(number)] = mode
		}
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
			for _, r := range routes {
				rm, ok := r.(map[string]any)
				if !ok {
					continue
				}
				dests, _, _ := unstructured.NestedSlice(rm, "route")
				for _, d := range dests {
					dm, ok := d.(map[string]any)
					if !ok {
						continue
					}
					if host, _, _ := unstructured.NestedString(dm, "destination", "host"); host != "" {
						vs.DestinationHosts = append(vs.DestinationHosts, host)
						d := istiostate.Destination{Host: host}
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
		st.ServiceEntries = append(st.ServiceEntries, istiostate.ServiceEntry{
			Namespace: u.GetNamespace(), Name: u.GetName(), Hosts: hosts, ResourceVersion: u.GetResourceVersion(),
		})
	}); err != nil {
		return nil, err
	}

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
				ap.Targeted = true
			}
		}
		ap.Action, _, _ = unstructured.NestedString(u.Object, "spec", "action")
		rules, _, _ := unstructured.NestedSlice(u.Object, "spec", "rules")
		ap.RuleCount = len(rules)
		for _, r := range rules {
			rm, _ := r.(map[string]any)
			if isEmptyList(rm["from"]) && isEmptyList(rm["to"]) && isEmptyList(rm["when"]) {
				ap.MatchesAll = true // a rule with no conditions matches every request
			}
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
		if snap.Unavailable == nil {
			snap.Unavailable = map[string]string{}
		}
		snap.Unavailable[gvr.Resource] = err.Error()
	}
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

// containerNames returns container and init-container names only — never
// images, env or args, per the security model.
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
