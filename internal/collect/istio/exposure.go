package istio

import (
	"context"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/nirvanagit/talam/internal/istiostate"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// What the blast-radius report and the checks on outbound traffic read
// (ADR-0014).

const capturePrefix = "traffic.sidecar.istio.io/"

// Annotations without that prefix that also decide what the mesh sees.
var otherCapture = []string{
	"sidecar.istio.io/interceptionMode",
	"ambient.istio.io/redirection", // set by Istio once it captures the pod
	"ambient.istio.io/bypass-inbound-capture",
}

var proxyConfigNoCapture = regexp.MustCompile(`interceptionMode["']?\s*:\s*["']?NONE\b`)

// captureAnnotations keeps the annotations that say which traffic goes
// through the mesh's proxies, and no others.
func captureAnnotations(u *unstructured.Unstructured) map[string]string {
	var out map[string]string
	for k, v := range u.GetAnnotations() {
		name, ok := strings.CutPrefix(k, capturePrefix)
		switch {
		case ok || slices.Contains(otherCapture, k):
		case k == "proxy.istio.io/config" && proxyConfigNoCapture.MatchString(v) && u.GetAnnotations()[otherCapture[0]] == "":
			name, v = otherCapture[0], "NONE"
		default:
			continue
		}
		if out == nil {
			out = map[string]string{}
		}
		out[name] = v
	}
	return out
}

func podIPs(u *unstructured.Unstructured) (out []netip.Addr) {
	add := func(s string) {
		if a, err := netip.ParseAddr(s); err == nil && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	add(nestedString(u, "status", "podIP"))
	list, _, _ := unstructured.NestedSlice(u.Object, "status", "podIPs")
	for _, i := range list {
		ip, _, _ := unstructured.NestedString(asMap(i), "ip")
		add(ip)
	}
	return out
}

const apiTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount"

// mountsAPIToken reports whether a container other than the proxy has the
// ServiceAccount's API token at its default path. Only the mount path is
// read, never a token.
func mountsAPIToken(u *unstructured.Unstructured) bool {
	for _, field := range []string{"initContainers", "containers"} {
		list, _, _ := unstructured.NestedSlice(u.Object, "spec", field)
		for _, c := range list {
			cm := asMap(c)
			if cm["name"] == "istio-proxy" || cm["name"] == "istio-init" || cm["name"] == "istio-validation" {
				continue
			}
			mounts, _, _ := unstructured.NestedSlice(cm, "volumeMounts")
			for _, m := range mounts {
				if path, _, _ := unstructured.NestedString(asMap(m), "mountPath"); strings.TrimSuffix(path, "/") == apiTokenPath {
					return true
				}
			}
		}
	}
	return false
}

// networkPolicies lists the cluster's NetworkPolicies. If one can't be read,
// all are unavailable: a missing one would make a workload look open.
func (c *Collector) networkPolicies(ctx context.Context, snap *mesh.MeshSnapshot) {
	var bad error
	c.optional(ctx, snap, gvrNetworkPolicies, func(u *unstructured.Unstructured) {
		var np networkingv1.NetworkPolicy
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &np); err != nil {
			bad = err
			return
		}
		np.ManagedFields, np.Annotations = nil, nil
		snap.Core.NetworkPolicies = append(snap.Core.NetworkPolicies, np)
	})
	if bad != nil {
		if snap.Unavailable == nil {
			snap.Unavailable = map[string]string{}
		}
		snap.Unavailable[gvrNetworkPolicies.Resource] = "reading a NetworkPolicy: " + bad.Error()
	}
}

// apiServers reads where the "kubernetes" Service leads. Without it, whether
// a workload can reach the Kubernetes API is reported as unknown.
func (c *Collector) apiServers(ctx context.Context, snap *mesh.MeshSnapshot) {
	if u, err := c.client.Resource(gvrServices).Namespace("default").Get(ctx, "kubernetes", metav1.GetOptions{}); err == nil {
		ips, _, _ := unstructured.NestedStringSlice(u.Object, "spec", "clusterIPs")
		for _, ip := range ips {
			for _, p := range servicePorts(u) {
				if a, err := netip.ParseAddrPort(net.JoinHostPort(ip, strconv.Itoa(int(p.Port)))); err == nil {
					snap.Core.APIService = append(snap.Core.APIService, a)
				}
			}
		}
	}
	// The API server keeps these slices itself, one or more per address family.
	list, err := c.client.Resource(gvrEndpointSlices).Namespace("default").List(ctx, metav1.ListOptions{LabelSelector: discoveryv1.LabelServiceName + "=kubernetes"})
	if err != nil {
		return
	}
	for i := range list.Items {
		var s discoveryv1.EndpointSlice
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(list.Items[i].Object, &s); err != nil {
			continue
		}
		for _, e := range s.Endpoints {
			if e.Conditions.Ready != nil && !*e.Conditions.Ready { // unset means ready
				continue
			}
			for _, ip := range e.Addresses {
				addr, err := netip.ParseAddr(ip)
				if err != nil {
					continue
				}
				for _, p := range s.Ports {
					if p.Port == nil || *p.Port <= 0 || *p.Port >= 1<<16 {
						continue
					}
					if a := netip.AddrPortFrom(addr, uint16(*p.Port)); !slices.Contains(snap.Core.APIServers, a) {
						snap.Core.APIServers = append(snap.Core.APIServers, a)
					}
				}
			}
		}
	}
}

// authzSource keeps which callers one from[] entry names.
func authzSource(src map[string]any) istiostate.AuthzSource {
	list := func(k string) []string {
		l, _, _ := unstructured.NestedStringSlice(src, k)
		return l
	}
	s := istiostate.AuthzSource{
		Principals: list("principals"), NotPrincipals: list("notPrincipals"),
		Namespaces: list("namespaces"), NotNamespaces: list("notNamespaces"),
		ServiceAccounts: list("serviceAccounts"), NotServiceAccounts: list("notServiceAccounts"),
	}
	for _, k := range []string{"ipBlocks", "notIpBlocks", "remoteIpBlocks", "notRemoteIpBlocks", "trustDomains", "notTrustDomains"} {
		if !isEmptyList(src[k]) {
			s.Other = append(s.Other, "from.source."+k)
		}
	}
	s.NeedsIdentity = !isEmptyList(src["trustDomains"])
	return s
}

// whenSource is a when condition on the caller's identity, as the from[]
// entry that means the same.
func whenSource(key string, values, notValues []string) (istiostate.AuthzSource, bool) {
	switch key {
	case "source.principal":
		return istiostate.AuthzSource{Principals: values, NotPrincipals: notValues}, true
	case "source.namespace":
		return istiostate.AuthzSource{Namespaces: values, NotNamespaces: notValues}, true
	case "source.serviceAccount":
		return istiostate.AuthzSource{ServiceAccounts: values, NotServiceAccounts: notValues}, true
	}
	return istiostate.AuthzSource{}, false
}
