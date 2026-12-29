package istio

import (
	"context"
	"net/netip"
	"strings"

	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/nirvanagit/talam/internal/istiostate"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// What the blast-radius report and the checks on outbound traffic read
// (ADR-0014).

// maxAnnotation bounds a kept annotation: it ends up in reports.
const maxAnnotation = 256

const capturePrefix = "traffic.sidecar.istio.io/"

// captureAnnotations keeps the annotations that change which traffic goes
// through the sidecar, and no others.
func captureAnnotations(u *unstructured.Unstructured) map[string]string {
	var out map[string]string
	for k, v := range u.GetAnnotations() {
		name, ok := strings.CutPrefix(k, capturePrefix)
		if !ok {
			continue
		}
		if len(v) > maxAnnotation {
			v = v[:maxAnnotation]
		}
		if out == nil {
			out = map[string]string{}
		}
		out[name] = v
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
	u, err := c.client.Resource(gvrEndpoints).Namespace("default").Get(ctx, "kubernetes", metav1.GetOptions{})
	if err != nil {
		return
	}
	subsets, _, _ := unstructured.NestedSlice(u.Object, "subsets")
	for _, s := range subsets {
		addrs, _, _ := unstructured.NestedSlice(asMap(s), "addresses")
		ports, _, _ := unstructured.NestedSlice(asMap(s), "ports")
		for _, a := range addrs {
			ip, _, _ := unstructured.NestedString(asMap(a), "ip")
			addr, err := netip.ParseAddr(ip)
			if err != nil {
				continue
			}
			for _, p := range ports {
				if n, _, _ := unstructured.NestedInt64(asMap(p), "port"); n > 0 && n < 1<<16 {
					snap.Core.APIServers = append(snap.Core.APIServers, netip.AddrPortFrom(addr, uint16(n)))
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
	return s
}
