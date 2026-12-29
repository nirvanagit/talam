package reach_test

import (
	"net/netip"
	"testing"

	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/nirvanagit/talam/internal/istiostate"
	"github.com/nirvanagit/talam/pkg/mesh"
)

type labels = map[string]string

func podOf(ns, app, name, ip string, sidecar bool, extra labels) mesh.Pod {
	p := mesh.Pod{Namespace: ns, Name: name, OwnerKind: "StatefulSet", OwnerName: app, Phase: "Running", ServiceAccount: app,
		Labels: labels{"app": app}, Containers: []string{"app"}, IPs: []netip.Addr{netip.MustParseAddr(ip)}}
	if sidecar {
		p.Containers = append(p.Containers, "istio-proxy")
	}
	for k, v := range extra {
		p.Labels[k] = v
	}
	return p
}

func annotated(p mesh.Pod, k, v string) mesh.Pod {
	p.CaptureAnnotations = map[string]string{k: v}
	return p
}

func ingress(selector labels, rules ...networkingv1.NetworkPolicyIngressRule) networkingv1.NetworkPolicy {
	return networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "b", Name: "in"}, Spec: networkingv1.NetworkPolicySpec{
		PodSelector: metav1.LabelSelector{MatchLabels: selector}, PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}, Ingress: rules}}
}

func service(name, portName string, port string) mesh.Service {
	return mesh.Service{Namespace: "b", Name: name, Selector: labels{"app": "dst"}, Ports: []mesh.ServicePort{{Name: portName, Port: 80, TargetPort: port}}}
}

// TestBarriersThatDoNotHold has setups where something looks like it blocks
// src from dst, and doesn't, or not for every pod.
func TestBarriersThatDoNotHold(t *testing.T) {
	const podName = "statefulset.kubernetes.io/pod-name"
	src, dst := podOf("a", "src", "src-0", "10.244.0.9", true, nil), podOf("b", "dst", "dst-0", "10.244.0.8", true, nil)
	noProxy := podOf("a", "src", "src-0", "10.244.0.9", false, nil)
	onNode := noProxy
	onNode.HostNetwork = true
	dstOnNode := podOf("b", "dst", "dst-0", "172.18.0.3", false, nil)
	dstOnNode.HostNetwork = true
	ambient := annotated(noProxy, "ambient.istio.io/redirection", "enabled")
	ambientDst := annotated(podOf("b", "dst", "dst-0", "10.244.0.8", false, nil), "ambient.istio.io/redirection", "enabled")
	hbone := intstr.FromInt32(15008)
	mtls := func(mode string) istiostate.State {
		return istiostate.State{PeerAuthentications: []istiostate.PeerAuthentication{{Namespace: "istio-system", Name: "default", Mode: mode}}}
	}
	gateway := mtls("STRICT")
	gateway.Gateways = []istiostate.Gateway{{Namespace: "b", Name: "g", Selector: labels{"istio": "ingressgateway"}}}
	byPath := istiostate.State{AuthorizationPolicies: []istiostate.AuthorizationPolicy{{Namespace: "b", Name: "p", Rules: []istiostate.AuthzRule{{
		HTTPOnly: []string{"to.operation.paths"}, To: []istiostate.PortCondition{{}}, ToHTTPOnly: [][]string{{"to.operation.paths"}}}}}}}
	denyA := istiostate.State{AuthorizationPolicies: []istiostate.AuthorizationPolicy{{Namespace: "b", Name: "p", Action: "DENY",
		Rules: []istiostate.AuthzRule{{From: []istiostate.AuthzSource{{Namespaces: []string{"a"}}}}}}}}

	for name, tc := range map[string]struct {
		st       istiostate.State
		net      []networkingv1.NetworkPolicy
		services []mesh.Service
		pods     []mesh.Pod
		want     string
	}{
		"control: isolated": {net: []networkingv1.NetworkPolicy{ingress(nil)}, pods: []mesh.Pod{src, dst}, want: mesh.AccessBlocked},
		"control: strict":   {st: mtls("STRICT"), pods: []mesh.Pod{noProxy, dst}, want: mesh.AccessBlocked},
		"only one pod's IP fits": {net: []networkingv1.NetworkPolicy{ingress(nil, networkingv1.NetworkPolicyIngressRule{From: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "10.244.2.0/24"}}}})},
			pods: []mesh.Pod{src, podOf("a", "src", "src-1", "10.244.2.7", true, nil), dst}, want: mesh.AccessOpen},
		"only one replica is isolated": {net: []networkingv1.NetworkPolicy{ingress(labels{podName: "dst-0"})},
			pods: []mesh.Pod{src, podOf("b", "dst", "dst-0", "10.244.0.8", true, labels{podName: "dst-0"}), podOf("b", "dst", "dst-1", "10.244.0.7", true, labels{podName: "dst-1"})}, want: mesh.AccessOpen},
		"caller on the node's network": {net: []networkingv1.NetworkPolicy{ingress(nil)}, pods: []mesh.Pod{onNode, dst}, want: mesh.AccessUnknown},
		"target on the node's network": {net: []networkingv1.NetworkPolicy{{ObjectMeta: metav1.ObjectMeta{Namespace: "a", Name: "out"},
			Spec: networkingv1.NetworkPolicySpec{PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress}}}}, pods: []mesh.Pod{src, dstOnNode}, want: mesh.AccessUnknown},
		"strict doesn't govern gateways": {st: gateway, pods: []mesh.Pod{noProxy, podOf("b", "dst", "dst-0", "10.244.0.8", true, labels{"istio": "ingressgateway"})}, want: mesh.AccessOpen},
		"gateway from the Gateway API":   {st: mtls("STRICT"), pods: []mesh.Pod{noProxy, podOf("b", "dst", "dst-0", "10.244.0.8", true, labels{"gateway.networking.k8s.io/gateway-name": "g"})}, want: mesh.AccessOpen},
		"a gateway's HTTPS port": {st: func() istiostate.State { s := byPath; s.Gateways = gateway.Gateways; return s }(), services: []mesh.Service{service("dst", "https", "8443")},
			pods: []mesh.Pod{noProxy, podOf("b", "dst", "dst-0", "10.244.0.8", true, labels{"istio": "ingressgateway"})}, want: mesh.AccessLimited},
		"sidecar by HBONE": {net: []networkingv1.NetworkPolicy{ingress(nil, networkingv1.NetworkPolicyIngressRule{Ports: []networkingv1.NetworkPolicyPort{{Port: &hbone}}})},
			pods: []mesh.Pod{ambient, dst}, want: mesh.AccessUnknown},
		"ambient caller, mTLS disabled":  {st: mtls("DISABLE"), pods: []mesh.Pod{ambient, dst}, want: mesh.AccessOpen},
		"ambient caller, denied by name": {st: denyA, pods: []mesh.Pod{ambient, dst}, want: mesh.AccessOpen},
		"ambient target by HBONE": {net: []networkingv1.NetworkPolicy{ingress(nil, networkingv1.NetworkPolicyIngressRule{Ports: []networkingv1.NetworkPolicyPort{{Port: &hbone}}})},
			pods: []mesh.Pod{ambient, ambientDst}, want: mesh.AccessOpen},
		"ambient target that bypasses": {st: mtls("STRICT"), pods: []mesh.Pod{noProxy, func() mesh.Pod {
			p := annotated(ambientDst, "ambient.istio.io/bypass-inbound-capture", "true")
			p.CaptureAnnotations["ambient.istio.io/redirection"] = "enabled"
			return p
		}()}, want: mesh.AccessOpen},
		"Services disagree on the protocol": {st: byPath, services: []mesh.Service{service("dst-a", "tcp", "8080"), service("dst-b", "http", "8080")}, pods: []mesh.Pod{src, dst}, want: mesh.AccessLimited},
		"interface not captured":            {st: mtls("STRICT"), pods: []mesh.Pod{noProxy, annotated(dst, "excludeInterfaces", "eth0")}, want: mesh.AccessOpen},
		"nothing captured":                  {st: mtls("STRICT"), pods: []mesh.Pod{noProxy, annotated(dst, "sidecar.istio.io/interceptionMode", "NONE")}, want: mesh.AccessOpen},
		"the proxy's own port":              {st: mtls("STRICT"), services: []mesh.Service{service("dst", "http", "15020")}, pods: []mesh.Pod{noProxy, dst}, want: mesh.AccessOpen},
	} {
		if tc.services == nil {
			tc.services = []mesh.Service{service("dst", "http", "8080")}
		}
		snap := &mesh.MeshSnapshot{Backend: mesh.BackendIstio, BackendState: &tc.st}
		snap.Core.Namespaces = []mesh.Namespace{{Name: "a"}, {Name: "b"}}
		snap.Core.Pods, snap.Core.Services, snap.Core.NetworkPolicies = tc.pods, tc.services, tc.net
		w, got := report(t, snap)["src"], mesh.AccessBlocked
		if len(w.Targets) == 1 {
			got = w.Targets[0].Verdict
		}
		if got != tc.want {
			t.Errorf("%s: got %s, want %s: %+v", name, got, tc.want, w)
		}
	}
}

func TestKubeAPIByItsServiceAddress(t *testing.T) {
	snap := &mesh.MeshSnapshot{Backend: mesh.BackendIstio, BackendState: &istiostate.State{}}
	snap.Core.Pods = []mesh.Pod{podOf("a", "src", "src-0", "10.244.0.9", true, nil)}
	snap.Core.APIServers = []netip.AddrPort{netip.MustParseAddrPort("172.18.0.2:6443")}
	snap.Core.APIService = []netip.AddrPort{netip.MustParseAddrPort("10.96.0.1:443")}
	snap.Core.NetworkPolicies = []networkingv1.NetworkPolicy{{ObjectMeta: metav1.ObjectMeta{Namespace: "a", Name: "out"}, Spec: networkingv1.NetworkPolicySpec{
		PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
		Egress:      []networkingv1.NetworkPolicyEgressRule{{To: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "10.96.0.1/32"}}}}}}}}
	if got := report(t, snap)["src"].KubeAPI; got.Verdict != mesh.AccessUnknown {
		t.Errorf("got %+v", got)
	}
}
