package istio

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/nirvanagit/talam/internal/istiostate"
	"github.com/nirvanagit/talam/pkg/mesh"
)

func obj(apiVersion, kind, ns, name string, fields map[string]any) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{"apiVersion": apiVersion, "kind": kind}}
	for k, v := range fields {
		u.Object[k] = v
	}
	u.SetNamespace(ns)
	u.SetName(name)
	return u
}

func TestSnapshotCollectsPolicyInputs(t *testing.T) {
	listKinds := map[schema.GroupVersionResource]string{
		gvrNamespaces: "NamespaceList", gvrServices: "ServiceList", gvrPods: "PodList", gvrNodes: "NodeList",
		gvrDestinationRules: "DestinationRuleList", gvrVirtualServices: "VirtualServiceList",
		gvrGateways: "GatewayList", gvrServiceEntries: "ServiceEntryList",
		gvrNetworkPolicies: "NetworkPolicyList", gvrEndpointSlices: "EndpointSliceList",
		gvrPeerAuths: "PeerAuthenticationList", gvrAuthzPolicies: "AuthorizationPolicyList",
	}
	ns := obj("v1", "Namespace", "", "shop", nil)
	ns.SetLabels(map[string]string{"istio-injection": "enabled"})
	objects := []runtime.Object{
		ns,
		obj("v1", "Pod", "shop", "web-1", map[string]any{
			"spec": map[string]any{
				"initContainers": []any{map[string]any{"name": "istio-proxy", "image": "secret-registry/proxy", "env": []any{map[string]any{"name": "TOKEN", "value": "s3cret"}}}},
				"containers":     []any{map[string]any{"name": "web", "image": "web:1"}},
			},
			"status": map[string]any{"phase": "Running"},
		}),
		obj("security.istio.io/v1", "PeerAuthentication", "shop", "web-metrics", map[string]any{
			"spec": map[string]any{
				"selector":      map[string]any{"matchLabels": map[string]any{"app": "web"}},
				"mtls":          map[string]any{"mode": "STRICT"},
				"portLevelMtls": map[string]any{"9090": map[string]any{"mode": "PERMISSIVE"}},
			},
		}),
		obj("security.istio.io/v1", "AuthorizationPolicy", "shop", "deny-all", map[string]any{"spec": map[string]any{}}),
		obj("security.istio.io/v1", "AuthorizationPolicy", "shop", "empty-selector", map[string]any{"spec": map[string]any{
			"selector": map[string]any{},
		}}),
		withAnnotations(obj("security.istio.io/v1", "AuthorizationPolicy", "shop", "shadow", map[string]any{"spec": map[string]any{}}),
			map[string]string{"istio.io/dry-run": "true"}),
		obj("security.istio.io/v1", "AuthorizationPolicy", "shop", "allow-web", map[string]any{"spec": map[string]any{
			"targetRefs": []any{map[string]any{"kind": "Service", "name": "web"}},
			"action":     "ALLOW",
			"rules":      []any{map[string]any{}},
		}}),
	}
	client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds, objects...)

	snap, err := NewCollector(client, "c1").Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Core.Namespaces) != 1 || snap.Core.Namespaces[0].Labels["istio-injection"] != "enabled" {
		t.Errorf("namespaces = %+v", snap.Core.Namespaces)
	}
	pod := snap.Core.Pods[0]
	if pod.Phase != "Running" || !reflect.DeepEqual(pod.Containers, []string{"istio-proxy", "web"}) {
		t.Errorf("pod = %+v (want init containers first, names only)", pod)
	}

	st := snap.BackendState.(*istiostate.State)
	pa := st.PeerAuthentications[0]
	if pa.Mode != "STRICT" || pa.Selector["app"] != "web" || pa.PortModes["9090"] != "PERMISSIVE" {
		t.Errorf("peer authentication = %+v", pa)
	}
	aps := map[string]istiostate.AuthorizationPolicy{}
	for _, ap := range st.AuthorizationPolicies {
		aps[ap.Name] = ap
	}
	if ap := aps["deny-all"]; ap.Targeted || ap.RuleCount != 0 || ap.Action != "" {
		t.Errorf("deny-all = %+v", ap)
	}
	if ap := aps["allow-web"]; !ap.Targeted || ap.RuleCount != 1 || ap.Action != "ALLOW" {
		t.Errorf("allow-web = %+v", ap)
	}
	if ap := aps["empty-selector"]; ap.Targeted {
		t.Errorf("selector: {} covers the whole namespace in Istio, got %+v", ap)
	}
	if ap := aps["shadow"]; !ap.DryRun {
		t.Errorf("istio.io/dry-run annotation not read: %+v", ap)
	}
	if len(snap.Unavailable) != 0 {
		t.Errorf("unexpected unavailable resources: %v", snap.Unavailable)
	}
}

func TestSnapshotReportsKubernetesVersions(t *testing.T) {
	kinds := map[schema.GroupVersionResource]string{
		gvrNamespaces: "NamespaceList", gvrServices: "ServiceList", gvrPods: "PodList", gvrNodes: "NodeList",
		gvrDestinationRules: "DestinationRuleList", gvrVirtualServices: "VirtualServiceList",
		gvrGateways: "GatewayList", gvrServiceEntries: "ServiceEntryList",
		gvrNetworkPolicies: "NetworkPolicyList", gvrEndpointSlices: "EndpointSliceList",
		gvrPeerAuths: "PeerAuthenticationList", gvrAuthzPolicies: "AuthorizationPolicyList",
	}
	var nodes []runtime.Object
	for name, v := range map[string]string{"a": "v1.36.4", "b": "v1.36.4", "c": "v1.35.9"} {
		nodes = append(nodes, obj("v1", "Node", "", name, map[string]any{"status": map[string]any{"nodeInfo": map[string]any{"kubeletVersion": v}}}))
	}
	client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), kinds, nodes...)
	c := NewCollector(client, "c1")
	c.ServerVersion = func() (string, error) { return "v1.36.5-gke.1", nil }
	snap, err := c.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []mesh.MeshComponent{
		{Component: mesh.ComponentKubelet, ImageTag: "v1.35.9", Pods: 1}, {Component: mesh.ComponentKubelet, ImageTag: "v1.36.4", Pods: 2},
		{Component: mesh.ComponentKubernetes, ImageTag: "v1.36.5-gke.1", Pods: 1},
	}
	if !slices.Equal(snap.Components, want) {
		t.Errorf("components = %+v", snap.Components)
	}

	// An agent whose role predates this can't list nodes. It goes on.
	client.PrependReactor("list", "nodes", func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, errors.New("forbidden") })
	c.ServerVersion = func() (string, error) { return "", errors.New("down") }
	snap, err = c.Snapshot(context.Background())
	if err != nil || len(snap.Components) != 0 || snap.Unavailable["nodes"] == "" || snap.Unavailable["version"] == "" {
		t.Errorf("%v, %+v, %v", err, snap.Components, snap.Unavailable)
	}
}

func withAnnotations(u *unstructured.Unstructured, a map[string]string) *unstructured.Unstructured {
	u.SetAnnotations(a)
	return u
}

// Policy-only inputs failing to list must not stop the analyzers.
func TestSnapshotSurvivesPolicyOnlyListFailures(t *testing.T) {
	listKinds := map[schema.GroupVersionResource]string{
		gvrNamespaces: "NamespaceList", gvrServices: "ServiceList", gvrPods: "PodList", gvrNodes: "NodeList",
		gvrDestinationRules: "DestinationRuleList", gvrVirtualServices: "VirtualServiceList",
		gvrGateways: "GatewayList", gvrServiceEntries: "ServiceEntryList",
		gvrNetworkPolicies: "NetworkPolicyList", gvrEndpointSlices: "EndpointSliceList",
		gvrPeerAuths: "PeerAuthenticationList", gvrAuthzPolicies: "AuthorizationPolicyList",
	}
	client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds)
	for _, res := range []string{"namespaces", "peerauthentications", "authorizationpolicies"} {
		client.PrependReactor("list", res, func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("forbidden")
		})
	}
	snap, err := NewCollector(client, "c1").Snapshot(context.Background())
	if err != nil {
		t.Fatalf("snapshot failed on a policy-only input: %v", err)
	}
	for _, res := range []string{"namespaces", "peerauthentications", "authorizationpolicies"} {
		if _, ok := snap.Unavailable[res]; !ok {
			t.Errorf("%s failure not recorded: %v", res, snap.Unavailable)
		}
	}

	// Inputs the analyzers need still fail the scan.
	client.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("forbidden")
	})
	if _, err := NewCollector(client, "c1").Snapshot(context.Background()); err == nil {
		t.Error("a pods list failure must still fail the snapshot")
	}
}

// The fields the real-world analyzers read, parsed from the shapes users
// actually write (including `rules: [{}]`, which must not panic).
func TestSnapshotCollectsRoutingAndTLSDetail(t *testing.T) {
	listKinds := map[schema.GroupVersionResource]string{
		gvrNamespaces: "NamespaceList", gvrServices: "ServiceList", gvrPods: "PodList", gvrNodes: "NodeList",
		gvrDestinationRules: "DestinationRuleList", gvrVirtualServices: "VirtualServiceList",
		gvrGateways: "GatewayList", gvrServiceEntries: "ServiceEntryList",
		gvrNetworkPolicies: "NetworkPolicyList", gvrEndpointSlices: "EndpointSliceList",
		gvrPeerAuths: "PeerAuthenticationList", gvrAuthzPolicies: "AuthorizationPolicyList",
	}
	objects := []runtime.Object{
		obj("networking.istio.io/v1", "DestinationRule", "shop", "web", map[string]any{"spec": map[string]any{
			"host": "web",
			"trafficPolicy": map[string]any{
				"tls":               map[string]any{"mode": "DISABLE"},
				"portLevelSettings": []any{map[string]any{"port": map[string]any{"number": int64(9090)}, "tls": map[string]any{"mode": "SIMPLE"}}},
			},
			"subsets": []any{map[string]any{"name": "v2", "labels": map[string]any{"version": "v2"}, "trafficPolicy": map[string]any{"tls": map[string]any{"mode": "ISTIO_MUTUAL"}}}},
		}}),
		obj("networking.istio.io/v1", "VirtualService", "shop", "web", map[string]any{"spec": map[string]any{
			"hosts":    []any{"web"},
			"exportTo": []any{"."},
			"http": []any{map[string]any{"route": []any{
				map[string]any{"destination": map[string]any{"host": "web", "subset": "v2", "port": map[string]any{"number": int64(8080)}}},
			}}},
		}}),
		obj("v1", "Service", "shop", "web", map[string]any{"spec": map[string]any{
			"selector": map[string]any{"app": "web"},
			"ports": []any{
				map[string]any{"port": int64(80), "targetPort": int64(8080)},
				map[string]any{"port": int64(9090), "targetPort": "metrics"},
				map[string]any{"port": int64(443)},
			},
		}}),
		obj("v1", "Pod", "shop", "agent", map[string]any{
			"metadata": map[string]any{"annotations": map[string]any{"sidecar.istio.io/inject": "false", "other": "not collected"}},
			"spec":     map[string]any{"hostNetwork": true, "containers": []any{map[string]any{"name": "agent"}}},
		}),
		obj("security.istio.io/v1", "AuthorizationPolicy", "shop", "deny-everything", map[string]any{"spec": map[string]any{
			"action": "DENY", "rules": []any{map[string]any{}},
		}}),
		obj("security.istio.io/v1", "AuthorizationPolicy", "shop", "deny-admin", map[string]any{"spec": map[string]any{
			"action":   "DENY",
			"selector": map[string]any{"matchLabels": map[string]any{"app": "web"}},
			"rules":    []any{map[string]any{"to": []any{map[string]any{"operation": map[string]any{"paths": []any{"/admin"}}}}}},
		}}),
	}
	client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds, objects...)
	snap, err := NewCollector(client, "c1").Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	st := snap.BackendState.(*istiostate.State)

	dr := st.DestinationRules[0]
	if dr.TLSMode != "DISABLE" || dr.PortTLSModes["9090"] != "SIMPLE" || dr.Subsets[0].TLSMode != "ISTIO_MUTUAL" {
		t.Errorf("DestinationRule TLS = %+v", dr)
	}
	if got := st.VirtualServices[0].Destinations; len(got) != 1 || got[0] != (istiostate.Destination{Host: "web", Subset: "v2", Port: 8080, Route: "/spec/http/0", Path: "/spec/http/0/route/0"}) {
		t.Errorf("VirtualService destinations = %+v", got)
	}
	if got := st.VirtualServices[0].ExportTo; !reflect.DeepEqual(got, []string{"."}) {
		t.Errorf("exportTo = %v", got)
	}
	wantPorts := []mesh.ServicePort{{Port: 80, TargetPort: "8080"}, {Port: 9090, TargetPort: "metrics"}, {Port: 443, TargetPort: "443"}}
	if got := snap.Core.Services[0].Ports; !reflect.DeepEqual(got, wantPorts) {
		t.Errorf("service ports = %+v, want %+v", got, wantPorts)
	}
	if p := snap.Core.Pods[0]; p.InjectAnnotation != "false" || !p.HostNetwork {
		t.Errorf("pod injection inputs = %+v", p)
	}
	aps := map[string]istiostate.AuthorizationPolicy{}
	for _, ap := range st.AuthorizationPolicies {
		aps[ap.Name] = ap
	}
	if ap := aps["deny-everything"]; !ap.MatchesAll || ap.Action != "DENY" {
		t.Errorf("empty rule must match everything: %+v", ap)
	}
	if ap := aps["deny-admin"]; ap.MatchesAll || !reflect.DeepEqual(ap.Selector, map[string]string{"app": "web"}) {
		t.Errorf("conditioned rule / selector = %+v", ap)
	}
}

// Inputs for the TCP authorization, readiness and rule-selection checks.
func TestSnapshotCollectsRound2Inputs(t *testing.T) {
	listKinds := map[schema.GroupVersionResource]string{
		gvrNamespaces: "NamespaceList", gvrServices: "ServiceList", gvrPods: "PodList", gvrNodes: "NodeList",
		gvrDestinationRules: "DestinationRuleList", gvrVirtualServices: "VirtualServiceList",
		gvrGateways: "GatewayList", gvrServiceEntries: "ServiceEntryList",
		gvrNetworkPolicies: "NetworkPolicyList", gvrEndpointSlices: "EndpointSliceList",
		gvrPeerAuths: "PeerAuthenticationList", gvrAuthzPolicies: "AuthorizationPolicyList",
	}
	pod := obj("v1", "Pod", "shop", "db-0", map[string]any{
		"metadata": map[string]any{"creationTimestamp": "2026-12-28T10:00:00Z", "deletionTimestamp": "2026-12-28T11:00:00Z"},
		"spec": map[string]any{"containers": []any{
			map[string]any{"name": "db", "image": "private/db:1", "ports": []any{
				map[string]any{"name": "sql", "containerPort": int64(5432)}, map[string]any{"containerPort": int64(9187)},
			}},
		}},
		"status": map[string]any{"phase": "Running", "startTime": "2026-12-28T10:00:05Z", "conditions": []any{
			map[string]any{"type": "Initialized", "status": "True", "lastTransitionTime": "2026-12-28T10:00:05Z"},
			map[string]any{"type": "Ready", "status": "False", "lastTransitionTime": "2026-12-28T10:30:00Z"},
		}},
	})
	objects := []runtime.Object{
		pod,
		obj("v1", "Service", "shop", "db", map[string]any{"spec": map[string]any{
			"selector": map[string]any{"app": "db"},
			"ports": []any{
				map[string]any{"name": "tcp-sql", "port": int64(5432), "targetPort": "sql"},
				map[string]any{"name": "metrics", "port": int64(9187), "appProtocol": "http", "protocol": "TCP"},
				map[string]any{"name": "dns", "port": int64(53), "protocol": "UDP"},
			},
		}}),
		obj("networking.istio.io/v1", "DestinationRule", "web", "db", map[string]any{
			"metadata": map[string]any{"creationTimestamp": "2026-12-01T00:00:00Z"},
			"spec": map[string]any{
				"host":             "db.shop.svc.cluster.local",
				"exportTo":         []any{".", "batch"},
				"workloadSelector": map[string]any{"matchLabels": map[string]any{"app": "report"}},
				"trafficPolicy": map[string]any{"portLevelSettings": []any{
					map[string]any{"port": map[string]any{"number": int64(5432)}, "connectionPool": map[string]any{}},
					map[string]any{"port": map[string]any{"number": int64(5432)}, "tls": map[string]any{"mode": "DISABLE"}},
				}},
				"subsets": []any{map[string]any{"name": "primary", "trafficPolicy": map[string]any{"portLevelSettings": []any{
					map[string]any{"port": map[string]any{"number": int64(5432)}, "tls": map[string]any{"mode": "SIMPLE"}},
				}}}},
			},
		}),
		obj("security.istio.io/v1", "AuthorizationPolicy", "shop", "deny-mixed", map[string]any{"spec": map[string]any{
			"action": "DENY",
			"rules": []any{map[string]any{
				"from": []any{
					map[string]any{"source": map[string]any{"requestPrincipals": []any{"*"}}},
					map[string]any{"source": map[string]any{"namespaces": []any{"web"}}},
				},
				"to": []any{
					map[string]any{"operation": map[string]any{"paths": []any{"/admin"}, "methods": []any{"POST"}}},
					map[string]any{"operation": map[string]any{"ports": []any{"8080"}, "notPorts": []any{"9090"}}},
				},
				"when": []any{
					map[string]any{"key": "request.headers[x-user]", "values": []any{"bob"}},
					map[string]any{"key": "request.auth.claims[iss]", "notValues": []any{"x"}},
					map[string]any{"key": "destination.port", "values": []any{"8080"}},
					map[string]any{"key": "source.ip", "values": []any{"10.0.0.0/8"}},
					map[string]any{"key": "request.headers[ignored]"},
				},
			}},
		}}),
	}
	client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds, objects...)
	snap, err := NewCollector(client, "c1").Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	p := snap.Core.Pods[0]
	if !reflect.DeepEqual(p.NamedPorts, map[string]int32{"sql": 5432}) || p.CreatedAt != "2026-12-28T10:00:00Z" ||
		p.StartedAt != "2026-12-28T10:00:05Z" || p.ReadyChangedAt != "2026-12-28T10:30:00Z" || !p.Terminating {
		t.Errorf("pod = %+v", p)
	}
	wantPorts := []mesh.ServicePort{
		{Port: 5432, TargetPort: "sql", Name: "tcp-sql"},
		{Port: 9187, TargetPort: "9187", Name: "metrics", AppProtocol: "http"},
		{Port: 53, TargetPort: "53", Name: "dns", Protocol: "UDP"},
	}
	if got := snap.Core.Services[0].Ports; !reflect.DeepEqual(got, wantPorts) {
		t.Errorf("service ports = %+v, want %+v", got, wantPorts)
	}
	st := snap.BackendState.(*istiostate.State)
	dr := st.DestinationRules[0]
	if !reflect.DeepEqual(dr.ExportTo, []string{".", "batch"}) || dr.WorkloadSelector["app"] != "report" || dr.CreatedAt != "2026-12-01T00:00:00Z" {
		t.Errorf("rule scope = %+v", dr)
	}
	// The first entry for a port wins, and it sets no TLS: "" (auto).
	if m, ok := dr.PortTLSModes["5432"]; !ok || m != "" {
		t.Errorf("port-level TLS = %#v", dr.PortTLSModes)
	}
	if dr.Subsets[0].PortTLSModes["5432"] != "SIMPLE" {
		t.Errorf("subset port-level TLS = %#v", dr.Subsets[0].PortTLSModes)
	}
	r := st.AuthorizationPolicies[0].Rules[0]
	want := istiostate.AuthzRule{
		HTTPOnly:   []string{"from.source.requestPrincipals", "to.operation.methods", "to.operation.paths", "when request.headers[x-user]", "when request.auth.claims[iss]"},
		FromTCP:    [][]string{{}, {"from.source.namespaces"}},
		To:         []istiostate.PortCondition{{}, {Ports: []string{"8080"}, NotPorts: []string{"9090"}}},
		WhenTCP:    []string{"source.ip"},
		WhenPort:   istiostate.PortCondition{Ports: []string{"8080"}},
		From:       []istiostate.AuthzSource{{HTTPOnly: []string{"from.source.requestPrincipals"}}, {Namespaces: []string{"web"}}},
		ToHTTPOnly: [][]string{{"to.operation.methods", "to.operation.paths"}, nil}, WhenHTTPOnly: []string{"when request.headers[x-user]", "when request.auth.claims[iss]"}, WhenOther: []string{"when source.ip"},
	}
	if !reflect.DeepEqual(r, want) {
		t.Errorf("rule = %+v\nwant   %+v", r, want)
	}
}

func TestTLSMode(t *testing.T) {
	for _, c := range []struct {
		policy map[string]any
		want   string
	}{
		{map[string]any{}, ""},
		{map[string]any{"tls": map[string]any{}}, "DISABLE"},
		{map[string]any{"tls": map[string]any{"sni": "x"}}, "DISABLE"},
		{map[string]any{"tls": map[string]any{"mode": "ISTIO_MUTUAL"}}, "ISTIO_MUTUAL"},
	} {
		if got := tlsMode(map[string]any{"trafficPolicy": c.policy}, "trafficPolicy", "tls"); got != c.want {
			t.Errorf("%v: %q, want %q", c.policy, got, c.want)
		}
	}
}

func TestCaptureAnnotations(t *testing.T) {
	pod := func(a map[string]string) *unstructured.Unstructured {
		u := &unstructured.Unstructured{}
		u.SetAnnotations(a)
		return u
	}
	long := strings.Repeat("1000,", 100) + "8080"
	got := captureAnnotations(pod(map[string]string{"traffic.sidecar.istio.io/excludeInboundPorts": long, "ambient.istio.io/redirection": "enabled",
		"proxy.istio.io/config": "concurrency: 2\ninterceptionMode: NONE\n", "example.com/secret": "x"}))
	want := map[string]string{"excludeInboundPorts": long, "ambient.istio.io/redirection": "enabled", "sidecar.istio.io/interceptionMode": "NONE"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
	if got := captureAnnotations(pod(map[string]string{"proxy.istio.io/config": "interceptionMode: TPROXY"})); got != nil {
		t.Errorf("got %v", got)
	}
}
