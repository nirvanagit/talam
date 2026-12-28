package istio

import (
	"context"
	"errors"
	"reflect"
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
		gvrNamespaces: "NamespaceList", gvrServices: "ServiceList", gvrPods: "PodList",
		gvrDestinationRules: "DestinationRuleList", gvrVirtualServices: "VirtualServiceList",
		gvrGateways: "GatewayList", gvrServiceEntries: "ServiceEntryList",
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

func withAnnotations(u *unstructured.Unstructured, a map[string]string) *unstructured.Unstructured {
	u.SetAnnotations(a)
	return u
}

// Policy-only inputs failing to list must not stop the analyzers.
func TestSnapshotSurvivesPolicyOnlyListFailures(t *testing.T) {
	listKinds := map[schema.GroupVersionResource]string{
		gvrNamespaces: "NamespaceList", gvrServices: "ServiceList", gvrPods: "PodList",
		gvrDestinationRules: "DestinationRuleList", gvrVirtualServices: "VirtualServiceList",
		gvrGateways: "GatewayList", gvrServiceEntries: "ServiceEntryList",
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
		gvrNamespaces: "NamespaceList", gvrServices: "ServiceList", gvrPods: "PodList",
		gvrDestinationRules: "DestinationRuleList", gvrVirtualServices: "VirtualServiceList",
		gvrGateways: "GatewayList", gvrServiceEntries: "ServiceEntryList",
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
	if got := st.VirtualServices[0].Destinations; len(got) != 1 || got[0] != (istiostate.Destination{Host: "web", Subset: "v2", Port: 8080}) {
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
