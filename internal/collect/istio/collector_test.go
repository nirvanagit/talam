package istio

import (
	"context"
	"reflect"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"

	"github.com/nirvanagit/talam/internal/istiostate"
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
}
