package istio

import (
	"context"
	"fmt"
	"testing"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"

	"github.com/nirvanagit/talam/pkg/mesh"
)

func TestAPIServersComeFromEveryReadySlice(t *testing.T) {
	slice := func(name, service string, port any, endpoints ...any) runtime.Object {
		return obj("discovery.k8s.io/v1", "EndpointSlice", "default", name, map[string]any{
			"metadata":  map[string]any{"labels": map[string]any{"kubernetes.io/service-name": service}},
			"endpoints": endpoints, "ports": []any{map[string]any{"name": "https", "port": port}},
		})
	}
	endpoint := func(ip string, conditions map[string]any) any {
		return map[string]any{"addresses": []any{ip}, "conditions": conditions}
	}
	ready, not := map[string]any{"ready": true}, map[string]any{"ready": false}
	client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{gvrEndpointSlices: "EndpointSliceList", gvrServices: "ServiceList"},
		slice("kubernetes", "kubernetes", int64(6443), endpoint("172.18.0.2", ready), endpoint("172.18.0.3", nil), endpoint("172.18.0.4", not)),
		slice("kubernetes-6", "kubernetes", int64(6443), endpoint("fc00::2", ready), endpoint("fc00::2", ready)),
		slice("no-port", "kubernetes", nil, endpoint("172.18.0.5", ready)),
		slice("other", "web", int64(80), endpoint("10.0.0.9", ready)),
	)
	snap := &mesh.MeshSnapshot{}
	NewCollector(client, "c1").apiServers(context.Background(), snap)
	if got, want := fmt.Sprint(snap.Core.APIServers), "[172.18.0.2:6443 172.18.0.3:6443 [fc00::2]:6443]"; got != want {
		t.Errorf("API servers = %s, want %s", got, want)
	}
}
