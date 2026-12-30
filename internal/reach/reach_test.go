package reach_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/yaml"
	dynamicfake "k8s.io/client-go/dynamic/fake"

	collector "github.com/nirvanagit/talam/internal/collect/istio"
	"github.com/nirvanagit/talam/internal/istiostate"
	"github.com/nirvanagit/talam/internal/reach"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// lab collects deploy/blast-radius/lab.yaml as if it ran in a cluster.
func lab(t *testing.T) *mesh.MeshSnapshot {
	t.Helper()
	raw, err := os.ReadFile("../../deploy/blast-radius/lab.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var objects []runtime.Object
	injected := map[string]bool{}
	d := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(raw), 4096)
	for {
		u := &unstructured.Unstructured{}
		if err := d.Decode(u); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		switch u.GetKind() {
		case "":
			continue
		case "Namespace":
			l := u.GetLabels()
			injected[u.GetName()] = l["istio-injection"] == "enabled"
			l["kubernetes.io/metadata.name"] = u.GetName() // as the API server does
			u.SetLabels(l)
		case "Deployment":
			tmpl, _, _ := unstructured.NestedMap(u.Object, "spec", "template")
			pod := &unstructured.Unstructured{Object: tmpl}
			pod.SetAPIVersion("v1")
			pod.SetKind("Pod")
			pod.SetNamespace(u.GetNamespace())
			pod.SetName(u.GetName())
			if injected[u.GetNamespace()] {
				c, _, _ := unstructured.NestedSlice(pod.Object, "spec", "containers")
				c = append(c, map[string]any{"name": "istio-proxy"})
				_ = unstructured.SetNestedSlice(pod.Object, c, "spec", "containers")
			}
			_ = unstructured.SetNestedField(pod.Object, "Running", "status", "phase")
			_ = unstructured.SetNestedField(pod.Object, fmt.Sprintf("10.244.0.%d", len(objects)), "status", "podIP")
			u = pod
		}
		objects = append(objects, u)
	}
	objects = append(objects, &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
		"metadata":  map[string]any{"namespace": "default", "name": "kubernetes", "labels": map[string]any{"kubernetes.io/service-name": "kubernetes"}},
		"endpoints": []any{map[string]any{"addresses": []any{"172.18.0.2"}}}, "ports": []any{map[string]any{"port": int64(6443)}},
	}})
	kinds := map[schema.GroupVersionResource]string{}
	for _, k := range []struct{ group, resource, kind string }{
		{"", "namespaces", "Namespace"}, {"", "services", "Service"}, {"", "pods", "Pod"}, {"", "nodes", "Node"}, {"", "serviceaccounts", "ServiceAccount"},
		{"networking.k8s.io", "networkpolicies", "NetworkPolicy"}, {"discovery.k8s.io", "endpointslices", "EndpointSlice"},
		{"networking.istio.io", "destinationrules", "DestinationRule"}, {"networking.istio.io", "virtualservices", "VirtualService"},
		{"networking.istio.io", "gateways", "Gateway"}, {"networking.istio.io", "serviceentries", "ServiceEntry"},
		{"security.istio.io", "peerauthentications", "PeerAuthentication"}, {"security.istio.io", "authorizationpolicies", "AuthorizationPolicy"},
	} {
		kinds[schema.GroupVersionResource{Group: k.group, Version: "v1", Resource: k.resource}] = k.kind + "List"
	}
	snap, err := collector.NewCollector(dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), kinds, objects...), "c1").Snapshot(context.Background())
	if err != nil || len(snap.Unavailable) > 0 {
		t.Fatal(err, snap.Unavailable)
	}
	return snap
}

func report(t *testing.T, snap *mesh.MeshSnapshot) map[string]mesh.WorkloadReach {
	t.Helper()
	m, err := reach.New(snap)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]mesh.WorkloadReach{}
	for _, w := range m.Report() {
		out[w.Name] = w
	}
	return out
}

// TestLab holds what scripts/blast-radius-lab.py measured with real traffic
// on a cluster with Istio 1.30.3.
func TestLab(t *testing.T) {
	got := report(t, lab(t))
	const o, l = mesh.AccessOpen, mesh.AccessLimited
	for name, want := range map[string]map[string]string{
		"web":     {"cart": o, "admin": o, "api": l, "metrics": o, "db": o, "cache": o, "batch": o, "job": o},
		"cart":    {"web": o, "admin": o, "api": l, "metrics": o, "db": o, "batch": o, "job": o},
		"admin":   {"web": o, "api": l, "metrics": o, "db": o, "batch": o, "job": o},
		"api":     {"web": o, "admin": o, "metrics": o, "db": o, "batch": o, "job": o},
		"metrics": {"web": o, "admin": o, "api": l, "db": o, "batch": o, "job": o},
		"db":      {"web": o, "admin": o, "api": l, "metrics": o, "batch": o, "job": o},
		"cache":   {"web": o, "admin": o, "api": l, "metrics": o, "batch": o, "job": o},
		"batch":   {"web": o, "admin": o, "api": l, "metrics": o, "job": o},
		"job":     {"web": o, "admin": o, "api": l, "metrics": o},
	} {
		w := got[name]
		targets := map[string]string{}
		for _, x := range w.Targets {
			targets[x.Name] = x.Verdict
			if x.Why == "" || x.Ports != "8080" {
				t.Errorf("%s -> %+v", name, x)
			}
		}
		if fmt.Sprint(targets) != fmt.Sprint(want) {
			t.Errorf("%s reaches %v\nwant %v", name, targets, want)
		}
		if w.Blocked != 8-len(want) || w.Open+w.Limited != len(want) {
			t.Errorf("%s counts: %+v", name, w)
		}
		internet, metadata, api := o, o, o
		switch name {
		case "batch":
			metadata = mesh.AccessBlocked
		case "job":
			internet, metadata, api = mesh.AccessBlocked, mesh.AccessBlocked, mesh.AccessBlocked
		}
		if w.Internet.Verdict != internet || w.Metadata.Verdict != metadata || w.KubeAPI.Verdict != api {
			t.Errorf("%s: %+v %+v %+v", name, w.Internet, w.Metadata, w.KubeAPI)
		}
		if exposed := len(w.ExposedBy) > 0; exposed != (name == "web") || w.InMesh != (name != "batch") {
			t.Errorf("%s: %+v", name, w)
		}
	}
}

func TestWhatCannotBeReadIsUnknown(t *testing.T) {
	snap := lab(t)
	snap.Unavailable = map[string]string{"networkpolicies": "forbidden"}
	snap.Core.NetworkPolicies, snap.Core.APIServers = nil, nil
	w := report(t, snap)["web"]
	if w.Internet.Verdict != mesh.AccessUnknown || w.Metadata.Verdict != mesh.AccessUnknown || w.KubeAPI.Verdict != mesh.AccessUnknown || w.Open != 0 || w.Unknown == 0 {
		t.Errorf("without NetworkPolicies: %+v", w)
	}

	snap = lab(t)
	snap.Unavailable = map[string]string{"authorizationpolicies": "forbidden"}
	snap.BackendState.(*istiostate.State).AuthorizationPolicies = nil
	for _, x := range report(t, snap)["web"].Targets {
		if noProxy := x.Name == "batch" || x.Name == "metrics"; noProxy != (x.Verdict == mesh.AccessOpen) {
			t.Errorf("without AuthorizationPolicies: %+v", x)
		}
	}
}

func TestAmbient(t *testing.T) {
	snap := lab(t)
	for i := range snap.Core.Namespaces {
		if snap.Core.Namespaces[i].Name == "br-legacy" {
			snap.Core.Namespaces[i].Labels["istio.io/dataplane-mode"] = "ambient"
		}
	}
	st := snap.BackendState.(*istiostate.State)
	for i := range snap.Core.Pods {
		if snap.Core.Pods[i].Namespace == "br-legacy" {
			snap.Core.Pods[i].CaptureAnnotations = map[string]string{"ambient.istio.io/redirection": "enabled"}
		}
	}
	st.AuthorizationPolicies = append(st.AuthorizationPolicies, istiostate.AuthorizationPolicy{Namespace: "br-legacy", Name: "none"})
	got := report(t, snap)
	for _, x := range got["web"].Targets {
		if x.Name == "batch" && x.Verdict != mesh.AccessUnknown {
			t.Errorf("ambient target: %+v", x)
		}
	}
	// The redirection happens in the pod's network namespace, so an ambient
	// caller may be able to drop its identity too.
	for _, x := range got["batch"].Targets {
		if x.Name == "admin" && x.Verdict != mesh.AccessOpen {
			t.Errorf("ambient caller: %+v", x)
		}
	}
}

func BenchmarkReport(b *testing.B) {
	snap := &mesh.MeshSnapshot{Backend: mesh.BackendIstio}
	st := &istiostate.State{}
	snap.BackendState = st
	for i := range 1000 {
		ns, name := fmt.Sprintf("ns%d", i%50), fmt.Sprintf("w%d", i)
		labels := map[string]string{"app": name}
		snap.Core.Pods = append(snap.Core.Pods, mesh.Pod{Namespace: ns, Name: name, Labels: labels, Phase: "Running", Containers: []string{"app", "istio-proxy"}, ServiceAccount: name, OwnerKind: "Deployment", OwnerName: name})
		snap.Core.Services = append(snap.Core.Services, mesh.Service{Namespace: ns, Name: name, Selector: labels, Ports: []mesh.ServicePort{{Port: 80, TargetPort: "8080"}}})
		st.AuthorizationPolicies = append(st.AuthorizationPolicies, istiostate.AuthorizationPolicy{Namespace: ns, Name: name, Selector: labels, Targeted: true,
			Rules: []istiostate.AuthzRule{{From: []istiostate.AuthzSource{{Namespaces: []string{"ns1", "ns2"}}}}}})
	}
	for b.Loop() {
		m, err := reach.New(snap)
		if err != nil {
			b.Fatal(err)
		}
		m.Report()
	}
}
