package istio

import (
	"reflect"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nirvanagit/talam/pkg/mesh"
)

func containers(pairs ...string) []any {
	var out []any
	for i := 0; i < len(pairs); i += 2 {
		out = append(out, map[string]any{"name": pairs[i], "image": pairs[i+1]})
	}
	return out
}

func TestMeshComponent(t *testing.T) {
	for name, tc := range map[string]struct {
		app         string
		init, main  []any
		phase       string
		kind, tag   string // "" for no component
		noComponent bool
	}{
		"istiod":              {app: "istiod", main: containers("discovery", "reg.example:5000/istio/pilot:1.30.3-distroless"), kind: mesh.ComponentControlPlane, tag: "1.30.3-distroless"},
		"sidecar":             {main: containers("web", "web:9", "istio-proxy", "docker.io/istio/proxyv2:1.30.3"), kind: mesh.ComponentSidecar, tag: "1.30.3"},
		"native sidecar":      {init: containers("istio-init", "x:1", "istio-proxy", "docker.io/istio/proxyv2:1.30.3"), main: containers("web", "web:9"), kind: mesh.ComponentSidecar, tag: "1.30.3"},
		"gateway":             {main: containers("istio-proxy", "docker.io/istio/proxyv2:1.29.0"), kind: mesh.ComponentGateway, tag: "1.29.0"},
		"ztunnel":             {app: "ztunnel", main: containers("istio-proxy", "docker.io/istio/ztunnel:1.30.3"), kind: mesh.ComponentZtunnel, tag: "1.30.3"},
		"tag and digest":      {main: containers("istio-proxy", "reg:5000/proxyv2:1.30.3@sha256:abc"), kind: mesh.ComponentGateway, tag: "1.30.3"},
		"digest only":         {main: containers("istio-proxy", "reg:5000/proxyv2@sha256:abc"), kind: mesh.ComponentGateway},
		"port but no tag":     {main: containers("istio-proxy", "reg:5000/proxyv2"), kind: mesh.ComponentGateway},
		"impossible tag":      {main: containers("istio-proxy", "proxyv2:"+strings.Repeat("x", 129)), kind: mesh.ComponentGateway, tag: "(invalid tag)"},
		"unrelated discovery": {main: containers("discovery", "mine:1"), noComponent: true},
		"plain pod":           {main: containers("web", "web:9"), noComponent: true},
		"finished":            {phase: "Succeeded", main: containers("job", "x", "istio-proxy", "proxyv2:1.30.3"), noComponent: true},
	} {
		pod := obj("v1", "Pod", "shop", "web-abc-1", map[string]any{
			"spec": map[string]any{"initContainers": tc.init, "containers": tc.main}, "status": map[string]any{"phase": tc.phase},
		})
		pod.SetLabels(map[string]string{"app": tc.app})
		got := meshComponents(pod)
		if tc.noComponent {
			if len(got) != 0 {
				t.Errorf("%s: got %+v", name, got)
			}
			continue
		}
		if len(got) != 1 || got[0].Component != tc.kind || got[0].ImageTag != tc.tag {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}

func TestIngressNginx(t *testing.T) {
	for name, tc := range map[string]struct {
		label, tag string
		main       []any
	}{
		"helm chart":        {"ingress-nginx", "v1.11.3", containers("controller", "registry.k8s.io/ingress-nginx/controller:v1.11.3@sha256:abc")},
		"renamed image":     {"ingress-nginx", "v1.11.3", containers("controller", "reg.example/mirror/nginx:v1.11.3")},
		"no label":          {"", "v1.11.3", containers("x", "reg.example/ingress-nginx/controller:v1.11.3")},
		"rke2":              {"rke2-ingress-nginx", "v1.12.1-hardened1", containers("rke2-ingress-nginx-controller", "rancher/nginx-ingress-controller:v1.12.1-hardened1")},
		"its webhook's job": {"ingress-nginx", "-", containers("create", "registry.k8s.io/ingress-nginx/kube-webhook-certgen:v1.4.4")},
		"another nginx":     {"nginx-ingress", "-", containers("nginx-ingress", "nginx/nginx-ingress:3.7.0")},
	} {
		pod := obj("v1", "Pod", "ingress", "p", map[string]any{"spec": map[string]any{"containers": tc.main}})
		pod.SetLabels(map[string]string{"app.kubernetes.io/name": tc.label})
		got := meshComponents(pod)
		if tc.tag == "-" {
			if len(got) != 0 {
				t.Errorf("%s: got %+v", name, got)
			}
		} else if len(got) != 1 || got[0].Component != mesh.ComponentIngressNginx || got[0].ImageTag != tc.tag {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}

func TestControlPlaneWithASidecarIsBoth(t *testing.T) {
	pod := obj("v1", "Pod", "istio-system", "istiod", map[string]any{"spec": map[string]any{
		"containers": containers("discovery", "istio/pilot:1.30.1", "istio-proxy", "istio/proxyv2:1.30.4"),
	}})
	got := meshComponents(pod)
	if len(got) != 2 || got[0].Component != mesh.ComponentControlPlane || got[0].ImageTag != "1.30.1" ||
		got[1].Component != mesh.ComponentSidecar || got[1].ImageTag != "1.30.4" {
		t.Errorf("got %+v", got)
	}
}

func TestWorkloadName(t *testing.T) {
	pod := obj("v1", "Pod", "shop", "web-5f6-xyz", map[string]any{"metadata": map[string]any{
		"labels":          map[string]any{"pod-template-hash": "5f6"},
		"ownerReferences": []any{map[string]any{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "web-5f6", "uid": "u", "controller": true}},
	}})
	pod.SetName("web-5f6-xyz")
	if got := workloadName(pod); got != "web" {
		t.Errorf("ReplicaSet pod: %q", got)
	}
	refs := pod.GetOwnerReferences()
	refs[0].Name = strings.Repeat("x", 254)
	pod.SetOwnerReferences(refs)
	if got := workloadName(pod); got != "web-5f6-xyz" {
		t.Errorf("impossible owner name: %q", got)
	}
	for kind, c := range map[string]struct{ owner, label, want string }{
		"ReplicaSet": {"web-6b8c9d", "rollouts-pod-template-hash", "web"}, // Argo Rollouts
		"Job":        {"backup-29401200", "x", "backup"},
	} {
		pod := obj("v1", "Pod", "shop", "p", nil)
		pod.SetLabels(map[string]string{c.label: "6b8c9d"})
		yes := true
		pod.SetOwnerReferences([]metav1.OwnerReference{{Kind: kind, Name: c.owner, Controller: &yes}})
		if got := workloadName(pod); got != c.want {
			t.Errorf("%s pod: %q, want %q", kind, got, c.want)
		}
	}
	if got := workloadName(obj("v1", "Pod", "shop", "alone", nil)); got != "alone" {
		t.Errorf("bare pod: %q", got)
	}
}

func TestSortedComponents(t *testing.T) {
	a := mesh.MeshComponent{Component: "sidecar", ImageTag: "1", Namespace: "a", Workload: "x"}
	b := a
	b.Namespace = "b"
	got := sortedComponents(map[mesh.MeshComponent]int{b: 1, a: 2})
	a.Pods, b.Pods = 2, 1
	if !reflect.DeepEqual(got, []mesh.MeshComponent{a, b}) {
		t.Errorf("got %+v", got)
	}
}

func TestProxy(t *testing.T) {
	podWith := func(phase, ip string, host bool, main []any) *unstructured.Unstructured {
		return obj("v1", "Pod", "shop", "web", map[string]any{
			"spec":   map[string]any{"containers": main, "hostNetwork": host},
			"status": map[string]any{"phase": phase, "podIP": ip, "startTime": "2027-01-01T00:00:00Z"},
		})
	}
	withSidecar := containers("web", "web:1", "istio-proxy", "proxyv2:1.30.3")
	pod := podWith("Running", "10.0.0.1", false, withSidecar)
	p, ok := proxy(pod, meshComponents(pod))
	if !ok || p.IP != "10.0.0.1" || p.Workload != "web" || p.Gateway || p.StartedAt.Year() != 2027 {
		t.Errorf("got %+v, %t", p, ok)
	}
	for name, pod := range map[string]*unstructured.Unstructured{
		"pending":      podWith("Pending", "10.0.0.1", false, withSidecar),
		"no address":   podWith("Running", "", false, withSidecar),
		"host network": podWith("Running", "10.0.0.1", true, withSidecar),
		"no proxy":     podWith("Running", "10.0.0.1", false, containers("web", "web:1")),
	} {
		if p, ok := proxy(pod, meshComponents(pod)); ok {
			t.Errorf("%s: %+v", name, p)
		}
	}
}
