package diagnose

import (
	"slices"
	"strings"
	"testing"

	"github.com/nirvanagit/talam/pkg/mesh"
)

func TestTargetOf(t *testing.T) {
	for name, c := range map[string]struct {
		labels     map[string]string
		namespaces []string
		names      []string
	}{
		"deployment pod": {map[string]string{"namespace": "shop", "pod": "web-api-7d9f8b6c5d-x2x9p"}, []string{"shop"}, []string{"web-api-7d9f8b6c5d-x2x9p", "web-api"}},
		"stateful pod":   {map[string]string{"namespace": "shop", "pod": "web-db-0"}, []string{"shop"}, []string{"web-db-0", "web-db"}},
		"istio metric": {map[string]string{"destination_service": "reviews.shop.svc.cluster.local", "destination_workload": "unknown", "source_workload": "front", "source_workload_namespace": "edge"},
			[]string{"edge", "shop"}, []string{"front", "reviews"}},
		// What Istio 1.30 reports for a request to a missing subset.
		"unroutable request": {map[string]string{"destination_service_name": "api.shop:8000", "destination_service_namespace": "unknown", "source_workload": "client", "source_workload_namespace": "shop"},
			[]string{"shop"}, []string{"api", "client"}},
		"outside host": {map[string]string{"host": "api.example.com"}, nil, []string{"api.example.com"}},
		"nothing":      {map[string]string{"alertname": "Watchdog", "severity": "none"}, nil, nil},
	} {
		got := TargetOf(c.labels)
		if !slices.Equal(got.Namespaces, c.namespaces) || !slices.Equal(got.Names, c.names) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestMatch(t *testing.T) {
	shop := Target{Namespaces: []string{"shop"}, Names: []string{"reviews"}}
	ref := func(ns, name string) mesh.ResourceRef {
		return mesh.ResourceRef{Kind: "VirtualService", Namespace: ns, Name: name}
	}
	route := func(host string) map[string]any {
		return map[string]any{"routes": []any{map[string]any{"host": host}}}
	}
	for name, c := range map[string]struct {
		t    Target
		f    mesh.Finding
		want How
	}{
		"the resource":                    {shop, mesh.Finding{Resource: ref("shop", "reviews")}, HowNamed},
		"a related resource":              {shop, mesh.Finding{Resource: ref("edge", "x"), RelatedRefs: []mesh.ResourceRef{ref("shop", "reviews")}}, HowNamed},
		"same name in another namespace":  {shop, mesh.Finding{Resource: ref("other", "reviews")}, ""},
		"full host, other namespace":      {shop, mesh.Finding{Resource: ref("edge", "x"), RawEvidence: route("reviews.shop.svc.cluster.local")}, HowNamed},
		"short host, same namespace":      {shop, mesh.Finding{Resource: ref("shop", "x"), RawEvidence: route("reviews")}, HowNamed},
		"short host, other namespace":     {shop, mesh.Finding{Resource: ref("other", "x"), RawEvidence: route("reviews")}, ""},
		"host that only starts the same":  {shop, mesh.Finding{Resource: ref("edge", "x"), RawEvidence: route("reviews.shopping.svc.cluster.local")}, ""},
		"only the namespace":              {shop, mesh.Finding{Resource: ref("shop", "x")}, HowNamespace},
		"only the namespace, unimportant": {shop, mesh.Finding{Severity: mesh.SeverityInfo, Resource: ref("shop", "x")}, ""},
		"root namespace":                  {shop, mesh.Finding{Resource: ref("istio-system", "default")}, HowMeshWide},
		"no namespace in the alert":       {Target{Names: []string{"reviews"}}, mesh.Finding{Resource: ref("any", "reviews")}, HowNamed},
	} {
		got, ok := c.t.Match(c.f)
		if got != c.want || ok != (c.want != "") {
			t.Errorf("%s: %q %v, want %q", name, got, ok, c.want)
		}
	}
}

func TestBoundedKeepsWhatTheAlertIsAbout(t *testing.T) {
	a := Alert{Labels: map[string]string{"namespace": "shop", "pod": strings.Repeat("é", 1000)}}
	for i := range 100 {
		a.Labels["a"+strings.Repeat("x", i)] = "v"
	}
	b := a.Bounded()
	if len(b.Labels) != maxLabels || b.Labels["namespace"] != "shop" || len(b.Labels["pod"]) > maxLabelBytes+3 {
		t.Errorf("%d labels: %v", len(b.Labels), b.Labels)
	}
	if a.ID("c") != a.ID("c") || a.ID("c") == a.ID("d") {
		t.Error("the ID must depend on the alert and the cluster alone")
	}
}
