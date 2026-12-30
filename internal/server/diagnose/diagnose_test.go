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
		"daemon pod":     {map[string]string{"namespace": "a", "pod": "node-exporter-x2x9p"}, []string{"a"}, []string{"node-exporter-x2x9p", "node-exporter"}},
		"plain pod":      {map[string]string{"namespace": "a", "pod": "payment-redis"}, []string{"a"}, []string{"payment-redis"}},
		"stateful pod":   {map[string]string{"namespace": "shop", "pod": "web-db-0"}, []string{"shop"}, []string{"web-db-0", "web-db"}},
		"istio metric": {map[string]string{"destination_service": "reviews.shop.svc.cluster.local", "destination_workload": "unknown", "source_workload": "front", "source_workload_namespace": "edge"},
			[]string{"edge", "shop"}, []string{"reviews", "front"}},
		// What Istio 1.30 reports for a request to a missing subset.
		"unroutable request": {map[string]string{"destination_service_name": "api.shop:8000", "destination_service_namespace": "unknown", "source_workload": "client", "source_workload_namespace": "shop"},
			[]string{"shop"}, []string{"api", "client"}},
		"outside host": {map[string]string{"host": "api.example.com"}, nil, []string{"api.example.com"}},
		"nothing":      {map[string]string{"alertname": "Watchdog", "severity": "none"}, nil, nil},
	} {
		got := TargetOf(c.labels)
		var names []string
		for _, n := range got.Names {
			names = append(names, n.Name)
		}
		if !slices.Equal(got.Namespaces, c.namespaces) || !slices.Equal(names, c.names) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestMatch(t *testing.T) {
	shop := TargetOf(map[string]string{"namespace": "shop", "service": "reviews"})
	bare := TargetOf(map[string]string{"service": "reviews"})
	call := TargetOf(map[string]string{"source_workload": "checkout", "source_workload_namespace": "shop",
		"destination_service_name": "redis", "destination_service_namespace": "data"})
	outside := TargetOf(map[string]string{"service": "web", "host": "example.com"})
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
		"no namespace in the alert":       {bare, mesh.Finding{Resource: ref("any", "reviews")}, HowNamed},
		"no namespace, host in evidence":  {bare, mesh.Finding{Resource: ref("shop", "x"), RawEvidence: route("reviews.shop.svc.cluster.local")}, HowNamed},
		"no namespace, outside host":      {bare, mesh.Finding{Resource: ref("shop", "x"), RawEvidence: route("reviews.com")}, ""},
		"no namespace, root namespace":    {bare, mesh.Finding{Resource: ref("istio-system", "default")}, HowMeshWide},
		"the called service":              {call, mesh.Finding{Resource: ref("data", "redis")}, HowNamed},
		"its name in the caller's":        {call, mesh.Finding{Resource: ref("shop", "redis")}, HowNamespace},
		"beside an outside host":          {outside, mesh.Finding{Resource: ref("shop", "web")}, HowNamed},
		"the outside host":                {outside, mesh.Finding{Resource: ref("edge", "x"), RawEvidence: route("example.com")}, HowNamed},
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

func TestPodsOfOneWorkloadAreOneSubject(t *testing.T) {
	of := func(alert, pod string) string {
		return Subject(map[string]string{"alertname": alert, "namespace": "shop", "pod": pod})
	}
	if of("A", "web-7d9f8b6c5d-x2x9p") != of("A", "web-7d9f8b6c5d-b4b4b") {
		t.Error("two pods of a Deployment differ")
	}
	if of("A", "web-7d9f8b6c5d-x2x9p") == of("B", "web-7d9f8b6c5d-x2x9p") || of("A", "web-7d9f8b6c5d-x2x9p") == of("A", "api-7d9f8b6c5d-x2x9p") {
		t.Error("another alert or workload is the same subject")
	}
	with := func(k, v string) string {
		return Subject(map[string]string{"alertname": "A", "namespace": "shop", "service": "web", k: v})
	}
	for _, l := range []string{"response_code", "rulename", "container", "node", "instance"} {
		if with(l, "a") == with(l, "b") {
			t.Errorf("alerts with another %s are the same subject", l)
		}
	}
	scraped := func(pod, ip string) string {
		return Subject(map[string]string{"alertname": "A", "pod": pod, "instance": ip, "node": ip})
	}
	if scraped("web-7d9f8b6c5d-x2x9p", "10.0.0.1") != scraped("web-7d9f8b6c5d-b4b4b", "10.0.0.2") {
		t.Error("the address of a pod makes it another subject")
	}
}
