package istio

import (
	"context"
	"testing"

	"github.com/nirvanagit/talam/internal/istiostate"
	"github.com/nirvanagit/talam/pkg/mesh"
	"github.com/nirvanagit/talam/pkg/policy"
)

func snapshot(st *istiostate.State, namespaces []mesh.Namespace, pods []mesh.Pod) *mesh.MeshSnapshot {
	return &mesh.MeshSnapshot{
		Backend: mesh.BackendIstio, Cluster: "c1",
		Core:         mesh.CoreState{Namespaces: namespaces, Pods: pods},
		BackendState: st,
	}
}

func scopeOf(names ...string) policy.Scope {
	var s policy.Scope
	for _, n := range names {
		s.Namespaces = append(s.Namespaces, mesh.Namespace{Name: n})
	}
	return s
}

// byTarget indexes results by "Kind/name" for terse assertions.
func byTarget(t *testing.T, results []policy.Result) map[string]policy.Result {
	t.Helper()
	m := map[string]policy.Result{}
	for _, r := range results {
		m[r.Target.Kind+"/"+r.Target.Name] = r
	}
	return m
}

func expect(t *testing.T, got map[string]policy.Result, key string, want policy.Status) {
	t.Helper()
	r, ok := got[key]
	if !ok {
		t.Fatalf("no result for %s; got %v", key, got)
	}
	if r.Status != want {
		t.Errorf("%s: status %s, want %s (%s)", key, r.Status, want, r.Message)
	}
}

func TestMTLSStrictPrecedence(t *testing.T) {
	pods := []mesh.Pod{
		{Namespace: "shop", Name: "cart-1", Phase: "Running", Labels: map[string]string{"app": "cart"}},
		{Namespace: "shop", Name: "web-1", Phase: "Running", Labels: map[string]string{"app": "web"}},
		{Namespace: "shop", Name: "batch-1", Phase: "Succeeded", Labels: map[string]string{"app": "batch"}},
	}
	tests := []struct {
		name  string
		pas   []istiostate.PeerAuthentication
		want  map[string]policy.Status
		count int
	}{
		{
			name:  "no PeerAuthentication anywhere means Istio's PERMISSIVE default",
			want:  map[string]policy.Status{"Namespace/shop": policy.StatusNonCompliant},
			count: 1,
		},
		{
			name: "mesh-wide STRICT is inherited",
			pas:  []istiostate.PeerAuthentication{{Namespace: "istio-system", Name: "default", Mode: "STRICT"}},
			want: map[string]policy.Status{"Namespace/shop": policy.StatusCompliant}, count: 1,
		},
		{
			name: "namespace PERMISSIVE overrides mesh STRICT",
			pas: []istiostate.PeerAuthentication{
				{Namespace: "istio-system", Name: "default", Mode: "STRICT"},
				{Namespace: "shop", Name: "ns", Mode: "PERMISSIVE"},
			},
			want: map[string]policy.Status{"Namespace/shop": policy.StatusNonCompliant}, count: 1,
		},
		{
			name: "namespace UNSET inherits mesh STRICT",
			pas: []istiostate.PeerAuthentication{
				{Namespace: "istio-system", Name: "default", Mode: "STRICT"},
				{Namespace: "shop", Name: "ns", Mode: "UNSET"},
			},
			want: map[string]policy.Status{"Namespace/shop": policy.StatusCompliant}, count: 1,
		},
		{
			name: "workload DISABLE selecting a pod weakens a STRICT namespace",
			pas: []istiostate.PeerAuthentication{
				{Namespace: "shop", Name: "ns", Mode: "STRICT"},
				{Namespace: "shop", Name: "cart-off", Selector: map[string]string{"app": "cart"}, Mode: "DISABLE"},
			},
			want: map[string]policy.Status{
				"Namespace/shop":              policy.StatusCompliant,
				"PeerAuthentication/cart-off": policy.StatusNonCompliant,
			}, count: 2,
		},
		{
			name: "workload policy selecting no pod changes nothing and is not reported",
			pas: []istiostate.PeerAuthentication{
				{Namespace: "shop", Name: "ns", Mode: "STRICT"},
				{Namespace: "shop", Name: "ghost", Selector: map[string]string{"app": "gone"}, Mode: "DISABLE"},
			},
			want: map[string]policy.Status{"Namespace/shop": policy.StatusCompliant}, count: 1,
		},
		{
			name: "port-level PERMISSIVE on a STRICT workload",
			pas: []istiostate.PeerAuthentication{
				{Namespace: "shop", Name: "ns", Mode: "STRICT"},
				{Namespace: "shop", Name: "web-metrics", Selector: map[string]string{"app": "web"}, PortModes: map[string]string{"9090": "PERMISSIVE", "8080": "UNSET"}},
			},
			want: map[string]policy.Status{
				"Namespace/shop":                 policy.StatusCompliant,
				"PeerAuthentication/web-metrics": policy.StatusNonCompliant,
			}, count: 2,
		},
		{
			name: "workload UNSET inherits STRICT and is compliant",
			pas: []istiostate.PeerAuthentication{
				{Namespace: "shop", Name: "ns", Mode: "STRICT"},
				{Namespace: "shop", Name: "web", Selector: map[string]string{"app": "web"}, Mode: "UNSET"},
			},
			want: map[string]policy.Status{
				"Namespace/shop":         policy.StatusCompliant,
				"PeerAuthentication/web": policy.StatusCompliant,
			}, count: 2,
		},
		{
			name: "workload policy matching only a finished pod applies to nothing",
			pas: []istiostate.PeerAuthentication{
				{Namespace: "shop", Name: "ns", Mode: "STRICT"},
				{Namespace: "shop", Name: "batch-off", Selector: map[string]string{"app": "batch"}, Mode: "DISABLE"},
			},
			want: map[string]policy.Status{"Namespace/shop": policy.StatusCompliant}, count: 1,
		},
		{
			name: "only the oldest matching workload policy applies to a pod",
			pas: []istiostate.PeerAuthentication{
				{Namespace: "shop", Name: "ns", Mode: "STRICT"},
				{Namespace: "shop", Name: "web-strict", Selector: map[string]string{"app": "web"}, Mode: "STRICT", CreatedAt: "2026-01-01T00:00:00Z"},
				{Namespace: "shop", Name: "web-loose", Selector: map[string]string{"app": "web"}, Mode: "PERMISSIVE", CreatedAt: "2026-02-01T00:00:00Z"},
			},
			want: map[string]policy.Status{
				"Namespace/shop":                policy.StatusCompliant,
				"PeerAuthentication/web-strict": policy.StatusCompliant,
			}, count: 2,
		},
		{
			name: "an older loose workload policy shadows a newer strict one",
			pas: []istiostate.PeerAuthentication{
				{Namespace: "shop", Name: "ns", Mode: "STRICT"},
				{Namespace: "shop", Name: "web-strict", Selector: map[string]string{"app": "web"}, Mode: "STRICT", CreatedAt: "2026-02-01T00:00:00Z"},
				{Namespace: "shop", Name: "web-loose", Selector: map[string]string{"app": "web"}, Mode: "PERMISSIVE", CreatedAt: "2026-01-01T00:00:00Z"},
			},
			want: map[string]policy.Status{
				"Namespace/shop":               policy.StatusCompliant,
				"PeerAuthentication/web-loose": policy.StatusNonCompliant,
			}, count: 2,
		},
		{
			name: "two namespace-wide policies: the oldest wins",
			pas: []istiostate.PeerAuthentication{
				{Namespace: "shop", Name: "b-newer", Mode: "STRICT", CreatedAt: "2026-02-01T00:00:00Z"},
				{Namespace: "shop", Name: "a-older", Mode: "PERMISSIVE", CreatedAt: "2026-01-01T00:00:00Z"},
			},
			want: map[string]policy.Status{"Namespace/shop": policy.StatusNonCompliant}, count: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			snap := snapshot(&istiostate.State{PeerAuthentications: tt.pas}, nil, pods)
			results, err := MTLSStrict{}.Evaluate(context.Background(), snap, scopeOf("shop"), nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(results) != tt.count {
				t.Fatalf("got %d results, want %d: %+v", len(results), tt.count, results)
			}
			got := byTarget(t, results)
			for k, s := range tt.want {
				expect(t, got, k, s)
			}
		})
	}
}

func TestMTLSStrictIgnoresSelectorPoliciesInRootNamespace(t *testing.T) {
	st := &istiostate.State{PeerAuthentications: []istiostate.PeerAuthentication{
		{Namespace: "istio-system", Name: "default", Mode: "STRICT"},
		{Namespace: "istio-system", Name: "gateway-loose", Selector: map[string]string{"app": "ingress"}, Mode: "PERMISSIVE"},
	}}
	pods := []mesh.Pod{{Namespace: "istio-system", Name: "ingress-1", Phase: "Running", Labels: map[string]string{"app": "ingress"}}}
	results, err := MTLSStrict{}.Evaluate(context.Background(), snapshot(st, nil, pods), scopeOf("istio-system"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Status != policy.StatusCompliant {
		t.Fatalf("Istio ignores selector policies in the root namespace; got %+v", results)
	}
}

func TestMTLSStrictCustomRootNamespace(t *testing.T) {
	st := &istiostate.State{PeerAuthentications: []istiostate.PeerAuthentication{
		{Namespace: "istio-system", Name: "default", Mode: "PERMISSIVE"},
		{Namespace: "mesh-root", Name: "default", Mode: "STRICT"},
	}}
	results, err := MTLSStrict{}.Evaluate(context.Background(), snapshot(st, nil, nil), scopeOf("shop"), map[string]any{"rootNamespace": "mesh-root"})
	if err != nil {
		t.Fatal(err)
	}
	expect(t, byTarget(t, results), "Namespace/shop", policy.StatusCompliant)
}

func TestWorkloadInMesh(t *testing.T) {
	namespaces := []mesh.Namespace{
		{Name: "injected", Labels: map[string]string{"istio-injection": "enabled"}},
		{Name: "revision", Labels: map[string]string{"istio.io/rev": "1-24"}},
		{Name: "ambient", Labels: map[string]string{"istio.io/dataplane-mode": "ambient"}},
		{Name: "plain"},
	}
	pods := []mesh.Pod{
		{Namespace: "injected", Name: "ok", Phase: "Running", Containers: []string{"istio-proxy", "app"}},
		{Namespace: "injected", Name: "predates-label", Phase: "Running", Containers: []string{"app"}},
		{Namespace: "injected", Name: "finished-job", Phase: "Succeeded", Containers: []string{"app"}},
		{Namespace: "revision", Name: "ok", Phase: "Running", Containers: []string{"istio-proxy", "app"}},
		{Namespace: "ambient", Name: "captured", Phase: "Running", Containers: []string{"app"}},
		{Namespace: "ambient", Name: "opted-out", Phase: "Running", Containers: []string{"app"}, Labels: map[string]string{"istio.io/dataplane-mode": "none"}},
		{Namespace: "plain", Name: "loose", Phase: "Running", Containers: []string{"app"}},
	}
	snap := snapshot(&istiostate.State{}, namespaces, pods)
	scope := policy.Scope{Namespaces: namespaces}
	results, err := WorkloadInMesh{}.Evaluate(context.Background(), snap, scope, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := byTarget(t, results)
	expect(t, got, "Namespace/injected", policy.StatusCompliant)
	expect(t, got, "Namespace/revision", policy.StatusCompliant)
	expect(t, got, "Namespace/ambient", policy.StatusCompliant)
	expect(t, got, "Namespace/plain", policy.StatusNonCompliant)
	expect(t, got, "Pod/predates-label", policy.StatusNonCompliant)
	expect(t, got, "Pod/opted-out", policy.StatusNonCompliant)
	expect(t, got, "Pod/loose", policy.StatusNonCompliant)
	for _, name := range []string{"Pod/ok", "Pod/captured", "Pod/finished-job"} {
		if _, ok := got[name]; ok {
			t.Errorf("%s should not be reported: compliant pods are counted on the namespace, finished pods ignored", name)
		}
	}
	if ev := got["Namespace/injected"].Evidence; ev["runningPods"] != 2 || ev["podsInMesh"] != 1 {
		t.Errorf("injected namespace counts = %v", ev)
	}
}

func TestAuthzDefaultDeny(t *testing.T) {
	tests := []struct {
		name string
		aps  []istiostate.AuthorizationPolicy
		want policy.Status
	}{
		{"none", nil, policy.StatusNonCompliant},
		{"namespace allow-nothing", []istiostate.AuthorizationPolicy{{Namespace: "shop", Name: "deny-all"}}, policy.StatusCompliant},
		{"explicit ALLOW with no rules", []istiostate.AuthorizationPolicy{{Namespace: "shop", Name: "deny-all", Action: "ALLOW"}}, policy.StatusCompliant},
		{"mesh-wide allow-nothing", []istiostate.AuthorizationPolicy{{Namespace: "istio-system", Name: "deny-all"}}, policy.StatusCompliant},
		{"targeted policy covers one workload only", []istiostate.AuthorizationPolicy{{Namespace: "shop", Name: "web", Targeted: true}}, policy.StatusNonCompliant},
		{"policy with rules allows something", []istiostate.AuthorizationPolicy{{Namespace: "shop", Name: "allow-web", RuleCount: 1}}, policy.StatusNonCompliant},
		{"DENY with no rules denies nothing", []istiostate.AuthorizationPolicy{{Namespace: "shop", Name: "deny", Action: "DENY"}}, policy.StatusNonCompliant},
		{"dry-run allow-nothing is not enforced", []istiostate.AuthorizationPolicy{{Namespace: "shop", Name: "deny-all", DryRun: true}}, policy.StatusNonCompliant},
		{"dry-run mesh-wide allow-nothing is not enforced", []istiostate.AuthorizationPolicy{{Namespace: "istio-system", Name: "deny-all", DryRun: true}}, policy.StatusNonCompliant},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			snap := snapshot(&istiostate.State{AuthorizationPolicies: tt.aps}, nil, nil)
			results, err := AuthzDefaultDeny{}.Evaluate(context.Background(), snap, scopeOf("shop"), nil)
			if err != nil {
				t.Fatal(err)
			}
			expect(t, byTarget(t, results), "Namespace/shop", tt.want)
		})
	}
}

func TestParamValidation(t *testing.T) {
	if err := (MTLSStrict{}).ValidateParams(map[string]any{"rootNamespace": "x"}); err != nil {
		t.Errorf("valid params rejected: %v", err)
	}
	if err := (MTLSStrict{}).ValidateParams(map[string]any{"rootNamespce": "x"}); err == nil {
		t.Error("misspelled param accepted")
	}
	if err := (MTLSStrict{}).ValidateParams(map[string]any{"rootNamespace": 3}); err == nil {
		t.Error("non-string rootNamespace accepted")
	}
	if err := (WorkloadInMesh{}).ValidateParams(map[string]any{"x": 1}); err == nil {
		t.Error("unknown param accepted")
	}
}
