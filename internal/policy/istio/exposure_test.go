package istio

import (
	"context"
	"strings"
	"testing"

	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/nirvanagit/talam/internal/istiostate"
	"github.com/nirvanagit/talam/pkg/mesh"
	"github.com/nirvanagit/talam/pkg/policy"
)

func deployed(ns, name string, annotations map[string]string) mesh.Pod {
	return mesh.Pod{Namespace: ns, Name: name + "-1", OwnerKind: "Deployment", OwnerName: name, Phase: "Running",
		Labels: map[string]string{"app": name}, Containers: []string{"app", "istio-proxy"}, CaptureAnnotations: annotations}
}

func egressPolicy(ns, app string, rules ...networkingv1.NetworkPolicyEgressRule) networkingv1.NetworkPolicy {
	return networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "egress"}, Spec: networkingv1.NetworkPolicySpec{
		PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": app}},
		PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress}, Egress: rules}}
}

func TestEgressAndMetadata(t *testing.T) {
	block := &networkingv1.IPBlock{CIDR: "0.0.0.0/0", Except: []string{"169.254.169.254/32"}}
	snap := snapshot(&istiostate.State{}, []mesh.Namespace{{Name: "shop"}, {Name: "data"}, {Name: "empty"}},
		[]mesh.Pod{deployed("shop", "web", nil), deployed("shop", "cart", nil), deployed("data", "db", nil)})
	snap.Core.NetworkPolicies = []networkingv1.NetworkPolicy{egressPolicy("data", "db"),
		egressPolicy("shop", "cart", networkingv1.NetworkPolicyEgressRule{To: []networkingv1.NetworkPolicyPeer{{IPBlock: block}}})}
	scope := scopeOf("shop", "data", "empty")

	results, err := EgressRestricted{}.Evaluate(context.Background(), snap, scope, nil)
	if err != nil || len(results) != 3 {
		t.Fatal(err, results)
	}
	got := byTarget(t, results)
	expect(t, got, "Deployment/web", policy.StatusNonCompliant)
	expect(t, got, "Deployment/cart", policy.StatusNonCompliant)
	expect(t, got, "Namespace/data", policy.StatusCompliant)

	results, err = MetadataBlocked{}.Evaluate(context.Background(), snap, scope, nil)
	if err != nil || len(results) != 2 {
		t.Fatal(err, results)
	}
	got = byTarget(t, results)
	expect(t, got, "Deployment/web", policy.StatusNonCompliant)
	expect(t, got, "Namespace/data", policy.StatusCompliant)

	// A policy talam can't read makes the check fail, not pass.
	snap.Core.NetworkPolicies[0].Spec.PodSelector.MatchExpressions = []metav1.LabelSelectorRequirement{{Key: "x", Operator: "Nonsense"}}
	if _, err := (EgressRestricted{}).Evaluate(context.Background(), snap, scope, nil); err == nil {
		t.Error("no error for an unreadable NetworkPolicy")
	}
}

func TestProxyNoBypass(t *testing.T) {
	snap := snapshot(&istiostate.State{}, []mesh.Namespace{{Name: "shop"}, {Name: "data"}}, []mesh.Pod{
		deployed("shop", "web", map[string]string{"excludeOutboundPorts": "443", "excludeInboundPorts": ""}),
		deployed("shop", "listed", map[string]string{"includeOutboundIPRanges": "10.0.0.0/8"}),
		deployed("shop", "all", map[string]string{"includeInboundPorts": "*", "kubevirtInterfaces": "x"}),
		deployed("data", "db", nil),
	})
	results, err := ProxyNoBypass{}.Evaluate(context.Background(), snap, scopeOf("shop", "data"), nil)
	if err != nil || len(results) != 3 {
		t.Fatal(err, results)
	}
	got := byTarget(t, results)
	expect(t, got, "Deployment/web", policy.StatusNonCompliant)
	expect(t, got, "Deployment/listed", policy.StatusNonCompliant)
	expect(t, got, "Namespace/data", policy.StatusCompliant)
	if m := got["Deployment/web"].Message; !strings.Contains(m, `excludeOutboundPorts: "443"`) || strings.Contains(m, "excludeInboundPorts") {
		t.Errorf("message = %q", m)
	}
}

func TestAuthzNoAllowAll(t *testing.T) {
	rule := func(s istiostate.AuthzSource) []istiostate.AuthzRule {
		return []istiostate.AuthzRule{{From: []istiostate.AuthzSource{s}}}
	}
	st := &istiostate.State{AuthorizationPolicies: []istiostate.AuthorizationPolicy{
		{Namespace: "shop", Name: "everyone", MatchesAll: true, RuleCount: 1},
		{Namespace: "shop", Name: "dry-run", MatchesAll: true, DryRun: true},
		{Namespace: "shop", Name: "deny", MatchesAll: true, Action: "DENY"},
		{Namespace: "shop", Name: "any-workload", Rules: rule(istiostate.AuthzSource{Principals: []string{"*"}})},
		{Namespace: "shop", Name: "any-of-one-namespace", Rules: rule(istiostate.AuthzSource{Principals: []string{"*"}, Namespaces: []string{"shop"}})},
		{Namespace: "shop", Name: "any-but", Rules: rule(istiostate.AuthzSource{Principals: []string{"*"}, NotNamespaces: []string{"x"}})},
		{Namespace: "shop", Name: "token-only", Rules: rule(istiostate.AuthzSource{HTTPOnly: []string{"from.source.requestPrincipals"}})},
		{Namespace: "shop", Name: "health", Rules: []istiostate.AuthzRule{{HTTPOnly: []string{"to.operation.paths"}, To: []istiostate.PortCondition{{}}}}},
		{Namespace: "data", Name: "nothing"},
		{Namespace: "mixed", Name: "token-or-any", Rules: []istiostate.AuthzRule{{HTTPOnly: []string{"from.source.requestPrincipals"},
			From: []istiostate.AuthzSource{{HTTPOnly: []string{"from.source.requestPrincipals"}}, {Principals: []string{"*"}}}}}},
	}}
	results, err := AuthzNoAllowAll{}.Evaluate(context.Background(), snapshot(st, nil, nil), scopeOf("shop", "data", "mixed"), nil)
	if err != nil || len(results) != 4 {
		t.Fatal(err, results)
	}
	got := byTarget(t, results)
	expect(t, got, "AuthorizationPolicy/everyone", policy.StatusNonCompliant)
	expect(t, got, "AuthorizationPolicy/any-workload", policy.StatusNonCompliant)
	expect(t, got, "AuthorizationPolicy/token-or-any", policy.StatusNonCompliant)
	expect(t, got, "Namespace/data", policy.StatusCompliant)
}

func TestAuthzAllowAllForTheWholeMesh(t *testing.T) {
	st := &istiostate.State{AuthorizationPolicies: []istiostate.AuthorizationPolicy{
		{Namespace: "istio-system", Name: "everyone", MatchesAll: true, Selector: map[string]string{"app": "web"}},
	}}
	snap := snapshot(st, nil, []mesh.Pod{deployed("shop", "web", nil), deployed("data", "db", nil)})
	results, err := AuthzNoAllowAll{}.Evaluate(context.Background(), snap, scopeOf("shop", "data"), nil)
	if err != nil {
		t.Fatal(err)
	}
	got := byTarget(t, results)
	expect(t, got, "Namespace/shop", policy.StatusNonCompliant)
	expect(t, got, "Namespace/data", policy.StatusCompliant)
}

// A policy whose scope includes a system namespace must not skip it.
func TestWorkloadChecksCoverSystemNamespaces(t *testing.T) {
	snap := snapshot(&istiostate.State{}, nil, []mesh.Pod{
		deployed("kube-system", "dns", nil),
		deployed("istio-system", "gw", map[string]string{"sidecar.istio.io/interceptionMode": "NONE"}),
	})
	scope := scopeOf("kube-system", "istio-system")
	results, err := EgressRestricted{}.Evaluate(context.Background(), snap, scope, nil)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, byTarget(t, results), "Deployment/dns", policy.StatusNonCompliant)
	if results, err = (ProxyNoBypass{}).Evaluate(context.Background(), snap, scope, nil); err != nil {
		t.Fatal(err)
	}
	expect(t, byTarget(t, results), "Deployment/gw", policy.StatusNonCompliant)
	expect(t, byTarget(t, results), "Namespace/kube-system", policy.StatusCompliant)
}
