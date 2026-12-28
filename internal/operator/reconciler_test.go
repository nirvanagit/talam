package operator

import (
	"context"
	"io"
	"log/slog"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func newTestMeshDiagnostics(name string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "talam.dev/v1alpha1",
		"kind":       "MeshDiagnostics",
		"metadata":   map[string]any{"name": name, "uid": "uid-" + name},
		"spec":       map[string]any{"serverEndpoint": "http://talam-server:8443", "clusterName": name},
	}}
}

func newTestReconciler(t *testing.T) (*Reconciler, *fake.Clientset) {
	t.Helper()
	scheme := runtime.NewScheme()
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		gvrMeshDiagnostics: "MeshDiagnosticsList",
	})
	core := fake.NewSimpleClientset()
	return &Reconciler{Dynamic: dyn, Core: core, Namespace: "talam-system", Log: testLogger()}, core
}

// grants a set of (group, resource, verb) tuples a set of rbacv1.PolicyRule
// covers — used to assert the agent RBAC this operator creates actually
// includes what internal/agent's CRD Sync / ResolutionReconciler /
// IncidentReconciler call, per ADR-0005. A drift here manifests at runtime
// as a "forbidden" error, which is easy to miss without this check — see PR
// history for the RBAC gap this test was added to catch.
func grants(rules []rbacv1.PolicyRule, group, resource, verb string) bool {
	for _, r := range rules {
		hasGroup, hasResource, hasVerb := false, false, false
		for _, g := range r.APIGroups {
			if g == group {
				hasGroup = true
			}
		}
		for _, res := range r.Resources {
			if res == resource || res == "*" {
				hasResource = true
			}
		}
		for _, v := range r.Verbs {
			if v == verb {
				hasVerb = true
			}
		}
		if hasGroup && hasResource && hasVerb {
			return true
		}
	}
	return false
}

func TestEnsureRBACGrantsWhatCRDSyncAndReconcilersNeed(t *testing.T) {
	rec, core := newTestReconciler(t)
	if err := rec.reconcileOne(context.Background(), newTestMeshDiagnostics("kind-local")); err != nil {
		t.Fatalf("reconcileOne failed: %v", err)
	}

	// The agent Role, namespaced in talam-system — everything CRDSync (spec
	// updates, create) and the two reconcilers (status patches) call.
	role, err := core.RbacV1().Roles("talam-system").Get(context.Background(), "talam-agent-kind-local", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("agent Role not created: %v", err)
	}
	needed := []struct{ group, resource, verb string }{
		{"talam.dev", "meshincidents", "get"},
		{"talam.dev", "meshincidents", "create"},
		{"talam.dev", "meshincidents", "update"},
		{"talam.dev", "meshincidents", "patch"},
		{"talam.dev", "meshresolutions", "get"},
		{"talam.dev", "meshresolutions", "create"},
		{"talam.dev", "meshresolutions", "update"},
		{"talam.dev", "meshresolutions", "patch"},
		{"talam.dev", "meshincidents/status", "patch"},
		{"talam.dev", "meshresolutions/status", "patch"},
	}
	for _, n := range needed {
		if !grants(role.Rules, n.group, n.resource, n.verb) {
			t.Errorf("agent Role missing grant: apiGroup=%q resource=%q verb=%q", n.group, n.resource, n.verb)
		}
	}

	// The agent ClusterRole — Istio access the scan path (internal/agent/engine.go)
	// reads from, read-only only: talam-agent never applies a remediation
	// itself (ADR-0007), so it must never hold a write verb on a mesh resource.
	cr, err := core.RbacV1().ClusterRoles().Get(context.Background(), "talam-agent-kind-local", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("agent ClusterRole not created: %v", err)
	}
	for _, n := range []struct{ group, resource, verb string }{
		{"networking.istio.io", "destinationrules", "get"},
		{"networking.istio.io", "destinationrules", "watch"},
		{"", "pods", "get"},
	} {
		if !grants(cr.Rules, n.group, n.resource, n.verb) {
			t.Errorf("agent ClusterRole missing grant: apiGroup=%q resource=%q verb=%q", n.group, n.resource, n.verb)
		}
	}
	// ADR-0007's invariant, stated directly: every cluster-wide rule is
	// read-only. Checking each rule (not one resource) keeps this correct as
	// rules are added, and catches write verbs, "*", escalate and bind alike.
	readOnly := map[string]bool{"get": true, "list": true, "watch": true}
	for _, rule := range cr.Rules {
		for _, v := range rule.Verbs {
			if !readOnly[v] {
				t.Errorf("agent ClusterRole rule %v grants %q; it must be read-only (ADR-0007)", rule.Resources, v)
			}
		}
	}
}

func TestAgentDeploymentNeverRunsTwoAgents(t *testing.T) {
	rec, core := newTestReconciler(t)
	if err := rec.reconcileOne(context.Background(), newTestMeshDiagnostics("kind-local")); err != nil {
		t.Fatalf("reconcileOne failed: %v", err)
	}
	dep, err := core.AppsV1().Deployments("talam-system").Get(context.Background(), "talam-agent-kind-local", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// Each agent reports the cluster's full state, so two at once (as a
	// rolling update briefly runs) would race each other.
	if dep.Spec.Strategy.Type != appsv1.RecreateDeploymentStrategyType || *dep.Spec.Replicas != 1 {
		t.Fatalf("agent must run as one replica with the Recreate strategy, got %s x%d", dep.Spec.Strategy.Type, *dep.Spec.Replicas)
	}
}

// Deleting a MeshDiagnostics must take its cluster-wide grant with it: every
// object the operator creates is owned by the MeshDiagnostics, so the
// garbage collector removes them.
func TestCreatedObjectsAreOwnedByMeshDiagnostics(t *testing.T) {
	rec, core := newTestReconciler(t)
	if err := rec.reconcileOne(context.Background(), newTestMeshDiagnostics("kind-local")); err != nil {
		t.Fatal(err)
	}
	ctx, name, ns := context.Background(), "talam-agent-kind-local", "talam-system"
	objs := map[string]func() (metav1.Object, error){
		"ServiceAccount": func() (metav1.Object, error) {
			return core.CoreV1().ServiceAccounts(ns).Get(ctx, name, metav1.GetOptions{})
		},
		"ClusterRole": func() (metav1.Object, error) { return core.RbacV1().ClusterRoles().Get(ctx, name, metav1.GetOptions{}) },
		"ClusterRoleBinding": func() (metav1.Object, error) {
			return core.RbacV1().ClusterRoleBindings().Get(ctx, name, metav1.GetOptions{})
		},
		"Role": func() (metav1.Object, error) { return core.RbacV1().Roles(ns).Get(ctx, name, metav1.GetOptions{}) },
		"RoleBinding": func() (metav1.Object, error) {
			return core.RbacV1().RoleBindings(ns).Get(ctx, name, metav1.GetOptions{})
		},
		"Deployment": func() (metav1.Object, error) {
			return core.AppsV1().Deployments(ns).Get(ctx, name, metav1.GetOptions{})
		},
	}
	for kind, get := range objs {
		o, err := get()
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		refs := o.GetOwnerReferences()
		if len(refs) != 1 || refs[0].Kind != "MeshDiagnostics" || refs[0].Name != "kind-local" || refs[0].UID != "uid-kind-local" {
			t.Errorf("%s owner references = %+v", kind, refs)
		}
	}
}
