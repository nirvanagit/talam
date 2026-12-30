package operator

import (
	"context"
	"io"
	"log/slog"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	"sigs.k8s.io/yaml"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func newTestTalamAgent(name string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "talam.dev/v1alpha1",
		"kind":       "TalamAgent",
		"metadata":   map[string]any{"name": name, "uid": "uid-" + name},
		"spec": map[string]any{
			"clusterName": name,
			"telltale":    map[string]any{"address": "talam-server:9443", "credentialsSecret": "talam-agent-credentials"},
		},
	}}
}

func newTestReconciler(t *testing.T) (*Reconciler, *fake.Clientset) {
	t.Helper()
	scheme := runtime.NewScheme()
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		gvrTalamAgent: "TalamAgentList",
		gvrMCPServer:  "MCPServerList",
	})
	core := fake.NewSimpleClientset()
	return &Reconciler{Dynamic: dyn, Core: core, Namespace: "talam-system", Log: testLogger()}, core
}

// grants reports whether rules allow verb on resource in group.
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

func TestAgentRBACIsReadOnlyExceptItsOwnStatus(t *testing.T) {
	rec, core := newTestReconciler(t)
	if err := rec.reconcileOne(context.Background(), newTestTalamAgent("kind-local")); err != nil {
		t.Fatalf("reconcileOne failed: %v", err)
	}
	// In its own namespace it may read MCPServers and report on them, and
	// nothing else: no Secrets above all, since other clusters' credentials
	// and the server's can be there.
	roles, err := core.RbacV1().Roles("").List(context.Background(), metav1.ListOptions{})
	if err != nil || len(roles.Items) != 1 {
		t.Fatalf("agent Roles = %+v, %v", roles, err)
	}
	want := []rbacv1.PolicyRule{
		{APIGroups: []string{"talam.dev"}, Resources: []string{"mcpservers"}, Verbs: []string{"get", "list", "watch"}},
		{APIGroups: []string{"talam.dev"}, Resources: []string{"mcpservers/status"}, Verbs: []string{"patch"}},
	}
	if r := roles.Items[0]; r.Namespace != "talam-system" || !reflect.DeepEqual(r.Rules, want) {
		t.Errorf("agent Role in %s grants %+v", r.Namespace, r.Rules)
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
		if slices.Equal(rule.Resources, []string{"talamagents/status"}) {
			// The one write: its own TalamAgent's status, by name.
			if !slices.Equal(rule.Verbs, []string{"patch"}) || !slices.Equal(rule.ResourceNames, []string{"kind-local"}) {
				t.Errorf("status rule too broad: %+v", rule)
			}
			continue
		}
		for _, v := range rule.Verbs {
			if !readOnly[v] {
				t.Errorf("agent ClusterRole rule %v grants %q; it must be read-only (ADR-0007)", rule.Resources, v)
			}
		}
	}
}

func TestAgentDeploymentNeverRunsTwoAgents(t *testing.T) {
	rec, core := newTestReconciler(t)
	if err := rec.reconcileOne(context.Background(), newTestTalamAgent("kind-local")); err != nil {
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

// Deleting a TalamAgent must take its cluster-wide grant with it: every
// object the operator creates is owned by the TalamAgent, so the
// garbage collector removes them.
func TestCreatedObjectsAreOwnedByTalamAgent(t *testing.T) {
	rec, core := newTestReconciler(t)
	if err := rec.reconcileOne(context.Background(), newTestTalamAgent("kind-local")); err != nil {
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
		if len(refs) != 1 || refs[0].Kind != "TalamAgent" || refs[0].Name != "kind-local" || refs[0].UID != "uid-kind-local" {
			t.Errorf("%s owner references = %+v", kind, refs)
		}
	}
}

// The agent gets its Telltale address and credentials from the
// TalamAgent, mounted read-only from the referenced Secret, and runs
// as non-root with a read-only root filesystem.
func TestAgentDeploymentMountsTelltaleCredentials(t *testing.T) {
	rec, core := newTestReconciler(t)
	md := newTestTalamAgent("kind-local")
	_ = unstructured.SetNestedField(md.Object, "talam-server.example", "spec", "telltale", "serverName")
	if err := rec.reconcileOne(context.Background(), md); err != nil {
		t.Fatal(err)
	}
	dep, err := core.AppsV1().Deployments("talam-system").Get(context.Background(), "talam-agent-kind-local", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pod := dep.Spec.Template.Spec
	args := strings.Join(pod.Containers[0].Args, " ")
	for _, want := range []string{"-telltale-address=talam-server:9443", "-telltale-credentials=/etc/talam/telltale", "-telltale-server-name=talam-server.example"} {
		if !strings.Contains(args, want) {
			t.Errorf("args %q missing %q", args, want)
		}
	}
	if len(pod.Volumes) != 1 || pod.Volumes[0].Secret == nil || pod.Volumes[0].Secret.SecretName != "talam-agent-credentials" || *pod.Volumes[0].Secret.DefaultMode != 0o440 {
		t.Fatalf("credentials volume = %+v", pod.Volumes)
	}
	if m := pod.Containers[0].VolumeMounts; len(m) != 1 || !m[0].ReadOnly || m[0].MountPath != "/etc/talam/telltale" {
		t.Fatalf("credentials mount = %+v", m)
	}
	sc := pod.Containers[0].SecurityContext
	if pod.SecurityContext == nil || !*pod.SecurityContext.RunAsNonRoot || sc == nil || !*sc.ReadOnlyRootFilesystem || *sc.AllowPrivilegeEscalation {
		t.Fatalf("agent must run non-root, read-only, without privilege escalation: pod=%+v container=%+v", pod.SecurityContext, sc)
	}
}

// A TalamAgent from v0.1, without spec.telltale, is refused with a
// status message, and no agent that couldn't connect is deployed.
func TestTalamAgentWithoutTelltaleIsRefused(t *testing.T) {
	rec, core := newTestReconciler(t)
	md := newTestTalamAgent("old")
	unstructured.RemoveNestedField(md.Object, "spec", "telltale")
	if _, err := rec.Dynamic.Resource(gvrTalamAgent).Create(context.Background(), md, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	err := rec.reconcileOne(context.Background(), md)
	if err == nil || !strings.Contains(err.Error(), "spec.telltale") {
		t.Fatalf("err = %v, want a spec.telltale error", err)
	}
	if _, err := core.AppsV1().Deployments("talam-system").Get(context.Background(), "talam-agent-old", metav1.GetOptions{}); err == nil {
		t.Fatal("an agent Deployment was created without Telltale settings")
	}
	got, _ := rec.Dynamic.Resource(gvrTalamAgent).Get(context.Background(), "old", metav1.GetOptions{})
	if msg, _, _ := unstructured.NestedString(got.Object, "status", "message"); !strings.Contains(msg, "spec.telltale") {
		t.Fatalf("status.message = %q", msg)
	}
}

// After the MeshDiagnostics to TalamAgent rename, everything a running agent
// needs is still owned by the old object. All of it must be taken over, or deleting the old object would garbage-collect them.
func TestObjectsOwnedByTheOldResourceAreTakenOver(t *testing.T) {
	rec, core := newTestReconciler(t)
	ctx, name, ns := context.Background(), "talam-agent-kind-local", "talam-system"
	old := []metav1.OwnerReference{{APIVersion: "talam.dev/v1alpha1", Kind: "MeshDiagnostics", Name: "kind-local", UID: "old"}}
	meta := metav1.ObjectMeta{Name: name, Labels: map[string]string{managedByLabel: managedByValue}, OwnerReferences: old}
	saMeta := *meta.DeepCopy()
	saMeta.Namespace = ns
	_, _ = core.CoreV1().ServiceAccounts(ns).Create(ctx, &corev1.ServiceAccount{ObjectMeta: saMeta}, metav1.CreateOptions{})
	_, _ = core.RbacV1().ClusterRoleBindings().Create(ctx, &rbacv1.ClusterRoleBinding{ObjectMeta: meta}, metav1.CreateOptions{})
	_, _ = core.RbacV1().ClusterRoles().Create(ctx, &rbacv1.ClusterRole{ObjectMeta: meta}, metav1.CreateOptions{})
	_, _ = core.AppsV1().Deployments(ns).Create(ctx, &appsv1.Deployment{ObjectMeta: saMeta}, metav1.CreateOptions{})
	if err := rec.reconcileOne(ctx, newTestTalamAgent("kind-local")); err != nil {
		t.Fatal(err)
	}
	cr, _ := core.RbacV1().ClusterRoles().Get(ctx, name, metav1.GetOptions{})
	dep, _ := core.AppsV1().Deployments(ns).Get(ctx, name, metav1.GetOptions{})
	sa, _ := core.CoreV1().ServiceAccounts(ns).Get(ctx, name, metav1.GetOptions{})
	b, _ := core.RbacV1().ClusterRoleBindings().Get(ctx, name, metav1.GetOptions{})
	for kind, refs := range map[string][]metav1.OwnerReference{"ServiceAccount": sa.OwnerReferences, "ClusterRoleBinding": b.OwnerReferences,
		"ClusterRole": cr.OwnerReferences, "Deployment": dep.OwnerReferences} {
		if len(refs) != 1 || refs[0].Kind != "TalamAgent" {
			t.Errorf("%s still owned by %+v", kind, refs)
		}
	}
}

func TestObjectsTheOperatorDidNotCreateAreLeftAlone(t *testing.T) {
	rec, core := newTestReconciler(t)
	ctx, ns := context.Background(), "talam-system"
	_, _ = core.CoreV1().ServiceAccounts(ns).Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "talam-agent-kind-local", Namespace: ns}}, metav1.CreateOptions{})
	if err := rec.reconcileOne(ctx, newTestTalamAgent("kind-local")); err == nil {
		t.Fatal("took over a ServiceAccount without the managed-by label")
	}
}

func deployment(t *testing.T, core *fake.Clientset) corev1.PodSpec {
	t.Helper()
	dep, err := core.AppsV1().Deployments("talam-system").Get(context.Background(), "talam-agent-kind-local", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return dep.Spec.Template.Spec
}

func TestToolSettingsReachTheAgent(t *testing.T) {
	for name, c := range map[string]struct {
		tools map[string]any
		want  []string
		not   []string
	}{
		"default":  {nil, nil, []string{"-tools"}},
		"disabled": {map[string]any{"enabled": false, "llmFollowUps": true}, []string{"-tools=false"}, []string{"-tools-llm-follow-ups"}},
		"set": {map[string]any{"namespaces": []any{"a", "b"}, "llmFollowUps": true, "callsPerMinute": int64(5)},
			[]string{"-tools-namespaces=a,b", "-tools-llm-follow-ups", "-tools-calls-per-minute=5"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			rec, core := newTestReconciler(t)
			ta := newTestTalamAgent("kind-local")
			if c.tools != nil {
				_ = unstructured.SetNestedField(ta.Object, c.tools, "spec", "tools")
			}
			if err := rec.reconcileOne(context.Background(), ta); err != nil {
				t.Fatal(err)
			}
			args := deployment(t, core).Containers[0].Args
			for _, w := range c.want {
				if !slices.Contains(args, w) {
					t.Errorf("args %q missing %q", args, w)
				}
			}
			for _, a := range args {
				for _, n := range c.not {
					if strings.HasPrefix(a, n) {
						t.Errorf("unexpected arg %q", a)
					}
				}
			}
		})
	}
}

// An MCPServer's Secret is mounted by name only if it is named for the
// purpose: the namespace also holds cluster tokens and TLS keys.
func TestOnlySecretsNamedForMCPAreMounted(t *testing.T) {
	rec, core := newTestReconciler(t)
	for name, ref := range map[string]map[string]any{
		"prom":  {"name": "talam-mcp-prom", "key": "tok"},
		"kube":  {"name": "talam-mcp-kube"},
		"theft": {"name": "talam-api-tokens"},
		"path":  {"name": "talam-mcp-x", "key": "../../token"},
		"plain": nil,
	} {
		o := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "talam.dev/v1alpha1", "kind": "MCPServer",
			"metadata": map[string]any{"name": name, "namespace": "talam-system"}, "spec": map[string]any{"endpoint": "http://x"}}}
		if ref != nil {
			_ = unstructured.SetNestedField(o.Object, ref, "spec", "authSecretRef")
		}
		if _, err := rec.Dynamic.Resource(gvrMCPServer).Namespace("talam-system").Create(context.Background(), o, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := rec.reconcileOne(context.Background(), newTestTalamAgent("kind-local")); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, v := range deployment(t, core).Volumes {
		if v.Projected == nil {
			continue
		}
		for _, src := range v.Projected.Sources {
			if !*src.Secret.Optional {
				t.Error("a missing Secret would keep the agent from starting")
			}
			got = append(got, src.Secret.Name+"/"+src.Secret.Items[0].Key+" at "+src.Secret.Items[0].Path)
		}
	}
	if want := []string{"talam-mcp-kube/token at kube/token", "talam-mcp-prom/tok at prom/token"}; !slices.Equal(got, want) {
		t.Errorf("mounted %v, want %v", got, want)
	}
}

// Only a running agent updates its conditions, so when it isn't running the
// operator must take back "Connected".
func TestConnectedIsUnknownWhileTheAgentIsNotRunning(t *testing.T) {
	rec, _ := newTestReconciler(t)
	ctx, ta := context.Background(), newTestTalamAgent("kind-local")
	_ = unstructured.SetNestedSlice(ta.Object, []any{
		map[string]any{"type": "Connected", "status": "True", "reason": "StreamOpen", "lastTransitionTime": "2026-01-01T00:00:00Z"},
		map[string]any{"type": "Superseded", "status": "False", "reason": "OnlyAgent", "lastTransitionTime": "2026-01-01T00:00:00Z"},
	}, "status", "conditions")
	if _, err := rec.Dynamic.Resource(gvrTalamAgent).Create(ctx, ta, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	status := func() (connected, superseded any) {
		o, err := rec.Dynamic.Resource(gvrTalamAgent).Get(ctx, "kind-local", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		c, _, _ := unstructured.NestedSlice(o.Object, "status", "conditions")
		return c[0].(map[string]any)["status"], c[1].(map[string]any)["status"]
	}
	if err := rec.updateStatus(ctx, ta, true); err != nil {
		t.Fatal(err)
	}
	if c, _ := status(); c != "True" {
		t.Errorf("Connected = %v with a healthy agent", c)
	}
	if err := rec.updateStatus(ctx, ta, false); err != nil {
		t.Fatal(err)
	}
	if c, s := status(); c != "Unknown" || s != "False" {
		t.Errorf("Connected = %v, Superseded = %v without a running agent", c, s)
	}
}

// Reading the mesh's traffic counts is the cluster owner's choice.
func TestTelemetryIsOffUnlessTurnedOn(t *testing.T) {
	for _, on := range []bool{false, true} {
		rec, core := newTestReconciler(t)
		ta := newTestTalamAgent("kind-local")
		if on {
			_ = unstructured.SetNestedField(ta.Object, true, "spec", "telemetry", "enabled")
		}
		if err := rec.reconcileOne(context.Background(), ta); err != nil {
			t.Fatal(err)
		}
		if got := slices.Contains(deployment(t, core).Containers[0].Args, "-telemetry"); got != on {
			t.Errorf("enabled = %t: flag set = %t", on, got)
		}
	}
}

func TestScanScheduleReachesTheAgent(t *testing.T) {
	ctx := context.Background()
	rec, core := newTestReconciler(t)
	ta := newTestTalamAgent("kind-local")
	if _, err := rec.Dynamic.Resource(gvrTalamAgent).Create(ctx, ta, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	// What an object from an older release holds, which must change nothing.
	_ = unstructured.SetNestedField(ta.Object, "5m", "spec", "scanInterval")
	if err := rec.reconcileOne(ctx, ta); err != nil {
		t.Fatal(err)
	}
	for _, a := range deployment(t, core).Containers[0].Args {
		if strings.Contains(a, "scan") || strings.Contains(a, "schedule") {
			t.Errorf("without a schedule: %s", a)
		}
	}
	_ = unstructured.SetNestedStringMap(ta.Object, map[string]string{"schedule": "0 6 * * 1-5", "timeZone": "Europe/Berlin"}, "spec", "scan")
	if err := rec.reconcileOne(ctx, ta); err != nil {
		t.Fatal(err)
	}
	good := deployment(t, core).Containers[0].Args
	if !slices.Contains(good, "-scan-schedule=0 6 * * 1-5") || !slices.Contains(good, "-schedule-time-zone=Europe/Berlin") {
		t.Errorf("args = %q", good)
	}
	// A mistake is reported, and the running agent left as it is.
	for _, bad := range []map[string]string{{"schedule": "at noon"}, {"schedule": "1s"}, {"timeZone": "Europe/Berlin"}} {
		_ = unstructured.SetNestedStringMap(ta.Object, bad, "spec", "scan")
		if err := rec.reconcileOne(ctx, ta); err == nil {
			t.Errorf("%v was accepted", bad)
		}
		got, _ := rec.Dynamic.Resource(gvrTalamAgent).Get(ctx, "kind-local", metav1.GetOptions{})
		if msg, _, _ := unstructured.NestedString(got.Object, "status", "message"); !strings.Contains(msg, "spec.scan") {
			t.Errorf("%v: status.message = %q", bad, msg)
		}
		if !slices.Equal(deployment(t, core).Containers[0].Args, good) {
			t.Errorf("%v changed the running agent", bad)
		}
	}
}

func TestWhichAgentImageRuns(t *testing.T) {
	const pinned = "ghcr.io/nirvanagit/talam-agent:v9@sha256:abc"
	for name, c := range map[string]struct{ flag, spec, want string }{
		"the operator's, by digest":    {pinned, "", pinned},
		"the TalamAgent's choice wins": {pinned, "mine:1", "mine:1"},
		"an operator without the flag": {"", "", "talam-agent:local"},
	} {
		rec, core := newTestReconciler(t)
		rec.AgentImage = c.flag
		ta := newTestTalamAgent("kind-local")
		if c.spec != "" {
			_ = unstructured.SetNestedField(ta.Object, c.spec, "spec", "agentImage")
		}
		if err := rec.reconcileOne(context.Background(), ta); err != nil {
			t.Fatal(err)
		}
		if got := deployment(t, core).Containers[0].Image; got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

// The fields that never did anything are still accepted. Setting one is
// mentioned, but not the defaults that older CRDs wrote into every object.
func TestIgnoredFieldsAreMentioned(t *testing.T) {
	ctx := context.Background()
	rec, _ := newTestReconciler(t)
	ta := newTestTalamAgent("kind-local")
	for f, v := range map[string]any{"meshBackend": "istio", "scanInterval": "5m", "upgradePolicy": "manual"} {
		_ = unstructured.SetNestedField(ta.Object, v, "spec", f)
	}
	agents := rec.Dynamic.Resource(gvrTalamAgent)
	if _, err := agents.Create(ctx, ta, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	message := func() string {
		if err := rec.updateStatus(ctx, ta, true); err != nil {
			t.Fatal(err)
		}
		o, err := agents.Get(ctx, "kind-local", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		m, _, _ := unstructured.NestedString(o.Object, "status", "message")
		return m
	}
	if m := message(); m != "" {
		t.Errorf("old defaults: %q", m)
	}
	_ = unstructured.SetNestedStringSlice(ta.Object, []string{"x"}, "spec", "analyzers", "disabled")
	_ = unstructured.SetNestedField(ta.Object, "auto-patch", "spec", "upgradePolicy")
	if _, err := agents.Update(ctx, ta, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if m := message(); !strings.Contains(m, "spec.analyzers, spec.upgradePolicy (") {
		t.Errorf("message = %q", m)
	}
}

// Kubernetes refuses to let the operator grant what it doesn't hold itself.
func TestOperatorHoldsWhatItGrantsTheAgent(t *testing.T) {
	file, err := os.ReadFile("../../deploy/operator/rbac.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var held []rbacv1.PolicyRule
	for _, doc := range strings.Split(string(file), "\n---\n") {
		var role rbacv1.ClusterRole
		if err := yaml.Unmarshal([]byte(doc), &role); err != nil {
			t.Fatal(err)
		}
		if role.Kind == "ClusterRole" {
			held = append(held, role.Rules...)
		}
	}
	rec, core := newTestReconciler(t)
	if err := rec.reconcileOne(context.Background(), newTestTalamAgent("kind-local")); err != nil {
		t.Fatal(err)
	}
	agent, err := core.RbacV1().ClusterRoles().Get(context.Background(), "talam-agent-kind-local", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range agent.Rules {
		for _, group := range rule.APIGroups {
			for _, resource := range rule.Resources {
				for _, verb := range rule.Verbs {
					if !grants(held, group, resource, verb) {
						t.Errorf("deploy/operator/rbac.yaml lacks %s on %s/%s", verb, group, resource)
					}
				}
			}
		}
	}
}
