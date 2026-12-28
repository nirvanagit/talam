package agent

import (
	"context"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
)

func TestStatusConditionsFollowTheConnection(t *testing.T) {
	obj := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "talam.dev/v1alpha1", "kind": "TalamAgent",
		"metadata": map[string]any{"name": "c1"}, "status": map[string]any{"agentHealthy": true}}}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{gvrTalamAgent: "TalamAgentList"}, obj)
	var st ClientState
	r := &StatusReporter{Dynamic: dyn, Name: "c1", State: func() ClientState { return st }, Log: testLogger()}
	check := func(want string) {
		t.Helper()
		if err := r.sync(context.Background()); err != nil {
			t.Fatal(err)
		}
		got, _ := dyn.Resource(gvrTalamAgent).Get(context.Background(), "c1", metav1.GetOptions{})
		var parts []string
		conds := readConditions(got)
		for _, typ := range []string{"Connected", "Superseded", "ReportsAccepted"} {
			parts = append(parts, string(conds[typ].Status)+"/"+conds[typ].Reason)
		}
		if s := strings.Join(parts, " "); s != want {
			t.Errorf("conditions = %s, want %s", s, want)
		}
		if h, _, _ := unstructured.NestedBool(got.Object, "status", "agentHealthy"); !h {
			t.Error("the operator's status field was lost")
		}
	}
	st = ClientState{Connected: true, Cluster: "c1"}
	check("True/StreamOpen False/OnlyAgent True/NoneRefused")
	n := len(dyn.Actions())
	if err := r.sync(context.Background()); err != nil || len(dyn.Actions()) != n {
		t.Error("wrote an unchanged status")
	}
	st.Refused = "findings v1: too large"
	check("True/StreamOpen False/OnlyAgent False/Refused")
	st = ClientState{LastError: "superseded", SupersededUntil: time.Now().Add(time.Minute)}
	check("False/Superseded True/TokenInUse True/NoneRefused")
	st = ClientState{LastError: "Unauthenticated: invalid token"}
	check("False/Disconnected False/OnlyAgent True/NoneRefused")

	// The operator marked the connection Unknown while it couldn't see this
	// agent, which kept running: the agent corrects it at its next reread.
	st = ClientState{Connected: true, Cluster: "c1"}
	check("True/StreamOpen False/OnlyAgent True/NoneRefused")
	got, _ := dyn.Resource(gvrTalamAgent).Get(context.Background(), "c1", metav1.GetOptions{})
	conds, _, _ := unstructured.NestedSlice(got.Object, "status", "conditions")
	conds[0].(map[string]any)["status"] = "Unknown"
	_ = unstructured.SetNestedSlice(got.Object, conds, "status", "conditions")
	if _, err := dyn.Resource(gvrTalamAgent).Update(context.Background(), got, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	r.readAt = time.Now().Add(-rereadStatus - time.Second)
	check("True/StreamOpen False/OnlyAgent True/NoneRefused")
}
