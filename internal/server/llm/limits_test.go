package llm

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestLimitsComeFromTheModelBinding(t *testing.T) {
	ctx := context.Background()
	// Its Secret is missing: the limits must apply all the same.
	binding := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": gvrModelBinding.GroupVersion().String(), "kind": "ModelBinding",
		"metadata": map[string]any{"namespace": "ns", "name": "default"},
		"spec":     map[string]any{"provider": "anthropic", "apiKeySecretRef": map[string]any{"name": "missing"}},
	}}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{gvrModelBinding: "ModelBindingList"}, binding)
	down := true
	dyn.PrependReactor("get", "modelbindings", func(k8stesting.Action) (bool, runtime.Object, error) {
		return down, nil, errors.New("unreachable")
	})
	r := NewBindingResolver(nil, fake.NewClientset(), "ns", "default", &Anthropic{}, slog.New(slog.DiscardHandler))
	if l, known := r.Limits(); !known || l.CallsPerDay != DefaultCallsPerDay {
		t.Errorf("without Kubernetes: %v, %t", l, known)
	}
	r.Dynamic = dyn
	want := func(what string, spec map[string]any, known bool, text string) {
		t.Helper()
		if spec != nil {
			spec["provider"] = "anthropic"
			b := binding.DeepCopy()
			b.Object["spec"] = spec
			if _, err := dyn.Resource(gvrModelBinding).Namespace("ns").Update(ctx, b, metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
		}
		r.refresh(ctx)
		if l, ok := r.Limits(); ok != known || l.String() != text {
			t.Errorf("%s: %q, known %t; want %q, %t", what, l, ok, text, known)
		}
	}
	want("not read yet", nil, false, "100 calls a day (UTC), at once")
	down = false
	want("invalid from the start", map[string]any{"schedule": "daily"}, false, "100 calls a day (UTC), at once")
	want("not set", map[string]any{}, true, "100 calls a day (UTC), at once")
	want("set", map[string]any{"callsPerDay": int64(7), "schedule": "0 6 * * *", "timeZone": "Asia/Kolkata"}, true, `7 calls a day, at "0 6 * * *" (Asia/Kolkata)`)
	want("invalid later", map[string]any{"schedule": "0 6 * *"}, true, `7 calls a day, at "0 6 * * *" (Asia/Kolkata)`)
	want("an interval", map[string]any{"schedule": "6h"}, true, `7 calls a day, at "0 6 * * *" (Asia/Kolkata)`)
	want("none", map[string]any{"callsPerDay": int64(0)}, true, "0 calls a day (UTC), at once")
	if err := dyn.Resource(gvrModelBinding).Namespace("ns").Delete(ctx, "default", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	r.CallsPerDay = 5
	want("deleted", nil, true, "5 calls a day (UTC), at once")
}

func TestLimitsDay(t *testing.T) {
	zone, _ := time.LoadLocation("Asia/Kolkata")
	l := Limits{Zone: zone}
	at := time.Date(2026, 12, 30, 20, 0, 0, 0, time.UTC) // 01:30 on the 31st there
	if l.Day(at) != "2026-12-31" || !l.NextDay(at).Equal(time.Date(2026, 12, 31, 18, 30, 0, 0, time.UTC)) {
		t.Errorf("day %s, next %s", l.Day(at), l.NextDay(at).UTC())
	}
}

func TestBudgetIsAskedBeforeEveryCall(t *testing.T) {
	calls, leaves := 0, []int{}
	g := &Gateway{
		ProviderFunc: func() Provider { calls++; return &fakeProvider{response: "x"} },
		Budget:       func(leave int) error { leaves = append(leaves, leave); return ErrLimit },
	}
	ctx, inc := context.Background(), testIncident()
	_, e1 := g.Explain(ctx, inc)
	_, e2 := g.Propose(ctx, inc, "x")
	_, e3 := g.PlanToolCall(ctx, inc, nil, nil, 1)
	for _, err := range []error{e1, e2, e3} {
		if !errors.Is(err, ErrLimit) {
			t.Errorf("err = %v", err)
		}
	}
	if len(leaves) != 3 || leaves[2] != 2 {
		t.Errorf("leaves = %v", leaves)
	}
	// A call that sends nothing costs nothing.
	g.ProviderFunc = func() Provider { return &Anthropic{} }
	if _, err := g.Explain(ctx, inc); errors.Is(err, ErrLimit) || len(leaves) != 3 {
		t.Errorf("err = %v, asked %d times", err, len(leaves))
	}
}
