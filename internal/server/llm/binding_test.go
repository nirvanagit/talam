package llm

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// Failed explanations are retried when the provider changes, so a new key for
// the same model has to count, and an unchanged binding must not.
func TestBindingResolverReportsChanges(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "")
	ctx := context.Background()
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "key"}, Data: map[string][]byte{"apiKey": []byte("bad")}}
	core := fake.NewClientset(secret)
	binding := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": gvrModelBinding.GroupVersion().String(), "kind": "ModelBinding",
		"metadata": map[string]any{"namespace": "ns", "name": "default"},
		"spec":     map[string]any{"provider": "anthropic", "model": "m", "apiKeySecretRef": map[string]any{"name": "key"}},
	}}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{gvrModelBinding: "ModelBindingList"}, binding)
	r := NewBindingResolver(dyn, core, "ns", "default", &Anthropic{Model: "fallback"}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	changes := 0
	r.OnChange = func() { changes++ }
	step := func(what string, want int, wantName string) {
		t.Helper()
		r.refresh(ctx)
		if changes != want || r.Current().Name() != wantName {
			t.Fatalf("%s: changes = %d, provider = %s; want %d, %s", what, changes, r.Current().Name(), want, wantName)
		}
	}

	step("first read", 0, "anthropic:m")
	step("unchanged", 0, "anthropic:m")
	secret.Data["apiKey"] = []byte("good")
	if _, err := core.CoreV1().Secrets("ns").Update(ctx, secret, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	step("new key", 1, "anthropic:m")
	step("unchanged again", 1, "anthropic:m")
	secret.Data["apiKey"] = []byte("good\n")
	if _, err := core.CoreV1().Secrets("ns").Update(ctx, secret, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	step("same key with a newline", 1, "anthropic:m")
	if err := dyn.Resource(gvrModelBinding).Namespace("ns").Delete(ctx, "default", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	step("deleted", 2, "anthropic:fallback")
}

// Until the binding can be read, calls go to the fallback and may fail.
func TestBindingReadAfterFailedReadsIsAChange(t *testing.T) {
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{gvrModelBinding: "ModelBindingList"},
		&unstructured.Unstructured{Object: map[string]any{
			"apiVersion": gvrModelBinding.GroupVersion().String(), "kind": "ModelBinding",
			"metadata": map[string]any{"namespace": "ns", "name": "default"},
			"spec":     map[string]any{"provider": "openai-compatible", "model": "m", "baseURL": "http://llm"},
		}})
	denied := true
	dyn.PrependReactor("get", "modelbindings", func(k8stesting.Action) (bool, runtime.Object, error) {
		return denied, nil, errors.New("forbidden")
	})
	r := NewBindingResolver(dyn, fake.NewClientset(), "ns", "default", &Anthropic{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	changes := 0
	r.OnChange = func() { changes++ }
	r.refresh(context.Background())
	denied = false
	r.refresh(context.Background())
	if changes != 1 {
		t.Errorf("changes = %d, want 1", changes)
	}
}
