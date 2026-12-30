package llm

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"

	"github.com/nirvanagit/talam/api/v1alpha1"
)

var gvrModelBinding = schema.GroupVersionResource{
	Group: v1alpha1.GroupName, Version: "v1alpha1", Resource: "modelbindings",
}

var regionName = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// BindingResolver watches a ModelBinding custom resource and builds the
// Provider it describes — the Kubernetes-native way to pick which LLM
// talam-server uses, in place of (or on top of) TALAM_LLM_MODEL /
// ANTHROPIC_API_KEY env vars. Poll-based rather than a watch stream to avoid
// pulling in a full informer/controller-runtime dependency for one object.
type BindingResolver struct {
	Dynamic   dynamic.Interface
	Core      kubernetes.Interface
	Namespace string
	Name      string
	Log       *slog.Logger
	// OnChange, if set, is called when the provider, its settings or its key
	// change. Not for the first one found after a start.
	OnChange func()
	// CallsPerDay is the limit where the ModelBinding sets none.
	CallsPerDay int

	mu       sync.Mutex
	current  Provider
	limits   *Limits // nil until they are known
	started  bool    // the first attempt to read the ModelBinding is over
	fallback Provider
}

// NewBindingResolver returns a resolver that falls back to fallback whenever
// no ModelBinding is found — e.g. running outside Kubernetes, or before the
// first binding is created.
func NewBindingResolver(dyn dynamic.Interface, core kubernetes.Interface, namespace, name string, fallback Provider, log *slog.Logger) *BindingResolver {
	return &BindingResolver{Dynamic: dyn, Core: core, Namespace: namespace, Name: name, fallback: fallback, Log: log, CallsPerDay: DefaultCallsPerDay}
}

// Current returns the most recently resolved provider (or the fallback if no
// binding has ever resolved).
func (r *BindingResolver) Current() Provider {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.current != nil {
		return r.current
	}
	return r.fallback
}

// Limits returns how much the LLM may be used, and false until the
// ModelBinding has been read once: acting on a guess could cost money.
func (r *BindingResolver) Limits() (Limits, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case r.limits != nil:
		return *r.limits, true
	case r.Dynamic == nil: // there is no ModelBinding to read
		return Limits{CallsPerDay: r.CallsPerDay}, true
	default:
		return Limits{CallsPerDay: r.CallsPerDay}, false
	}
}

func (r *BindingResolver) setLimits(l Limits) {
	r.mu.Lock()
	changed := r.limits == nil || r.limits.String() != l.String()
	r.limits = &l
	r.mu.Unlock()
	if changed {
		r.Log.Info("LLM limits", "limits", l.String())
	}
}

// Start polls the ModelBinding every interval until ctx is cancelled,
// swapping r.current whenever the binding's resolved provider changes.
func (r *BindingResolver) Start(ctx context.Context, interval time.Duration) {
	r.refresh(ctx)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.refresh(ctx)
		}
	}
}

func (r *BindingResolver) refresh(ctx context.Context) {
	if r.Dynamic == nil {
		return
	}
	u, err := r.Dynamic.Resource(gvrModelBinding).Namespace(r.Namespace).Get(ctx, r.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		r.setLimits(Limits{CallsPerDay: r.CallsPerDay})
		if r.set(nil) {
			r.Log.Warn("ModelBinding not found, reverting to fallback provider", "name", r.Name)
		}
		return
	}
	if err != nil {
		r.Log.Warn("ModelBinding fetch failed, keeping current provider", "err", err)
		r.markStarted()
		return
	}
	// Apart from the provider: a missing Secret must not keep a lower limit
	// from applying.
	if l, err := limitsOf(u, r.CallsPerDay); err == nil {
		r.setLimits(l)
	} else {
		r.Log.Error("ModelBinding's limits can't be used, keeping the current ones; without any, the LLM isn't asked", "err", err)
	}
	p, err := r.build(ctx, u)
	if err != nil {
		r.Log.Error("ModelBinding invalid, keeping current provider", "err", err)
		r.markStarted()
		return
	}
	if r.set(p) {
		r.Log.Info("resolved LLM provider from ModelBinding", "provider", p.Name())
	}
}

// markStarted makes the next provider a change: until then the fallback is in
// use, and calls may have failed because of it.
func (r *BindingResolver) markStarted() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.started = true
}

// settingsOf is what makes two providers the same: everything the ModelBinding
// and its Secret say, but not a client that a provider made for itself.
func settingsOf(p Provider) any {
	if s, ok := p.(interface{ settings() any }); ok {
		return s.settings()
	}
	return p
}

// set reports whether p differs from the current provider, in anything
// including its key. If it doesn't, the current one stays, with its client.
func (r *BindingResolver) set(p Provider) bool {
	r.mu.Lock()
	changed := !reflect.DeepEqual(settingsOf(r.current), settingsOf(p))
	first := !r.started
	if changed {
		r.current = p
	}
	r.started = true
	r.mu.Unlock()
	if changed && !first && r.OnChange != nil {
		r.OnChange()
	}
	return changed
}

func (r *BindingResolver) build(ctx context.Context, u *unstructured.Unstructured) (Provider, error) {
	provider, _, _ := unstructured.NestedString(u.Object, "spec", "provider")
	model, _, _ := unstructured.NestedString(u.Object, "spec", "model")
	baseURL, _, _ := unstructured.NestedString(u.Object, "spec", "baseURL")
	region, _, _ := unstructured.NestedString(u.Object, "spec", "region")
	project, _, _ := unstructured.NestedString(u.Object, "spec", "project")
	secretName, _, _ := unstructured.NestedString(u.Object, "spec", "apiKeySecretRef", "name")
	invalid := func(format string, args ...any) error {
		return fmt.Errorf("ModelBinding %q: provider %s "+format, append([]any{u.GetName(), provider}, args...)...)
	}
	// It becomes part of the host that credentials are sent to.
	if region != "" && !regionName.MatchString(region) {
		return nil, invalid("has an invalid region %q", region)
	}

	switch provider {
	case "", "anthropic":
		key, err := r.secretKey(ctx, u)
		if err != nil {
			return nil, err
		}
		p := NewAnthropic()
		if baseURL != "" {
			// The server's own ANTHROPIC_API_KEY is for Anthropic only.
			p.BaseURL, p.APIKey = baseURL, ""
		}
		if key != "" {
			p.APIKey = key
		}
		if model != "" {
			p.Model = model
		}
		if p.APIKey == "" && baseURL != "" {
			return nil, invalid("needs an apiKeySecretRef that holds a key for its baseURL")
		}
		if p.APIKey == "" {
			return nil, fmt.Errorf("ModelBinding %q: provider anthropic needs apiKeySecretRef or ANTHROPIC_API_KEY", u.GetName())
		}
		return p, nil
	case "openai-compatible":
		key, err := r.secretKey(ctx, u)
		if err != nil {
			return nil, err
		}
		if baseURL == "" {
			return nil, fmt.Errorf("ModelBinding %q: provider openai-compatible requires baseURL", u.GetName())
		}
		return &OpenAICompatible{BaseURL: baseURL, APIKey: key, Model: model}, nil
	case "amazon-bedrock":
		key, err := r.secretKey(ctx, u)
		if err != nil {
			return nil, err
		}
		// Not to be mistaken for "use the role".
		if secretName != "" && key == "" {
			return nil, invalid("finds nothing under apiKeySecretRef's key in Secret %q", secretName)
		}
		if model == "" {
			return nil, invalid("requires model, such as global.anthropic.claude-sonnet-5")
		}
		if region == "" { // EKS sets it with IAM roles for service accounts
			region = os.Getenv("AWS_REGION")
		}
		if region == "" {
			return nil, invalid("requires region")
		}
		return &Bedrock{BedrockSettings: BedrockSettings{Region: region, Model: model, APIKey: key, BaseURL: baseURL}}, nil
	case "google-vertex":
		key, err := r.secretKey(ctx, u)
		if err != nil {
			return nil, err
		}
		if secretName != "" && key == "" {
			return nil, invalid("finds nothing under apiKeySecretRef's key in Secret %q", secretName)
		}
		if model == "" || project == "" {
			return nil, invalid("requires model and project")
		}
		if region == "" {
			region = "global"
		}
		return &Vertex{VertexSettings: VertexSettings{Project: project, Region: region, Model: model, Key: key, BaseURL: baseURL}}, nil
	case "claude-cli":
		return NewClaudeCLI(), nil
	default:
		return nil, fmt.Errorf("ModelBinding %q: unknown provider %q", u.GetName(), provider)
	}
}

func (r *BindingResolver) secretKey(ctx context.Context, u *unstructured.Unstructured) (string, error) {
	name, _, _ := unstructured.NestedString(u.Object, "spec", "apiKeySecretRef", "name")
	key, _, _ := unstructured.NestedString(u.Object, "spec", "apiKeySecretRef", "key")
	if name == "" {
		return "", nil
	}
	if key == "" {
		key = "apiKey"
	}
	if r.Core == nil {
		return "", fmt.Errorf("apiKeySecretRef set but no Kubernetes client available")
	}
	sec, err := r.Core.CoreV1().Secrets(u.GetNamespace()).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return "", fmt.Errorf("fetching secret %s/%s: %w", u.GetNamespace(), name, err)
	}
	// A Secret made with --from-file often ends in a newline.
	return strings.TrimSpace(string(sec.Data[key])), nil
}
