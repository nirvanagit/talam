package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	"github.com/nirvanagit/talam/pkg/mesh"
	"github.com/nirvanagit/talam/pkg/policy"
)

var gvrTalamPolicy = schema.GroupVersionResource{Group: "talam.dev", Version: "v1alpha1", Resource: "talampolicies"}

// PolicyRegistry holds the fleet's policies (ADR-0011), read from TalamPolicy
// objects in the server's namespace. Poll-based, like the ModelBinding and
// MCPServer readers. A policy that fails validation is left out of every
// policy set and listed in Invalid, so one bad object can't stop the rest.
type PolicyRegistry struct {
	Dynamic   dynamic.Interface
	Namespace string
	Log       *slog.Logger

	mu       sync.RWMutex
	policies []policy.Policy
	invalid  map[string]string // policy name -> why it was rejected
}

func NewPolicyRegistry(dyn dynamic.Interface, namespace string, log *slog.Logger) *PolicyRegistry {
	return &PolicyRegistry{Dynamic: dyn, Namespace: namespace, Log: log, invalid: map[string]string{}}
}

// Set replaces the policies directly; used by tests and by servers running
// without Kubernetes access.
func (r *PolicyRegistry) Set(policies []policy.Policy) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.policies = append([]policy.Policy(nil), policies...)
	r.invalid = map[string]string{}
}

// SetFor returns the policy set that applies to cluster.
func (r *PolicyRegistry) SetFor(cluster string) policy.PolicySet {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []policy.Policy
	for _, p := range r.policies {
		if p.Clusters.Matches(cluster) {
			out = append(out, p)
		}
	}
	return policy.NewPolicySet(out)
}

// PolicyList is the admin view of every policy the server knows about.
type PolicyList struct {
	Policies []policy.Policy   `json:"policies"`
	Invalid  map[string]string `json:"invalid"`
}

// List returns every valid policy and every rejected one with its reason.
func (r *PolicyRegistry) List() PolicyList {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := PolicyList{Policies: append([]policy.Policy{}, r.policies...), Invalid: map[string]string{}}
	for k, v := range r.invalid {
		out.Invalid[k] = v
	}
	return out
}

func (r *PolicyRegistry) Start(ctx context.Context, interval time.Duration) {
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

func (r *PolicyRegistry) refresh(ctx context.Context) {
	if r.Dynamic == nil {
		return
	}
	list, err := r.Dynamic.Resource(gvrTalamPolicy).Namespace(r.Namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		if !apierrors.IsNotFound(err) {
			// Keep serving the last good set: an API-server blip must not
			// look to agents like every policy was deleted.
			r.Log.Warn("TalamPolicy list failed; keeping last known policies", "err", err)
		}
		return
	}
	var policies []policy.Policy
	invalid := map[string]string{}
	for i := range list.Items {
		obj := &list.Items[i]
		spec, _ := obj.Object["spec"].(map[string]any)
		p, err := ParsePolicy(obj.GetName(), spec)
		if err != nil {
			invalid[obj.GetName()] = err.Error()
			continue
		}
		policies = append(policies, p)
	}
	for name, why := range invalid {
		r.Log.Warn("ignoring invalid TalamPolicy", "name", name, "reason", why)
	}
	sort.Slice(policies, func(i, j int) bool { return policies[i].Name < policies[j].Name })
	r.mu.Lock()
	r.policies, r.invalid = policies, invalid
	r.mu.Unlock()
}

// ParsePolicy converts a TalamPolicy spec into a Policy and validates it.
// Check parameters are validated by the agent, which owns the checks, so a
// server older than its agents still distributes their newer checks.
func ParsePolicy(name string, spec map[string]any) (policy.Policy, error) {
	raw, err := json.Marshal(spec)
	if err != nil {
		return policy.Policy{}, err
	}
	var p policy.Policy
	if err := json.Unmarshal(raw, &p); err != nil {
		return policy.Policy{}, fmt.Errorf("spec: %w", err)
	}
	p.Name = name
	if p.Check.ID == "" {
		return p, fmt.Errorf("spec.check.id is required")
	}
	switch p.Severity {
	case "":
		p.Severity = mesh.SeverityWarning
	case mesh.SeverityCritical, mesh.SeverityWarning, mesh.SeverityInfo:
	default:
		return p, fmt.Errorf("spec.severity %q must be Critical, Warning or Info", p.Severity)
	}
	for i, ex := range p.Exemptions {
		switch {
		case ex.Namespace == "":
			return p, fmt.Errorf("spec.exemptions[%d].namespace is required", i)
		case ex.Reason == "" || ex.ApprovedBy == "":
			return p, fmt.Errorf("spec.exemptions[%d] needs a reason and approvedBy, so every exception is attributable", i)
		case ex.Expires.IsZero():
			return p, fmt.Errorf("spec.exemptions[%d].expires is required: exemptions are time-boxed", i)
		case ex.Name != "" && ex.Kind == "":
			return p, fmt.Errorf("spec.exemptions[%d].kind is required when name is set", i)
		}
	}
	return p, nil
}
