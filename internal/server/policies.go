package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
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
	// loaded is false until the first successful read of TalamPolicy
	// objects. Until then the registry doesn't know the policies, which is
	// different from knowing there are none: it serves no policy set, and
	// compliance reports can't resolve incidents.
	loaded bool
	// changed is closed, and replaced, whenever the policies or loaded
	// change, so open Telltale streams can push the new set (ADR-0011).
	changed chan struct{}
}

// Changed returns a channel that is closed the next time the policies
// change (or are loaded for the first time).
func (r *PolicyRegistry) Changed() <-chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.changed == nil {
		r.changed = make(chan struct{})
	}
	return r.changed
}

// replaceLocked installs a new state and wakes Changed() waiters if it
// differs from the current one. Caller holds r.mu.
func (r *PolicyRegistry) replaceLocked(policies []policy.Policy, invalid map[string]string) {
	same := r.loaded && reflect.DeepEqual(r.policies, policies)
	r.policies, r.invalid, r.loaded = policies, invalid, true
	if same {
		return
	}
	if r.changed != nil {
		close(r.changed)
	}
	r.changed = make(chan struct{})
}

func NewPolicyRegistry(dyn dynamic.Interface, namespace string, log *slog.Logger) *PolicyRegistry {
	return &PolicyRegistry{Dynamic: dyn, Namespace: namespace, Log: log, invalid: map[string]string{}}
}

// Set replaces the policies directly; used by tests and by servers running
// without Kubernetes access.
func (r *PolicyRegistry) Set(policies []policy.Policy) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.replaceLocked(append([]policy.Policy(nil), policies...), map[string]string{})
}

// Loaded reports whether the registry has read the policies at least once.
func (r *PolicyRegistry) Loaded() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.loaded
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
	// Loaded is false until the server has read TalamPolicy objects once.
	Loaded   bool              `json:"loaded"`
	Policies []policy.Policy   `json:"policies"`
	Invalid  map[string]string `json:"invalid"`
}

// List returns every valid policy and every rejected one with its reason.
func (r *PolicyRegistry) List() PolicyList {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := PolicyList{Loaded: r.loaded, Policies: append([]policy.Policy{}, r.policies...), Invalid: map[string]string{}}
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
	if apierrors.IsNotFound(err) {
		// The CRD isn't installed, so there can't be any policies.
		r.mu.Lock()
		r.replaceLocked(nil, map[string]string{})
		r.mu.Unlock()
		return
	}
	if err != nil {
		// Keep serving the last good set: an API-server blip must not look
		// to agents like every policy was deleted. Before the first
		// successful read there is no set to serve (see loaded).
		r.Log.Warn("TalamPolicy list failed; keeping last known policies", "err", err, "loaded", r.Loaded())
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
	r.replaceLocked(policies, invalid)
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
