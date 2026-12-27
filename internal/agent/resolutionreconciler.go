// ResolutionReconciler watches local MeshResolution objects for an outcome
// that some external system has reported (status.outcome, set by whatever
// applied the patch — a GitOps controller, a custom operator, a human via
// kubectl) and relays it to talam-server. talam-agent never applies a patch
// itself; see ADR-0007
// (docs/decisions/0007-agent-never-applies-remediation.md). It is the sole
// caller of OutcomeReporter.reportOutcome; nothing else in this package
// calls it.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"

	"github.com/nirvanagit/talam/pkg/api"
)

const (
	relayBackoffBase = 5 * time.Second
	relayBackoffMax  = 5 * time.Minute
)

type ResolutionReconciler struct {
	Namespace       string
	Dynamic         dynamic.Interface
	OutcomeReporter *OutcomeReporter
	Log             *slog.Logger

	// Now defaults to time.Now; tests override it.
	Now func() time.Time

	mu      sync.Mutex
	backoff map[string]relayBackoff // by resolution name
}

// relayBackoff tracks transient relay failures for one outcome of one
// resolution. It is in memory only: after a restart the agent simply retries
// once immediately, which the server's idempotent RecordOutcome tolerates.
type relayBackoff struct {
	outcome  string
	failures int
	next     time.Time
}

func (r *ResolutionReconciler) Run(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.reconcileOnce(ctx)
		}
	}
}

func (r *ResolutionReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *ResolutionReconciler) reconcileOnce(ctx context.Context) {
	list, err := r.Dynamic.Resource(gvrMeshResolution).Namespace(r.Namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		r.Log.Error("listing MeshResolutions failed", "err", err)
		return
	}
	live := make(map[string]bool, len(list.Items))
	for i := range list.Items {
		live[list.Items[i].GetName()] = true
	}
	r.pruneBackoff(live)
	for i := range list.Items {
		obj := &list.Items[i]
		outcome, _, _ := unstructured.NestedString(obj.Object, "status", "outcome")
		reported, _, _ := unstructured.NestedString(obj.Object, "status", "reportedOutcome")
		rejected, _, _ := unstructured.NestedString(obj.Object, "status", "relayErrorOutcome")

		switch {
		case outcome == "" || outcome == reported:
			r.clearBackoff(obj.GetName())
		case outcome == rejected:
			// The server permanently refused this exact outcome. Don't retry
			// until the external system reports a different one.
		case !r.due(obj.GetName(), outcome):
		default:
			r.relayOutcome(ctx, obj, outcome)
		}
	}
}

// relayOutcome sends one outcome to talam-server and records the result on
// the object. Success sets reportedOutcome to the value actually sent; a
// permanent rejection is recorded in relayError so it isn't retried; a
// transient failure backs off exponentially.
func (r *ResolutionReconciler) relayOutcome(ctx context.Context, obj *unstructured.Unstructured, outcome string) {
	name := obj.GetName()
	serverProposalID, _, _ := unstructured.NestedString(obj.Object, "spec", "serverProposalId")
	appliedBy, _, _ := unstructured.NestedString(obj.Object, "status", "appliedBy")
	detail, _, _ := unstructured.NestedString(obj.Object, "status", "detail")

	err := r.OutcomeReporter.reportOutcome(ctx, serverProposalID, api.OutcomeRequest{
		Success:   outcome == string(api.ProposalApplied),
		AppliedBy: appliedBy,
		Detail:    detail,
	})

	var rerr *relayError
	switch {
	case err == nil:
		r.clearBackoff(name)
		r.patchStatus(ctx, obj, map[string]any{
			"reportedOutcome":   outcome,
			"phase":             outcome,
			"relayError":        nil,
			"relayErrorOutcome": nil,
		})
	case errors.As(err, &rerr) && rerr.permanent():
		r.clearBackoff(name)
		r.Log.Warn("outcome relay rejected; not retrying until the outcome changes",
			"resolution", name, "outcome", outcome, "err", err)
		r.patchStatus(ctx, obj, map[string]any{
			"relayError":        err.Error(),
			"relayErrorOutcome": outcome,
		})
	default:
		delay := r.recordFailure(name, outcome)
		r.Log.Warn("outcome relay failed; will retry", "resolution", name, "outcome", outcome, "retryIn", delay, "err", err)
	}
}

// patchStatus merge-patches status with the object's resourceVersion as a
// precondition, so an outcome written after we read the object makes the
// patch conflict instead of being marked handled without ever being sent.
// A conflict needs no special handling: the next tick re-reads the object
// and relays the newer outcome.
func (r *ResolutionReconciler) patchStatus(ctx context.Context, obj *unstructured.Unstructured, status map[string]any) {
	body, err := json.Marshal(map[string]any{
		"metadata": map[string]any{"resourceVersion": obj.GetResourceVersion()},
		"status":   status,
	})
	if err != nil {
		r.Log.Error("marshal status patch", "resolution", obj.GetName(), "err", err)
		return
	}
	if _, err := r.Dynamic.Resource(gvrMeshResolution).Namespace(r.Namespace).
		Patch(ctx, obj.GetName(), types.MergePatchType, body, metav1.PatchOptions{}, "status"); err != nil {
		r.Log.Info("status patch did not apply; will re-read next tick", "resolution", obj.GetName(), "err", err)
	}
}

func (r *ResolutionReconciler) due(name, outcome string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, ok := r.backoff[name]
	return !ok || b.outcome != outcome || !r.now().Before(b.next)
}

func (r *ResolutionReconciler) recordFailure(name, outcome string) time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.backoff == nil {
		r.backoff = map[string]relayBackoff{}
	}
	b := r.backoff[name]
	if b.outcome != outcome {
		b = relayBackoff{outcome: outcome}
	}
	b.failures++
	delay := relayBackoffBase
	for i := 1; i < b.failures && delay < relayBackoffMax; i++ {
		delay *= 2
	}
	delay = min(delay, relayBackoffMax)
	b.next = r.now().Add(delay)
	r.backoff[name] = b
	return delay
}

// pruneBackoff forgets backoff state for MeshResolutions that no longer
// exist, so deleted objects don't accumulate in memory.
func (r *ResolutionReconciler) pruneBackoff(live map[string]bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for name := range r.backoff {
		if !live[name] {
			delete(r.backoff, name)
		}
	}
}

func (r *ResolutionReconciler) clearBackoff(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.backoff, name)
}
