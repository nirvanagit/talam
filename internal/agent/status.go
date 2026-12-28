package agent

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"

	"github.com/nirvanagit/talam/api/v1alpha1"
)

var gvrTalamAgent = schema.GroupVersionResource{Group: v1alpha1.GroupName, Version: "v1alpha1", Resource: "talamagents"}

// StatusReporter writes the state of the Telltale connection to this
// agent's TalamAgent as status conditions, so `kubectl get talamagents`
// shows why a cluster isn't reporting (ADR-0010). It is the agent's only
// write to any cluster, limited by RBAC to this one object's status.
type StatusReporter struct {
	Dynamic dynamic.Interface
	Name    string // the TalamAgent's name
	State   func() ClientState
	Log     *slog.Logger

	written map[string]metav1.Condition
	readAt  time.Time
}

// rereadStatus is how often the conditions are read back: the operator sets
// Connected to Unknown while the agent isn't running or can't be seen, and
// this agent may not have been restarted.
const rereadStatus = time.Minute

// Run writes the conditions when they change, checking every interval.
func (r *StatusReporter) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := r.sync(ctx); err != nil {
				r.Log.Warn("writing TalamAgent status failed; will retry", "talamagent", r.Name, "err", err)
			}
		}
	}
}

func (r *StatusReporter) sync(ctx context.Context) error {
	if r.written == nil || time.Since(r.readAt) > rereadStatus {
		obj, err := r.Dynamic.Resource(gvrTalamAgent).Get(ctx, r.Name, metav1.GetOptions{})
		if err != nil {
			return err
		}
		r.written, r.readAt = readConditions(obj), time.Now()
	}
	want := conditions(r.State())
	changed := len(r.written) != len(want)
	for i, c := range want {
		old, ok := r.written[c.Type]
		if ok && old.Status == c.Status {
			want[i].LastTransitionTime = old.LastTransitionTime
		} else {
			want[i].LastTransitionTime = metav1.NewTime(time.Now().UTC().Truncate(time.Second))
		}
		if !ok || old.Status != c.Status || old.Reason != c.Reason || old.Message != c.Message {
			changed = true
		}
	}
	if !changed {
		return nil
	}
	body, err := json.Marshal(map[string]any{"status": map[string]any{"conditions": want}})
	if err != nil {
		return err
	}
	if _, err := r.Dynamic.Resource(gvrTalamAgent).Patch(ctx, r.Name, types.MergePatchType, body, metav1.PatchOptions{}, "status"); err != nil {
		return err
	}
	r.written = map[string]metav1.Condition{}
	for _, c := range want {
		r.written[c.Type] = c
	}
	return nil
}

func readConditions(obj *unstructured.Unstructured) map[string]metav1.Condition {
	out := map[string]metav1.Condition{}
	raw, _, _ := unstructured.NestedSlice(obj.Object, "status", "conditions")
	b, err := json.Marshal(raw)
	if err != nil {
		return out
	}
	var list []metav1.Condition
	if json.Unmarshal(b, &list) != nil {
		return out
	}
	for _, c := range list {
		out[c.Type] = c
	}
	return out
}

// maxConditionMessage keeps a long server error out of etcd.
const maxConditionMessage = 512

func conditions(s ClientState) []metav1.Condition {
	cond := func(typ string, ok bool, reason, msg string) metav1.Condition {
		st := metav1.ConditionFalse
		if ok {
			st = metav1.ConditionTrue
		}
		if len(msg) > maxConditionMessage {
			msg = msg[:maxConditionMessage]
		}
		return metav1.Condition{Type: typ, Status: st, Reason: reason, Message: msg}
	}
	superseded := !s.SupersededUntil.IsZero()
	var connected metav1.Condition
	switch {
	case s.Connected:
		connected = cond("Connected", true, "StreamOpen", "reporting as cluster "+s.Cluster)
	case superseded:
		connected = cond("Connected", false, "Superseded", "another agent holds this cluster's stream")
	case s.LastError != "":
		connected = cond("Connected", false, "Disconnected", s.LastError)
	default:
		connected = cond("Connected", false, "Connecting", "")
	}
	sup := cond("Superseded", false, "OnlyAgent", "")
	if superseded {
		sup = cond("Superseded", true, "TokenInUse", "another agent connected with this cluster's token; look for a second talam-agent. Next attempt at "+s.SupersededUntil.UTC().Format(time.RFC3339))
	}
	accepted := cond("ReportsAccepted", true, "NoneRefused", "")
	if s.Refused != "" {
		accepted = cond("ReportsAccepted", false, "Refused", s.Refused)
	}
	return []metav1.Condition{connected, sup, accepted}
}
