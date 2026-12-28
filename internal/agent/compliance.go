package agent

import (
	"context"
	"log/slog"
	"sync"
	"time"

	pb "github.com/nirvanagit/talam/api/telltale/v1"
	ipolicy "github.com/nirvanagit/talam/internal/policy"
	"github.com/nirvanagit/talam/internal/telltale"
	"github.com/nirvanagit/talam/pkg/mesh"
	"github.com/nirvanagit/talam/pkg/policy"
)

// ComplianceSink takes the latest compliance report. It must not block.
type ComplianceSink interface {
	SubmitCompliance(*pb.ComplianceReport)
}

// Compliance evaluates the policies talam-server holds this cluster to and
// hands the report to the Telltale client (ADR-0011). It runs on the scan
// loop's snapshot, so policies and analyzers always see the same cluster
// state. It never enforces anything.
//
// The server pushes the policy set down the Report stream; SetPolicySet
// installs it and re-evaluates the last snapshot at once, so a new or
// changed policy is reported without waiting for the next scan. The client
// decides when a report is sent (on change, on a new stream, after a new
// set, and at the keepalive interval).
type Compliance struct {
	Engine *ipolicy.Engine
	Sink   ComplianceSink
	Log    *slog.Logger
	Now    func() time.Time

	mu sync.Mutex
	// set is the last policy set received. While the server is unreachable
	// the agent keeps evaluating it; the report names the set's version, so
	// the server can tell when it's stale.
	set  *policy.PolicySet
	snap *mesh.MeshSnapshot
}

// Evaluate evaluates the current set against snap. An agent that has never
// received a set reports nothing: it doesn't claim compliance with policies
// it hasn't seen.
func (c *Compliance) Evaluate(ctx context.Context, snap *mesh.MeshSnapshot) {
	c.mu.Lock()
	c.snap = snap
	c.mu.Unlock()
	c.evaluate(ctx)
}

// SetPolicySet installs a set pushed by the server and re-evaluates.
func (c *Compliance) SetPolicySet(set policy.PolicySet) error {
	c.mu.Lock()
	c.set = &set
	c.mu.Unlock()
	c.evaluate(context.Background())
	return nil
}

func (c *Compliance) evaluate(ctx context.Context) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.set == nil || c.snap == nil {
		return
	}
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	report := c.Engine.Evaluate(ctx, *c.set, c.snap, now())
	m, err := telltale.ComplianceToProto(report)
	if err != nil {
		c.Log.Error("encoding compliance report failed", "err", err)
		return
	}
	c.Sink.SubmitCompliance(m)
}
