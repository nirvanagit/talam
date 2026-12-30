// Package agent implements the talam-agent runtime: a scan loop that builds
// snapshots, runs the registered analyzer set and the policy engine, and
// hands the results to the Telltale client, which ships them to
// talam-server (ADR-0010); plus the CRD sync and reconciler loops that
// expose the resulting incidents and remediation proposals for an external
// system to act on. talam-agent never applies a patch itself — see ADR-0007
// (docs/decisions/0007-agent-never-applies-remediation.md).
package agent

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/nirvanagit/talam/api/telltale/v1"
	"github.com/nirvanagit/talam/internal/reach"
	"github.com/nirvanagit/talam/internal/schedule"
	"github.com/nirvanagit/talam/internal/telltale"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// Snapshotter is implemented by backend collectors.
type Snapshotter interface {
	Snapshot(ctx context.Context) (*mesh.MeshSnapshot, error)
}

// FindingsSink takes the latest findings report. It must not block: the
// scan loop never waits on the server (ADR-0001).
type FindingsSink interface {
	SubmitFindings(*pb.FindingsReport)
}

// Engine runs the analyzer set on a schedule. v0.1 runs every analyzer
// each time; honoring Trigger() == OnChange via watches is roadmap.
type Engine struct {
	Collector Snapshotter
	Analyzers []mesh.Analyzer
	Reporter  FindingsSink
	// Compliance, if set, evaluates policies on each scan's snapshot
	// (ADR-0011).
	Compliance *Compliance
	// Inventory takes which mesh versions the cluster runs (ADR-0013); nil
	// doesn't report them.
	Inventory InventorySink
	// Reach takes what each workload could reach if it were taken over
	// (ADR-0014); nil doesn't work it out.
	Reach ReachSink
	// Proxies takes the proxies to read traffic counts from (ADR-0015); nil
	// reads none.
	Proxies func([]mesh.Proxy)
	// ListProxies looks up only the proxies. With it and Announce, Proxies is
	// kept current between scans, so that a rare scan doesn't leave new pods'
	// traffic unread.
	ListProxies func(context.Context) ([]mesh.Proxy, error)
	Schedule    schedule.Schedule
	// Announce tells the server when the next scan is (ADR-0019). Set it if
	// the schedule isn't the default, which the server knows.
	Announce bool
	Log      *slog.Logger
}

const (
	// retryScan is when a scan is tried again that couldn't read the cluster.
	// Its next turn may be a day away.
	retryScan = time.Minute
	// refreshProxies is how often the proxies are listed between scans.
	refreshProxies = time.Minute
)

// Run blocks until ctx is cancelled, scanning immediately and then on
// Schedule. Scan errors are logged, never fatal — the agent must keep
// scanning through transient API-server trouble.
func (e *Engine) Run(ctx context.Context) {
	if e.Announce && e.Proxies != nil && e.ListProxies != nil {
		var wg sync.WaitGroup
		defer wg.Wait()
		wg.Go(func() { e.keepProxies(ctx) })
	}
	for {
		started := time.Now()
		next := e.Schedule.Next(started)
		if !e.scanOnce(ctx, next) {
			if retry := started.Add(retryScan); retry.Before(next) {
				next = retry
			}
		}
		if !schedule.Wait(ctx, next) {
			return
		}
	}
}

func (e *Engine) keepProxies(ctx context.Context) {
	for schedule.Wait(ctx, time.Now().Add(refreshProxies)) {
		if proxies, err := e.ListProxies(ctx); err == nil {
			e.Proxies(proxies)
		} else if ctx.Err() == nil {
			e.Log.Warn("listing the proxies failed; traffic is read from those known before", "err", err)
		}
	}
}

// scanOnce builds one state-of-the-world report: every finding from the
// analyzers that ran, and each analyzer's status. The server resolves an
// incident only if the analyzer that raised it is reported as RAN, so a
// skipped or failed analyzer never makes the cluster look clean. It returns
// false if the cluster couldn't be read.
func (e *Engine) scanOnce(ctx context.Context, next time.Time) bool {
	snap, err := e.Collector.Snapshot(ctx)
	if err != nil {
		e.Log.Error("snapshot failed", "err", err)
		return false
	}
	var all []mesh.Finding
	var statuses []*pb.AnalyzerStatus
	failed := 0
	for _, a := range e.Analyzers {
		if a.Backend() != snap.Backend {
			statuses = append(statuses, &pb.AnalyzerStatus{
				Id: a.ID(), State: pb.AnalyzerStatus_STATE_SKIPPED,
				Message: fmt.Sprintf("needs mesh backend %q, cluster runs %q", a.Backend(), snap.Backend),
			})
			continue
		}
		findings, err := a.Analyze(ctx, snap)
		if err != nil {
			e.Log.Error("analyzer failed", "analyzer", a.ID(), "err", err)
			failed++
			statuses = append(statuses, &pb.AnalyzerStatus{Id: a.ID(), State: pb.AnalyzerStatus_STATE_ERROR, Message: err.Error()})
			continue
		}
		statuses = append(statuses, &pb.AnalyzerStatus{Id: a.ID(), State: pb.AnalyzerStatus_STATE_RAN})
		all = append(all, findings...)
	}
	e.Log.Info("scan complete",
		"services", len(snap.Core.Services), "pods", len(snap.Core.Pods), "findings", len(all), "failedAnalyzers", failed)
	report, err := telltale.NewFindingsReport(snap.CollectedAt, all, statuses)
	if err != nil {
		e.Log.Error("building findings report failed", "err", err)
	} else {
		if e.Announce {
			report.NextScanAt = timestamppb.New(next)
		}
		e.Reporter.SubmitFindings(report)
	}
	if e.Inventory != nil {
		e.Inventory.SubmitInventory(telltale.NewInventoryReport(snap.CollectedAt, snap.Components))
	}
	if e.Reach != nil {
		if m, err := reach.New(snap); err != nil {
			e.Log.Error("working out the blast radius failed", "err", err)
		} else {
			e.Reach.SubmitReach(telltale.NewReachReport(snap.CollectedAt, m.Report()))
		}
	}
	if e.Proxies != nil {
		e.Proxies(snap.Proxies)
	}
	if e.Compliance != nil {
		e.Compliance.Evaluate(ctx, snap)
	}
	return true
}

// ReachSink takes the latest blast-radius report. It must not block.
type ReachSink interface {
	SubmitReach(*pb.ReachReport)
}

// InventorySink takes the latest inventory report. It must not block.
type InventorySink interface {
	SubmitInventory(*pb.InventoryReport)
}
