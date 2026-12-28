package agent

import (
	"context"
	"sync"
	"testing"
	"time"

	pb "github.com/nirvanagit/talam/api/telltale/v1"
	"github.com/nirvanagit/talam/internal/istiostate"
	ipolicy "github.com/nirvanagit/talam/internal/policy"
	policyistio "github.com/nirvanagit/talam/internal/policy/istio"
	"github.com/nirvanagit/talam/pkg/mesh"
	"github.com/nirvanagit/talam/pkg/policy"
)

type complianceSink struct {
	mu      sync.Mutex
	reports []*pb.ComplianceReport
}

func (s *complianceSink) SubmitCompliance(r *pb.ComplianceReport) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reports = append(s.reports, r)
}

func mtlsSet(sev mesh.Severity) policy.PolicySet {
	return policy.NewPolicySet([]policy.Policy{{Name: "mtls", Severity: sev, Check: policy.CheckRef{ID: "istio.mtls.strict"}}})
}

func TestComplianceEvaluatesThePushedSetAgainstTheLatestSnapshot(t *testing.T) {
	sink := &complianceSink{}
	clock := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	c := &Compliance{Engine: ipolicy.NewEngine(policyistio.All()...), Sink: sink, Log: testLogger(), Now: func() time.Time { return clock }}
	snap := &mesh.MeshSnapshot{
		Backend: mesh.BackendIstio, Cluster: "c1",
		Core:         mesh.CoreState{Namespaces: []mesh.Namespace{{Name: "shop"}}},
		BackendState: &istiostate.State{},
	}

	// A set before any scan: nothing to evaluate yet.
	set := mtlsSet(mesh.SeverityWarning)
	if err := c.SetPolicySet(set); err != nil {
		t.Fatal(err)
	}
	if len(sink.reports) != 0 {
		t.Fatal("evaluated without a snapshot")
	}
	c.Evaluate(context.Background(), snap)
	if len(sink.reports) != 1 || sink.reports[0].PolicySetVersion != set.Version ||
		sink.reports[0].Summaries[0].Status != pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT {
		t.Fatalf("reports = %v", sink.reports)
	}

	// Same posture an hour later: same version, so the client won't resend
	// it before the keepalive interval.
	clock = clock.Add(time.Hour)
	c.Evaluate(context.Background(), snap)
	if sink.reports[1].Version != sink.reports[0].Version {
		t.Fatal("unchanged posture changed version")
	}

	// A new set is evaluated at once against the last snapshot, without
	// waiting for the next scan.
	set2 := mtlsSet(mesh.SeverityCritical)
	_ = c.SetPolicySet(set2)
	if len(sink.reports) != 3 || sink.reports[2].PolicySetVersion != set2.Version {
		t.Fatalf("new set not evaluated immediately: %v", sink.reports)
	}
}

func TestComplianceWithoutAnySetReportsNothing(t *testing.T) {
	sink := &complianceSink{}
	c := &Compliance{Engine: ipolicy.NewEngine(), Sink: sink, Log: testLogger()}
	c.Evaluate(context.Background(), &mesh.MeshSnapshot{Backend: mesh.BackendIstio, Cluster: "c1"})
	if len(sink.reports) != 0 {
		t.Fatal("reported compliance without ever receiving a policy set")
	}
}
