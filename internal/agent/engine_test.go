package agent

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	pb "github.com/nirvanagit/talam/api/telltale/v1"
	"github.com/nirvanagit/talam/internal/schedule"
	"github.com/nirvanagit/talam/pkg/mesh"
)

type scans struct {
	at      []time.Time
	reports []*pb.FindingsReport
	fail    map[int]bool // by scan number, from 1
}

func (s *scans) Snapshot(context.Context) (*mesh.MeshSnapshot, error) {
	s.at = append(s.at, time.Now())
	if s.fail[len(s.at)] {
		return nil, errors.New("API server unavailable")
	}
	return &mesh.MeshSnapshot{Backend: mesh.BackendIstio, CollectedAt: time.Now()}, nil
}
func (s *scans) SubmitFindings(r *pb.FindingsReport) { s.reports = append(s.reports, r) }

// The synctest clock starts at midnight UTC.
func TestEngineScansOnItsSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		times, err := schedule.Parse("0 6 * * *", "", schedule.MinScan)
		if err != nil {
			t.Fatal(err)
		}
		s := &scans{fail: map[int]bool{2: true}}
		listed := 0
		ctx, cancel := context.WithTimeout(t.Context(), 31*time.Hour)
		defer cancel()
		(&Engine{Collector: s, Reporter: s, Log: testLogger(), Schedule: times, Announce: true,
			Proxies:     func([]mesh.Proxy) {},
			ListProxies: func(context.Context) ([]mesh.Proxy, error) { listed++; return nil, nil },
		}).Run(ctx)
		// At the start, at 6:00, again a minute after that failed, and at 6:00.
		want := []time.Duration{0, 6 * time.Hour, 6*time.Hour + time.Minute, 30 * time.Hour}
		if len(s.at) != len(want) {
			t.Fatalf("scans at %v", s.at)
		}
		for i, d := range want {
			if s.at[i].Sub(start) != d {
				t.Errorf("scan %d after %s, want %s", i, s.at[i].Sub(start), d)
			}
		}
		if got := s.reports[0].GetNextScanAt().AsTime(); !got.Equal(start.Add(6 * time.Hour)) {
			t.Errorf("announced %s", got)
		}
		if listed < 30*60 {
			t.Errorf("the proxies were listed %d times", listed)
		}
	})
}

func TestEngineWithoutAScheduleScansAsBefore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &scans{fail: map[int]bool{2: true}}
		ctx, cancel := context.WithTimeout(t.Context(), 65*time.Second)
		defer cancel()
		(&Engine{Collector: s, Reporter: s, Log: testLogger(), Schedule: schedule.Every(30 * time.Second)}).Run(ctx)
		if len(s.at) != 3 || s.at[2].Sub(s.at[0]) != time.Minute {
			t.Errorf("scans at %v", s.at)
		}
		if s.reports[0].NextScanAt != nil {
			t.Error("announced the default")
		}
	})
}
