package server

import (
	"net/http"
	"slices"
	"time"

	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// ReachEntry is what one cluster's workloads could reach (ADR-0014).
type ReachEntry struct {
	ScannedAt time.Time `json:"scannedAt"`
	Version   string    `json:"version"`
	// Total is how many workloads the cluster has; Workloads has fewer if
	// the report was too large.
	Total     int                  `json:"total"`
	Workloads []mesh.WorkloadReach `json:"workloads"`
}

// SetReach replaces a cluster's blast radius and reports whether it changed.
func (s *Store) SetReach(cluster string, e *ReachEntry) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clusterLocked(cluster).LastSeen = time.Now().UTC()
	old := s.Reaches[cluster]
	s.Reaches[cluster] = e
	// A trimmed report has the version of the full one, but the same size
	// limit cuts the same content the same way.
	if old != nil && old.Version == e.Version && len(old.Workloads) == len(e.Workloads) {
		return false
	}
	s.persistLocked()
	return true
}

// ForgetReach drops a cluster's blast radius: its agent no longer reports
// one, so what is stored would never be corrected.
func (s *Store) ForgetReach(cluster string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.Reaches[cluster]; ok {
		delete(s.Reaches, cluster)
		s.persistLocked()
	}
}

func (s *Store) reaches() map[string]ReachEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]ReachEntry, len(s.Reaches))
	for c, e := range s.Reaches {
		out[c] = *e
	}
	return out
}

// blastRadius lists the given clusters' workloads, those to look at first on
// top: reachable from outside, then free to connect to the internet, then by
// how many workloads they reach.
func blastRadius(now time.Time, clusters []api.ClusterStatus, reaches map[string]ReachEntry) []api.ClusterReach {
	out := []api.ClusterReach{}
	for _, c := range clusters {
		cr := api.ClusterReach{Cluster: c.Cluster, Connected: c.Connected, NextScanAt: c.NextScanAt, Workloads: []mesh.WorkloadReach{}}
		if e, ok := reaches[c.Cluster]; ok {
			cr.Reported, cr.Total = true, e.Total
			if outOfDate(c, e.ScannedAt, now) {
				cr.OutOfDateSince = &e.ScannedAt
			}
			cr.Workloads = append(cr.Workloads, e.Workloads...)
			slices.SortStableFunc(cr.Workloads, func(a, b mesh.WorkloadReach) int { return reachRank(b) - reachRank(a) })
		}
		out = append(out, cr)
	}
	return out
}

func reachRank(w mesh.WorkloadReach) int {
	n := w.Open + w.Limited
	if w.Internet.Verdict == mesh.AccessOpen {
		n += 1 << 24
	}
	if len(w.ExposedBy) > 0 {
		n += 1 << 25
	}
	return n
}

// handleReach shows what each workload could reach if it were taken over
// (ADR-0014).
func (s *Server) handleReach(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	clusters := slices.DeleteFunc(s.clusterStatuses(), func(c api.ClusterStatus) bool { return !p.InCluster(c.Cluster) })
	writeJSON(w, http.StatusOK, blastRadius(time.Now(), clusters, s.Store.reaches()))
}
