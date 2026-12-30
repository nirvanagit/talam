package server

import (
	"sort"
	"time"

	"github.com/nirvanagit/talam/pkg/api"
)

// ClusterRecord is what the store keeps about one cluster's agent, keyed by
// the identity its Telltale token authenticated (ADR-0010). Whether a stream
// is open right now is not stored: it comes from the live stream registry.
type ClusterRecord struct {
	AgentVersion string    `json:"agentVersion,omitempty"`
	MeshBackend  string    `json:"meshBackend,omitempty"`
	Checks       []string  `json:"checks,omitempty"`
	LastSeen     time.Time `json:"lastSeen"`
	// FindingsVersion is the last findings report applied; an identical
	// report is acknowledged without being applied again.
	FindingsVersion   string    `json:"findingsVersion,omitempty"`
	FindingsAppliedAt time.Time `json:"findingsAppliedAt,omitempty"`
	// NextScanAt is when an agent with a schedule scans next; zero without one.
	NextScanAt time.Time `json:"nextScanAt,omitzero"`
	// FindingsScannedAt is when the agent looked at the cluster for its last
	// report, also one without changes, and FailedAnalyzers what didn't run.
	FindingsScannedAt time.Time `json:"findingsScannedAt,omitzero"`
	FailedAnalyzers   []string  `json:"failedAnalyzers,omitempty"`
	// ComplianceVersion is the last compliance report applied (one that
	// evaluated the policy set the server held), set only by such a report.
	ComplianceVersion string    `json:"complianceVersion,omitempty"`
	PolicySetSent     string    `json:"policySetSent,omitempty"`
	PolicySetAcked    string    `json:"policySetAcked,omitempty"`
	LastNack          *api.Nack `json:"lastNack,omitempty"`
}

func (s *Store) clusterLocked(cluster string) *ClusterRecord {
	rec, ok := s.Clusters[cluster]
	if !ok {
		rec = &ClusterRecord{}
		s.Clusters[cluster] = rec
	}
	return rec
}

// ClusterConnected records an agent's Hello.
func (s *Store) ClusterConnected(cluster, agentVersion, meshBackend string, checks []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.clusterLocked(cluster)
	rec.AgentVersion, rec.MeshBackend, rec.Checks = agentVersion, meshBackend, append([]string(nil), checks...)
	rec.LastSeen = time.Now().UTC()
	s.persistLocked()
}

// ClusterSeen records that a message arrived. Not persisted on its own: it
// is written with the next change, so heartbeats don't rewrite the store.
func (s *Store) ClusterSeen(cluster string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clusterLocked(cluster).LastSeen = time.Now().UTC()
}

// SetScan records when a cluster's agent last scanned, which analyzers failed
// then, and when it scans next; zero if it has no schedule. Like LastSeen it isn't persisted on its own: a connected agent
// says it again within minutes.
func (s *Store) SetScan(cluster string, at time.Time, failed []string, next time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.clusterLocked(cluster)
	rec.FindingsScannedAt, rec.FailedAnalyzers, rec.NextScanAt = at, failed, next
}

// outOfDate says whether a report from a scan at scannedAt no longer shows
// the cluster as it is: its agent is gone, or a newer scan is overdue.
func outOfDate(c api.ClusterStatus, scannedAt, now time.Time) bool {
	due := scannedAt
	if c.NextScanAt != nil && c.NextScanAt.After(due) {
		due = *c.NextScanAt
	}
	return !c.Connected || now.Sub(due) > reportMaxAge
}

// ClusterDisconnected records the end of a cluster's stream.
func (s *Store) ClusterDisconnected(cluster string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clusterLocked(cluster).LastSeen = time.Now().UTC()
	s.persistLocked()
}

// PolicySetSent records the version pushed to a cluster; acked is true once
// the agent acknowledged it.
func (s *Store) PolicySetSent(cluster, version string, acked bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.clusterLocked(cluster)
	if acked {
		rec.PolicySetAcked = version
	} else {
		rec.PolicySetSent = version
	}
	s.persistLocked()
}

// RecordNack keeps the latest rejection in either direction, so an admin can
// see why a cluster's reports aren't being applied.
func (s *Store) RecordNack(cluster string, n api.Nack) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n.At = time.Now().UTC()
	s.clusterLocked(cluster).LastNack = &n
	s.persistLocked()
}

// ClusterStatuses merges the stored records with which clusters have a live
// stream (connected maps cluster to when that stream opened) and which have
// a token (registered).
func (s *Store) ClusterStatuses(connected map[string]time.Time, registered []string) []api.ClusterStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	names := map[string]bool{}
	for c := range s.Clusters {
		names[c] = true
	}
	for c := range connected {
		names[c] = true
	}
	reg := map[string]bool{}
	for _, c := range registered {
		names[c] = true
		reg[c] = true
	}
	out := make([]api.ClusterStatus, 0, len(names))
	for c := range names {
		st := api.ClusterStatus{Cluster: c, Registered: reg[c]}
		if rec, ok := s.Clusters[c]; ok {
			st.AgentVersion, st.MeshBackend, st.Checks = rec.AgentVersion, rec.MeshBackend, rec.Checks
			st.LastSeen = rec.LastSeen
			st.FindingsVersion = rec.FindingsVersion
			if !rec.FindingsAppliedAt.IsZero() {
				t := rec.FindingsAppliedAt
				st.FindingsAppliedAt = &t
			}
			if !rec.FindingsScannedAt.IsZero() {
				t := rec.FindingsScannedAt
				st.FindingsScannedAt = &t
			}
			st.FailedAnalyzers = rec.FailedAnalyzers
			if !rec.NextScanAt.IsZero() {
				t := rec.NextScanAt
				st.NextScanAt = &t
			}
			st.PolicySetSent, st.PolicySetAcked, st.LastNack = rec.PolicySetSent, rec.PolicySetAcked, rec.LastNack
		}
		if since, ok := connected[c]; ok {
			st.Connected = true
			st.ConnectedSince = &since
		} else if !st.LastSeen.IsZero() {
			t := st.LastSeen
			st.StaleSince = &t
		}
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Cluster < out[j].Cluster })
	return out
}
