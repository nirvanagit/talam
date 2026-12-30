package server

import (
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/nirvanagit/talam/internal/server/threatfox"
	"github.com/nirvanagit/talam/internal/server/traffic"
	"github.com/nirvanagit/talam/internal/telltale"
	"github.com/nirvanagit/talam/pkg/api"
)

// trafficSaveInterval is how often counts are written when nothing else
// about a cluster's traffic changed. Every write rewrites the whole store.
const trafficSaveInterval = 10 * time.Minute

// ApplyTraffic merges a traffic report and returns how many events it added.
func (s *Store) ApplyTraffic(cluster string, r telltale.Traffic, learning time.Duration) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	s.clusterLocked(cluster).LastSeen = now
	st := s.Traffic[cluster]
	if st == nil {
		st = &traffic.State{}
		s.Traffic[cluster] = st
	}
	before := st.Seq
	changed := st.Apply(r, now, learning)
	if st.MatchThreats(s.threats, now) || changed || now.Sub(s.trafficSaved[cluster]) > trafficSaveInterval {
		s.trafficSaved[cluster] = now
		s.persistLocked()
	}
	return st.Seq - before
}

// SetThreats replaces the list of known bad addresses, nil for none, and
// checks every call that is already known against it.
func (s *Store) SetThreats(list *threatfox.List) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.threats = list
	changed := false
	now := time.Now().UTC()
	for _, st := range s.Traffic {
		changed = st.MatchThreats(list, now) || changed
	}
	if changed {
		s.persistLocked()
	}
}

// TrafficOff records that a cluster's agent doesn't report traffic now.
func (s *Store) TrafficOff(cluster string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st := s.Traffic[cluster]; st != nil && !st.Off {
		st.Off = true
		s.persistLocked()
	}
}

// TrafficStatuses returns what is known about the given clusters' traffic,
// events newest first.
func (s *Store) TrafficStatuses(clusters []api.ClusterStatus, learning time.Duration, now time.Time) []api.TrafficStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]api.TrafficStatus, 0, len(clusters))
	for _, c := range clusters {
		ts := api.TrafficStatus{Cluster: c.Cluster, Events: []api.TrafficEvent{}}
		if st := s.Traffic[c.Cluster]; st != nil {
			ts.Reported = !st.Off
			if until := st.Since.Add(learning); ts.Reported && !st.Since.IsZero() && now.Before(until) {
				ts.LearningUntil = &until
			}
			if ts.Reported && (!c.Connected || now.Sub(st.ObservedAt) > reportMaxAge) {
				at := st.ObservedAt
				ts.OutOfDateSince = &at
			}
			if ts.Reported {
				ts.KnownCalls, ts.Proxies, ts.Unreachable, ts.Truncated = len(st.Edges), st.Proxies, st.Unreachable, st.Truncated
			}
			for _, e := range slices.Backward(st.Events) {
				ev := api.TrafficEvent{
					ID: e.ID, Kind: string(e.Kind), FirstSeen: e.FirstSeen, LastSeen: e.LastSeen,
					SourceNamespace: e.SourceNamespace, SourceWorkload: e.SourceWorkload, SourcePrincipal: e.SourcePrincipal,
					Targets: slices.Clone(e.Targets), Count: e.Count, Wide: e.Wide, Urgent: e.Urgent(),
				}
				for _, m := range e.Matches {
					ev.Threats = append(ev.Threats, api.TrafficThreat{Target: m.Target, Use: m.Use, Malware: m.Malware, Confidence: m.Confidence,
						Compromised: m.Compromised, Listed: m.Listed, URL: fmt.Sprintf("https://threatfox.abuse.ch/ioc/%d/", m.ID)})
				}
				ts.Events = append(ts.Events, ev)
			}
			slices.SortStableFunc(ts.Events, func(a, b api.TrafficEvent) int { return b.LastSeen.Compare(a.LastSeen) })
		}
		out = append(out, ts)
	}
	return out
}

// handleTraffic shows unusual traffic, recorded and never blocked (ADR-0015).
func (s *Server) handleTraffic(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	clusters := slices.DeleteFunc(s.clusterStatuses(), func(c api.ClusterStatus) bool { return !p.InCluster(c.Cluster) })
	var cfg TelltaleConfig
	if s.Telltale != nil {
		cfg = s.Telltale.Config
	}
	writeJSON(w, http.StatusOK, s.Store.TrafficStatuses(clusters, cfg.withDefaults().TrafficLearning, time.Now()))
}
