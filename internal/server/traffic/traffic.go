// Package traffic learns which calls are normal in each cluster and records
// the ones that aren't (ADR-0015). It is plain code with fixed rules: no LLM
// decides anything here, and nothing is ever blocked.
package traffic

import (
	"fmt"
	"slices"
	"time"

	"github.com/nirvanagit/talam/internal/telltale"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// Kind is what was unusual.
type Kind string

const (
	// KindNewCaller: a workload called another it never called before.
	KindNewCaller Kind = "new-caller"
	// KindNewOutside: a workload called something outside the mesh's known
	// workloads that it never called before.
	KindNewOutside Kind = "new-outside"
	// KindPlaintext: calls without mutual TLS reached a workload from a
	// caller that sent none before.
	KindPlaintext Kind = "plaintext"
	// KindDenied: many calls were answered 401 or 403.
	KindDenied Kind = "denied"
	// KindNotFound: many calls were answered 404, as when someone looks for
	// pages that might exist.
	KindNotFound Kind = "not-found"
)

// Event is one unusual thing, recorded. Similar events of one caller within
// an hour are one event.
type Event struct {
	ID        string    `json:"id"`
	Kind      Kind      `json:"kind"`
	FirstSeen time.Time `json:"firstSeen"`
	LastSeen  time.Time `json:"lastSeen"`
	// The caller; empty if the proxy didn't know it.
	SourceNamespace string `json:"sourceNamespace,omitempty"`
	SourceWorkload  string `json:"sourceWorkload,omitempty"`
	// SourcePrincipal is proven by the caller's certificate; without it the
	// name is only a claim.
	SourcePrincipal string `json:"sourcePrincipal,omitempty"`
	// Targets are what was called, at most maxTargets.
	Targets []string `json:"targets"`
	// Count is the refused or not-found calls, 0 for the other kinds.
	Count uint64 `json:"count,omitempty"`
	// Wide is set when one caller reached many new destinations, as when
	// something is looking around.
	Wide bool `json:"wide,omitempty"`
}

// Edge is a call the cluster is known to make.
type Edge struct {
	mesh.TrafficEdge
	FirstSeen time.Time `json:"firstSeen"`
	LastSeen  time.Time `json:"lastSeen"`
}

// State is what is known about one cluster's traffic.
type State struct {
	Since      time.Time `json:"since"`      // the first report
	ObservedAt time.Time `json:"observedAt"` // the agent's newest reading
	AppliedAt  time.Time `json:"appliedAt"`
	Epoch      string    `json:"epoch"`
	Proxies    int       `json:"proxies"`
	// Unreachable proxies couldn't be read; what they saw is missing.
	Unreachable int     `json:"unreachable"`
	Truncated   bool    `json:"truncated,omitempty"`
	Edges       []Edge  `json:"edges"`
	Events      []Event `json:"events"`
	Seq         int     `json:"seq"`
}

const (
	groupWithin  = time.Hour
	wideTargets  = 5
	maxTargets   = 50
	maxEvents    = 500
	maxEdges     = 20000
	forgetAfter  = 30 * 24 * time.Hour
	deniedPerMin = 20
	notFoundRate = 50
)

// Apply merges a report into the state and reports whether anything worth
// saving at once changed: a new call or an event. During the first learning
// period new calls are only learned, but refused and not-found bursts are
// recorded from the start, since they need no history.
func (st *State) Apply(t telltale.Traffic, now time.Time, learning time.Duration) bool {
	if st.Since.IsZero() {
		st.Since = now
	}
	learned := now.Sub(st.Since) >= learning
	minutes := uint64(1)
	if m := now.Sub(st.AppliedAt).Minutes(); !st.AppliedAt.IsZero() && m > 1 {
		minutes = uint64(m)
	}
	sameEpoch := st.Epoch == t.Epoch

	index := make(map[mesh.TrafficPair]int, len(st.Edges))
	calls := map[call]bool{}       // who called what, whoever proved it
	proven := map[call]bool{}      // calls some certificate proved
	identities := map[ident]bool{} // and which
	plain := map[call]bool{}
	learn := func(p mesh.TrafficPair) {
		c := callOf(p)
		calls[c] = true
		if p.SourcePrincipal != "" {
			proven[c], identities[ident{c, p.SourcePrincipal}] = true, true
		}
		if p.Encryption == mesh.EncryptionNone {
			plain[c] = true
		}
	}
	for i, e := range st.Edges {
		index[e.TrafficPair] = i
		learn(e.TrafficPair)
	}

	changed := false
	reported := make(map[mesh.TrafficPair]bool, len(t.Edges))
	var fresh []mesh.TrafficPair
	for _, e := range t.Edges {
		reported[e.TrafficPair] = true
		delta := e.TrafficCounts
		i, seen := index[e.TrafficPair]
		if seen {
			known := &st.Edges[i]
			if sameEpoch {
				delta = e.Since(known.TrafficCounts)
			}
			known.TrafficCounts = e.TrafficCounts
			if delta != (mesh.TrafficCounts{}) {
				known.LastSeen = now
			}
		} else {
			st.Edges = append(st.Edges, Edge{TrafficEdge: e, FirstSeen: now, LastSeen: now})
			fresh = append(fresh, e.TrafficPair)
			changed = true
		}
		if delta.Denied >= deniedPerMin*minutes {
			st.record(KindDenied, e.TrafficPair, delta.Denied, now)
			changed = true
		}
		if delta.NotFound >= notFoundRate*minutes {
			st.record(KindNotFound, e.TrafficPair, delta.NotFound, now)
			changed = true
		}
	}
	if learned {
		for _, p := range fresh {
			c := callOf(p)
			switch {
			case p.Encryption == mesh.EncryptionNone:
				if !plain[c] {
					st.record(KindPlaintext, p, 0, now)
				}
			case p.Outside != "":
				if !calls[c] {
					st.record(KindNewOutside, p, 0, now)
				}
			case p.SourceWorkload == "":
				// Calls that reach a gateway from outside: expected.
			case !calls[c], proven[c] && p.SourcePrincipal != "" && !identities[ident{c, p.SourcePrincipal}]:
				st.record(KindNewCaller, p, 0, now)
			}
		}
	}

	st.forget(reported, now)
	st.ObservedAt, st.AppliedAt, st.Epoch = t.ObservedAt, now, t.Epoch
	st.Proxies, st.Unreachable, st.Truncated = t.Proxies, t.Unreachable, t.Truncated
	return changed || !sameEpoch
}

// call is a pair without how it was encrypted or proven, so moving a
// workload to mutual TLS doesn't make its calls new.
type call struct{ srcNS, src, dstNS, dst, outside string }

type ident struct {
	call
	principal string
}

func callOf(p mesh.TrafficPair) call {
	return call{p.SourceNamespace, p.SourceWorkload, p.DestinationNamespace, p.DestinationWorkload, p.Outside}
}

// record adds to the caller's recent event of this kind, or starts one.
// Without a known caller, events are kept apart by destination.
func (st *State) record(kind Kind, p mesh.TrafficPair, count uint64, now time.Time) {
	target := p.Outside
	if target == "" {
		target = p.DestinationNamespace + "/" + p.DestinationWorkload
	}
	for i := len(st.Events) - 1; i >= 0; i-- {
		ev := &st.Events[i]
		if ev.Kind != kind || now.Sub(ev.LastSeen) > groupWithin ||
			ev.SourceNamespace != p.SourceNamespace || ev.SourceWorkload != p.SourceWorkload || ev.SourcePrincipal != p.SourcePrincipal ||
			(p.SourceWorkload == "" && !slices.Contains(ev.Targets, target)) {
			continue
		}
		ev.LastSeen = now
		ev.Count += count
		if !slices.Contains(ev.Targets, target) && len(ev.Targets) < maxTargets {
			// A new slice: readers hold copies of the old one.
			ev.Targets = append(slices.Clone(ev.Targets), target)
		}
		ev.Wide = len(ev.Targets) >= wideTargets
		return
	}
	st.Seq++
	st.Events = append(st.Events, Event{
		ID: fmt.Sprintf("traffic-%d", st.Seq), Kind: kind, FirstSeen: now, LastSeen: now,
		SourceNamespace: p.SourceNamespace, SourceWorkload: p.SourceWorkload, SourcePrincipal: p.SourcePrincipal,
		Targets: []string{target}, Count: count,
	})
	if len(st.Events) > maxEvents {
		st.Events = slices.Clone(st.Events[len(st.Events)-maxEvents:])
	}
}

// forget drops calls not made for a month, so that if one comes back it is
// news again, and the longest-idle ones over the limit.
func (st *State) forget(reported map[mesh.TrafficPair]bool, now time.Time) {
	st.Edges = slices.DeleteFunc(st.Edges, func(e Edge) bool {
		return now.Sub(e.LastSeen) > forgetAfter && !reported[e.TrafficPair]
	})
	if over := len(st.Edges) - maxEdges; over > 0 {
		slices.SortStableFunc(st.Edges, func(a, b Edge) int { return a.LastSeen.Compare(b.LastSeen) })
		st.Edges = slices.Delete(st.Edges, 0, over)
	}
}
