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
	// KindDenied: calls were answered 401 or 403 in a burst, 20 or more a
	// minute.
	KindDenied Kind = "denied"
	// KindNotFound: calls were answered 404 in a burst, 50 or more a minute,
	// as when someone looks for pages that might exist.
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
	// SourcePrincipal is the certificate the caller showed, as the called
	// workload's proxy reports it. Without it the name is only a claim.
	SourcePrincipal string `json:"sourcePrincipal,omitempty"`
	// Targets are what was called, at most maxTargets.
	Targets []string `json:"targets"`
	// Count is the refused or not-found calls, 0 for the other kinds.
	Count uint64 `json:"count,omitempty"`
	// Wide is set when one caller reached many new destinations, as when
	// something is looking around.
	Wide bool `json:"wide,omitempty"`
	// Matches is set for KindKnownBad: what the list says about Targets.
	Matches []Match `json:"matches,omitempty"`
	// RecordedAt is set if the event is about calls that may be older: an
	// address can be listed after it was called.
	RecordedAt time.Time `json:"recordedAt,omitzero"`
}

// At is when talam noticed the event.
func (e Event) At() time.Time {
	if !e.RecordedAt.IsZero() {
		return e.RecordedAt
	}
	return e.FirstSeen
}

// Edge is a call the cluster is known to make.
type Edge struct {
	mesh.TrafficEdge
	FirstSeen time.Time `json:"firstSeen"`
	LastSeen  time.Time `json:"lastSeen"`
	// Flag is what was recorded about the address being on a list, so that
	// it is recorded once.
	Flag int `json:"flag,omitempty"`
}

// State is what is known about one cluster's traffic.
type State struct {
	Since      time.Time `json:"since"`      // the first report with a call in it
	ObservedAt time.Time `json:"observedAt"` // the agent's newest reading
	AppliedAt  time.Time `json:"appliedAt"`
	Epoch      string    `json:"epoch"`
	Proxies    int       `json:"proxies"`
	// Unreachable proxies couldn't be read; what they saw is missing.
	Unreachable int  `json:"unreachable"`
	Truncated   bool `json:"truncated,omitempty"`
	// DroppedAt is when calls or events were last dropped to stay in bounds.
	DroppedAt time.Time `json:"droppedAt,omitzero"`
	// Off is set while the cluster's agent reports no traffic. What was
	// learned and recorded is kept.
	Off    bool    `json:"off,omitempty"`
	Edges  []Edge  `json:"edges"`
	Events []Event `json:"events"`
	Seq    int     `json:"seq"`
}

const (
	groupWithin = time.Hour
	wideTargets = 5
	maxTargets  = 50
	maxEvents   = 500
	maxEdges    = 20000
	forgetAfter = 30 * 24 * time.Hour
)

// Apply merges a report into the state and reports whether anything worth
// saving at once changed: a new call or an event. During the first learning
// period new calls are only learned, but refused and not-found bursts are
// recorded from the start, since they need no history.
func (st *State) Apply(t telltale.Traffic, now time.Time, learning time.Duration) bool {
	st.Off = false
	if !st.AppliedAt.IsZero() && now.Sub(st.AppliedAt) > forgetAfter {
		st.Since = time.Time{} // what was learned has expired: learn again
	}
	if st.Since.IsZero() && len(t.Edges) > 0 {
		st.Since = now
	}
	learned := !st.Since.IsZero() && now.Sub(st.Since) >= learning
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
		if now.Sub(e.LastSeen) <= forgetAfter {
			learn(e.TrafficPair)
		}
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
				if now.Sub(known.LastSeen) > calledAgain {
					known.Flag = flagNone
				}
				if now.Sub(known.LastSeen) > forgetAfter {
					known.FirstSeen = now
					fresh = append(fresh, e.TrafficPair)
					changed = true
				}
				known.LastSeen = now
			}
		} else {
			st.Edges = append(st.Edges, Edge{TrafficEdge: e, FirstSeen: now, LastSeen: now})
			fresh = append(fresh, e.TrafficPair)
			changed = true
		}
		if delta.DeniedInBursts > 0 {
			st.record(KindDenied, e.TrafficPair, delta.DeniedInBursts, now)
			changed = true
		}
		if delta.NotFoundInBursts > 0 {
			st.record(KindNotFound, e.TrafficPair, delta.NotFoundInBursts, now)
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
			case p.SourceWorkload == "" && p.SourcePrincipal == "":
				// Calls that reach a gateway from outside: expected.
			case !calls[c], proven[c] && p.SourcePrincipal != "" && !identities[ident{c, p.SourcePrincipal}]:
				st.record(KindNewCaller, p, 0, now)
			}
		}
	}

	st.forget(reported, now)
	st.ObservedAt, st.AppliedAt, st.Epoch = t.ObservedAt, now, t.Epoch
	if t.Truncated {
		st.DroppedAt = now
	}
	st.Proxies, st.Unreachable, st.Truncated = t.Proxies, t.Unreachable, now.Sub(st.DroppedAt) < 24*time.Hour
	return changed || !sameEpoch
}

// call is a pair without how it was encrypted or proven, so moving a
// workload to mutual TLS doesn't make its calls new.
type call struct{ srcNS, src, dstNS, dst, outside string }

type ident struct {
	call
	principal string
}

// It is also without the address behind an outside host: many change all the
// time, so a new one alone says nothing.
func callOf(p mesh.TrafficPair) call {
	host, _ := mesh.SplitOutside(p.Outside)
	return call{p.SourceNamespace, p.SourceWorkload, p.DestinationNamespace, p.DestinationWorkload, host}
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
			(p.SourceWorkload == "" && p.SourcePrincipal == "" && !slices.Contains(ev.Targets, target)) {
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
	st.trim(now)
}

// trim drops events over the limit.
func (st *State) trim(now time.Time) {
	for len(st.Events) > maxEvents {
		most := heaviest(st.Events)
		// The oldest that could be a made-up caller of that workload goes
		// first: one with a single target, inside the cluster. Otherwise
		// making up callers would push out what the workload did itself.
		i := slices.IndexFunc(st.Events, func(e Event) bool {
			return e.reporter() == most && !e.outside() && len(e.Targets) == 1
		})
		if i < 0 {
			i = slices.IndexFunc(st.Events, func(e Event) bool { return e.reporter() == most })
		}
		st.Events = slices.Delete(st.Events, i, i+1)
		st.DroppedAt = now
	}
}

// forget drops calls not made for a month, so that if one comes back it is
// news again, and over the limit, the longest-idle ones of the workload that
// reported the most. Those that the agent still lists go last, because they
// would be back, as new, in its next report.
func (st *State) forget(reported map[mesh.TrafficPair]bool, now time.Time) {
	st.Edges = slices.DeleteFunc(st.Edges, func(e Edge) bool {
		return now.Sub(e.LastSeen) > forgetAfter && !reported[e.TrafficPair]
	})
	over := len(st.Edges) - maxEdges
	if over <= 0 {
		return
	}
	st.DroppedAt = now
	drop := make(map[mesh.TrafficPair]bool, over)
	for _, listed := range []bool{false, true} {
		groups := map[string][]Edge{} // by reporter, longest idle first
		for _, e := range st.Edges {
			if reported[e.TrafficPair] == listed {
				groups[e.Reporter()] = append(groups[e.Reporter()], e)
			}
		}
		for _, g := range groups {
			slices.SortStableFunc(g, func(a, b Edge) int { return a.LastSeen.Compare(b.LastSeen) })
		}
		for len(drop) < over && len(groups) > 0 {
			var most string
			for r, g := range groups {
				if len(g) > len(groups[most]) {
					most = r
				}
			}
			g := groups[most]
			n := len(g)/10 + 1
			for _, e := range g[:n] {
				drop[e.TrafficPair] = true
			}
			if groups[most] = g[n:]; len(g) == n {
				delete(groups, most)
			}
		}
	}
	st.Edges = slices.DeleteFunc(st.Edges, func(e Edge) bool { return drop[e.TrafficPair] })
}

// reporter is the workload whose proxy the event came from, or the first of
// them.
func (e Event) reporter() string {
	if e.outside() {
		return e.SourceNamespace + "/" + e.SourceWorkload
	}
	return e.Targets[0]
}

func (e Event) outside() bool { return e.Kind == KindNewOutside || e.Kind == KindKnownBad }

// heaviest returns the reporter with the most events. Dropping from that one
// keeps a workload that makes things up from pushing out what others report.
func heaviest(events []Event) string {
	n := map[string]int{}
	var most string
	for _, e := range events {
		r := e.reporter()
		if n[r]++; n[r] > n[most] {
			most = r
		}
	}
	return most
}
