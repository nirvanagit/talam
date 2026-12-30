package traffic

import (
	"fmt"
	"slices"
	"time"

	"github.com/nirvanagit/talam/internal/server/threatfox"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// KindKnownBad: a workload called an address that ThreatFox lists
// (ADR-0018). Unlike the other kinds it needs no history.
const KindKnownBad Kind = "known-bad"

// urgentConfidence is how sure ThreatFox's reporter must be before a match
// counts as urgent. The site's own default for a new report is 50.
const urgentConfidence = 75

// calledAgain is how long a listed address must have been left alone before
// a call to it is news again.
const calledAgain = 24 * time.Hour

// Match is a listed address that was called.
type Match struct {
	Target string `json:"target"` // the address or name on the list
	threatfox.Threat
}

func (m Match) urgent() bool { return m.Confidence >= urgentConfidence && !m.Compromised }

// Urgent reports whether an event is about an address that is, with some
// certainty, an attacker's own.
func (e Event) Urgent() bool { return slices.ContainsFunc(e.Matches, Match.urgent) }

// Values of Edge.Flag.
const (
	flagNone = iota
	flagWarning
	flagUrgent
)

// MatchThreats looks up every known call to the outside and records those to
// a listed address. It covers calls from before the address was listed, and
// from the learning period. It returns whether anything changed.
func (st *State) MatchThreats(list *threatfox.List, now time.Time) (changed bool) {
	if list == nil {
		return false
	}
	type pair struct{ ns, workload, target string }
	matches := map[int]Match{}
	// One listed name can have many addresses, each an edge of its own.
	// told is what was recorded about it while it was still being called.
	told := map[pair]int{}
	for i := range st.Edges {
		e := &st.Edges[i]
		if e.Outside == "" {
			continue
		}
		m, listed := find(list, e.Outside)
		if !listed {
			continue // what was recorded stays: it was listed at the time
		}
		matches[i] = m
		if now.Sub(e.LastSeen) <= calledAgain {
			k := pair{e.SourceNamespace, e.SourceWorkload, m.Target}
			told[k] = max(told[k], e.Flag)
		}
		if ev := st.matchEvent(e.TrafficPair, m.Target); ev != nil && e.LastSeen.After(ev.LastSeen) {
			ev.LastSeen = e.LastSeen // saved with the next counts
		}
	}
	for i := range st.Edges {
		m, listed := matches[i]
		if !listed {
			continue
		}
		e := &st.Edges[i]
		flag := flagWarning
		if m.urgent() {
			flag = flagUrgent
		}
		if flag <= e.Flag {
			continue
		}
		e.Flag, changed = flag, true
		k := pair{e.SourceNamespace, e.SourceWorkload, m.Target}
		if flag > told[k] {
			told[k] = flag
			st.recordMatch(e, m, now)
		}
	}
	return changed
}

// find looks up the address a call went to, then the host it asked for. The
// address counts more: the caller can write any host into a request.
func find(list *threatfox.List, outside string) (Match, bool) {
	host, address := mesh.SplitOutside(outside)
	var best Match
	found := false
	for _, target := range []string{address, host} {
		if target == "" {
			continue
		}
		if t, ok := list.Lookup(target); ok && (!found || !best.urgent() && (Match{Threat: t}).urgent()) {
			best, found = Match{Target: target, Threat: t}, true
		}
	}
	return best, found
}

// matchEvent returns the newest event about a caller and a listed address.
func (st *State) matchEvent(p mesh.TrafficPair, target string) *Event {
	for i := len(st.Events) - 1; i >= 0; i-- {
		ev := &st.Events[i]
		if ev.Kind == KindKnownBad && ev.SourceNamespace == p.SourceNamespace && ev.SourceWorkload == p.SourceWorkload &&
			slices.ContainsFunc(ev.Matches, func(m Match) bool { return m.Target == target }) {
			return ev
		}
	}
	return nil
}

// recordMatch adds to the caller's event of the last hour, or starts one.
// Urgent matches never join an event that wasn't urgent, because that one
// may have been sent already.
func (st *State) recordMatch(e *Edge, m Match, now time.Time) {
	for i := len(st.Events) - 1; i >= 0; i-- {
		ev := &st.Events[i]
		if ev.Kind != KindKnownBad || now.Sub(ev.RecordedAt) > groupWithin || ev.Urgent() != m.urgent() || len(ev.Matches) >= maxTargets ||
			ev.SourceNamespace != e.SourceNamespace || ev.SourceWorkload != e.SourceWorkload {
			continue
		}
		if e.FirstSeen.Before(ev.FirstSeen) {
			ev.FirstSeen = e.FirstSeen
		}
		if e.LastSeen.After(ev.LastSeen) {
			ev.LastSeen = e.LastSeen
		}
		if !slices.ContainsFunc(ev.Matches, func(have Match) bool { return have.Target == m.Target }) {
			// New slices: readers hold copies of the old ones.
			ev.Matches = append(slices.Clone(ev.Matches), m)
			ev.Targets = append(slices.Clone(ev.Targets), e.Outside)
		}
		return
	}
	st.Seq++
	st.Events = append(st.Events, Event{
		ID: fmt.Sprintf("traffic-%d", st.Seq), Kind: KindKnownBad, FirstSeen: e.FirstSeen, LastSeen: e.LastSeen, RecordedAt: now,
		SourceNamespace: e.SourceNamespace, SourceWorkload: e.SourceWorkload,
		Targets: []string{e.Outside}, Matches: []Match{m},
	})
	st.trim(now)
}
