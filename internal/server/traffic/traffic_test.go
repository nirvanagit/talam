package traffic

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/nirvanagit/talam/internal/telltale"
	"github.com/nirvanagit/talam/pkg/mesh"
)

const learning = 24 * time.Hour

func cert(sa string) string { return "spiffe://cluster.local/ns/shop/sa/" + sa }

func pair(from, to string) mesh.TrafficPair {
	return mesh.TrafficPair{SourceNamespace: "shop", SourceWorkload: from, SourcePrincipal: cert(from),
		DestinationNamespace: "shop", DestinationWorkload: to, Encryption: mesh.EncryptionMutualTLS}
}

func outside(from, host string) mesh.TrafficPair {
	return mesh.TrafficPair{SourceNamespace: "shop", SourceWorkload: from, Outside: host, Encryption: mesh.EncryptionUnknown}
}

// cluster feeds reports to a state, one a minute.
type cluster struct {
	t     *testing.T
	st    State
	now   time.Time
	epoch string
	edges map[mesh.TrafficPair]mesh.TrafficCounts
	order []mesh.TrafficPair
}

func newCluster(t *testing.T) *cluster {
	return &cluster{t: t, now: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), epoch: "a", edges: map[mesh.TrafficPair]mesh.TrafficCounts{}}
}

func (c *cluster) add(p mesh.TrafficPair, n mesh.TrafficCounts) {
	old, ok := c.edges[p]
	if !ok {
		c.order = append(c.order, p)
	}
	c.edges[p] = mesh.TrafficCounts{Requests: old.Requests + n.Requests, Denied: old.Denied + n.Denied, NotFound: old.NotFound + n.NotFound,
		DeniedInBursts: old.DeniedInBursts + n.DeniedInBursts, NotFoundInBursts: old.NotFoundInBursts + n.NotFoundInBursts}
}

func (c *cluster) report() []Event {
	c.now = c.now.Add(time.Minute)
	r := telltale.Traffic{ObservedAt: c.now, Epoch: c.epoch}
	for _, p := range c.order {
		r.Edges = append(r.Edges, mesh.TrafficEdge{TrafficPair: p, TrafficCounts: c.edges[p]})
	}
	c.st.Apply(r, c.now, learning)
	return c.st.Events
}

// learned is a cluster past its learning period in which web calls api.
func learned(t *testing.T) *cluster {
	c := newCluster(t)
	c.add(pair("web", "api"), mesh.TrafficCounts{Requests: 5})
	if ev := c.report(); len(ev) != 0 {
		t.Fatalf("events while learning: %+v", ev)
	}
	c.now = c.now.Add(learning)
	if ev := c.report(); len(ev) != 0 {
		t.Fatalf("a learned call is an event: %+v", ev)
	}
	return c
}

func (c *cluster) want(kinds ...Kind) {
	c.t.Helper()
	var got []Kind
	for _, e := range c.st.Events {
		got = append(got, e.Kind)
	}
	if fmt.Sprint(got) != fmt.Sprint(kinds) {
		c.t.Fatalf("events = %+v, want %v", c.st.Events, kinds)
	}
}

func TestNewCallsAreEventsOnlyAfterLearning(t *testing.T) {
	c := learned(t)
	c.add(pair("web", "payments"), mesh.TrafficCounts{Requests: 1})
	c.report()
	c.want(KindNewCaller)
	if e := c.st.Events[0]; e.SourcePrincipal != cert("web") || e.Targets[0] != "shop/payments" || e.Wide {
		t.Errorf("event = %+v", e)
	}
	// Once recorded, it is known.
	c.add(pair("web", "payments"), mesh.TrafficCounts{Requests: 9})
	c.now = c.now.Add(3 * time.Hour)
	c.report()
	c.want(KindNewCaller)
}

func TestOneCallerLookingAroundIsOneWideEvent(t *testing.T) {
	c := learned(t)
	for i := range 60 {
		c.add(pair("web", fmt.Sprint("svc-", i)), mesh.TrafficCounts{Requests: 1})
	}
	c.report()
	c.want(KindNewCaller)
	if e := c.st.Events[0]; !e.Wide || len(e.Targets) != maxTargets {
		t.Errorf("wide = %t, %d targets", e.Wide, len(e.Targets))
	}
	// A different caller is a different event.
	c.add(pair("api", "payments"), mesh.TrafficCounts{Requests: 1})
	c.report()
	c.want(KindNewCaller, KindNewCaller)
}

func TestAStolenNameIsNew(t *testing.T) {
	c := learned(t)
	p := pair("web", "api")
	p.SourcePrincipal = cert("intruder") // says it is web; its certificate says otherwise
	c.add(p, mesh.TrafficCounts{Requests: 1})
	c.report()
	c.want(KindNewCaller)
	if c.st.Events[0].SourcePrincipal != cert("intruder") {
		t.Errorf("event = %+v", c.st.Events[0])
	}
}

func TestOutsideAndPlaintext(t *testing.T) {
	c := learned(t)
	c.add(outside("web", "203.0.113.9"), mesh.TrafficCounts{Requests: 1})
	c.report()
	c.want(KindNewOutside)

	plain := pair("web", "api")
	plain.SourcePrincipal, plain.Encryption = "", mesh.EncryptionNone
	c.add(plain, mesh.TrafficCounts{Requests: 1})
	c.report()
	c.want(KindNewOutside, KindPlaintext)

	// The other way, from plaintext to mutual TLS, is good news.
	d := newCluster(t)
	d.add(plain, mesh.TrafficCounts{Requests: 1})
	d.report()
	d.now = d.now.Add(learning)
	d.add(pair("web", "api"), mesh.TrafficCounts{Requests: 1})
	d.report()
	d.want()
}

func TestBursts(t *testing.T) {
	c := newCluster(t)
	c.add(pair("web", "api"), mesh.TrafficCounts{Requests: 100, Denied: 19, NotFound: 49})
	c.report()
	c.want()
	// Also while learning.
	c.add(pair("web", "api"), mesh.TrafficCounts{Requests: 100, Denied: 20, DeniedInBursts: 20})
	c.report()
	c.want(KindDenied)
	// The same burst going on is the same event.
	c.add(pair("web", "api"), mesh.TrafficCounts{Requests: 100, Denied: 30, DeniedInBursts: 30})
	c.report()
	c.want(KindDenied)
	if e := c.st.Events[0]; e.Count != 50 || !e.LastSeen.After(e.FirstSeen) {
		t.Errorf("event = %+v", e)
	}
	// A report resent as it was adds nothing.
	c.report()
	if c.st.Events[0].Count != 50 {
		t.Errorf("counted twice: %+v", c.st.Events[0])
	}
	// After an hour's pause it is a new event.
	c.now = c.now.Add(2 * time.Hour)
	c.report()
	c.add(pair("web", "api"), mesh.TrafficCounts{NotFound: 50, NotFoundInBursts: 50, Denied: 20, DeniedInBursts: 20})
	c.report()
	c.want(KindDenied, KindDenied, KindNotFound)
}

func TestCountsSurviveAnAgentRestartAndAGap(t *testing.T) {
	c := newCluster(t)
	c.add(pair("web", "api"), mesh.TrafficCounts{Requests: 1000, Denied: 15})
	c.report()
	// The agent restarts and counts from zero.
	c.epoch = "b"
	c.edges[pair("web", "api")] = mesh.TrafficCounts{Requests: 18, Denied: 18}
	c.report()
	c.want()
	// A burst while there was no connection is in the next report.
	c.now = c.now.Add(time.Hour)
	c.add(pair("web", "api"), mesh.TrafficCounts{Requests: 60, Denied: 60, DeniedInBursts: 60})
	c.report()
	c.want(KindDenied)
}

func TestCallsNotMadeForAMonthAreNewAgain(t *testing.T) {
	c := learned(t)
	// The agent still lists the call, with the same counts.
	month := func() {
		for range 32 {
			c.now = c.now.Add(24 * time.Hour)
			c.report()
		}
	}
	month()
	c.want()
	c.add(pair("web", "api"), mesh.TrafficCounts{Requests: 1})
	c.report()
	c.want(KindNewCaller)

	// The agent restarted and doesn't.
	c = learned(t)
	c.order, c.epoch = nil, "b"
	month()
	if len(c.st.Edges) != 0 {
		t.Fatalf("edges = %+v", c.st.Edges)
	}
	c.order = []mesh.TrafficPair{pair("web", "api")}
	c.report()
	c.want(KindNewCaller)
}

func TestNoReportsForAMonthStartsLearningAgain(t *testing.T) {
	c := learned(t)
	c.now = c.now.Add(forgetAfter + time.Hour)
	c.add(pair("web", "api"), mesh.TrafficCounts{Requests: 1})
	c.report()
	c.want()
}

// Someone controls the pod "evil" and what its proxy reports.
func TestAnIntruderCantEraseTheEventAboutItself(t *testing.T) {
	c := learned(t)
	c.add(outside("evil", "c2.example"), mesh.TrafficCounts{Requests: 1})
	c.add(pair("evil", "evil"), mesh.TrafficCounts{Requests: 1})
	c.report()
	c.add(pair("evil", "payments"), mesh.TrafficCounts{Requests: 1})
	c.report()
	for i := range maxEvents + 100 {
		c.add(pair(fmt.Sprint("made-up-", i), "evil"), mesh.TrafficCounts{Requests: 1})
	}
	c.report()
	if !slices.ContainsFunc(c.st.Events, func(e Event) bool { return slices.Contains(e.Targets, "shop/payments") }) {
		t.Error("the event is gone")
	}
	if c.st.Events[0].Kind != KindNewOutside {
		t.Error("the event about the outside address is gone")
	}
}

func TestCallsStillListedAreDroppedLast(t *testing.T) {
	c := learned(t)
	old := telltale.Traffic{Epoch: "1"}
	for i := range 15000 {
		old.Edges = append(old.Edges, mesh.TrafficEdge{TrafficPair: pair(fmt.Sprint("old", i), "api")})
	}
	c.st.Apply(old, c.now, learning)
	listed := telltale.Traffic{Epoch: "2"}
	for i := range 8000 {
		listed.Edges = append(listed.Edges, mesh.TrafficEdge{TrafficPair: pair(fmt.Sprint("new", i), "payments")})
	}
	c.st.Apply(listed, c.now, learning)
	if len(c.st.Edges) > maxEdges {
		t.Errorf("%d edges", len(c.st.Edges))
	}
	if c.st.Apply(listed, c.now.Add(time.Minute), learning) {
		t.Error("the same report again is news")
	}
}

func TestACallerThatHidesItsNameIsNew(t *testing.T) {
	c := learned(t)
	p := pair("", "api")
	p.SourcePrincipal = cert("web")
	c.add(p, mesh.TrafficCounts{Requests: 1})
	c.report()
	c.want(KindNewCaller)
}

func TestLearningStartsWithTheFirstCall(t *testing.T) {
	c := newCluster(t)
	c.report() // no proxy could be read
	c.now = c.now.Add(2 * learning)
	c.add(pair("web", "api"), mesh.TrafficCounts{Requests: 1})
	c.report()
	c.want()
}

func TestOneWorkloadCantPushOutWhatOthersReport(t *testing.T) {
	c := learned(t)
	c.add(outside("payments", "203.0.113.9"), mesh.TrafficCounts{Requests: 1})
	c.report()
	for round := range 5 {
		made := telltale.Traffic{Epoch: fmt.Sprint(round)}
		for i := range 9000 {
			made.Edges = append(made.Edges, mesh.TrafficEdge{TrafficPair: pair(fmt.Sprintf("x%d-%d", round, i), "evil"), TrafficCounts: mesh.TrafficCounts{Requests: 1}})
		}
		c.now = c.now.Add(time.Minute)
		c.st.Apply(made, c.now, learning)
	}
	if c.st.Events[0].Kind != KindNewOutside || !c.st.Truncated || len(c.st.Events) > maxEvents {
		t.Errorf("first event %+v, truncated %t, %d events", c.st.Events[0], c.st.Truncated, len(c.st.Events))
	}
	if !slices.ContainsFunc(c.st.Edges, func(e Edge) bool { return e.TrafficPair == pair("web", "api") }) {
		t.Error("a learned call was pushed out")
	}
}

func TestStateIsBounded(t *testing.T) {
	c := learned(t)
	for i := range maxEvents + 50 {
		c.add(pair(fmt.Sprint("w", i), "api"), mesh.TrafficCounts{Requests: 1})
	}
	c.report()
	if len(c.st.Events) != maxEvents {
		t.Errorf("%d events", len(c.st.Events))
	}
	var many telltale.Traffic
	many.Epoch = "z"
	for i := range maxEdges + 5 {
		many.Edges = append(many.Edges, mesh.TrafficEdge{TrafficPair: outside("web", fmt.Sprint(i))})
	}
	c.st.Apply(many, c.now.Add(time.Minute), learning)
	if len(c.st.Edges) > maxEdges {
		t.Errorf("%d edges", len(c.st.Edges))
	}
}
