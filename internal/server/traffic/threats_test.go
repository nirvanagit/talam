package traffic

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nirvanagit/talam/internal/server/threatfox"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// list is a ThreatFox list of "address confidence [compromised]".
func list(t *testing.T, entries ...string) *threatfox.List {
	t.Helper()
	csv := "# ioc_id,ioc_value,ioc_type,threat_type,confidence_level,is_compromised\n" +
		"998,192.0.2.1:1,ip:port,botnet_cc,75,false\n999,filler.example,domain,botnet_cc,75,false\n"
	for i, e := range entries {
		f := strings.Fields(e)
		kind := "domain"
		if strings.Contains(f[0], ":") {
			kind = "ip:port"
		}
		csv += fmt.Sprintf("%d,%s,%s,botnet_cc,%s,%t\n", i+1, f[0], kind, f[1], len(f) > 2)
	}
	l, err := threatfox.Parse(strings.NewReader(csv))
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func (c *cluster) match(l *threatfox.List) []Event {
	c.st.MatchThreats(l, c.now)
	return slices.DeleteFunc(slices.Clone(c.st.Events), func(e Event) bool { return e.Kind != KindKnownBad })
}

func TestKnownBadAddresses(t *testing.T) {
	// From the first minute, while everything else is only learned.
	c := newCluster(t)
	c.add(outside("web", "c2.example"), mesh.TrafficCounts{Requests: 1})
	c.add(outside("web", "fine.example"), mesh.TrafficCounts{Requests: 1})
	c.add(outside("job", "unknown (203.0.113.7:443)"), mesh.TrafficCounts{Requests: 1})
	c.add(outside("job", "unknown (203.0.113.7:80)"), mesh.TrafficCounts{Requests: 1})
	c.add(pair("web", "c2.example"), mesh.TrafficCounts{Requests: 1}) // a workload inside with that name
	c.report()
	first := c.now
	if got := c.match(nil); len(got) != 0 {
		t.Fatalf("without a list: %+v", got)
	}

	// Two hours later both are listed: the calls were made before.
	c.now = c.now.Add(2 * time.Hour)
	l := list(t, "c2.example 100", "203.0.113.7:443 50")
	got := c.match(l)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	web, job := got[0], got[1]
	if web.SourceWorkload != "web" || !web.Urgent() || web.Targets[0] != "c2.example" || !web.FirstSeen.Equal(first) || !web.At().Equal(c.now) {
		t.Errorf("web = %+v", web)
	}
	if job.Urgent() || job.Matches[0].Target != "203.0.113.7:443" || len(job.Targets) != 1 {
		t.Errorf("job = %+v", job)
	}
	// Once each, however often the calls repeat.
	for range 3 {
		c.add(outside("web", "c2.example"), mesh.TrafficCounts{Requests: 1})
		c.report()
		got = c.match(l)
	}
	if len(got) != 2 || !got[0].LastSeen.Equal(c.now) {
		t.Errorf("after more calls: %+v", got)
	}
	// Someone confirms the other: now it is urgent, in an event of its own.
	l = list(t, "c2.example 100", "203.0.113.7:443 90")
	if got = c.match(l); len(got) != 3 || !got[2].Urgent() || got[2].SourceWorkload != "job" {
		t.Errorf("after it was confirmed: %+v", got)
	}
	// Taken off the list: what was recorded stays.
	if got = c.match(list(t, "other.example 100")); len(got) != 3 {
		t.Errorf("after it was taken off: %+v", got)
	}
	// Quiet for two days, then called again.
	c.now = c.now.Add(48 * time.Hour)
	c.add(outside("web", "c2.example"), mesh.TrafficCounts{Requests: 1})
	c.report()
	if got = c.match(l); len(got) != 4 || got[3].SourceWorkload != "web" {
		t.Errorf("called again: %+v", got)
	}
}

func TestKnownBadIsUrgentOnlyIfItIsTheAttackersOwn(t *testing.T) {
	for entry, want := range map[string]bool{"c2.example 75": true, "c2.example 74": false, "c2.example 100 compromised": false} {
		c := newCluster(t)
		c.add(outside("web", "c2.example"), mesh.TrafficCounts{Requests: 1})
		c.report()
		if got := c.match(list(t, entry)); len(got) != 1 || got[0].Urgent() != want {
			t.Errorf("%s: %+v", entry, got)
		}
	}
}

func TestTheAddressCountsWhateverHostWasAsked(t *testing.T) {
	c := newCluster(t)
	c.add(outside("web", "good.example (203.0.113.7:80)"), mesh.TrafficCounts{Requests: 1})
	c.add(outside("api", "c2.example (198.51.100.1:80)"), mesh.TrafficCounts{Requests: 1})
	c.report()
	got := c.match(list(t, "c2.example 100", "203.0.113.7:80 100"))
	if len(got) != 2 || got[0].Matches[0].Target != "203.0.113.7:80" || got[1].Matches[0].Target != "c2.example" {
		t.Errorf("got %+v", got)
	}
}

func TestKnownBadEventsAreGroupedAndBounded(t *testing.T) {
	c := newCluster(t)
	var entries []string
	for i := range 200 {
		entries = append(entries, fmt.Sprintf("c%d.example 100", i))
		c.add(outside("web", fmt.Sprintf("c%d.example", i)), mesh.TrafficCounts{Requests: 1})
	}
	c.report()
	l := list(t, entries...)
	got := c.match(l)
	if len(got) != 4 {
		t.Fatalf("%d events", len(got))
	}
	for _, e := range got {
		if len(e.Targets) != maxTargets || len(e.Matches) != maxTargets {
			t.Errorf("%d targets, %d matches", len(e.Targets), len(e.Matches))
		}
	}
	if again := c.match(l); len(again) != 4 {
		t.Errorf("recorded again: %d events", len(again))
	}
}

func TestCalledAgain(t *testing.T) {
	l := list(t, "a.example 100", "b.example 100")
	c := newCluster(t)
	call := func(hosts ...string) []Event {
		for _, h := range hosts {
			c.add(outside("web", h), mesh.TrafficCounts{Requests: 1})
		}
		c.report()
		return c.match(l)
	}
	hours := func(n int, f func()) {
		for range n {
			c.now = c.now.Add(time.Hour)
			f()
		}
	}
	if got := call("a.example", "b.example"); len(got) != 1 {
		t.Fatalf("got %+v", got)
	}
	// a goes on being called. b is silent, then called again.
	hours(48, func() { call("a.example") })
	if got := call("b.example"); len(got) != 2 || !slices.Equal(got[1].Targets, []string{"b.example"}) {
		t.Errorf("b was called again: %+v", got)
	}
	// Also if its event was dropped to make room.
	c.st.Events = nil
	hours(48, func() { call("a.example") })
	if got := call("b.example"); len(got) != 1 {
		t.Errorf("b was called again, without the old event: %+v", got)
	}
	// Without a list for two days, a's calls went on: not news.
	hours(48, func() {
		c.add(outside("web", "a.example"), mesh.TrafficCounts{Requests: 1})
		c.report()
	})
	if got := c.match(l); len(got) != 1 {
		t.Errorf("the list came back: %+v", got)
	}
	// Nor is another address behind the same name.
	hours(3, func() { call("a.example", fmt.Sprintf("a.example (203.0.113.%d:80)", c.now.Hour())) })
	if got := c.match(l); len(got) != 1 {
		t.Errorf("new addresses of a listed name: %+v", got)
	}
}

// New addresses behind a host the workload already calls aren't news.
func TestAddressesAreNotNewCalls(t *testing.T) {
	c := newCluster(t)
	c.add(outside("web", "unknown"), mesh.TrafficCounts{Connections: 1})
	c.report()
	c.now = c.now.Add(learning)
	c.add(outside("web", "unknown (203.0.113.7:443)"), mesh.TrafficCounts{Connections: 1})
	c.report()
	c.want()
	c.add(outside("web", "new.example (203.0.113.7:80)"), mesh.TrafficCounts{Requests: 1})
	c.report()
	c.want(KindNewOutside)
}
