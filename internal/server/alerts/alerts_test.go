package alerts

import (
	"slices"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2027, 1, 4, 10, 0, 0, 0, time.UTC)

func mustParse(t *testing.T, s string) Config {
	t.Helper()
	c, err := Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

const slackConfig = "type: slack\nurl: https://hooks.example.com/services/T/B/s3cret\n"

func incident(id string) Alert {
	return Alert{Key: "incident/" + id, Kind: KindIncident, Severity: Critical, Title: "rule on res/" + id + " in cluster prod",
		PlainTitle: "an incident", Cluster: "prod", Resource: "res/" + id, Rule: "rule", Path: "#incident=" + id}
}

// world plays one destination over time.
type world struct {
	t    *testing.T
	c    Config
	d    *Destination
	now  time.Time
	open []Alert
	// silent: nobody can say whether a missing problem is over.
	silent bool
}

func newWorld(t *testing.T, config string, open ...Alert) *world {
	return &world{t: t, c: mustParse(t, config), d: &Destination{Deliveries: map[string]*Delivery{}}, now: t0, open: open}
}

func (w *world) due(after time.Duration) []Message {
	w.now = w.now.Add(after)
	w.d.Update(w.c, Snapshot{Open: w.open, Resolved: func(Alert) bool { return !w.silent }}, w.now)
	return w.d.Due(w.c, sizeOf(w.c.Type), w.now)
}

// round delivers what is due and returns it as "+key" and "-key".
func (w *world) round(after time.Duration) string {
	var out []string
	for _, m := range w.due(after) {
		w.d.Begin(m, w.now)
		w.d.Sent(m, w.now)
		out = append(out, describe(m)...)
	}
	return strings.Join(out, " ")
}

func describe(m Message) (out []string) {
	for _, it := range m.Items {
		if it.ResolvedAt.IsZero() {
			out = append(out, "+"+it.Key)
		} else {
			out = append(out, "-"+it.Key)
		}
	}
	return out
}

func (w *world) want(got, want string) {
	w.t.Helper()
	if got != want {
		w.t.Fatalf("at %s sent %q, want %q", w.now.Format(time.TimeOnly), got, want)
	}
}

func TestOneAlertPerProblem(t *testing.T) {
	w := newWorld(t, slackConfig, incident("a"))
	w.want(w.round(0), "+incident/a")
	for range 100 {
		w.want(w.round(time.Minute), "")
	}
	w.open = nil
	w.want(w.round(time.Minute), "")
	w.want(w.round(settle-time.Second), "")
	w.want(w.round(time.Second), "-incident/a")
	w.want(w.round(time.Hour), "")
	w.open = []Alert{incident("a")}
	w.want(w.round(time.Hour), "+incident/a")
}

func TestAProblemThatComesAndGoesIsOneAlert(t *testing.T) {
	w := newWorld(t, slackConfig, incident("a"))
	w.want(w.round(0), "+incident/a")
	for range 20 {
		w.open = nil
		w.want(w.round(2*time.Minute), "")
		w.open = []Alert{incident("a")}
		w.want(w.round(2*time.Minute), "")
	}
}

func TestASilentAgentDoesNotResolve(t *testing.T) {
	w := newWorld(t, slackConfig, incident("a"))
	w.round(0)
	w.open, w.silent = nil, true
	w.want(w.round(0), "")
	w.want(w.round(24*time.Hour), "")
}

func TestFailuresAreRetriedUntilDelivered(t *testing.T) {
	w := newWorld(t, slackConfig, incident("a"))
	fail := func(wait time.Duration) {
		m := w.due(0)
		if len(m) != 1 {
			t.Fatalf("due = %v", m)
		}
		w.d.Begin(m[0], w.now)
		if len(w.due(0)) != 0 {
			t.Fatal("due again while it is being sent")
		}
		w.d.Failed(m[0], failure{why: "down", wait: wait}, w.now)
	}
	for _, d := range append(slices.Clone(retryDelays), 15*time.Minute, 15*time.Minute) {
		fail(0)
		if len(w.due(d-time.Second)) != 0 {
			t.Fatalf("retried before %s", d)
		}
		w.now = w.now.Add(time.Second)
	}
	fail(3 * time.Hour) // Retry-After
	if len(w.due(3*time.Hour-time.Second)) != 0 {
		t.Fatal("Retry-After ignored")
	}
	fail2 := w.d.Error
	// It ended while Slack was down: say so once, as resolved.
	w.open = nil
	w.want(w.round(time.Hour), "")
	w.want(w.round(settle), "-incident/a")
	if fail2 != "down" || w.d.Error != "" {
		t.Errorf("error = %q, then %q", fail2, w.d.Error)
	}
}

func TestReopenedAfterAResolveThatMayHaveArrived(t *testing.T) {
	w := newWorld(t, slackConfig, incident("a"))
	w.round(0)
	first := *w.d.Deliveries["incident/a"]
	w.open = nil
	w.due(time.Minute)
	m := w.due(settle)
	w.d.Begin(m[0], w.now)
	w.d.Failed(m[0], failure{why: "timed out"}, w.now)
	w.open = []Alert{incident("a")}
	w.want(w.round(time.Minute), "+incident/a")
	again := *w.d.Deliveries["incident/a"]
	if again.ID != first.ID || !again.OpenedAt.After(first.OpenedAt) {
		t.Errorf("first %+v, again %+v", first, again)
	}
}

func TestPagerDutyIsOnlyToldToCloseWhatItMayHave(t *testing.T) {
	const pd = "type: pagerduty\nroutingKey: 0123456789abcdef0123456789abcdef\n"
	w := newWorld(t, pd, incident("a"), incident("b"))
	m := w.due(0)
	if len(m) != 2 {
		t.Fatalf("%d messages, want one per alert", len(m))
	}
	w.d.Begin(m[0], w.now) // a may have arrived; b was never tried
	w.d.Failed(m[0], failure{why: "timed out"}, w.now)
	w.open = nil
	w.due(time.Minute)
	w.want(w.round(settle), "-incident/a")
	if len(w.d.Deliveries) != 0 {
		t.Errorf("left %v", w.d.Deliveries)
	}
}

func TestDailySummary(t *testing.T) {
	w := newWorld(t, "type: email\nserver: mail.example.com:587\nfrom: a@example.com\nto: [b@example.com]\n", incident("a"))
	w.want(w.round(0), "") // 10:00; the summary is at 08:00
	w.open = append(w.open, incident("b"))
	w.round(time.Hour)
	w.open = []Alert{incident("a")} // b came and went
	w.want(w.round(20*time.Hour), "")
	m := w.due(time.Hour) // 08:00
	if len(m) != 1 || !m[0].Daily || strings.Join(describe(m[0]), " ") != "+incident/a -incident/b" {
		t.Fatalf("summary = %+v", m)
	}
	w.d.Begin(m[0], w.now)
	w.d.Failed(m[0], failure{why: "down"}, w.now)
	if len(w.due(30*time.Second)) != 0 {
		t.Fatal("retried at once")
	}
	w.want(w.round(time.Minute), "+incident/a -incident/b")
	w.want(w.round(time.Hour), "")
	// The next day it is still open, and nothing is new.
	m = w.due(23 * time.Hour)
	if len(m) != 1 || len(m[0].Items) != 0 || len(m[0].StillOpen) != 1 {
		t.Fatalf("second summary = %+v", m)
	}
	w.d.Sent(m[0], w.now)
	// Everything is over: one last summary, then silence.
	w.open = nil
	w.want(w.round(time.Hour), "")
	w.want(w.round(24*time.Hour), "-incident/a")
	w.want(w.round(24*time.Hour), "")
}

func TestTrafficIsSentOnceAndNeverResolved(t *testing.T) {
	a := Alert{Key: "traffic/prod/1", Kind: KindTraffic, Severity: Warning, Cluster: "prod"}
	w := newWorld(t, slackConfig+"traffic: true\n", a)
	w.want(w.round(0), "+traffic/prod/1")
	w.want(w.round(TrafficMaxAge), "")
	w.open = nil
	w.want(w.round(time.Second), "")
	if len(w.d.Deliveries) != 0 {
		t.Error("remembered for ever")
	}
}

func TestEachDestinationChoosesWhatItGets(t *testing.T) {
	warn := incident("w")
	warn.Severity = Warning
	other := incident("o")
	other.Cluster = "dev"
	all := []Alert{incident("c"), warn, other,
		{Key: "exploited", Kind: KindExploited, Severity: Critical, Cluster: "prod"},
		{Key: "threat", Kind: KindThreat, Severity: Critical, Cluster: "prod"},
		{Key: "traffic", Kind: KindTraffic, Severity: Warning, Cluster: "prod"}}
	for config, want := range map[string]string{
		"":                                     "+exploited +incident/c +incident/o +threat",
		"incidents: warning\nclusters: [prod]": "+exploited +incident/c +incident/w +threat",
		"incidents: none":                      "+exploited +threat",
		"exploited: false\nclusters: [dev]":    "+incident/o",
		"incidents: none\nexploited: false\nthreats: false\ntraffic: true": "+traffic",
	} {
		w := newWorld(t, slackConfig+config, all...)
		if got := w.round(0); got != want {
			t.Errorf("%q: sent %q, want %q", config, got, want)
		}
	}
}

func TestNarrowedSettingsDropWhatWaits(t *testing.T) {
	w := newWorld(t, slackConfig, incident("a"), incident("b"))
	w.d.Update(w.c, Snapshot{Open: w.open, Resolved: func(Alert) bool { return true }}, w.now)
	w.d.Deliveries["incident/a"].Told = true
	w.c = mustParse(t, slackConfig+"incidents: none\n")
	w.want(w.round(time.Minute), "")
	w.open = nil
	w.round(time.Minute)
	w.want(w.round(settle), "-incident/a") // it was told, so it hears the end
}

func TestParse(t *testing.T) {
	good := "type: webhook\nurl: https://example.com/x\n"
	for config, want := range map[string]string{
		"type: slack\nurl: http://hooks.example.com/s3cret": "https://",
		"type: slack": "https://",
		"type: teams\nurl: https://s3cret.example.com":             "type must be",
		"https://hooks.example.com/s3cret":                         "not valid YAML",
		good + "severity: high":                                    `unknown setting "severity"`,
		"{type: slack, url:https://hooks.example.com/s3cret}":      "space after every colon",
		"password:s3cret: x":                                       "space after every colon",
		good + "incidents: high":                                   "incidents must be",
		good + "incidents: none\nexploited: false\nthreats: false": "nothing to send",
		good + "when: hourly":                                      "when must be",
		good + "when: daily 25:00":                                 "when must be",
		good + "secret: s3cret":                                    "secret must be",
		good + "routingKey: s3cret":                                "routingKey isn't a setting of type webhook",
		good + "ca: s3cret":                                        "ca holds no",
		"type: pagerduty\nroutingKey: s3cret":                      "routingKey must be",
		"type: pagerduty\nroutingKey: 0123456789abcdef0123456789abcdef\nwhen: daily 08:00": "can't be a daily",
		"type: email\nserver: mail\nfrom: a@b.c\nto: [a@b.c]":                              "host:port",
		"type: email\nserver: mail:587\nfrom: a@b.c":                                       "at least one",
		"type: email\nserver: mail:587\nfrom: a@b.c\nto: [s3cret]":                         "entry 1 of to",
		"type: email\nserver: mail:587\nfrom: a@b.c\nto: [a@b.c]\npassword: s3cret":        "go together",
	} {
		_, err := Parse([]byte(config))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", config, err, want)
		} else if strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%q: the error shows a value: %v", config, err)
		}
	}
}

func TestClean(t *testing.T) {
	if got := Clean("a\r\nBcc: x`\u202e" + strings.Repeat("é", 400)); strings.ContainsAny(got, "\r\n`\u202e") || len([]rune(got)) > maxText+1 {
		t.Errorf("%q", got)
	}
}

func TestPagerDutyThatWasDownStillHearsTheEnd(t *testing.T) {
	const pd = "type: pagerduty\nroutingKey: 0123456789abcdef0123456789abcdef\n"
	w := newWorld(t, pd, incident("a"))
	w.want(w.round(0), "+incident/a")
	w.open = nil
	w.due(time.Minute)
	m := w.due(settle)
	w.d.Begin(m[0], w.now)
	w.d.Failed(m[0], failure{why: "down"}, w.now)
	w.open = []Alert{incident("a")} // back, but nothing gets through
	w.due(time.Second)
	w.open = nil
	w.due(time.Second)
	w.want(w.round(time.Hour), "-incident/a")
}

func TestAnUnreachableDestinationIsLeftAlone(t *testing.T) {
	const pd = "type: pagerduty\nroutingKey: 0123456789abcdef0123456789abcdef\n"
	var open []Alert
	for _, id := range strings.Split("abcdefghij", "") {
		open = append(open, incident(id))
	}
	w := newWorld(t, pd, open...)
	m := w.due(0)
	w.d.Begin(m[0], w.now)
	w.d.Failed(m[0], failure{why: "429", wait: time.Hour}, w.now)
	w.open = append(w.open, incident("new"))
	if got := w.due(time.Hour - time.Second); len(got) != 0 {
		t.Fatalf("%d messages before the hour it asked for", len(got))
	}
	m = w.due(time.Second)
	if len(m) != 11 {
		t.Fatalf("%d messages after it, want 11", len(m))
	}
	// It refuses one: only that one waits.
	w.d.Begin(m[0], w.now)
	w.d.Failed(m[0], failure{why: "400", refused: true}, w.now)
	if got := w.due(time.Second); len(got) != 10 {
		t.Fatalf("%d messages after a refusal, want the other 10", len(got))
	}
}

func TestSummariesKeepToTheirTime(t *testing.T) {
	daily := slackConfig + "when: daily 08:00\n"
	w := newWorld(t, daily)
	w.want(w.round(0), "")
	w.want(w.round(22*time.Hour), "") // 08:00, nothing to say
	w.open = []Alert{incident("a")}
	w.want(w.round(6*time.Hour), "") // 14:00
	w.want(w.round(18*time.Hour), "+incident/a")
	// Changing to a summary doesn't send one at once.
	w = newWorld(t, slackConfig, incident("a"))
	w.round(0)
	w.c = mustParse(t, daily)
	if m := w.due(48 * time.Hour); len(m) != 0 {
		t.Errorf("a summary at %s: %+v", w.now, m)
	}
}

func TestSlackNamesEveryAlert(t *testing.T) {
	var open []Alert
	for i := range 50 {
		open = append(open, incident(strings.Repeat("x", i+1)))
	}
	w := newWorld(t, slackConfig, open...)
	named := 0
	for _, m := range w.due(0) {
		named += strings.Count(slack{}.text(m), "Critical:")
	}
	if named != 50 {
		t.Errorf("%d of 50 named", named)
	}
}

func TestDroppedTrafficEventsAreForgotten(t *testing.T) {
	w := newWorld(t, slackConfig+"traffic: true\n")
	for i := range 100 {
		w.open = []Alert{{Key: strings.Repeat("t", i+1), Kind: KindTraffic, Severity: Warning, Cluster: "prod"}}
		w.round(time.Second)
	}
	if len(w.d.Deliveries) != 1 {
		t.Errorf("%d remembered", len(w.d.Deliveries))
	}
}

func TestAnAlertThatNeverGetsThroughDoesNotBlockTheOthers(t *testing.T) {
	for _, config := range []string{slackConfig, "type: pagerduty\nroutingKey: 0123456789abcdef0123456789abcdef\n"} {
		for _, refused := range []bool{true, false} {
			w := newWorld(t, config, incident("bad"), incident("b"), incident("c"))
			for range 60 {
				for _, m := range w.due(time.Minute) {
					w.d.Begin(m, w.now)
					if !strings.Contains(strings.Join(describe(m), " "), "bad") {
						w.d.Sent(m, w.now)
						continue
					}
					w.d.Failed(m, failure{why: "no", refused: refused}, w.now)
					if !refused {
						break
					}
				}
			}
			if n := w.d.Waiting(w.now, func(string) bool { return true }); n != 1 {
				t.Errorf("%s refused=%v: %d still wait, want only the bad one", w.c.Type, refused, n)
			}
		}
	}
}

func TestDailySummaryHasEveryTrafficEvent(t *testing.T) {
	daily := slackConfig + "traffic: true\nwhen: daily 08:00\n"
	w := newWorld(t, daily)
	w.round(22*time.Hour + time.Second) // just after 08:00
	w.open = []Alert{{Key: "traffic/1", Kind: KindTraffic, Severity: Warning, Cluster: "prod"}}
	w.round(time.Second)
	w.open = nil // a day old
	w.want(w.round(24*time.Hour), "+traffic/1")
	w.round(time.Second)
	if len(w.d.Deliveries) != 0 {
		t.Error("remembered after it was told")
	}
	w.open = nil
	for i := range maxEvents + 50 {
		w.open = append(w.open, Alert{Key: "traffic/x" + strings.Repeat("i", i), Kind: KindTraffic, Cluster: "prod"})
	}
	w.round(time.Second)
	if len(w.d.Deliveries) != maxEvents {
		t.Errorf("%d events kept", len(w.d.Deliveries))
	}
}

func TestAnEarlierSummaryTimeStartsTheNextDay(t *testing.T) {
	w := newWorld(t, slackConfig+"when: daily 18:00\n", incident("a"))
	w.want(w.round(0), "")
	w.want(w.round(8*time.Hour), "+incident/a")
	w.now = w.now.Add(18 * time.Hour) // noon
	w.c = mustParse(t, slackConfig+"when: daily 08:00\n")
	if m := w.due(0); len(m) != 0 {
		t.Errorf("a summary at %s", w.now)
	}
	if m := w.due(20 * time.Hour); len(m) != 1 {
		t.Errorf("no summary at %s", w.now)
	}
}
