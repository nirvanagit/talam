// Package alerts tells people outside the console about urgent problems
// (ADR-0016). State.Update decides, in one place, what each destination has
// yet to hear; the senders only deliver it. Fixed rules, no LLM, and no LLM
// text is ever sent.
package alerts

import (
	"crypto/rand"
	"encoding/hex"
	"slices"
	"strings"
	"time"
	"unicode"
)

// Kind is what an alert is about.
type Kind string

const (
	// KindIncident: an open incident.
	KindIncident Kind = "incident"
	// KindExploited: a cluster runs a mesh version with a vulnerability on
	// CISA's exploited list (ADR-0013).
	KindExploited Kind = "exploited-vulnerability"
	// KindTraffic: an unusual traffic event (ADR-0015). It happened and is
	// over, so it is never resolved.
	KindTraffic Kind = "unusual-traffic"
	kindTest    Kind = "test"
)

// Severities, from most to least urgent.
const (
	Critical = "critical"
	Warning  = "warning"
	Info     = "info"
)

var severities = []string{Critical, Warning, Info}

// Alert is one problem worth telling someone about.
type Alert struct {
	// Key identifies the problem inside talam. It is never sent.
	Key      string `json:"key"`
	Kind     Kind   `json:"kind"`
	Severity string `json:"severity"`
	// Title names the cluster and resource. PlainTitle doesn't, for
	// destinations with hideNames.
	Title      string `json:"title"`
	PlainTitle string `json:"plainTitle"`
	Cluster    string `json:"cluster"`
	Resource   string `json:"resource,omitempty"`
	// Rule is the analyzer, the CVE or the kind of traffic.
	Rule string `json:"rule"`
	// Targets are what a workload called. Whoever controls the workload
	// chooses these names.
	Targets []string `json:"targets,omitempty"`
	// Path is the console page about it.
	Path string `json:"path"`
}

const (
	maxText    = 300
	maxTargets = 5
)

// Clean makes text from a cluster safe to put on one line of a message.
func Clean(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '`':
			return '\''
		case !unicode.IsPrint(r): // also line breaks and text-direction marks
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	if r := []rune(s); len(r) > maxText {
		s = string(r[:maxText]) + "…"
	}
	return s
}

func (a Alert) clean() Alert {
	for _, f := range []*string{&a.Title, &a.PlainTitle, &a.Cluster, &a.Resource, &a.Rule} {
		*f = Clean(*f)
	}
	targets := a.Targets[:min(len(a.Targets), maxTargets)]
	a.Targets = nil
	for _, t := range targets {
		a.Targets = append(a.Targets, Clean(t))
	}
	return a
}

// Snapshot is what is wrong now.
type Snapshot struct {
	Open []Alert
	// Resolved reports whether a problem that isn't in Open is known to be
	// over. An agent that is silent doesn't make a problem go away.
	Resolved func(Alert) bool
}

// Delivery is what one destination knows about one problem.
type Delivery struct {
	Alert Alert `json:"alert"`
	// ID names the problem to the destination. It is random, so it says
	// nothing about the cluster and can't clash with another talam-server's.
	ID       string    `json:"id"`
	OpenedAt time.Time `json:"openedAt"`
	// Told is set once the destination has accepted that the problem exists.
	Told bool `json:"told,omitempty"`
	// GoneAt is when the problem was found to be over.
	GoneAt time.Time `json:"goneAt,omitzero"`
	// Attempts counts tries of the message that is due now, from before each
	// is made. Next is when to try again.
	Attempts int       `json:"attempts,omitempty"`
	Next     time.Time `json:"next,omitzero"`
}

// Destination is the persisted state of one destination.
type Destination struct {
	Since      time.Time            `json:"since"`
	Deliveries map[string]*Delivery `json:"deliveries"` // by Alert.Key
	SentAt     time.Time            `json:"sentAt,omitzero"`
	// Error is why the last try failed, or why the settings were refused.
	Error   string    `json:"error,omitempty"`
	ErrorAt time.Time `json:"errorAt,omitzero"`
	// Summary is the day's summary last dealt with; the rest is its retries.
	Summary         time.Time `json:"summary,omitzero"`
	SummaryAttempts int       `json:"summaryAttempts,omitempty"`
	SummaryNext     time.Time `json:"summaryNext,omitzero"`
}

// State is every destination's, by name.
type State map[string]*Destination

const (
	// settle is how long a problem must be gone before anyone is told, so a
	// problem that comes and goes is one alert.
	settle = 5 * time.Minute
	// giveUp drops what a broken destination never took, once it is over.
	giveUp = 7 * 24 * time.Hour
	// TrafficMaxAge: older traffic events are not alerted on, so a new
	// destination doesn't get the whole history.
	TrafficMaxAge = 24 * time.Hour
)

// retryDelays are the waits after each failed try; the last one repeats.
var retryDelays = []time.Duration{time.Minute, 2 * time.Minute, 5 * time.Minute, 15 * time.Minute, 30 * time.Minute, time.Hour}

func delay(attempts int) time.Duration {
	return retryDelays[min(max(attempts, 1), len(retryDelays))-1]
}

func newDestination(now time.Time) *Destination {
	return &Destination{Since: now, Deliveries: map[string]*Delivery{}}
}

// Update works out what c's destination has yet to hear, and reports whether
// anything changed.
func (d *Destination) Update(c Config, snap Snapshot, now time.Time) bool {
	changed := false
	open := make(map[string]bool, len(snap.Open))
	for _, a := range snap.Open {
		open[a.Key] = true
		dl := d.Deliveries[a.Key]
		if dl == nil {
			if !c.wants(a) {
				continue
			}
			id := make([]byte, 12)
			_, _ = rand.Read(id)
			d.Deliveries[a.Key] = &Delivery{Alert: a.clean(), ID: hex.EncodeToString(id), OpenedAt: now}
			changed = true
			continue
		}
		if !dl.GoneAt.IsZero() {
			// It is back. If "resolved" may have arrived, say so again.
			if dl.Told && dl.Attempts > 0 {
				dl.Told, dl.OpenedAt = false, now
			}
			dl.GoneAt, dl.Attempts, dl.Next = time.Time{}, 0, time.Time{}
			changed = true
		}
	}
	for key, dl := range d.Deliveries {
		switch {
		case !dl.Told && !c.wants(dl.Alert) && (dl.Attempts == 0 || c.Type != TypePagerDuty):
			// The settings no longer ask for it. After a failed try, PagerDuty
			// may still have it open, so that one is seen through.
			delete(d.Deliveries, key)
			changed = true
		case dl.Alert.Kind == KindTraffic:
			// Remembered for longer than the event can be in Open.
			age := now.Sub(dl.OpenedAt)
			if (dl.Told && age > 2*TrafficMaxAge) || age > giveUp {
				delete(d.Deliveries, key)
				changed = true
			}
		case !dl.GoneAt.IsZero():
			// PagerDuty has nothing to close if it was never called.
			if now.Sub(dl.GoneAt) > giveUp || (c.Type == TypePagerDuty && !dl.Told && dl.Attempts == 0) {
				delete(d.Deliveries, key)
				changed = true
			}
		case !open[key] && snap.Resolved(dl.Alert):
			dl.GoneAt = now
			if dl.Told {
				dl.Attempts, dl.Next = 0, time.Time{}
			}
			changed = true
		}
	}
	return changed
}

// Item is one alert as a destination is told about it.
type Item struct {
	Alert
	ID         string
	OpenedAt   time.Time
	ResolvedAt time.Time // zero while it is open
}

// Message is one request to a destination.
type Message struct {
	Items []Item
	// StillOpen are problems it already knows, listed in a daily summary.
	StillOpen []Item
	Daily     bool
}

func (dl *Delivery) item() Item {
	return Item{Alert: dl.Alert, ID: dl.ID, OpenedAt: dl.OpenedAt, ResolvedAt: dl.GoneAt}
}

// due reports whether there is something to say about it.
func (dl *Delivery) due(now time.Time) bool {
	if dl.GoneAt.IsZero() {
		return !dl.Told
	}
	return now.Sub(dl.GoneAt) >= settle
}

// Waiting counts what clusters that in returns true for have yet to tell it.
func (d *Destination) Waiting(now time.Time, in func(cluster string) bool) int {
	n := 0
	for _, dl := range d.Deliveries {
		if in(dl.Alert.Cluster) && dl.due(now) {
			n++
		}
	}
	return n
}

// Due returns the messages to send now, each of at most size alerts, oldest
// problem first.
func (d *Destination) Due(c Config, size int, now time.Time) []Message {
	var items, known []Item
	for _, dl := range d.Deliveries {
		switch {
		case dl.due(now):
			if c.daily || !now.Before(dl.Next) {
				items = append(items, dl.item())
			}
		case dl.Alert.Kind != KindTraffic && dl.GoneAt.IsZero():
			known = append(known, dl.item())
		}
	}
	order := func(a, b Item) int {
		if n := a.OpenedAt.Compare(b.OpenedAt); n != 0 {
			return n
		}
		return strings.Compare(a.Key, b.Key)
	}
	slices.SortFunc(items, order)
	slices.SortFunc(known, order)
	if c.daily {
		if !d.summaryDue(c, now) || now.Before(d.SummaryNext) || len(items)+len(known) == 0 {
			return nil
		}
		return []Message{{Items: items, StillOpen: known, Daily: true}}
	}
	var out []Message
	for chunk := range slices.Chunk(items, size) {
		out = append(out, Message{Items: chunk})
	}
	return out
}

func (d *Destination) summaryDue(c Config, now time.Time) bool {
	last := d.Summary
	if last.IsZero() {
		last = d.Since
	}
	return c.lastSummary(now).After(last)
}

// Begin counts a try before it is made, so that it counts even if the server
// is killed during it.
func (d *Destination) Begin(m Message, now time.Time) {
	if m.Daily {
		d.SummaryAttempts++
		d.SummaryNext = now.Add(delay(d.SummaryAttempts))
	}
	for _, it := range m.Items {
		if dl := d.Deliveries[it.Key]; dl != nil {
			dl.Attempts++
			dl.Next = now.Add(delay(dl.Attempts))
		}
	}
}

// Sent records that the destination accepted m.
func (d *Destination) Sent(c Config, m Message, now time.Time) {
	d.SentAt, d.Error, d.ErrorAt = now, "", time.Time{}
	if m.Daily {
		d.Summary, d.SummaryAttempts, d.SummaryNext = c.lastSummary(now), 0, time.Time{}
	}
	for _, it := range m.Items {
		dl := d.Deliveries[it.Key]
		switch {
		case dl == nil:
		case !it.ResolvedAt.IsZero():
			delete(d.Deliveries, it.Key)
		default:
			dl.Told, dl.Attempts, dl.Next = true, 0, time.Time{}
		}
	}
}

// Failed records why a try failed. wait is how long the destination asked to
// be left alone, if it did.
func (d *Destination) Failed(m Message, why string, wait time.Duration, now time.Time) {
	d.Error, d.ErrorAt = why, now
	until := now.Add(min(wait, 24*time.Hour))
	if m.Daily && until.After(d.SummaryNext) {
		d.SummaryNext = until
	}
	for _, it := range m.Items {
		if dl := d.Deliveries[it.Key]; dl != nil && until.After(dl.Next) {
			dl.Next = until
		}
	}
}

// RetryNow makes everything that failed due: the settings or the server
// changed, which may have fixed it.
func (d *Destination) RetryNow() {
	d.SummaryNext = time.Time{}
	for _, dl := range d.Deliveries {
		dl.Next = time.Time{}
	}
}
