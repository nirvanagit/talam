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
	// KindThreat: a workload called an address that attackers use (ADR-0018).
	// It too happened and is never resolved.
	KindThreat Kind = "known-bad-address"
	kindTest   Kind = "test"
)

// happened reports whether an alert is about something that is already over.
func (k Kind) happened() bool { return k == KindTraffic || k == KindThreat }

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
	// Kubernetes is set for a CVE that Kubernetes' feed lists. It is never
	// sent.
	Kubernetes bool `json:"kubernetes,omitempty"`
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
	// Tried is set before the first try: the destination may know of the
	// problem even if no answer came back.
	Tried bool `json:"tried,omitempty"`
	// GoneAt is when the problem was found to be over.
	GoneAt time.Time `json:"goneAt,omitzero"`
	// Attempts counts tries of the message that is due now ("open" or
	// "resolved"), from before each is made. Next is when to try again.
	Attempts int       `json:"attempts,omitempty"`
	Next     time.Time `json:"next,omitzero"`
}

// Destination is the persisted state of one destination.
type Destination struct {
	Deliveries map[string]*Delivery `json:"deliveries"` // by Alert.Key
	SentAt     time.Time            `json:"sentAt,omitzero"`
	// Error is why the last try failed, or why the settings were refused.
	Error   string    `json:"error,omitempty"`
	ErrorAt time.Time `json:"errorAt,omitzero"`
	// Attempts counts failures in a row to reach the destination at all, and
	// nothing is sent before Next.
	Attempts int       `json:"attempts,omitempty"`
	Next     time.Time `json:"next,omitzero"`
	// When is the setting last used, and Summary when the last daily summary
	// was dealt with.
	When    string    `json:"when,omitempty"`
	Summary time.Time `json:"summary,omitzero"`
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
	// maxEvents is how many traffic events one destination's state holds.
	maxEvents = 1000
)

// retryDelays are the waits after each failed try; the last one repeats.
var retryDelays = []time.Duration{time.Minute, 2 * time.Minute, 5 * time.Minute, 15 * time.Minute}

func delay(attempts int) time.Duration {
	return retryDelays[min(max(attempts, 1), len(retryDelays))-1]
}

// Update works out what c's destination has yet to hear, and reports whether
// anything changed.
func (d *Destination) Update(c Config, snap Snapshot, now time.Time) bool {
	changed := false
	open := make(map[string]bool, len(snap.Open))
	events := 0
	for _, dl := range d.Deliveries {
		if dl.Alert.Kind == KindTraffic {
			events++
		}
	}
	for _, a := range snap.Open {
		open[a.Key] = true
		dl := d.Deliveries[a.Key]
		if dl == nil {
			if !c.wants(a) {
				continue
			}
			if a.Kind == KindTraffic {
				// Workloads can cause any number of events.
				if events >= maxEvents {
					continue
				}
				events++
			}
			id := make([]byte, 12)
			_, _ = rand.Read(id)
			d.Deliveries[a.Key] = &Delivery{Alert: a.clean(), ID: hex.EncodeToString(id), OpenedAt: now}
			changed = true
			continue
		}
		if !dl.GoneAt.IsZero() {
			// It is back. If "resolved" may have arrived, say so again.
			if dl.Attempts > 0 {
				dl.Told, dl.OpenedAt = false, now
			}
			dl.GoneAt, dl.Attempts, dl.Next = time.Time{}, 0, time.Time{}
			changed = true
		}
	}
	for key, dl := range d.Deliveries {
		switch {
		case !dl.Told && !c.wants(dl.Alert) && (!dl.Tried || c.Type != TypePagerDuty):
			// The settings no longer ask for it. After a failed try, PagerDuty
			// may still have it open, so that one is seen through.
			delete(d.Deliveries, key)
			changed = true
		case dl.Alert.Kind.happened():
			// An event that left Open never returns: it is a day old, or was
			// dropped to stay in bounds. A summary may still have to tell it.
			if !open[key] && !(c.daily && !dl.Told && now.Sub(dl.OpenedAt) < 2*TrafficMaxAge) {
				delete(d.Deliveries, key)
				changed = true
			}
		case !dl.GoneAt.IsZero():
			// PagerDuty has nothing to close if it was never called.
			if now.Sub(dl.GoneAt) > giveUp || (c.Type == TypePagerDuty && !dl.Told && !dl.Tried) {
				delete(d.Deliveries, key)
				changed = true
			}
		case !open[key] && snap.Resolved(dl.Alert):
			dl.GoneAt, dl.Attempts, dl.Next = now, 0, time.Time{}
			changed = true
		}
	}
	if d.When != c.When {
		d.When, d.Summary = c.When, now // the first one is at the next time
		changed = true
	}
	if d.summaryDue(c, now) && !d.anything(now) {
		d.Summary = now // nothing to say today
		changed = true
	}
	return changed
}

// Item is one alert as a destination is told about it.
type Item struct {
	Alert
	ID         string
	OpenedAt   time.Time
	ResolvedAt time.Time // zero while it is open
	attempts   int
}

// Message is one request to a destination.
type Message struct {
	Items []Item
	// StillOpen are problems it already knows, listed in a daily summary.
	StillOpen []Item
	Daily     bool
}

func (dl *Delivery) item() Item {
	return Item{Alert: dl.Alert, ID: dl.ID, OpenedAt: dl.OpenedAt, ResolvedAt: dl.GoneAt, attempts: dl.Attempts}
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

// Due returns the messages to send now. Each holds at most size alerts, except
// a daily summary, which is always one message. What failed most comes last,
// and alone once it failed twice, so an alert that the destination can't take
// doesn't hold up the others.
func (d *Destination) Due(c Config, size int, now time.Time) []Message {
	if now.Before(d.Next) || (c.daily && !d.summaryDue(c, now)) {
		return nil
	}
	var items, known []Item
	for _, dl := range d.Deliveries {
		switch {
		case dl.due(now):
			if c.daily || !now.Before(dl.Next) {
				items = append(items, dl.item())
			}
		case !dl.Alert.Kind.happened() && dl.GoneAt.IsZero():
			known = append(known, dl.item())
		}
	}
	order := func(a, b Item) int {
		if a.attempts != b.attempts {
			return a.attempts - b.attempts
		}
		if n := a.OpenedAt.Compare(b.OpenedAt); n != 0 {
			return n
		}
		return strings.Compare(a.Key, b.Key)
	}
	slices.SortFunc(items, order)
	slices.SortFunc(known, order)
	if c.daily {
		return []Message{{Items: items, StillOpen: known, Daily: true}}
	}
	var out []Message
	alone := slices.IndexFunc(items, func(it Item) bool { return it.attempts > 1 })
	if alone < 0 {
		alone = len(items)
	}
	for chunk := range slices.Chunk(items[:alone], size) {
		out = append(out, Message{Items: chunk})
	}
	for _, it := range items[alone:] {
		out = append(out, Message{Items: []Item{it}})
	}
	return out
}

// split returns what is new and what was resolved.
func (m Message) split() (fresh, resolved []Item) {
	for _, it := range m.Items {
		if it.ResolvedAt.IsZero() {
			fresh = append(fresh, it)
		} else {
			resolved = append(resolved, it)
		}
	}
	return fresh, resolved
}

// anything reports whether a summary would have something in it.
func (d *Destination) anything(now time.Time) bool {
	for _, dl := range d.Deliveries {
		if dl.due(now) || (!dl.Alert.Kind.happened() && dl.GoneAt.IsZero()) {
			return true
		}
	}
	return false
}

func (d *Destination) summaryDue(c Config, now time.Time) bool {
	return c.daily && c.lastSummary(now).After(d.Summary)
}

// Begin counts a try before it is made, so that it counts even if the server
// is killed during it.
func (d *Destination) Begin(m Message, now time.Time) {
	for _, it := range m.Items {
		if dl := d.Deliveries[it.Key]; dl != nil {
			dl.Tried = true
			dl.Attempts++
			dl.Next = now.Add(delay(dl.Attempts))
		}
	}
}

// Sent records that the destination accepted m.
func (d *Destination) Sent(m Message, now time.Time) {
	d.SentAt, d.Error, d.ErrorAt = now, "", time.Time{}
	d.Attempts, d.Next = 0, time.Time{}
	if m.Daily {
		d.Summary = now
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

// Failed records why a try failed. If the destination refused just this
// message, only its alerts wait; otherwise everything does.
func (d *Destination) Failed(m Message, f failure, now time.Time) {
	d.Error, d.ErrorAt = f.why, now
	if f.refused && !m.Daily {
		d.Attempts, d.Next = 0, time.Time{}
		return
	}
	d.Attempts++
	d.Next = now.Add(max(delay(d.Attempts), f.wait))
	for _, it := range m.Items {
		if dl := d.Deliveries[it.Key]; dl != nil {
			dl.Next = d.Next
		}
	}
}

// RetryNow makes everything that failed due: the settings or the server
// changed, which may have fixed it.
func (d *Destination) RetryNow() {
	d.Next = time.Time{}
	for _, dl := range d.Deliveries {
		dl.Next = time.Time{}
	}
}
