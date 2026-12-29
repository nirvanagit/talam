package alerts

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nirvanagit/talam/pkg/api"
)

// Store keeps State on disk.
type Store interface {
	// UpdateAlerts runs f on the state, and saves it if f returns true.
	UpdateAlerts(f func(State) bool)
}

// Notifier tells the configured destinations about problems.
type Notifier struct {
	Dir   string
	Store Store
	// Snapshot returns what is wrong now.
	Snapshot func(now time.Time) Snapshot
	// ConsoleURL is where people open the console, "" for no links.
	ConsoleURL string
	Log        *slog.Logger

	mu     sync.Mutex
	set    Set
	loaded bool
	sums   map[string][32]byte // the settings last used, by destination
}

const (
	interval = 10 * time.Second
	// maxPerRound keeps a slow destination from holding up the others.
	maxPerRound = 20
	sendTimeout = 15 * time.Second
)

// Run checks for alerts until ctx is done.
func (n *Notifier) Run(ctx context.Context) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		n.Round(ctx, time.Now().UTC().Truncate(time.Second))
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Round rereads the settings, works out what is new and sends it.
func (n *Notifier) Round(ctx context.Context, now time.Time) {
	set, ok := n.load()
	if !ok {
		return
	}
	var snap Snapshot
	if len(set.Configs) > 0 {
		snap = n.Snapshot(now)
	}
	type job struct {
		name string
		c    Config
		msgs []Message
	}
	var jobs []job
	n.Store.UpdateAlerts(func(st State) bool {
		changed := false
		for name := range st {
			_, good := set.Configs[name]
			if _, bad := set.Problems[name]; !good && !bad {
				delete(st, name)
				changed = true
			}
		}
		get := func(name string) *Destination {
			d := st[name]
			if d == nil {
				d = newDestination(now)
				st[name] = d
				changed = true
			}
			if d.Deliveries == nil {
				d.Deliveries = map[string]*Delivery{}
			}
			return d
		}
		for name, why := range set.Problems {
			if d := get(name); d.Error != why {
				d.Error, d.ErrorAt = why, now
				changed = true
			}
			delete(n.sums, name) // once fixed, it is new
		}
		for name, c := range set.Configs {
			d := get(name)
			if n.sums[name] != c.sum {
				n.sums[name] = c.sum
				d.RetryNow()
				d.Error, d.ErrorAt = "", time.Time{}
				changed = true
			}
			if d.Update(c, snap, now) {
				changed = true
			}
			if msgs := d.Due(c, sizeOf(c.Type), now); len(msgs) > 0 {
				jobs = append(jobs, job{name, c, msgs[:min(len(msgs), maxPerRound)]})
			}
		}
		return changed
	})
	var wg sync.WaitGroup
	for _, j := range jobs {
		wg.Go(func() { n.deliver(ctx, j.name, j.c, j.msgs) })
	}
	wg.Wait()
}

func (n *Notifier) load() (Set, bool) {
	set, err := Load(n.Dir)
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.sums == nil {
		n.sums = map[string][32]byte{}
	}
	if err != nil {
		n.Log.Warn("alerts: reading the destinations failed; keeping the previous ones", "dir", n.Dir, "err", err)
		return n.set, n.loaded
	}
	names := slices.Sorted(maps.Keys(set.Configs))
	if !slices.Equal(names, slices.Sorted(maps.Keys(n.set.Configs))) {
		n.Log.Info("alerts: destinations loaded", "destinations", names)
	}
	for name, why := range set.Problems {
		if n.set.Problems[name] != why {
			n.Log.Warn("alerts: destination refused", "destination", name, "problem", why)
		}
	}
	n.set, n.loaded = set, true
	return set, true
}

// deliver sends one destination's messages in order.
func (n *Notifier) deliver(ctx context.Context, name string, c Config, msgs []Message) {
	update := func(f func(*Destination)) {
		n.Store.UpdateAlerts(func(st State) bool {
			d := st[name]
			if d != nil {
				f(d)
			}
			return d != nil
		})
	}
	s := newSender(c, n.ConsoleURL)
	for _, m := range msgs {
		if ctx.Err() != nil {
			return
		}
		update(func(d *Destination) { d.Begin(m, time.Now().UTC()) })
		sendCtx, cancel := context.WithTimeout(ctx, sendTimeout)
		err := s.send(sendCtx, m)
		cancel()
		now := time.Now().UTC()
		if err == nil {
			update(func(d *Destination) { d.Sent(c, m, now) })
			n.Log.Info("alerts: sent", "destination", name, "alerts", len(m.Items))
			continue
		}
		if ctx.Err() != nil {
			return // shutting down; tried again at the next start
		}
		var f failure
		errors.As(err, &f)
		update(func(d *Destination) { d.Failed(m, err.Error(), f.wait, now) })
		n.Log.Error("alerts: sending failed; will retry", "destination", name, "alerts", len(m.Items), "err", err)
		if !f.refused {
			return // unreachable or overloaded: the others would fail too
		}
	}
}

// Status describes the destinations, counting only alerts of clusters that
// in returns true for.
func (n *Notifier) Status(in func(cluster string) bool) []api.AlertDestination {
	n.mu.Lock()
	set := n.set
	n.mu.Unlock()
	out := []api.AlertDestination{}
	n.Store.UpdateAlerts(func(st State) bool {
		now := time.Now().UTC()
		add := func(name string, a api.AlertDestination) {
			a.Name = name
			if d := st[name]; d != nil {
				a.Error = d.Error
				if !d.ErrorAt.IsZero() {
					a.ErrorAt = new(d.ErrorAt)
				}
				if !d.SentAt.IsZero() {
					a.LastSentAt = new(d.SentAt)
				}
				a.Waiting = d.Waiting(now, in)
			}
			out = append(out, a)
		}
		for name := range set.Problems {
			add(name, api.AlertDestination{Refused: true, Sends: []string{}, Clusters: []string{}})
		}
		for name, c := range set.Configs {
			a := api.AlertDestination{Type: string(c.Type), When: c.When, HideNames: c.HideNames, Sends: c.sends(), Clusters: []string{}}
			for _, cl := range c.Clusters {
				if cl == allClusters || in(cl) {
					a.Clusters = append(a.Clusters, cl)
				}
			}
			if len(a.Clusters) > 0 {
				add(name, a)
			}
		}
		return false
	})
	slices.SortFunc(out, func(a, b api.AlertDestination) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

func (c Config) sends() []string {
	out := []string{}
	if i := slices.Index(severities, c.Incidents); i == 0 {
		out = append(out, "critical incidents")
	} else if i > 0 {
		out = append(out, strings.Join(severities[:i], ", ")+" and "+severities[i]+" incidents")
	}
	if *c.Exploited {
		out = append(out, "exploited vulnerabilities")
	}
	if c.Traffic {
		out = append(out, "unusual traffic")
	}
	return out
}

// Test sends a made-up alert to one destination, whatever it asked for.
func Test(ctx context.Context, dir, name, consoleURL string) error {
	set, err := Load(dir)
	if err != nil {
		return err
	}
	if why, bad := set.Problems[name]; bad {
		return fmt.Errorf("destination %q was refused: %s", name, why)
	}
	c, ok := set.Configs[name]
	if !ok {
		return fmt.Errorf("no destination %q; there are: %s", name, strings.Join(slices.Sorted(maps.Keys(set.Configs)), ", "))
	}
	ctx, cancel := context.WithTimeout(ctx, 2*sendTimeout)
	defer cancel()
	now := time.Now().UTC()
	dl := Delivery{ID: "test-" + now.Format("20060102T150405.000000000"), OpenedAt: now, Alert: Alert{Key: "test", Kind: kindTest, Severity: Info,
		Title: "Test alert from talam. Nothing is wrong.", PlainTitle: "Test alert from talam. Nothing is wrong.", Rule: "test"}}
	s := newSender(c, consoleURL)
	if err := s.send(ctx, Message{Items: []Item{dl.item()}}); err != nil || c.Type != TypePagerDuty {
		return err
	}
	dl.GoneAt = now // don't leave it open
	return s.send(ctx, Message{Items: []Item{dl.item()}})
}
