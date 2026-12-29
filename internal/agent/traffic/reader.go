package traffic

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	pb "github.com/nirvanagit/talam/api/telltale/v1"
	"github.com/nirvanagit/talam/internal/telltale"
	"github.com/nirvanagit/talam/pkg/mesh"
)

const (
	statsPort = "15090" // Envoy's own Prometheus port, never intercepted
	// maxPerRound proxies are read each interval, the longest-waiting first.
	// The counters only grow, so a proxy that waits loses nothing.
	maxPerRound = 1000
	concurrency = 16
	readTimeout = 3 * time.Second
	maxBody     = 8 << 20
	// maxEdges bounds the agent's memory and the report.
	maxEdges = 10000
	// Refused and not-found calls at these rates, from one caller to one
	// destination, are a burst.
	deniedPerMinute   = 20
	notFoundPerMinute = 50
)

// Sink takes the latest report. It must not block.
type Sink interface {
	SubmitTraffic(*pb.TrafficReport)
}

// Reader reads the proxies on a schedule and reports the totals.
type Reader struct {
	Sink     Sink
	Interval time.Duration
	Log      *slog.Logger

	// fetch reads one proxy's counters; tests replace it.
	fetch func(ctx context.Context, p mesh.Proxy) (io.ReadCloser, error)

	mu      sync.Mutex
	proxies []mesh.Proxy
	listed  chan struct{} // closed by the first SetProxies

	started time.Time
	epoch   string
	pods    map[string]*pod // by UID
	edges   map[mesh.TrafficPair]*edge
	cut     bool // something was left out this round
}

type pod struct {
	attempted time.Time
	failed    bool
	readAt    time.Time
	last      map[key]mesh.TrafficCounts // nil until read once
}

type edge struct {
	mesh.TrafficCounts
	active time.Time
}

// SetProxies replaces the list of proxies to read.
func (r *Reader) SetProxies(p []mesh.Proxy) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.proxies = p
	select {
	case <-r.listedLocked():
	default:
		close(r.listed)
	}
}

func (r *Reader) listedLocked() chan struct{} {
	if r.listed == nil {
		r.listed = make(chan struct{})
	}
	return r.listed
}

// Run reads as soon as there is a list of proxies, then every Interval,
// until ctx is done. What a proxy counted before the first reading can't be
// told from old history, so that reading shouldn't wait.
func (r *Reader) Run(ctx context.Context) {
	r.init()
	r.mu.Lock()
	listed := r.listedLocked()
	r.mu.Unlock()
	select {
	case <-ctx.Done():
		return
	case <-listed:
		r.round(ctx)
	}
	ticker := time.NewTicker(r.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.round(ctx)
		}
	}
}

func (r *Reader) init() {
	r.started = time.Now()
	r.epoch = rand.Text()
	r.pods, r.edges = map[string]*pod{}, map[mesh.TrafficPair]*edge{}
	if r.fetch == nil {
		r.fetch = newFetcher()
	}
}

type result struct {
	proxy  mesh.Proxy
	counts map[key]mesh.TrafficCounts
	cut    bool
	err    error
}

// round reads the proxies whose turn it is and submits a report.
func (r *Reader) round(ctx context.Context) {
	r.mu.Lock()
	proxies := slices.Clone(r.proxies)
	r.mu.Unlock()

	current := make(map[string]bool, len(proxies))
	type workload struct{ namespace, name string }
	workloads := map[workload]bool{}
	for _, p := range proxies {
		current[p.UID] = true
		workloads[workload{p.Namespace, p.Workload}] = true
		if r.pods[p.UID] == nil {
			r.pods[p.UID] = &pod{}
		}
	}
	for uid := range r.pods {
		if !current[uid] {
			delete(r.pods, uid)
		}
	}
	proxied := func(ns, name string) bool { return workloads[workload{ns, name}] }

	slices.SortStableFunc(proxies, func(a, b mesh.Proxy) int { return r.pods[a.UID].attempted.Compare(r.pods[b.UID].attempted) })
	due := proxies[:min(len(proxies), maxPerRound)]
	results := make([]result, len(due))
	slots := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i, p := range due {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			counts, cut, err := r.read(ctx, p, r.pods[p.UID].last)
			results[i] = result{p, counts, cut, err}
		})
	}
	wg.Wait()
	if ctx.Err() != nil {
		return
	}

	now := time.Now()
	r.cut = false
	bursts := map[mesh.TrafficPair]*burst{}
	var firstErr error
	for _, res := range results {
		st := r.pods[res.proxy.UID]
		st.attempted, st.failed = now, res.err != nil
		if res.err != nil {
			firstErr = cmp.Or(firstErr, fmt.Errorf("%s/%s: %w", res.proxy.Namespace, res.proxy.Pod, res.err))
			continue
		}
		r.cut = r.cut || res.cut
		r.add(st, res, now, proxied, bursts)
	}
	for pair, b := range bursts {
		if e := r.edges[pair]; e != nil && b.deniedRate >= deniedPerMinute {
			e.DeniedInBursts += b.denied
		}
		if e := r.edges[pair]; e != nil && b.notFoundRate >= notFoundPerMinute {
			e.NotFoundInBursts += b.notFound
		}
	}
	unreachable := 0
	for _, st := range r.pods {
		if st.failed {
			unreachable++
		}
	}
	if firstErr != nil {
		r.Log.Warn("traffic: some proxies couldn't be read", "unreachable", unreachable, "of", len(proxies), "example", firstErr)
	}
	r.Sink.SubmitTraffic(telltale.NewTrafficReport(telltale.Traffic{
		ObservedAt: now, Epoch: r.epoch, Edges: r.sorted(), Proxies: len(proxies), Unreachable: unreachable, Truncated: r.cut,
	}))
}

// burst adds up one round's refused and not-found calls of a pair over the
// destination's pods, each at the rate since that pod was last read.
type burst struct {
	denied, notFound         uint64
	deniedRate, notFoundRate float64
}

// add adds what a proxy counted since it was last read.
func (r *Reader) add(st *pod, res result, now time.Time, proxied func(ns, name string) bool, bursts map[mesh.TrafficPair]*burst) {
	from := st.readAt
	if from.IsZero() {
		from = res.proxy.StartedAt
	}
	minutes := max(1, now.Sub(from).Minutes())
	for k, n := range res.counts {
		// The destination's own proxy counts these. They stay in last, so
		// that if it goes away, only what comes after is counted here.
		if k.bySource && k.Outside == "" && proxied(k.DestinationNamespace, k.DestinationWorkload) {
			continue
		}
		var delta mesh.TrafficCounts
		switch last, seen := st.last[k]; {
		case st.last == nil && !res.proxy.StartedAt.After(r.started):
			// The pod is older than this agent, so when these calls were
			// made isn't known. That they were made is, so the edge is kept.
		case !seen:
			delta = n
		default:
			delta = n.Since(last) // a restarted proxy counts from zero
		}
		e := r.edges[k.TrafficPair]
		if e == nil {
			if len(r.edges) >= maxEdges {
				r.evict()
			}
			e = &edge{active: now}
			r.edges[k.TrafficPair] = e
		}
		if delta == (mesh.TrafficCounts{}) {
			continue
		}
		e.Requests += delta.Requests
		e.Denied += delta.Denied
		e.NotFound += delta.NotFound
		e.Connections += delta.Connections
		e.active = now
		if delta.Denied+delta.NotFound > 0 {
			b := bursts[k.TrafficPair]
			if b == nil {
				b = &burst{}
				bursts[k.TrafficPair] = b
			}
			b.denied += delta.Denied
			b.notFound += delta.NotFound
			b.deniedRate += float64(delta.Denied) / minutes
			b.notFoundRate += float64(delta.NotFound) / minutes
		}
	}
	st.last, st.readAt = res.counts, now
}

// evict drops the longest-idle tenth of what the workload with the most
// edges reported, so new edges are always seen and one workload can't push
// out the others'.
func (r *Reader) evict() {
	r.cut = true
	byReporter := map[string][]mesh.TrafficPair{}
	var most string
	for p := range r.edges {
		rep := p.Reporter()
		byReporter[rep] = append(byReporter[rep], p)
		if len(byReporter[rep]) > len(byReporter[most]) {
			most = rep
		}
	}
	pairs := byReporter[most]
	slices.SortFunc(pairs, func(a, b mesh.TrafficPair) int { return r.edges[a].active.Compare(r.edges[b].active) })
	for _, p := range pairs[:len(pairs)/10+1] {
		delete(r.edges, p)
	}
}

func (r *Reader) sorted() []mesh.TrafficEdge {
	out := make([]mesh.TrafficEdge, 0, len(r.edges))
	for p, e := range r.edges {
		out = append(out, mesh.TrafficEdge{TrafficPair: p, TrafficCounts: e.TrafficCounts})
	}
	slices.SortFunc(out, func(a, b mesh.TrafficEdge) int {
		return cmp.Or(
			cmp.Compare(a.SourceNamespace, b.SourceNamespace), cmp.Compare(a.SourceWorkload, b.SourceWorkload),
			cmp.Compare(a.DestinationNamespace, b.DestinationNamespace), cmp.Compare(a.DestinationWorkload, b.DestinationWorkload),
			cmp.Compare(a.Outside, b.Outside), cmp.Compare(a.SourcePrincipal, b.SourcePrincipal), cmp.Compare(a.Encryption, b.Encryption))
	})
	return out
}

func (r *Reader) read(ctx context.Context, p mesh.Proxy, last map[key]mesh.TrafficCounts) (map[key]mesh.TrafficCounts, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	body, err := r.fetch(ctx, p)
	if err != nil {
		return nil, false, err
	}
	defer body.Close()
	limited := &io.LimitedReader{R: body, N: maxBody + 1}
	counts, cut, err := parse(limited, p, last)
	if err == nil && limited.N <= 0 {
		err = errors.New("too much output")
	}
	return counts, cut, err
}

// newFetcher reads Envoy's Prometheus endpoint, asking only for the two
// counters used. Pod addresses are reached directly, never through a proxy,
// and redirects aren't followed, so a pod can't send the agent elsewhere.
func newFetcher() func(context.Context, mesh.Proxy) (io.ReadCloser, error) {
	client := &http.Client{
		Transport: &http.Transport{
			Proxy: nil, DisableKeepAlives: true,
			DialContext:            (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
			MaxResponseHeaderBytes: 64 << 10,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	query := url.Values{"filter": {requestsMetric + "|" + connectionsMetric}}.Encode()
	return func(ctx context.Context, p mesh.Proxy) (io.ReadCloser, error) {
		u := url.URL{Scheme: "http", Host: net.JoinHostPort(p.IP, statsPort), Path: "/stats/prometheus", RawQuery: query}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return nil, fmt.Errorf("answered %s", resp.Status)
		}
		return resp.Body, nil
	}
}
