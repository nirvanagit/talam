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
	maxEdges = 5000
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

	started time.Time
	epoch   string
	pods    map[string]*pod // by UID
	edges   map[mesh.TrafficPair]*edge
	evicted bool
}

type pod struct {
	attempted time.Time
	failed    bool
	last      map[mesh.TrafficPair]mesh.TrafficCounts // nil until read once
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
}

// Run reads every Interval until ctx is done.
func (r *Reader) Run(ctx context.Context) {
	r.init()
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
	counts map[mesh.TrafficPair]mesh.TrafficCounts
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
			counts, err := r.read(ctx, p, proxied)
			results[i] = result{p, counts, err}
		})
	}
	wg.Wait()
	if ctx.Err() != nil {
		return
	}

	now := time.Now()
	r.evicted = false
	var firstErr error
	for _, res := range results {
		st := r.pods[res.proxy.UID]
		st.attempted, st.failed = now, res.err != nil
		if res.err != nil {
			firstErr = cmp.Or(firstErr, fmt.Errorf("%s/%s: %w", res.proxy.Namespace, res.proxy.Pod, res.err))
			continue
		}
		r.add(st, res, now)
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
		ObservedAt: now, Epoch: r.epoch, Edges: r.sorted(), Proxies: len(proxies), Unreachable: unreachable, Truncated: r.evicted,
	}))
}

// add adds what a proxy counted since it was last read.
func (r *Reader) add(st *pod, res result, now time.Time) {
	for pair, n := range res.counts {
		var delta mesh.TrafficCounts
		switch last, seen := st.last[pair]; {
		case st.last == nil && !res.proxy.StartedAt.After(r.started):
			// The pod is older than this agent, so when these calls were
			// made isn't known. That they were made is, so the edge is kept.
		case !seen:
			delta = n
		default:
			delta = n.Since(last) // a restarted proxy counts from zero
		}
		e := r.edges[pair]
		if e == nil {
			if len(r.edges) >= maxEdges {
				r.evict()
			}
			e = &edge{active: now}
			r.edges[pair] = e
		}
		if delta != (mesh.TrafficCounts{}) {
			e.Requests += delta.Requests
			e.Denied += delta.Denied
			e.NotFound += delta.NotFound
			e.Connections += delta.Connections
			e.active = now
		}
	}
	st.last = res.counts
}

// evict drops the tenth of the edges that have been idle the longest, so new
// ones are always seen.
func (r *Reader) evict() {
	r.evicted = true
	pairs := make([]mesh.TrafficPair, 0, len(r.edges))
	for p := range r.edges {
		pairs = append(pairs, p)
	}
	slices.SortFunc(pairs, func(a, b mesh.TrafficPair) int { return r.edges[a].active.Compare(r.edges[b].active) })
	for _, p := range pairs[:maxEdges/10] {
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

func (r *Reader) read(ctx context.Context, p mesh.Proxy, proxied func(string, string) bool) (map[mesh.TrafficPair]mesh.TrafficCounts, error) {
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	body, err := r.fetch(ctx, p)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	limited := &io.LimitedReader{R: body, N: maxBody + 1}
	counts, err := parse(limited, p, proxied)
	if err == nil && limited.N <= 0 {
		err = errors.New("too much output")
	}
	return counts, err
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
