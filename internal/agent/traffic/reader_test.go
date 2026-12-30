package traffic

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	pb "github.com/nirvanagit/talam/api/telltale/v1"
	"github.com/nirvanagit/talam/pkg/mesh"
)

var (
	web  = mesh.Proxy{Namespace: "shop", Pod: "web-1", UID: "u-web", Workload: "web"}
	api  = mesh.Proxy{Namespace: "shop", Pod: "api-1", UID: "u-api", Workload: "api"}
	edgy = mesh.Proxy{Namespace: "istio-system", Pod: "gw-1", UID: "u-gw", Workload: "gw", Gateway: true}
)

// line is a sample as Istio 1.30 writes it, with the labels that matter.
func line(n int, labels string) string {
	return fmt.Sprintf("istio_requests_total{%s,destination_cluster=\"Kubernetes\"} %d\n", labels, n)
}

const (
	fromWeb = `reporter="destination",source_workload="web",source_workload_namespace="shop",source_principal="spiffe://cluster.local/ns/shop/sa/web",destination_workload="api",destination_workload_namespace="shop",destination_service_name="api",connection_security_policy="mutual_tls"`
	webCert = "spiffe://cluster.local/ns/shop/sa/web"
)

func one(t *testing.T, text string, p mesh.Proxy) (mesh.TrafficPair, mesh.TrafficCounts, bool) {
	t.Helper()
	got, _, err := parse(strings.NewReader(text), p, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) > 1 {
		t.Fatalf("got %v", got)
	}
	for k, v := range got {
		return k.TrafficPair, v, true
	}
	return mesh.TrafficPair{}, mesh.TrafficCounts{}, false
}

func TestParse(t *testing.T) {
	ok, denied, missing := fromWeb+`,response_code="200"`, fromWeb+`,response_code="403"`, fromWeb+`,response_code="404"`
	pair, n, _ := one(t, "# TYPE istio_requests_total counter\n"+line(5, ok)+line(2, denied)+line(3, missing), api)
	if want := (mesh.TrafficPair{SourceNamespace: "shop", SourceWorkload: "web", SourcePrincipal: webCert,
		DestinationNamespace: "shop", DestinationWorkload: "api", Encryption: mesh.EncryptionMutualTLS}); pair != want {
		t.Errorf("pair = %+v", pair)
	}
	if n != (mesh.TrafficCounts{Requests: 10, Denied: 2, NotFound: 3}) {
		t.Errorf("counts = %+v", n)
	}

	// A pod's proxy is believed only about its own pod.
	forged := strings.ReplaceAll(ok, `destination_workload="api"`, `destination_workload="payments"`)
	if pair, _, _ := one(t, line(1, forged), api); pair.DestinationWorkload != "api" {
		t.Errorf("forged destination accepted: %+v", pair)
	}
	// The certificate's namespace wins over the label.
	forged = strings.ReplaceAll(ok, `source_workload_namespace="shop"`, `source_workload_namespace="admin"`)
	if pair, _, _ := one(t, line(1, forged), api); pair.SourceNamespace != "shop" {
		t.Errorf("forged source namespace accepted: %+v", pair)
	}

	plain := `reporter="destination",source_workload="unknown",source_workload_namespace="unknown",source_principal="unknown",connection_security_policy="none",response_code="200"`
	if pair, _, _ := one(t, line(1, plain), api); pair.Encryption != mesh.EncryptionNone || pair.SourceWorkload != "" {
		t.Errorf("plaintext: %+v", pair)
	}

	src := func(ns, wl, service, name string) string {
		return fmt.Sprintf(`reporter="source",destination_workload_namespace=%q,destination_workload=%q,destination_service=%q,destination_service_name=%q,response_code="404"`, ns, wl, service, name)
	}
	if pair, _, _ := one(t, line(1, src("legacy", "old", "old.legacy.svc.cluster.local", "old")), web); pair.DestinationWorkload != "old" || pair.SourceWorkload != "web" {
		t.Errorf("destination without a proxy: %+v", pair)
	}
	if pair, _, _ := one(t, line(1, src("unknown", "unknown", "1.2.3.4", "PassthroughCluster")), web); pair.Outside != "1.2.3.4" {
		t.Errorf("outside: %+v", pair)
	}
	if pair, _, _ := one(t, line(1, src("unknown", "unknown", "unknown", "unknown")), edgy); pair.DestinationWorkload != "gw" || pair.SourceWorkload != "" {
		t.Errorf("no route at a gateway: %+v", pair)
	}
	// The service had no pod to answer: not a call, and nothing outside.
	down := strings.ReplaceAll(src("unknown", "unknown", "api.shop.svc.cluster.local", "api"), `"404"`, `"503"`) + `,destination_service_namespace="shop",response_flags="UH"`
	if pair, _, found := one(t, line(1, down), web); found {
		t.Errorf("a service without pods: %+v", pair)
	}
	entry := src("unknown", "unknown", "pay.example.com", "pay.example.com") + `,destination_service_namespace="shop",response_flags="-"`
	if pair, _, _ := one(t, line(1, entry), web); pair.Outside != "pay.example.com" {
		t.Errorf("a ServiceEntry: %+v", pair)
	}
	tcp := `istio_tcp_connections_opened_total{reporter="source",destination_workload="unknown",destination_service="unknown",destination_service_name="PassthroughCluster"} 4` + "\n"
	if pair, n, _ := one(t, tcp, web); pair.Outside != "unknown" || n.Connections != 4 {
		t.Errorf("tcp: %+v %+v", pair, n)
	}
}

// With a label of its own, Istio says where an unknown call went (ADR-0018).
func TestParseReadsOutsideAddresses(t *testing.T) {
	tcp := func(address string) string {
		return `istio_tcp_connections_opened_total{reporter="source",destination_workload="unknown",destination_service="unknown",destination_service_name="PassthroughCluster",` + addressLabel + `="` + address + `"} 4` + "\n"
	}
	for address, want := range map[string]string{
		"203.0.113.7:443": "unknown (203.0.113.7:443)", "[2001:db8::1]:443": "unknown ([2001:db8::1]:443)",
		"": "unknown", "unknown": "unknown", "evil.example:443": "unknown", "203.0.113.7": "unknown",
		"[fe80::1%" + strings.Repeat("x", 2000) + "]:443": "unknown", "[fe80::1%a (203.0.113.7:443)]:443": "unknown",
	} {
		if pair, n, _ := one(t, tcp(address), web); pair.Outside != want || n.Connections != 4 {
			t.Errorf("%q: %+v", address, pair)
		}
	}
	http := line(1, `reporter="source",destination_workload="unknown",destination_service="x.example (198.51.100.1:80)",destination_service_name="PassthroughCluster",`+addressLabel+`="203.0.113.7:80"`)
	if pair, _, _ := one(t, http, web); pair.Outside != "x.example (203.0.113.7:80)" {
		t.Errorf("made-up host: %+v", pair)
	}

	// Many addresses leave room for the rest and lose no call.
	text := ""
	for i := range 700 {
		text += tcp(fmt.Sprintf("203.0.%d.%d:443", i/250, i%250))
	}
	text += line(1, `reporter="source",destination_workload="legacy",destination_workload_namespace="shop"`)
	got, cut, err := parse(strings.NewReader(text), web, nil)
	if err != nil || !cut || len(got) != maxAddresses+2 {
		t.Fatalf("%d pairs, cut %t, %v", len(got), cut, err)
	}
	total, rest := uint64(0), uint64(0)
	for k, n := range got {
		total += n.Connections
		if k.Outside == "unknown" {
			rest = n.Connections
		}
	}
	if total != 2800 || rest != 4*(700-maxAddresses) {
		t.Errorf("counted %d, %d without an address", total, rest)
	}
	// Those already known keep their place, however many new ones come first.
	more := ""
	for i := range 700 {
		more += tcp(fmt.Sprintf("198.51.%d.%d:443", i/250, i%250))
	}
	again, _, _ := parse(strings.NewReader(more+text), web, got)
	for k := range got {
		if _, ok := again[k]; !ok {
			t.Fatalf("%+v lost its place", k)
		}
	}
}

// A pod that calls new addresses all the time keeps its other calls.
func TestNewAddressesDoNotPileUp(t *testing.T) {
	last := map[key]mesh.TrafficCounts{}
	for round := range 20 {
		text := ""
		for i := range 300 { // the newest are listed first
			text += line(1, fmt.Sprintf(`reporter="source",destination_workload="unknown",destination_service_name="PassthroughCluster",%s="10.%d.%d.%d:443"`, addressLabel, 200-round, i/250, i%250))
		}
		for k := range last {
			if _, address := mesh.SplitOutside(k.Outside); address != "" {
				text += line(1, fmt.Sprintf(`reporter="source",destination_workload="unknown",destination_service_name="PassthroughCluster",%s="%s"`, addressLabel, address))
			}
		}
		for i := range 50 {
			text += line(1, fmt.Sprintf(`reporter="destination",source_workload="caller-%d",source_workload_namespace="shop"`, i))
		}
		got, _, err := parse(strings.NewReader(text), web, last)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != maxAddresses+50 && len(got) != maxAddresses+51 {
			t.Fatalf("round %d: %d pairs", round, len(got))
		}
		for k := range last {
			if _, ok := got[k]; !ok {
				t.Fatalf("round %d: lost %+v", round, k)
			}
		}
		last = got
	}
}

func TestParseRefusesGarbage(t *testing.T) {
	for _, s := range []string{
		`istio_requests_total{a="b} 1`, `istio_requests_total{a="b"} x`, `istio_requests_total{a="b"} -1`, `istio_requests_total{a="b"}`,
		`istio_requests_total{a="b"} NaN`, `istio_requests_total{`, `istio_requests_total{x="` + strings.Repeat("y", maxLine) + `"} 1`,
	} {
		if got, _, err := parse(strings.NewReader(s), api, nil); err == nil {
			t.Errorf("%.40q: accepted as %v", s, got)
		}
	}
	labels, n, err := parseSample(`m{a="q\"\\\n",b=""} 1.2e+02 1700000000`)
	if err != nil || n != 120 || labels["a"] != "q\"\\\n" {
		t.Errorf("got %q %d %v", labels, n, err)
	}
}

type sink struct{ last *pb.TrafficReport }

func (s *sink) SubmitTraffic(r *pb.TrafficReport) { s.last = r }

func newReader(output map[string]string) (*Reader, *sink) {
	s := &sink{}
	r := &Reader{Sink: s, Log: slog.New(slog.DiscardHandler), fetch: func(_ context.Context, p mesh.Proxy) (io.ReadCloser, error) {
		text, ok := output[p.UID]
		if !ok {
			return nil, errors.New("refused")
		}
		return io.NopCloser(strings.NewReader(text)), nil
	}}
	r.init()
	return r, s
}

func TestReaderCountsOnlyWhatHappensWhileItRuns(t *testing.T) {
	out := map[string]string{}
	r, s := newReader(out)
	ctx := context.Background()
	requests := func() uint64 {
		t.Helper()
		if len(s.last.Edges) != 1 {
			t.Fatalf("edges = %v", s.last.Edges)
		}
		return s.last.Edges[0].Requests
	}
	at := func(n int) string { return line(n, fromWeb+`,response_code="200"`) }

	// The pod is older than the agent: its history is an edge, not calls.
	old := api
	old.StartedAt = r.started.Add(-time.Hour)
	r.SetProxies([]mesh.Proxy{old})
	out[old.UID] = at(100)
	if r.round(ctx); requests() != 0 {
		t.Errorf("history counted: %d", requests())
	}
	out[old.UID] = at(107)
	if r.round(ctx); requests() != 7 {
		t.Errorf("got %d, want 7", requests())
	}
	// Its proxy restarts and counts from zero.
	out[old.UID] = at(2)
	if r.round(ctx); requests() != 9 {
		t.Errorf("got %d, want 9", requests())
	}
	// It can't be read for a while: nothing is lost, and it's reported.
	delete(out, old.UID)
	if r.round(ctx); requests() != 9 || s.last.Unreachable != 1 || s.last.Proxies != 1 {
		t.Errorf("unreachable: %v", s.last)
	}
	out[old.UID] = at(5)
	if r.round(ctx); requests() != 12 || s.last.Unreachable != 0 {
		t.Errorf("got %d, want 12", requests())
	}
	// A new pod of the same workload: all its calls are new. The old one is
	// gone and its calls stay counted.
	fresh := api
	fresh.UID, fresh.StartedAt = "u-api-2", r.started.Add(time.Minute)
	r.SetProxies([]mesh.Proxy{fresh})
	out[fresh.UID] = at(3)
	if r.round(ctx); requests() != 15 {
		t.Errorf("got %d, want 15", requests())
	}
}

func TestReaderUsesTheCallersCountOnlyWithoutADestinationProxy(t *testing.T) {
	out := map[string]string{}
	r, s := newReader(out)
	ctx := context.Background()
	bySource := func(n int) string {
		return line(n, `reporter="source",destination_workload_namespace="shop",destination_workload="api",destination_service="api.shop.svc.cluster.local",destination_service_name="api",response_code="404"`)
	}
	caller, dest := web, api
	caller.StartedAt, dest.StartedAt = r.started.Add(time.Second), r.started.Add(time.Second)
	out[caller.UID], out[dest.UID] = bySource(5000), line(5000, fromWeb+`,response_code="404"`)
	r.SetProxies([]mesh.Proxy{caller, dest})
	r.round(ctx)
	if len(s.last.Edges) != 1 || s.last.Edges[0].Requests != 5000 {
		t.Fatalf("counted twice: %v", s.last.Edges)
	}
	// The destination's only pod goes away. The caller's count takes over
	// from here, without what was counted before.
	r.SetProxies([]mesh.Proxy{caller})
	out[caller.UID] = bySource(5003)
	r.round(ctx)
	var total uint64
	for _, e := range s.last.Edges {
		total += e.Requests
	}
	if total != 5003 {
		t.Errorf("total = %d, want 5003: %v", total, s.last.Edges)
	}
}

func TestBurstsAreRatesSinceTheProxyWasRead(t *testing.T) {
	out := map[string]string{}
	r, s := newReader(out)
	ctx := context.Background()
	p := api
	p.StartedAt = r.started.Add(time.Second)
	r.SetProxies([]mesh.Proxy{p})
	read := func(total int) uint64 {
		out[p.UID] = line(total, fromWeb+`,response_code="403"`)
		r.round(ctx)
		return s.last.Edges[0].DeniedInBursts
	}
	if got := read(deniedPerMinute - 1); got != 0 {
		t.Errorf("below the limit: %d", got)
	}
	if got := read(2*deniedPerMinute - 1); got != deniedPerMinute {
		t.Errorf("a burst: %d", got)
	}
	// 60 refusals in an hour without a reading are one a minute.
	r.pods[p.UID].readAt = time.Now().Add(-time.Hour)
	if got := read(2*deniedPerMinute + 59); got != deniedPerMinute {
		t.Errorf("spread over an hour: %d", got)
	}
}

func TestTheFirstReadingDoesntWait(t *testing.T) {
	r, _ := newReader(map[string]string{})
	reported := make(chan struct{}, 1)
	r.Sink, r.Interval = sinkFunc(func(*pb.TrafficReport) { reported <- struct{}{} }), time.Hour
	go r.Run(t.Context())
	r.SetProxies(nil)
	r.SetProxies(nil)
	select {
	case <-reported:
	case <-time.After(5 * time.Second):
		t.Error("no report")
	}
}

type sinkFunc func(*pb.TrafficReport)

func (f sinkFunc) SubmitTraffic(r *pb.TrafficReport) { f(r) }

// callers is what a made-up proxy might say: many callers, and an encryption
// Istio never reports.
func callers(prefix string, n int) string {
	var b strings.Builder
	for i := range n {
		b.WriteString(line(1, fmt.Sprintf(`reporter="destination",source_workload="%s-%d",source_workload_namespace="x",connection_security_policy="unknown",response_code="200"`, prefix, i)))
	}
	return b.String()
}

func hosts(prefix string, n int) string {
	var b strings.Builder
	for i := range n {
		b.WriteString(line(1, fmt.Sprintf(`reporter="source",destination_workload="unknown",destination_service="%s-%d",destination_service_name="PassthroughCluster",response_code="200"`, prefix, i)))
	}
	return b.String()
}

func TestOneProxyCantCrowdOutTheOthers(t *testing.T) {
	t.Run("outside hosts", func(t *testing.T) { crowdOut(t, hosts) })
	t.Run("callers", func(t *testing.T) { crowdOut(t, callers) })
}

func crowdOut(t *testing.T, lines func(prefix string, n int) string) {
	out := map[string]string{}
	r, s := newReader(out)
	good, bad := api, web
	out[good.UID] = line(1, fromWeb+`,response_code="200"`)
	r.SetProxies([]mesh.Proxy{good, bad})
	for round := range 30 { // new names every time, and the old ones again
		out[bad.UID] = lines(fmt.Sprint("r", round), 5000) + lines(fmt.Sprint("r", round-1), 5000)
		r.round(context.Background())
		if n := len(r.pods[bad.UID].last); n > 2*maxPerProxy {
			t.Fatalf("round %d: %d pairs kept for one proxy", round, n)
		}
	}
	if len(s.last.Edges) > maxEdges || !s.last.Truncated {
		t.Errorf("%d edges, truncated %t", len(s.last.Edges), s.last.Truncated)
	}
	if !slices.ContainsFunc(s.last.Edges, func(e *pb.TrafficEdge) bool { return e.DestinationWorkload == "api" }) {
		t.Error("the other workload's edge is gone")
	}
}
