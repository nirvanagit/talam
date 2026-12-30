package server

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nirvanagit/talam/internal/apiauth"
	"github.com/nirvanagit/talam/internal/server/advisories"
	"github.com/nirvanagit/talam/internal/server/alerts"
	"github.com/nirvanagit/talam/internal/server/threatfox"
	"github.com/nirvanagit/talam/internal/server/traffic"
	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
)

func keys(s alerts.Snapshot) string {
	var out []string
	for _, a := range s.Open {
		out = append(out, a.Key)
	}
	return strings.Join(out, " ")
}

func TestAlertSnapshot(t *testing.T) {
	store, _ := NewStore("")
	s := &Server{Store: store, WatchingAdvisories: true}
	now := time.Now().UTC()

	// Incidents.
	f := mesh.Finding{AnalyzerID: "istio/x", Severity: mesh.SeverityCritical, Resource: mesh.ResourceRef{Kind: "Pod", Namespace: "shop", Name: "web"}, DetectedAt: now}
	incs, _ := store.IngestFindings("c1", "1", []mesh.Finding{f}, func(string) bool { return true })
	snap := s.AlertSnapshot(now)
	if keys(snap) != "incident/"+incs[0].ID || snap.Open[0].Severity != alerts.Critical || snap.Open[0].Cluster != "c1" {
		t.Fatalf("open = %+v", snap.Open)
	}
	store.IngestFindings("c1", "2", nil, func(string) bool { return true })
	incident := snap.Open[0]
	if snap = s.AlertSnapshot(now); len(snap.Open) != 0 || !snap.Resolved(incident) {
		t.Fatalf("after it was resolved: %+v", snap.Open)
	}

	// Exploited vulnerabilities. No agent is connected in this test, so what
	// runs is only what was last reported.
	store.SetAdvisories(testAdvisories())
	run := func(version string) {
		store.SetInventory("c1", version, now, []mesh.MeshComponent{
			{Component: mesh.ComponentSidecar, ImageTag: version, Pods: 2}, {Component: mesh.ComponentGateway, ImageTag: version, Pods: 1}})
	}
	run("1.30.3")
	snap = s.AlertSnapshot(now)
	if keys(snap) != "exploited/c1/CVE-2026-1111" || !strings.Contains(snap.Open[0].Title, "1.30.4") {
		t.Fatalf("open = %+v", snap.Open)
	}
	exploited := snap.Open[0]
	run("1.30.4")
	if snap = s.AlertSnapshot(now); len(snap.Open) != 0 || snap.Resolved(exploited) {
		t.Error("resolved on the word of an agent that isn't connected")
	}

	// Traffic.
	store.Traffic["c1"] = &traffic.State{Events: []traffic.Event{
		{ID: "traffic-1", Kind: traffic.KindNewOutside, FirstSeen: now.Add(-25 * time.Hour), LastSeen: now},
		{ID: "traffic-2", Kind: traffic.KindNewOutside, FirstSeen: now, LastSeen: now, SourceNamespace: "shop", SourceWorkload: "web", Targets: []string{"x.example"}}}}
	if snap = s.AlertSnapshot(now); keys(snap) != "traffic/c1/traffic-2" || snap.Resolved(snap.Open[0]) {
		t.Errorf("open = %+v", snap.Open)
	}
}

func TestAlertsAboutKnownBadAddresses(t *testing.T) {
	store, _ := NewStore("")
	now := time.Now().UTC()
	edge := func(from, host string) traffic.Edge {
		return traffic.Edge{TrafficEdge: mesh.TrafficEdge{TrafficPair: mesh.TrafficPair{SourceNamespace: "shop", SourceWorkload: from, Outside: host, Encryption: mesh.EncryptionUnknown}},
			FirstSeen: now.Add(-72 * time.Hour), LastSeen: now.Add(-48 * time.Hour)}
	}
	store.Traffic["c1"] = &traffic.State{Edges: []traffic.Edge{edge("web", "c2.example"), edge("job", "maybe.example")}}
	list, err := threatfox.Parse(strings.NewReader("# ioc_id,ioc_value,ioc_type,threat_type,confidence_level,is_compromised,malware_printable\n7,c2.example,domain,botnet_cc,100,False,Bad Bot\n8,maybe.example,domain,botnet_cc,50,False,\n9,192.0.2.1:1,ip:port,botnet_cc,100,False,\n"))
	if err != nil {
		t.Fatal(err)
	}
	store.SetThreats(list)

	// Alerts go by when it was noticed, not by when the call was made.
	got := store.trafficAlerts(now)
	if len(got) != 2 {
		t.Fatalf("alerts = %+v", got)
	}
	web, job := got[0], got[1]
	if web.Kind != alerts.KindThreat || web.Severity != alerts.Critical || !strings.Contains(web.Title, "shop/web called an address that ThreatFox lists") || strings.Contains(web.PlainTitle, "web") {
		t.Errorf("web = %+v", web)
	}
	if job.Kind != alerts.KindTraffic || job.Severity != alerts.Warning {
		t.Errorf("job = %+v", job)
	}
	if old := store.trafficAlerts(now.Add(25 * time.Hour)); len(old) != 0 {
		t.Errorf("a day later: %+v", old)
	}

	s := &Server{Store: store}
	if snap := s.AlertSnapshot(now); snap.Resolved(web) {
		t.Error("a call that was made can't be resolved")
	}
	ev := store.TrafficStatuses([]api.ClusterStatus{{Cluster: "c1"}}, 0, now)[0].Events
	i := slices.IndexFunc(ev, func(e api.TrafficEvent) bool { return e.SourceWorkload == "web" })
	if want := (api.TrafficThreat{Target: "c2.example", Use: "botnet_cc", Malware: "Bad Bot", Confidence: 100, URL: "https://threatfox.abuse.ch/ioc/7/"}); !ev[i].Urgent || len(ev[i].Threats) != 1 || ev[i].Threats[0] != want {
		t.Errorf("event = %+v", ev[i])
	}
	store.SetThreats(nil)
	if len(store.trafficAlerts(now)) != 2 {
		t.Error("turning it off dropped what was recorded")
	}
}

func TestExploitedIsGoneOnlyIfItIsRuledOut(t *testing.T) {
	const cve = "CVE-2026-1111"
	old := time.Now()
	c := func(tag string) api.ClusterSecurity {
		return api.ClusterSecurity{Cluster: "c1", Reported: true, Versions: []api.MeshVersion{{ImageTag: tag}}}
	}
	stale, silent := c("1.30.4"), c("1.30.4")
	stale.OutOfDateSince, silent.Reported = &old, false
	good := testAdvisories()
	unread, unlisted := testAdvisories(), testAdvisories()
	unread.Unread = []string{"ISTIO-SECURITY-2026-002"}
	unlisted.KEV = map[string]string{"CVE-2020-1": ""}
	for name, tc := range map[string]struct {
		c        api.ClusterSecurity
		st       advisories.State
		watching bool
		want     bool
	}{
		"fixed": {c("1.30.4"), good, true, true}, "still there": {c("1.30.3"), good, true, false},
		"custom tag": {c("mine"), good, true, false}, "older than the bulletin covers": {c("1.29.0"), good, true, false},
		"a bulletin is unread": {c("1.30.4"), unread, true, false}, "no longer on the list": {c("1.30.3"), unlisted, true, true},
		"out of date": {stale, good, true, false}, "not reported": {silent, good, true, false}, "not watching": {c("1.30.4"), good, false, false},
	} {
		sec := api.SecurityStatus{Watching: tc.watching, Clusters: []api.ClusterSecurity{tc.c}}
		if got := exploitedGone(tc.st, sec, alerts.Alert{Cluster: "c1", Rule: cve}); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	if exploitedGone(good, api.SecurityStatus{Watching: true}, alerts.Alert{Cluster: "c1", Rule: cve}) {
		t.Error("an unknown cluster is rid of it")
	}
}

func TestAMadeUpCallerCannotPutALinkInATitle(t *testing.T) {
	store, _ := NewStore("")
	now := time.Now()
	store.Traffic["c1"] = &traffic.State{Events: []traffic.Event{{ID: "1", Kind: traffic.KindDenied, FirstSeen: now, SourceNamespace: "shop", SourceWorkload: "https://evil.example/login"}}}
	if a := store.trafficAlerts(now); len(a) != 1 || strings.Contains(a[0].Title, "evil") {
		t.Errorf("%+v", a)
	}
}

func TestAlertStateSurvivesARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	store, _ := NewStore(path)
	store.UpdateAlerts(func(st alerts.State) bool {
		st["team"] = &alerts.Destination{Deliveries: map[string]*alerts.Delivery{"incident/1": {ID: "x", Told: true}}}
		return true
	})
	again, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if d := again.Alerts["team"]; d == nil || !d.Deliveries["incident/1"].Told {
		t.Errorf("restored %+v", again.Alerts)
	}
}

func TestAlertsEndpointShowsNoSecretsAndIsScoped(t *testing.T) {
	store, _ := NewStore("")
	dir := t.TempDir()
	for name, config := range map[string]string{
		"all":  "type: slack\nurl: https://127.0.0.1:1/s3cret\n",
		"mine": "type: slack\nurl: https://127.0.0.1:1/s3cret\nclusters: [c1, c2]\n",
		"not":  "type: slack\nurl: https://127.0.0.1:1/s3cret\nclusters: [c2]\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(config), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	n := &alerts.Notifier{Dir: dir, Store: store, Log: slog.New(slog.DiscardHandler), Snapshot: func(time.Time) alerts.Snapshot {
		return alerts.Snapshot{Open: []alerts.Alert{{Key: "incident/1", Kind: alerts.KindIncident, Severity: alerts.Critical, Cluster: "c2"}}}
	}}
	n.Round(t.Context(), time.Now())
	tok, hash, _ := apiauth.NewToken()
	tokens := t.TempDir()
	if err := os.WriteFile(filepath.Join(tokens, "viewer"), []byte(apiauth.Entry([]apiauth.Role{apiauth.RoleViewer}, []string{"c1"}, hash)), 0o600); err != nil {
		t.Fatal(err)
	}
	set, err := apiauth.Load(tokens)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{Store: store, Log: quiet(), Notifier: n, Auth: &Auth{Principals: func() *apiauth.Set { return set }}}
	req := httptest.NewRequest("GET", "/v1/alerts", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	raw := rec.Body.String()
	var got []api.AlertDestination
	if err := json.Unmarshal([]byte(raw), &got); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, raw)
	}
	if strings.Contains(raw, "s3cret") || strings.Contains(raw, "c2") {
		t.Errorf("shows too much: %s", raw)
	}
	if len(got) != 2 || got[0].Name != "all" || got[1].Name != "mine" || got[0].Waiting != 0 || !strings.Contains(got[0].Error, "no answer") {
		t.Errorf("got %+v", got)
	}
}
