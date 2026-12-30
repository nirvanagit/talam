package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	pb "github.com/nirvanagit/talam/api/telltale/v1"
	"github.com/nirvanagit/talam/internal/apiauth"
	"github.com/nirvanagit/talam/internal/server/advisories"
	"github.com/nirvanagit/talam/internal/server/alerts"
	"github.com/nirvanagit/talam/internal/telltale"
	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
)

func inventoryMsg(comps ...mesh.MeshComponent) (*pb.AgentMessage, *pb.InventoryReport) {
	r := telltale.NewInventoryReport(time.Now(), comps)
	r.Nonce = telltale.NewNonce()
	return &pb.AgentMessage{Msg: &pb.AgentMessage_Inventory{Inventory: r}}, r
}

func testAdvisories() advisories.State {
	score := 8.1
	v := func(patch int) advisories.Version { return advisories.Version{Major: 1, Minor: 30, Patch: patch} }
	return advisories.State{
		Bulletins: map[string]advisories.Bulletin{"ISTIO-SECURITY-2026-001": {
			ID: "ISTIO-SECURITY-2026-001", CVEs: []string{"CVE-2026-1111"}, CVSS: &score, Releases: []string{"1.30.0 to 1.30.3"},
			Ranges: []advisories.Range{{From: v(0), To: v(3), Next: v(4)}},
		}},
		KEV:     map[string]string{"CVE-2026-1111": "2026-05-02"},
		Sources: map[string]advisories.SourceState{advisories.SourceKEV: {CheckedAt: time.Now(), Error: "down"}},
	}
}

func TestInventoryOverTelltale(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	h := newHarness(t, TelltaleConfig{}, path, nil)
	a := h.open(h.token("c1"))
	a.hello(telltale.CapReport, telltale.CapInventory)
	if w := a.expect().GetWelcome(); !slices.Contains(w.GetCapabilities(), telltale.CapInventory) {
		t.Fatalf("welcome = %v", w)
	}
	msg, r := inventoryMsg(mesh.MeshComponent{Component: mesh.ComponentSidecar, ImageTag: "1.30.3", Namespace: "shop", Workload: "web", Pods: 2})
	a.send(msg)
	a.expectAck(r.Nonce, r.Version)
	// An ACK promises it is on disk.
	again, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if e := again.Inventories["c1"]; e == nil || len(e.Components) != 1 || e.Components[0].Pods != 2 {
		t.Fatalf("persisted %+v", e)
	}
	bad, rb := inventoryMsg(mesh.MeshComponent{Component: mesh.ComponentSidecar})
	a.send(bad)
	a.expectNack(rb.Nonce)
	if e := h.store.inventories()["c1"]; e.Version != r.Version {
		t.Error("a refused inventory was stored")
	}
	// The cluster goes back to an agent that reports none: what it once
	// ran isn't shown as what it runs.
	old := h.open(h.token("c1"))
	old.hello(telltale.CapReport)
	old.expect()
	deadline := time.Now().Add(3 * time.Second)
	for len(h.store.inventories()) > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(h.store.inventories()) != 0 {
		t.Error("the old inventory is still there")
	}
}

func TestSecurityEndpointIsScopedToTheCallersClusters(t *testing.T) {
	store, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	store.SetAdvisories(testAdvisories())
	for _, c := range []string{"mine", "theirs", "old-agent"} {
		store.ClusterConnected(c, "v", "istio", nil)
	}
	store.SetInventory("mine", "v1", time.Now(), []mesh.MeshComponent{
		{Component: mesh.ComponentControlPlane, ImageTag: "1.30.4", Namespace: "istio-system", Workload: "istiod", Pods: 1},
		{Component: mesh.ComponentSidecar, ImageTag: "1.30.3", Namespace: "shop", Workload: "api", Pods: 3},
		{Component: mesh.ComponentSidecar, ImageTag: "1.30.3", Namespace: "shop", Workload: "web", Pods: 2},
		{Component: mesh.ComponentSidecar, ImageTag: "custom", Namespace: "shop", Workload: "x", Pods: 1},
	})
	store.SetInventory("theirs", "v1", time.Now(), []mesh.MeshComponent{{Component: mesh.ComponentSidecar, ImageTag: "1.30.2", Namespace: "secret-ns", Workload: "w", Pods: 1}})

	tok, hash, _ := apiauth.NewToken()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "viewer"), []byte(apiauth.Entry([]apiauth.Role{apiauth.RoleViewer}, []string{"mine", "old-agent"}, hash)), 0o600); err != nil {
		t.Fatal(err)
	}
	set, err := apiauth.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{Store: store, Log: quiet(), WatchingAdvisories: true, Auth: &Auth{Principals: func() *apiauth.Set { return set }}}
	get := func(auth string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "/v1/security", nil)
		if auth != "" {
			req.Header.Set("Authorization", "Bearer "+auth)
		}
		rec := httptest.NewRecorder()
		srv.Routes().ServeHTTP(rec, req)
		return rec
	}
	if rec := get(""); rec.Code != http.StatusUnauthorized {
		t.Errorf("without a token: %d", rec.Code)
	}
	body := get(tok).Body.String()
	if strings.Contains(body, "theirs") || strings.Contains(body, "secret-ns") {
		t.Errorf("another cluster shows: %s", body)
	}
	var got api.SecurityStatus
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Clusters) != 2 || got.Clusters[1].Cluster != "old-agent" || got.Clusters[1].Reported {
		t.Fatalf("clusters = %+v", got.Clusters)
	}
	vs := got.Clusters[0].Versions
	if len(vs) != 3 {
		t.Fatalf("versions = %+v", vs)
	}
	if vs[0].Verdict != "NotListed" || vs[2].Verdict != "Unknown" || vs[2].Reason == "" {
		t.Errorf("verdicts = %+v", vs)
	}
	if v := vs[1]; v.Verdict != "Affected" || v.Pods != 5 || len(v.Workloads) != 2 || v.UpgradeTo != "1.30.4" || *v.WorstCVSS != 8.1 || len(v.KnownExploited) != 1 {
		t.Errorf("sidecar = %+v", v)
	}
	if b := got.Bulletins[0]; !slices.Equal(b.AffectedClusters, []string{"mine"}) || b.URL != "https://istio.io/latest/news/security/istio-security-2026-001/" {
		t.Errorf("bulletin = %+v", b)
	}

	health := &Health{}
	health.SetLeading(store, nil)
	rec := httptest.NewRecorder()
	health.Routes().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	for _, want := range []string{"talam_mesh_pods_affected 6", "talam_mesh_pods_known_exploited 6", "talam_mesh_pods_unassessed 1", "talam_vulnerability_sources_failing 1"} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("metrics lack %q", want)
		}
	}
	if strings.Contains(rec.Body.String(), "secret-ns") {
		t.Error("metrics name a namespace")
	}
}

func TestOldInventoryIsMarkedOutOfDate(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		connected bool
		age       time.Duration
		want      bool
	}{{true, time.Minute, false}, {true, time.Hour, true}, {false, time.Minute, true}} {
		got := securityStatus(testAdvisories(), true, now, []api.ClusterStatus{{Cluster: "c", Connected: tc.connected}},
			map[string]InventoryEntry{"c": {ScannedAt: now.Add(-tc.age)}})
		if out := got.Clusters[0].OutOfDateSince != nil; out != tc.want {
			t.Errorf("%+v: out of date = %t", tc, out)
		}
	}
}

// With one scan a day, a report is right to be hours old.
func TestAScheduledScanIsOutOfDateOnlyOnceOverdue(t *testing.T) {
	now := time.Now()
	for age, want := range map[time.Duration]bool{-time.Hour: false, 10 * time.Minute: false, time.Hour: true} {
		next := now.Add(-age)
		c := api.ClusterStatus{Connected: true, NextScanAt: &next}
		if got := outOfDate(c, now.Add(-20*time.Hour), now); got != want {
			t.Errorf("next scan %s ago: out of date = %t", age, got)
		}
		c.Connected = false
		if !outOfDate(c, now, now) {
			t.Error("a cluster without an agent isn't out of date")
		}
	}
}

func TestSetInventoryReplacesACutReport(t *testing.T) {
	store, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	full := []mesh.MeshComponent{{Component: mesh.ComponentSidecar, ImageTag: "1.30.3", Workload: "web", Pods: 1}}
	store.SetInventory("c", "v1", time.Now(), []mesh.MeshComponent{{Component: mesh.ComponentSidecar, ImageTag: "1.30.3", Pods: 1}})
	if !store.SetInventory("c", "v1", time.Now(), full) || store.inventories()["c"].Components[0].Workload != "web" {
		t.Error("the full report with the same version was ignored")
	}
	if store.SetInventory("c", "v1", time.Now(), full) {
		t.Error("an unchanged report counts as a change")
	}
}

func TestKubernetesVersions(t *testing.T) {
	st := testAdvisories()
	v := func(minor, patch int) advisories.Version {
		return advisories.Version{Major: 1, Minor: minor, Patch: patch}
	}
	st.Kubernetes = map[string]advisories.KubeCVE{
		"CVE-2026-5001": {ID: "CVE-2026-5001", Issue: 7, Published: "2026-12-08", Ranges: []advisories.KubeRange{
			{Component: mesh.ComponentKubelet, Range: advisories.Range{From: v(36, 0), To: v(36, 4), Next: v(36, 5)}, Text: "kubelet v1.36.0 - v1.36.4"}}},
		"CVE-2026-5002": {ID: "CVE-2026-5002", Published: "2026-12-07", Unclear: []advisories.KubeEntry{{Component: "any", Text: "All versions of Kubernetes"}}},
		"CVE-2026-5003": {ID: "CVE-2026-5003", Published: "2026-12-09", Other: true},
	}
	st.KEV["CVE-2026-5001"] = "2026-12-10"
	st.EPSS = map[string]advisories.EPSSScore{"CVE-2026-5001": {Score: 0.4, Percentile: 0.98}, "CVE-2026-1111": {Score: 0.02, Percentile: 0.7}}
	st.EPSSDate = "2026-12-29"
	inv := []mesh.MeshComponent{
		{Component: mesh.ComponentKubelet, ImageTag: "v1.36.4", Pods: 3}, {Component: mesh.ComponentKubelet, ImageTag: "v1.36.5", Pods: 1},
		{Component: mesh.ComponentKubernetes, ImageTag: "v1.36.4", Pods: 1}, {Component: mesh.ComponentSidecar, ImageTag: "1.30.3", Pods: 2},
	}
	now := time.Now()
	sec := securityStatus(st, true, now, []api.ClusterStatus{{Cluster: "c1", Connected: true}}, map[string]InventoryEntry{"c1": {ScannedAt: now, Components: inv}})
	c := sec.Clusters[0]
	if len(c.Versions) != 1 || c.Versions[0].Likeliest == nil || c.Versions[0].Likeliest.CVE != "CVE-2026-1111" {
		t.Errorf("mesh versions = %+v", c.Versions)
	}
	if len(c.Kubernetes) != 3 {
		t.Fatalf("kubernetes = %+v", c.Kubernetes)
	}
	if k := c.Kubernetes[0]; k.Verdict != "Affected" || k.Count != 3 || k.UpgradeTo != "1.36.5" || !slices.Equal(k.KnownExploited, []string{"CVE-2026-5001"}) || k.Likeliest.Score != 0.4 {
		t.Errorf("old nodes = %+v", k)
	}
	if c.Kubernetes[1].Verdict != "NotListed" || c.Kubernetes[2].Verdict != "NotListed" {
		t.Errorf("new nodes and API server = %+v", c.Kubernetes[1:])
	}
	if l := sec.KubernetesCVEs; len(l) != 3 || !l[0].OtherSoftware || l[1].ID != "CVE-2026-5001" || l[1].URL != "https://github.com/kubernetes/kubernetes/issues/7" || !slices.Equal(l[1].AffectedClusters, []string{"c1"}) || l[1].CheckYourself || !l[2].CheckYourself {
		t.Errorf("CVEs = %+v", l)
	}

	found := exploitedAlerts(sec)
	if len(found) != 2 || found[0].Kubernetes || !found[1].Kubernetes || !strings.Contains(found[1].Title, "nodes with Kubernetes v1.36.4") || !strings.Contains(found[1].Title, "1.36.5") || strings.Contains(found[1].PlainTitle, "c1") {
		t.Fatalf("alerts = %+v", found)
	}
	if exploitedGone(st, sec, alerts.Alert{Cluster: "c1", Rule: "CVE-2026-5001", Kubernetes: true}) {
		t.Error("resolved while old nodes run")
	}
	sec.Clusters[0].Kubernetes = sec.Clusters[0].Kubernetes[1:]
	if !exploitedGone(st, sec, alerts.Alert{Cluster: "c1", Rule: "CVE-2026-5001", Kubernetes: true}) {
		t.Error("not resolved after the nodes were upgraded")
	}
	// Rid of it means: every component it is about was read, and is fixed.
	kube := func(component, tag string) api.KubernetesVersion {
		return api.KubernetesVersion{Component: component, Tag: tag}
	}
	apiserver, nodes := kube(mesh.ComponentKubernetes, "v1.36.5"), kube(mesh.ComponentKubelet, "v1.36.5")
	meshVersions := sec.Clusters[0].Versions
	for name, tc := range map[string]struct {
		mesh string
		kube []api.KubernetesVersion
		want bool
	}{
		"all fixed":                         {"1.30.4", []api.KubernetesVersion{apiserver, nodes}, true},
		"nodes no longer readable":          {"1.30.4", []api.KubernetesVersion{apiserver}, false},
		"an older agent":                    {"1.30.4", nil, false},
		"the API server isn't its business": {"1.30.4", []api.KubernetesVersion{nodes}, true},
		"nor is an odd sidecar tag":         {"mine", []api.KubernetesVersion{apiserver, nodes}, true},
	} {
		sec.Clusters[0].Versions, sec.Clusters[0].Kubernetes = []api.MeshVersion{{ImageTag: tc.mesh}}, tc.kube
		if got := exploitedGone(st, sec, alerts.Alert{Cluster: "c1", Rule: "CVE-2026-5001", Kubernetes: true}); got != tc.want {
			t.Errorf("%s: gone = %t", name, got)
		}
	}
	// Only the API server is reported from here on, and it is fixed.
	sec.Clusters[0].Kubernetes = []api.KubernetesVersion{apiserver}
	fromFeed := alerts.Alert{Cluster: "c1", Rule: "CVE-2026-5001", Kubernetes: true}
	withdrawn, off, corrected := st, st, st
	withdrawn.KEV = map[string]string{"CVE-2020-1": ""}
	if !exploitedGone(withdrawn, sec, fromFeed) {
		t.Error("still open after CISA took it off the list")
	}
	off.Kubernetes = nil
	if exploitedGone(off, sec, fromFeed) {
		t.Error("resolved because the feed was turned off")
	}
	corrected.Bulletins = map[string]advisories.Bulletin{"ISTIO-SECURITY-2026-001": {ID: "ISTIO-SECURITY-2026-001", CVEs: []string{"CVE-2026-9"}}}
	sec.Clusters[0].Versions = []api.MeshVersion{{ImageTag: "1.30.3"}}
	if !exploitedGone(corrected, sec, alerts.Alert{Cluster: "c1", Rule: "CVE-2026-1111"}) {
		t.Error("still open after its only bulletin stopped naming it")
	}
	// Both list it, and the bulletins can't be read.
	corrected.Bulletins = nil
	corrected.Kubernetes = map[string]advisories.KubeCVE{"CVE-2026-1111": {ID: "CVE-2026-1111"}}
	if exploitedGone(corrected, sec, alerts.Alert{Cluster: "c1", Rule: "CVE-2026-1111"}) {
		t.Error("Istio's alert resolved on the word of Kubernetes' feed")
	}
	sec.Clusters[0].Versions = meshVersions
	// A provider's build may have the fix: no alert on a guess.
	sec.Clusters[0].Kubernetes = []api.KubernetesVersion{{Component: mesh.ComponentKubelet, Tag: "v1.36.4-gke.1", Verdict: "Unknown", KnownExploited: []string{"CVE-2026-5001"}}}
	if got := exploitedAlerts(sec); len(got) != 1 {
		t.Errorf("alerts for a provider's build: %+v", got)
	}
}
