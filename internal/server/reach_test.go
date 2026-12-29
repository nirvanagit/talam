package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"testing"
	"time"

	pb "github.com/nirvanagit/talam/api/telltale/v1"
	"github.com/nirvanagit/talam/internal/apiauth"
	"github.com/nirvanagit/talam/internal/telltale"
	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
)

func reachOf(name string, exposed bool, internet string, open int) mesh.WorkloadReach {
	a := mesh.Access{Verdict: internet, Why: "test"}
	w := mesh.WorkloadReach{Namespace: "shop", Kind: "Deployment", Name: name, Pods: 1, Internet: a, Metadata: a, KubeAPI: a, Open: open}
	if exposed {
		w.ExposedBy = []string{"LoadBalancer Service shop/" + name}
	}
	return w
}

func reachMsg(ws ...mesh.WorkloadReach) (*pb.AgentMessage, *pb.ReachReport) {
	r := telltale.NewReachReport(time.Now(), ws)
	r.Nonce = telltale.NewNonce()
	return &pb.AgentMessage{Msg: &pb.AgentMessage_Reach{Reach: r}}, r
}

func TestReachOverTelltale(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	h := newHarness(t, TelltaleConfig{}, path, nil)
	a := h.open(h.token("c1"))
	a.hello(telltale.CapReport, telltale.CapReach)
	if w := a.expect().GetWelcome(); !slices.Contains(w.GetCapabilities(), telltale.CapReach) {
		t.Fatalf("welcome = %v", w)
	}
	msg, r := reachMsg(reachOf("web", true, mesh.AccessOpen, 3))
	a.send(msg)
	a.expectAck(r.Nonce, r.Version)
	again, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if e := again.Reaches["c1"]; e == nil || e.Total != 1 || len(e.Workloads) != 1 || e.Workloads[0].Open != 3 {
		t.Fatalf("persisted %+v", e)
	}
	bad, rb := reachMsg(reachOf("web", true, "Fine", 3))
	a.send(bad)
	a.expectNack(rb.Nonce)

	// An agent that no longer reports it leaves nothing behind.
	b := h.open(h.token("c1"))
	b.hello(telltale.CapReport)
	b.expect()
	deadline := time.Now().Add(3 * time.Second)
	for len(h.store.reaches()) > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := h.store.reaches(); len(got) != 0 {
		t.Errorf("kept %+v", got)
	}
}

func TestBlastRadius(t *testing.T) {
	now := time.Now()
	reaches := map[string]ReachEntry{
		"c1": {ScannedAt: now, Total: 4, Workloads: []mesh.WorkloadReach{
			reachOf("quiet", false, mesh.AccessBlocked, 9), reachOf("chatty", false, mesh.AccessOpen, 0), reachOf("edge", true, mesh.AccessBlocked, 1)}},
		"c2": {ScannedAt: now.Add(-time.Hour), Total: 0},
	}
	got := blastRadius(now, []api.ClusterStatus{{Cluster: "c1", Connected: true}, {Cluster: "c2", Connected: true}, {Cluster: "c3"}}, reaches)
	if len(got) != 3 || got[0].Workloads[0].Name != "edge" || got[0].Workloads[1].Name != "chatty" || got[0].Total != 4 || got[0].OutOfDateSince != nil {
		t.Errorf("c1 = %+v", got[0])
	}
	if got[1].OutOfDateSince == nil || !got[1].Reported || got[2].Reported || got[2].Workloads == nil {
		t.Errorf("c2, c3 = %+v", got[1:])
	}
	if reaches["c1"].Workloads[0].Name != "quiet" {
		t.Error("the stored order was changed")
	}
}

func TestBlastRadiusIsScopedToTheCallersClusters(t *testing.T) {
	store, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"c1", "c2"} {
		store.SetReach(c, &ReachEntry{ScannedAt: time.Now(), Version: "v", Total: 1, Workloads: []mesh.WorkloadReach{reachOf("web", true, mesh.AccessOpen, 3)}})
	}
	s := &Server{Store: store, Log: quiet()}
	req := httptest.NewRequest("GET", "/v1/blast-radius", nil)
	req = req.WithContext(context.WithValue(req.Context(), principalKey{}, &apiauth.Principal{Name: "x", Roles: []apiauth.Role{apiauth.RoleViewer}, Clusters: []string{"c1"}}))
	rec := httptest.NewRecorder()
	s.handleReach(rec, req)
	var got []api.ClusterReach
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != http.StatusOK || len(got) != 1 || got[0].Cluster != "c1" {
		t.Errorf("%d %s", rec.Code, rec.Body)
	}
}
