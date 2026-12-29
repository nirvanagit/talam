package server

import (
	"path/filepath"
	"slices"
	"testing"
	"time"

	pb "github.com/nirvanagit/talam/api/telltale/v1"
	"github.com/nirvanagit/talam/internal/telltale"
	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
)

func trafficMsg(epoch string, edges ...mesh.TrafficEdge) (*pb.AgentMessage, *pb.TrafficReport) {
	r := telltale.NewTrafficReport(telltale.Traffic{ObservedAt: time.Now(), Epoch: epoch, Edges: edges, Proxies: 2, Unreachable: 1})
	r.Nonce = telltale.NewNonce()
	return &pb.AgentMessage{Msg: &pb.AgentMessage_Traffic{Traffic: r}}, r
}

func TestTrafficOverTelltale(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	h := newHarness(t, TelltaleConfig{TrafficLearning: time.Nanosecond}, path, nil)
	a := h.open(h.token("c1"))
	a.hello(telltale.CapReport, telltale.CapTraffic)
	if w := a.expect().GetWelcome(); !slices.Contains(w.GetCapabilities(), telltale.CapTraffic) {
		t.Fatalf("welcome = %v", w)
	}
	call := func(to string) mesh.TrafficEdge {
		return mesh.TrafficEdge{TrafficPair: mesh.TrafficPair{SourceNamespace: "shop", SourceWorkload: "web", DestinationNamespace: "shop", DestinationWorkload: to, Encryption: mesh.EncryptionMutualTLS}}
	}
	msg, r := trafficMsg("e", call("api"))
	a.send(msg)
	a.expectAck(r.Nonce, r.Version)
	msg, r = trafficMsg("e", call("api"), call("payments"))
	a.send(msg)
	a.expectAck(r.Nonce, r.Version)
	bad, rb := trafficMsg("", call("api"))
	a.send(bad)
	a.expectNack(rb.Nonce)

	// The event is on disk, and only the clusters asked for are returned.
	again, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	got := again.TrafficStatuses([]api.ClusterStatus{{Cluster: "c1", Connected: true}, {Cluster: "quiet"}}, 0, time.Now())
	if len(got) != 2 || got[1].Reported {
		t.Fatalf("got %+v", got)
	}
	c := got[0]
	last := c.Events[0]
	if !c.Reported || c.KnownCalls != 2 || c.Unreachable != 1 || c.OutOfDateSince != nil || c.LearningUntil != nil ||
		last.Kind != "new-caller" || last.Targets[0] != "shop/payments" {
		t.Errorf("got %+v", c)
	}
	if later := again.TrafficStatuses([]api.ClusterStatus{{Cluster: "c1", Connected: true}}, 0, time.Now().Add(time.Hour)); later[0].OutOfDateSince == nil {
		t.Error("an hour-old reading looks current")
	}
}
