package agent

import (
	"testing"
	"time"

	pb "github.com/nirvanagit/talam/api/telltale/v1"
	"github.com/nirvanagit/talam/internal/telltale"
	"github.com/nirvanagit/talam/pkg/mesh"
)

func TestClientSendsInventoryOnlyWhereTheServerTakesIt(t *testing.T) {
	e := newFakeEnv(t)
	c := e.client(t)
	inv := telltale.NewInventoryReport(time.Now(), []mesh.MeshComponent{{Component: mesh.ComponentSidecar, ImageTag: "1.30.3", Pods: 1}})
	c.SubmitInventory(inv)
	run(t, c)

	// A server from before the feature would end the stream on this message.
	old := e.nextStream(t)
	old.handshake(t, &pb.Welcome{Capabilities: []string{telltale.CapReport}})
	old.quiet(t, 200*time.Millisecond)
	if st := c.State(); st.Refused != "" {
		t.Errorf("state = %+v", st)
	}
	old.end <- nil

	// After the server is upgraded, the same report is sent.
	fs := e.nextStream(t)
	fs.handshake(t, &pb.Welcome{Capabilities: []string{telltale.CapReport, telltale.CapInventory}})
	got := fs.next(t).GetInventory()
	if got == nil || got.Version != inv.Version || got.Nonce == "" || len(got.Components) != 1 {
		t.Fatalf("got %v", got)
	}
	fs.ack(t, got.Nonce, got.Version)
	fs.quiet(t, 100*time.Millisecond)
}

// A server that doesn't know the versions of Kubernetes would check them
// against Istio's bulletins.
func TestKubernetesVersionsGoOnlyWhereTheServerTakesThem(t *testing.T) {
	e := newFakeEnv(t)
	c := e.client(t)
	c.SubmitInventory(telltale.NewInventoryReport(time.Now(), []mesh.MeshComponent{
		{Component: mesh.ComponentKubernetes, ImageTag: "v1.33.4", Pods: 1}, {Component: mesh.ComponentSidecar, ImageTag: "1.30.3", Pods: 1}}))
	run(t, c)

	old := e.nextStream(t)
	old.handshake(t, &pb.Welcome{Capabilities: []string{telltale.CapReport, telltale.CapInventory}})
	got := old.next(t).GetInventory()
	if len(got.GetComponents()) != 1 || got.Components[0].Component != mesh.ComponentSidecar {
		t.Fatalf("an old server got %v", got)
	}
	old.ack(t, got.Nonce, got.Version)
	old.end <- nil

	fs := e.nextStream(t)
	fs.handshake(t, &pb.Welcome{Capabilities: []string{telltale.CapReport, telltale.CapInventory, telltale.CapKubernetes}})
	if got := fs.next(t).GetInventory(); len(got.GetComponents()) != 2 {
		t.Fatalf("a new server got %v", got)
	}
}
