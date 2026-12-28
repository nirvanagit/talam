package leader

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
)

func elector(t *testing.T, c *fake.Clientset, id string) *Elector {
	t.Helper()
	e, err := New(Config{Client: c, Namespace: "ns", Name: "talam-server", Identity: id,
		Log:           slog.New(slog.NewTextHandler(io.Discard, nil)),
		LeaseDuration: 3 * time.Second, RenewDeadline: 2 * time.Second, RetryPeriod: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func wait(t *testing.T, ch <-chan struct{}, d time.Duration, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(d):
		t.Fatal("timed out: " + what)
	}
}

func TestOneLeaderAndReleaseHandsOverAtOnce(t *testing.T) {
	c := fake.NewClientset()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, b := elector(t, c, "a"), elector(t, c, "b")
	go a.Run(ctx)
	wait(t, a.Won(), 2*time.Second, "a never led")
	go b.Run(ctx)
	select {
	case <-b.Won():
		t.Fatal("two leaders")
	case <-time.After(4 * time.Second): // longer than the lease: a keeps renewing
	}
	if a.Guard() != nil || !errors.Is(b.Guard(), ErrNotLeader) {
		t.Fatalf("guards: a=%v b=%v", a.Guard(), b.Guard())
	}
	if err := a.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if a.Guard() == nil {
		t.Fatal("a may still write after releasing")
	}
	wait(t, b.Won(), 2500*time.Millisecond, "b didn't take over after the release")
}

// A leader cut off from the API server must stop writing before its lease
// can be taken, and its process must learn that it lost.
func TestGuardFailsBeforeTheLeaseCanBeTaken(t *testing.T) {
	c := fake.NewClientset()
	var down atomic.Bool
	c.PrependReactor("*", "leases", func(clienttesting.Action) (bool, runtime.Object, error) {
		if down.Load() {
			return true, nil, errors.New("api server unreachable")
		}
		return false, nil, nil
	})
	a := elector(t, c, "a")
	go a.Run(context.Background())
	wait(t, a.Won(), 2*time.Second, "a never led")
	down.Store(true)
	start := time.Now()
	for a.Guard() == nil {
		if time.Since(start) > 2800*time.Millisecond {
			t.Fatal("still allowed to write when the lease is about to end")
		}
		time.Sleep(10 * time.Millisecond)
	}
	wait(t, a.Lost(), 2*time.Second, "loss not reported")
}
