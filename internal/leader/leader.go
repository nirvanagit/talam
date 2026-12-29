// Package leader elects one active talam-server replica with a Kubernetes
// Lease (ADR-0010): the store is one file, so only one process may use it.
package leader

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
)

// Config names the Lease and its timing. Zero durations take the defaults.
type Config struct {
	Client    kubernetes.Interface
	Namespace string
	Name      string
	Identity  string // unique per process
	Log       *slog.Logger

	LeaseDuration time.Duration // 15s: how long a silent leader keeps the lease
	RenewDeadline time.Duration // 10s: a leader that can't renew for this long stops
	RetryPeriod   time.Duration // 2s
}

// ErrNotLeader is returned by Guard when this process may no longer be the
// leader.
var ErrNotLeader = errors.New("not the leader: the lease wasn't renewed in time")

// Elector takes part in the election for one process.
type Elector struct {
	cfg  Config
	lock *timedLock
	le   *leaderelection.LeaderElector

	won  chan struct{}
	lost chan struct{}
	done chan struct{} // Run has returned

	stop      context.CancelFunc
	electing  context.Context
	releasing atomic.Bool
}

// timedLock notes when each successful write of the lease began. The
// elector's own Check isn't used because it reads its clock without a lock;
// counting from before the request also errs on the safe side.
type timedLock struct {
	resourcelock.LeaseLock
	renewed atomic.Pointer[time.Time]
}

func (l *timedLock) Create(ctx context.Context, r resourcelock.LeaderElectionRecord) error {
	start := time.Now()
	err := l.LeaseLock.Create(ctx, r)
	if err == nil {
		l.renewed.Store(&start)
	}
	return err
}

func (l *timedLock) Update(ctx context.Context, r resourcelock.LeaderElectionRecord) error {
	start := time.Now()
	err := l.LeaseLock.Update(ctx, r)
	if err == nil {
		l.renewed.Store(&start)
	}
	return err
}

// New prepares an Elector; Run joins the election.
func New(cfg Config) (*Elector, error) {
	if cfg.LeaseDuration == 0 {
		cfg.LeaseDuration = 15 * time.Second
	}
	if cfg.RenewDeadline == 0 {
		cfg.RenewDeadline = 10 * time.Second
	}
	if cfg.RetryPeriod == 0 {
		cfg.RetryPeriod = 2 * time.Second
	}
	e := &Elector{cfg: cfg, won: make(chan struct{}), lost: make(chan struct{}), done: make(chan struct{})}
	e.electing, e.stop = context.WithCancel(context.Background())
	e.lock = &timedLock{LeaseLock: resourcelock.LeaseLock{
		LeaseMeta:  metav1.ObjectMeta{Name: cfg.Name, Namespace: cfg.Namespace},
		Client:     cfg.Client.CoordinationV1(),
		LockConfig: resourcelock.ResourceLockConfig{Identity: cfg.Identity},
	}}
	le, err := leaderelection.NewLeaderElector(leaderelection.LeaderElectionConfig{
		Lock: e.lock, Name: cfg.Name,
		LeaseDuration: cfg.LeaseDuration, RenewDeadline: cfg.RenewDeadline, RetryPeriod: cfg.RetryPeriod,
		// Not ReleaseOnCancel: it gives the lease up as soon as renewing
		// stops, before this process has stopped writing. See Release.
		ReleaseOnCancel: false,
		Callbacks: leaderelection.LeaderCallbacks{
			OnStartedLeading: func(context.Context) { close(e.won) },
			OnStoppedLeading: func() {},
			OnNewLeader: func(id string) {
				if id != cfg.Identity {
					cfg.Log.Info("leader election: another replica is the leader; standing by", "leader", id)
				}
			},
		},
	})
	if err != nil {
		return nil, err
	}
	e.le = le
	return e, nil
}

// Run takes part in the election until ctx is done, Release is called, or a
// lease this process held is lost.
func (e *Elector) Run(ctx context.Context) {
	defer context.AfterFunc(ctx, e.stop)()
	e.le.Run(e.electing)
	close(e.done)
	if !e.releasing.Load() {
		close(e.lost)
	}
}

// Won is closed when this process becomes the leader.
func (e *Elector) Won() <-chan struct{} { return e.won }

// Lost is closed when Run has returned without Release: the process must
// stop at once.
func (e *Elector) Lost() <-chan struct{} { return e.lost }

// Guard returns an error unless this process is certainly still the leader.
// It fails at the renew deadline, before the lease ends, so a process that
// was paused, or couldn't reach the API server, stops writing before
// another replica can take over.
func (e *Elector) Guard() error {
	at := e.lock.renewed.Load()
	if e.releasing.Load() || at == nil || !e.le.IsLeader() || time.Since(*at) > e.cfg.RenewDeadline {
		return ErrNotLeader
	}
	return nil
}

// Release gives the lease up so a standby takes over at once instead of
// after LeaseDuration. Call it last, once nothing writes any more: Guard
// fails from here on.
func (e *Elector) Release(ctx context.Context) error {
	held := e.Guard() == nil
	e.releasing.Store(true)
	// Stop renewing first: the loop would take the lease straight back.
	e.stop()
	select {
	case <-e.done:
	case <-ctx.Done():
		return ctx.Err()
	}
	if !held {
		return nil
	}
	rec, _, err := e.lock.Get(ctx)
	if err != nil {
		return fmt.Errorf("reading the lease: %w", err)
	}
	if rec.HolderIdentity != e.cfg.Identity {
		return nil
	}
	now := metav1.Now()
	return e.lock.Update(ctx, resourcelock.LeaderElectionRecord{
		LeaderTransitions: rec.LeaderTransitions, LeaseDurationSeconds: 1, RenewTime: now, AcquireTime: now,
	})
}
