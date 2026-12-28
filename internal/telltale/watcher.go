package telltale

import (
	"context"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"
)

// TokenWatcher keeps the server's TokenSet current by re-reading the token
// directory (a mounted Secret, which the kubelet updates in place). Adding a
// cluster's next token, or removing a revoked one, takes effect without a
// restart; OnChange lets the server end streams whose token was removed.
type TokenWatcher struct {
	Dir      string
	Log      *slog.Logger
	OnChange func(*TokenSet)

	mu  sync.RWMutex
	cur *TokenSet
	sig string
}

// Current returns the last loaded set (empty before the first load).
func (w *TokenWatcher) Current() *TokenSet {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.cur == nil {
		return &TokenSet{byHash: map[string]string{}}
	}
	return w.cur
}

// Load re-reads the directory. On a read error the previous set is kept.
func (w *TokenWatcher) Load() {
	set, err := LoadTokenSet(w.Dir)
	if err != nil {
		w.Log.Warn("telltale: reading agent tokens failed; keeping the previous set", "dir", w.Dir, "err", err)
		return
	}
	sig := set.signature()
	w.mu.Lock()
	changed := sig != w.sig || w.cur == nil
	w.cur, w.sig = set, sig
	w.mu.Unlock()
	if !changed {
		return
	}
	// Cluster names and counts only: never a token or a hash.
	w.Log.Info("telltale: agent tokens loaded", "clusters", set.Clusters(), "tokens", set.Len())
	for _, p := range set.Problems {
		w.Log.Warn("telltale: agent token entry ignored", "problem", p)
	}
	if w.OnChange != nil {
		w.OnChange(set)
	}
}

// Run loads now and then every interval until ctx is done.
func (w *TokenWatcher) Run(ctx context.Context, interval time.Duration) {
	w.Load()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.Load()
		}
	}
}

func (s *TokenSet) signature() string {
	pairs := make([]string, 0, len(s.byHash))
	for h, c := range s.byHash {
		pairs = append(pairs, h+"="+c)
	}
	sort.Strings(pairs)
	return strings.Join(pairs, ",") + "|" + strings.Join(s.Problems, ",")
}
