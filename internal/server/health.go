package server

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Health serves /healthz, /readyz and /metrics on a plain HTTP port of its
// own, so the kubelet can probe a server that has no certificate yet, and a
// standby that serves nothing else. It exposes counts only: no cluster,
// resource or person's name, because the port isn't authenticated.
type Health struct {
	mu       sync.RWMutex
	store    *Store
	telltale *Telltale
}

// SetLeading marks this process as the active replica, or, with a nil
// store, as not active.
func (h *Health) SetLeading(store *Store, tt *Telltale) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.store, h.telltale = store, tt
}

func (h *Health) leading() (*Store, *Telltale) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.store, h.telltale
}

func (h *Health) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	// Only the leader is ready, so the Service routes to it alone.
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if store, _ := h.leading(); store == nil {
			http.Error(w, "standby: not the leader", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("GET /metrics", h.handleMetrics)
	return mux
}

func (h *Health) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	var b strings.Builder
	gauge := func(name, help string, v int64) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n%s %d\n", name, help, name, name, v)
	}
	store, tt := h.leading()
	if store == nil {
		gauge("talam_server_leader", "1 on the active replica, 0 on a standby.", 0)
	} else {
		gauge("talam_server_leader", "1 on the active replica, 0 on a standby.", 1)
		st := store.Stats(func(string) bool { return true })
		gauge("talam_incidents_open", "Open incidents.", int64(st.OpenIncidents))
		gauge("talam_proposals_pending", "Proposals waiting for a decision.", int64(st.PendingProposals))
		var connected map[string]time.Time
		if tt != nil {
			connected = tt.Connected()
		}
		gauge("talam_clusters_connected", "Clusters whose agent has a Telltale stream open.", int64(len(connected)))
		stale, nacked := 0, 0
		for _, c := range store.ClusterStatuses(connected, nil) {
			if !c.Connected {
				stale++
			}
			if c.LastNack != nil {
				nacked++
			}
		}
		gauge("talam_clusters_stale", "Known clusters with no Telltale stream.", int64(stale))
		gauge("talam_clusters_with_nack", "Clusters that ever had a report or policy set refused.", int64(nacked))
		persist := int64(1)
		if store.Durable() != nil {
			persist = 0
		}
		gauge("talam_store_writable", "0 while the store can't be written.", persist)
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	_, _ = w.Write([]byte(b.String()))
}
