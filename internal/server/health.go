package server

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nirvanagit/talam/internal/server/advisories"
	"github.com/nirvanagit/talam/internal/server/threatfox"
	"github.com/nirvanagit/talam/internal/server/traffic"
	"github.com/nirvanagit/talam/pkg/api"
)

// Health serves /healthz, /readyz and /metrics on a plain HTTP port of its
// own, so the kubelet can probe a server that has no certificate yet, and a
// standby that serves nothing else. It exposes counts only: no cluster,
// resource or person's name, because the port isn't authenticated.
type Health struct {
	// ThreatFox may be nil. Set it before SetLeading.
	ThreatFox *threatfox.Reader
	// LLM says how much the LLM is used; may be nil. Set it before SetLeading.
	LLM func() api.LLMStatus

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
		sec := securityStatus(store.Advisories(), true, time.Now(), store.ClusterStatuses(connected, nil), store.inventories())
		affected, exploited, unknown, failing := 0, 0, 0, 0
		for _, c := range sec.Clusters {
			for _, v := range c.Versions {
				switch v.Verdict {
				case string(advisories.VerdictAffected):
					affected += v.Pods
				case string(advisories.VerdictUnknown):
					unknown += v.Pods
				}
				if len(v.KnownExploited) > 0 {
					exploited += v.Pods
				}
			}
		}
		kubeAffected, kubeExploited, kubeUnknown := 0, 0, 0
		for _, c := range sec.Clusters {
			has := func(f func(api.KubernetesVersion) bool) int {
				if slices.ContainsFunc(c.Kubernetes, f) {
					return 1
				}
				return 0
			}
			kubeAffected += has(func(v api.KubernetesVersion) bool { return v.Verdict == string(advisories.VerdictAffected) })
			kubeExploited += has(func(v api.KubernetesVersion) bool { return len(v.KnownExploited) > 0 })
			kubeUnknown += has(func(v api.KubernetesVersion) bool { return v.Verdict == string(advisories.VerdictUnknown) })
		}
		for _, s := range sec.Sources {
			if s.Error != "" {
				failing++
			}
		}
		gauge("talam_mesh_pods_affected", "Pods running a mesh version with a published vulnerability.", int64(affected))
		gauge("talam_mesh_pods_known_exploited", "Pods running a mesh version with a vulnerability on CISA's exploited list.", int64(exploited))
		gauge("talam_mesh_pods_unassessed", "Pods running a mesh version that couldn't be checked for vulnerabilities.", int64(unknown))
		gauge("talam_kubernetes_clusters_affected", "Clusters running a Kubernetes or ingress-nginx version with a published vulnerability.", int64(kubeAffected))
		gauge("talam_kubernetes_clusters_known_exploited", "Clusters running a Kubernetes or ingress-nginx version with a vulnerability on CISA's exploited list. Includes providers' builds, which may have the fix and send no alert.", int64(kubeExploited))
		gauge("talam_kubernetes_clusters_unassessed", "Clusters with a Kubernetes or ingress-nginx version that couldn't be checked.", int64(kubeUnknown))
		gauge("talam_vulnerability_sources_failing", "Vulnerability sources whose last read failed.", int64(failing))
		events, unreachable, bad := 0, 0, 0
		now := time.Now()
		for _, t := range store.TrafficStatuses(store.ClusterStatuses(connected, nil), 0, now) {
			unreachable += t.Unreachable
			for _, e := range t.Events {
				if now.Sub(e.LastSeen) < 24*time.Hour {
					events++
					if e.Kind == string(traffic.KindKnownBad) {
						bad++
					}
				}
			}
		}
		gauge("talam_traffic_events_last_day", "Unusual traffic events seen in the last 24 hours.", int64(events))
		gauge("talam_known_bad_address_events_last_day", "Unusual traffic events about an address on ThreatFox's list, seen in the last 24 hours.", int64(bad))
		foxFailing := int64(0)
		if h.ThreatFox.Status().Error != "" {
			foxFailing = 1
		}
		gauge("talam_threatfox_failing", "1 if the last read of ThreatFox's list failed.", foxFailing)
		gauge("talam_traffic_proxies_unreachable", "Proxies whose traffic counts couldn't be read.", int64(unreachable))
		failingDest, waiting := store.alertCounts(now)
		gauge("talam_alert_destinations_failing", "Alert destinations that refused or missed the last message, or whose settings are wrong.", int64(failingDest))
		if h.LLM != nil {
			l := h.LLM()
			gauge("talam_llm_calls_today", "Calls made to the LLM today.", int64(l.CallsToday))
			gauge("talam_llm_calls_per_day", "The most calls to the LLM in a day.", int64(l.CallsPerDay))
			gauge("talam_llm_incidents_waiting", "Open incidents that wait for the LLM's schedule or daily limit.", int64(l.Waiting))
		}
		gauge("talam_alerts_waiting", "Alerts not delivered yet, counted once per destination.", int64(waiting))
		persist := int64(1)
		if store.Durable() != nil {
			persist = 0
		}
		gauge("talam_store_writable", "0 while the store can't be written.", persist)
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	_, _ = w.Write([]byte(b.String()))
}
