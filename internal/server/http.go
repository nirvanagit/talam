package server

import (
	"embed"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/nirvanagit/talam/internal/server/llm"
	"github.com/nirvanagit/talam/internal/telltale"
	"github.com/nirvanagit/talam/pkg/api"
)

//go:embed ui/dist
var uiFS embed.FS

// Server wires the store, orchestrator, and HTTP handlers together into the
// Fleet API + UI subsystem (docs/components/server/README.md).
type Server struct {
	Store        *Store
	Orchestrator *Orchestrator
	Resolver     *llm.BindingResolver
	Policies     *PolicyRegistry
	// Telltale is the agent transport (ADR-0010); nil when disabled.
	Telltale *Telltale
	// TelltaleCert is the certificate served to agents; nil when disabled.
	TelltaleCert *telltale.CertReloader
	Log          *slog.Logger
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /v1/incidents", s.handleListIncidents)
	mux.HandleFunc("GET /v1/incidents/{id}", s.handleGetIncident)
	mux.HandleFunc("GET /v1/incidents/{id}/trace", s.handleGetTrace)
	mux.HandleFunc("GET /v1/proposals", s.handleListProposals)
	mux.HandleFunc("POST /v1/proposals/{id}/decision", s.handleDecide)
	mux.HandleFunc("POST /v1/proposals/{id}/outcome", s.handleOutcome)
	mux.HandleFunc("GET /v1/stats", s.handleStats)
	mux.HandleFunc("GET /v1/policies", s.handleListPolicies)
	mux.HandleFunc("GET /v1/compliance", s.handleListCompliance)
	mux.HandleFunc("GET /v1/clusters", s.handleListClusters)
	mux.Handle("/", uiHandler())
	return mux
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

func (s *Server) handleListIncidents(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.Store.ListIncidents(r.URL.Query().Get("cluster")))
}

func (s *Server) handleGetIncident(w http.ResponseWriter, r *http.Request) {
	inc, ok := s.Store.GetIncident(r.PathValue("id"))
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, inc)
}

// handleGetTrace returns an incident's investigation trace (ADR-0012).
func (s *Server) handleGetTrace(w http.ResponseWriter, r *http.Request) {
	events, ok := s.Store.Trace(r.PathValue("id"))
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, events)
}

func (s *Server) handleListPolicies(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.Policies.List())
}

func (s *Server) handleListCompliance(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.Store.ComplianceStatuses(func(cluster string) string {
		if !s.Policies.Loaded() {
			return "" // unknown: every report shows as stale
		}
		return s.Policies.SetFor(cluster).Version
	}))
}

// handleListClusters shows each cluster's agent: connected, or stale since
// the last time the server heard from it (ADR-0010).
func (s *Server) handleListClusters(w http.ResponseWriter, r *http.Request) {
	var connected map[string]time.Time
	var registered []string
	if s.Telltale != nil {
		connected = s.Telltale.Connected()
		if s.Telltale.Tokens != nil {
			registered = s.Telltale.Tokens.Current().Clusters()
		}
	}
	writeJSON(w, http.StatusOK, s.Store.ClusterStatuses(connected, registered))
}

func (s *Server) handleListProposals(w http.ResponseWriter, r *http.Request) {
	state := api.ProposalState(r.URL.Query().Get("state"))
	cluster := r.URL.Query().Get("cluster")
	writeJSON(w, http.StatusOK, s.Store.ListProposals(state, cluster))
}

// handleDecide is the CLI/UI approval endpoint. Neither it nor the agent
// applies anything: the agent mirrors the decision onto
// MeshResolution.spec.approved, and an external system applies the patch
// (ADR-0007, docs/concepts/remediation-flow.md).
func (s *Server) handleDecide(w http.ResponseWriter, r *http.Request) {
	var req api.DecisionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.DecidedBy == "" {
		http.Error(w, "decidedBy is required — remediation must be attributable to a person", http.StatusBadRequest)
		return
	}
	p, err := s.Store.Decide(r.PathValue("id"), req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleOutcome(w http.ResponseWriter, r *http.Request) {
	var req api.OutcomeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.Store.RecordOutcome(r.PathValue("id"), req); err != nil {
		status := http.StatusConflict
		if errors.Is(err, ErrNoSuchProposal) {
			status = http.StatusNotFound
		}
		http.Error(w, err.Error(), status)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	stats := s.Store.Stats()
	if s.Resolver != nil {
		stats.LLMProvider = s.Resolver.Current().Name()
	}
	if s.TelltaleCert != nil {
		if t, ok := s.TelltaleCert.NotAfter(); ok {
			stats.TelltaleCertNotAfter = &t
		}
	}
	writeJSON(w, http.StatusOK, stats)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
