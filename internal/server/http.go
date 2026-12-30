package server

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/nirvanagit/talam/internal/apiauth"
	"github.com/nirvanagit/talam/internal/server/alerts"
	"github.com/nirvanagit/talam/internal/server/llm"
	"github.com/nirvanagit/talam/internal/server/threatfox"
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
	// Auth authenticates every /v1 request. Nil refuses them all.
	Auth *Auth
	// WatchingAdvisories is whether the vulnerability sources are read.
	WatchingAdvisories bool
	// Notifier sends alerts (ADR-0016); nil when there is none.
	Notifier *alerts.Notifier
	// ThreatFox reads the list of known bad addresses (ADR-0018); nil when
	// there is none.
	ThreatFox *threatfox.Reader
	Log       *slog.Logger
}

func (s *Server) Routes() http.Handler {
	auth := s.Auth
	if auth == nil {
		auth = &Auth{}
	}
	mux := http.NewServeMux()
	read := func(pattern string, h http.HandlerFunc) { mux.Handle(pattern, auth.require(apiauth.RoleViewer, h)) }
	read("GET /v1/incidents", s.handleListIncidents)
	read("GET /v1/incidents/{id}", s.handleGetIncident)
	read("GET /v1/incidents/{id}/trace", s.handleGetTrace)
	read("GET /v1/incidents/{id}/report", s.handleGetReport)
	read("GET /v1/proposals", s.handleListProposals)
	read("GET /v1/stats", s.handleStats)
	read("GET /v1/policies", s.handleListPolicies)
	read("GET /v1/compliance", s.handleListCompliance)
	read("GET /v1/security", s.handleSecurity)
	read("GET /v1/blast-radius", s.handleReach)
	read("GET /v1/security/events", s.handleTraffic)
	read("GET /v1/alerts", s.handleAlerts)
	read("GET /v1/diagnoses", s.handleListDiagnoses)
	read("GET /v1/diagnoses/{id}", s.handleGetDiagnosis)
	mux.Handle("POST /v1/diagnoses", auth.require(apiauth.RoleAlerter, s.handleIncomingAlerts))
	read("GET /v1/clusters", s.handleListClusters)
	read("GET /v1/whoami", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, http.StatusOK, principal(r)) })
	mux.Handle("POST /v1/proposals/{id}/decision", auth.require(apiauth.RoleApprover, s.handleDecide))
	mux.Handle("POST /v1/proposals/{id}/claim", auth.require(apiauth.RoleApplier, s.handleClaim))
	mux.Handle("POST /v1/proposals/{id}/outcome", auth.require(apiauth.RoleApplier, s.handleOutcome))
	mux.HandleFunc("POST /v1/session", auth.handleLogin)
	mux.HandleFunc("DELETE /v1/session", auth.handleLogout)
	mux.HandleFunc("/v1/", http.NotFound) // not the console's files
	mux.Handle("/", uiHandler())
	// The console authenticates with a cookie, so refuse state-changing
	// requests a browser sends from another site (on top of SameSite=Strict).
	return http.NewCrossOriginProtection().Handler(mux)
}

func (s *Server) handleListIncidents(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	list := s.Store.ListIncidents(r.URL.Query().Get("cluster"))
	writeJSON(w, http.StatusOK, slices.DeleteFunc(list, func(i api.Incident) bool { return !p.InCluster(incidentCluster(i)) }))
}

// incidentFor returns the incident in the path, or answers 404. An incident
// in a cluster the caller may not see looks like one that doesn't exist.
func (s *Server) incidentFor(w http.ResponseWriter, r *http.Request) (api.Incident, bool) {
	inc, ok := s.Store.GetIncident(r.PathValue("id"))
	if !ok || !principal(r).InCluster(incidentCluster(inc)) {
		http.Error(w, "not found", http.StatusNotFound)
		return api.Incident{}, false
	}
	return inc, true
}

func (s *Server) handleGetIncident(w http.ResponseWriter, r *http.Request) {
	if inc, ok := s.incidentFor(w, r); ok {
		writeJSON(w, http.StatusOK, inc)
	}
}

// handleGetTrace returns an incident's investigation trace (ADR-0012).
func (s *Server) handleGetTrace(w http.ResponseWriter, r *http.Request) {
	inc, ok := s.incidentFor(w, r)
	if !ok {
		return
	}
	events, ok := s.Store.Trace(inc.ID)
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
	p := principal(r)
	list := s.Store.ComplianceStatuses(func(cluster string) string {
		if !s.Policies.Loaded() {
			return "" // unknown: every report shows as stale
		}
		return s.Policies.SetFor(cluster).Version
	})
	writeJSON(w, http.StatusOK, slices.DeleteFunc(list, func(c api.ComplianceStatus) bool { return !p.InCluster(c.Cluster) }))
}

// handleListClusters shows each cluster's agent: connected, or stale since
// the last time the server heard from it (ADR-0010).
func (s *Server) handleListClusters(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	list := s.clusterStatuses()
	if s.Telltale != nil {
		s.Telltale.addTools(list)
	}
	writeJSON(w, http.StatusOK, slices.DeleteFunc(list, func(c api.ClusterStatus) bool { return !p.InCluster(c.Cluster) }))
}

func (s *Server) clusterStatuses() []api.ClusterStatus {
	var connected map[string]time.Time
	var registered []string
	if s.Telltale != nil {
		connected = s.Telltale.Connected()
		if s.Telltale.Tokens != nil {
			registered = s.Telltale.Tokens.Current().Clusters()
		}
	}
	return s.Store.ClusterStatuses(connected, registered)
}

func (s *Server) handleListProposals(w http.ResponseWriter, r *http.Request) {
	state := api.ProposalState(r.URL.Query().Get("state"))
	p := principal(r)
	list := s.Store.ListProposals(state, r.URL.Query().Get("cluster"))
	writeJSON(w, http.StatusOK, slices.DeleteFunc(list, func(x api.RemediationProposal) bool { return !p.InCluster(x.Cluster) }))
}

// proposalFor returns the proposal id in the path if the caller may act on
// its cluster, or answers 404.
func (s *Server) proposalFor(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("id")
	cluster, ok := s.Store.ProposalCluster(id)
	if !ok || !principal(r).InCluster(cluster) {
		http.Error(w, ErrNoSuchProposal.Error(), http.StatusNotFound)
		return "", false
	}
	return id, true
}

// changed answers a state change: v once it is on disk. A claim or decision
// that a restart would forget must not look like it succeeded.
func (s *Server) changed(w http.ResponseWriter, v any, err error) {
	switch {
	case errors.Is(err, ErrNoSuchProposal):
		http.Error(w, err.Error(), http.StatusNotFound)
	case err != nil:
		http.Error(w, err.Error(), http.StatusConflict)
	default:
		if err := s.Store.Durable(); err != nil {
			s.Log.Error("a change isn't saved: the store can't be written", "err", err)
			http.Error(w, "the server can't save its state; retry later", http.StatusServiceUnavailable)
			return
		}
		if v == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		writeJSON(w, http.StatusOK, v)
	}
}

// handleDecide approves or rejects a proposal. talam applies nothing: an
// external system claims approved proposals and applies them (ADR-0007).
func (s *Server) handleDecide(w http.ResponseWriter, r *http.Request) {
	id, ok := s.proposalFor(w, r)
	// Rejecting is permanent, so leaving "approve" out must not mean "no".
	var req struct {
		Approve *bool  `json:"approve"`
		Reason  string `json:"reason"`
	}
	if !ok || !readJSON(w, r, &req) {
		return
	}
	if req.Approve == nil {
		http.Error(w, `"approve" is required: true or false`, http.StatusBadRequest)
		return
	}
	p, err := s.Store.Decide(id, principal(r).Name, api.DecisionRequest{Approve: *req.Approve, Reason: req.Reason})
	s.changed(w, p, err)
}

// handleClaim gives an external system an exclusive lease on an approved
// proposal (ADR-0010).
func (s *Server) handleClaim(w http.ResponseWriter, r *http.Request) {
	id, ok := s.proposalFor(w, r)
	var req api.ClaimRequest
	if !ok || !readJSON(w, r, &req) {
		return
	}
	if req.LeaseSeconds < 0 || req.LeaseSeconds > int(maxClaimLease.Seconds()) {
		http.Error(w, "leaseSeconds must be between 1 and 3600", http.StatusBadRequest)
		return
	}
	if len(req.ClaimID) > maxClaimID {
		http.Error(w, fmt.Sprintf("claimId is at most %d bytes", maxClaimID), http.StatusBadRequest)
		return
	}
	p, err := s.Store.Claim(id, principal(r).Name, req.ClaimID, time.Duration(req.LeaseSeconds)*time.Second)
	s.changed(w, p, err)
}

func (s *Server) handleOutcome(w http.ResponseWriter, r *http.Request) {
	id, ok := s.proposalFor(w, r)
	var req struct {
		Success *bool  `json:"success"`
		Detail  string `json:"detail"`
		ClaimID string `json:"claimId"`
	}
	if !ok || !readJSON(w, r, &req) {
		return
	}
	if req.Success == nil {
		http.Error(w, `"success" is required: true or false`, http.StatusBadRequest)
		return
	}
	if len(req.ClaimID) > maxClaimID {
		http.Error(w, fmt.Sprintf("claimId is at most %d bytes", maxClaimID), http.StatusBadRequest)
		return
	}
	s.changed(w, nil, s.Store.RecordOutcome(id, principal(r).Name, api.OutcomeRequest{Success: *req.Success, Detail: req.Detail, ClaimID: req.ClaimID}))
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	stats := s.Store.Stats(principal(r).InCluster)
	if s.Resolver != nil {
		stats.LLMProvider = s.Resolver.Current().Name()
	}
	if s.Orchestrator != nil {
		stats.LLM = s.Orchestrator.LLMStatus(time.Now(), principal(r).InCluster)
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
