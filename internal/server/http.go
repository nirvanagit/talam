package server

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	ipolicy "github.com/nirvanagit/talam/internal/policy"
	"github.com/nirvanagit/talam/internal/server/llm"
	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/policy"
)

// maxComplianceReportBytes matches Telltale's default max_report_bytes
// (ADR-0010).
const maxComplianceReportBytes = 4 << 20

//go:embed ui/dist
var uiFS embed.FS

// Server wires the store, orchestrator, and HTTP handlers together into the
// Fleet API + UI subsystem (docs/components/server/README.md).
type Server struct {
	Store        *Store
	Orchestrator *Orchestrator
	Resolver     *llm.BindingResolver
	Policies     *PolicyRegistry
	Log          *slog.Logger
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("POST /v1/findings", s.handleReport)
	mux.HandleFunc("GET /v1/incidents", s.handleListIncidents)
	mux.HandleFunc("GET /v1/incidents/{id}", s.handleGetIncident)
	mux.HandleFunc("GET /v1/incidents/{id}/trace", s.handleGetTrace)
	mux.HandleFunc("GET /v1/proposals", s.handleListProposals)
	mux.HandleFunc("POST /v1/proposals/{id}/decision", s.handleDecide)
	mux.HandleFunc("POST /v1/proposals/{id}/outcome", s.handleOutcome)
	mux.HandleFunc("GET /v1/stats", s.handleStats)
	mux.HandleFunc("GET /v1/policies", s.handleListPolicies)
	mux.HandleFunc("GET /v1/policysets/{cluster}", s.handleGetPolicySet)
	mux.HandleFunc("POST /v1/compliance", s.handleCompliance)
	mux.HandleFunc("GET /v1/compliance", s.handleListCompliance)
	mux.Handle("/", uiHandler())
	return mux
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

// handleReport is the Ingest API: receives a finding batch from an agent,
// deduplicates/correlates it into incidents, and kicks off the LLM gateway
// for anything newly opened. The LLM call runs synchronously so `make demo`
// can observe end-to-end completion by polling /v1/incidents, but it never
// blocks the agent — this handler returns to the agent immediately after
// storing, and processes the LLM flow after responding.
func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	var req api.ReportRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	newIncidents := s.Store.Ingest(req)
	writeJSON(w, http.StatusOK, api.ReportResponse{Accepted: len(req.Findings)})

	if len(newIncidents) > 0 {
		go s.Orchestrator.Handle(context.Background(), newIncidents)
	}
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

// handleGetPolicySet is how an agent learns which policies it is held to
// (ADR-0011). Over Telltale this becomes a PolicySet pushed down the Report
// stream.
// Until the server has read its policies once it answers 503, never an empty
// set: an agent would evaluate nothing and its report would close every
// policy incident. The agent keeps its last set on a non-200.
func (s *Server) handleGetPolicySet(w http.ResponseWriter, r *http.Request) {
	if !s.Policies.Loaded() {
		http.Error(w, "policies not loaded yet", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, s.Policies.SetFor(r.PathValue("cluster")))
}

// handleCompliance ingests an agent's compliance report. NonCompliant results
// of policies with raiseIncident open incidents, which go through the same
// explain/propose flow as analyzer incidents.
func (s *Server) handleCompliance(w http.ResponseWriter, r *http.Request) {
	var report policy.ComplianceReport
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxComplianceReportBytes)).Decode(&report); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if report.Cluster == "" {
		http.Error(w, "cluster is required", http.StatusBadRequest)
		return
	}
	// Incidents are derived only from a report that evaluated exactly the
	// set the server holds now. Otherwise the report is stored (and shown
	// as stale) but opens and resolves nothing: it may not have evaluated a
	// policy the server would resolve, or seen its raiseIncident and
	// exemptions as they are now.
	set := s.Policies.SetFor(report.Cluster)
	authoritative := s.Policies.Loaded() && report.PolicySetVersion == set.Version
	newIncidents := s.Store.IngestCompliance(report, authoritative, ipolicy.Findings(set, report))
	if !authoritative {
		// 202, not 200: stored, but not acted on. The agent resends on its
		// next scan rather than treating it as delivered and waiting for
		// its keepalive interval.
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.WriteHeader(http.StatusOK)
	if len(newIncidents) > 0 {
		go s.Orchestrator.Handle(context.Background(), newIncidents)
	}
}

func (s *Server) handleListCompliance(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.Store.ComplianceStatuses(func(cluster string) string {
		if !s.Policies.Loaded() {
			return "" // unknown: every report shows as stale
		}
		return s.Policies.SetFor(cluster).Version
	}))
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
	writeJSON(w, http.StatusOK, stats)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
