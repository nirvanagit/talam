package server

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/nirvanagit/talam/internal/server/diagnose"
	"github.com/nirvanagit/talam/internal/server/report"
	"github.com/nirvanagit/talam/pkg/api"
)

// reportInput collects what the store knows about an incident, all at one
// moment. allowed says which clusters the reader may see.
func (s *Store) reportInput(incidentID string, allowed func(cluster string) bool) (report.Input, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireClaimsLocked()
	inc := s.Incidents[incidentID]
	if inc == nil || len(inc.Findings) == 0 {
		return report.Input{}, false
	}
	trace := s.Traces[incidentID]
	in := report.Input{Incident: *inc, Trace: slices.Clone(trace), TraceFull: len(trace) >= maxTraceEventsPerIncident}
	for _, p := range s.Proposals {
		if p.IncidentID == incidentID {
			in.Proposals = append(in.Proposals, *p)
		}
	}
	for _, d := range s.Diagnoses {
		if slices.ContainsFunc(d.Matches, func(m api.DiagnosisMatch) bool {
			return m.IncidentID == incidentID && m.How == string(diagnose.HowNamed)
		}) {
			in.Alerts = append(in.Alerts, d.Diagnosis)
		}
	}
	kind := inc.Findings[len(inc.Findings)-1].AnalyzerID
	for id, other := range s.Incidents {
		if id != incidentID && other.State == api.IncidentOpen && len(other.Findings) > 0 &&
			other.Findings[len(other.Findings)-1].AnalyzerID == kind && allowed(incidentCluster(*other)) {
			in.Similar++
		}
	}
	return in, true
}

// handleGetReport puts what is known about an incident on one page to pass on
// (ADR-0021): as JSON, or as a file a person can read.
func (s *Server) handleGetReport(w http.ResponseWriter, r *http.Request) {
	format := r.URL.Query().Get("format")
	if !slices.Contains([]string{"", "json", "html", "markdown"}, format) {
		http.Error(w, `"format" is json, html or markdown`, http.StatusBadRequest)
		return
	}
	inc, ok := s.incidentFor(w, r)
	if !ok {
		return
	}
	in, ok := s.Store.reportInput(inc.ID, principal(r).InCluster)
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	in.Now = time.Now()
	cluster := incidentCluster(inc)
	for _, c := range s.clusterStatuses() {
		if c.Cluster != cluster {
			continue
		}
		scanned := c.LastSeen
		if c.FindingsScannedAt != nil {
			scanned = *c.FindingsScannedAt
		}
		if outOfDate(c, scanned, in.Now) {
			in.OutOfDateSince = &scanned
		}
	}
	if name, ok := strings.CutPrefix(in.Incident.Findings[0].AnalyzerID, policyAnalyzerPrefix); ok && s.Policies != nil {
		for _, p := range s.Policies.SetFor(cluster).Policies {
			if p.Name == name {
				in.Policy = &p
			}
		}
	}
	rep := report.Build(in)
	download := r.URL.Query().Get("download") != ""
	attach := func(ext string) {
		if download {
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="rca-%s.%s"`, inc.ID, ext))
		}
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	switch format {
	case "markdown":
		attach("md")
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		_, _ = w.Write(report.Markdown(rep))
	case "html":
		page, err := report.HTML(rep, !download)
		if err != nil {
			s.Log.Error("writing a report", "incident", inc.ID, "err", err)
			http.Error(w, "the report can't be written; the server's log says why", http.StatusInternalServerError)
			return
		}
		attach("html")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// The page needs its own style, which the console's policy forbids.
		w.Header().Set("Content-Security-Policy", report.PagePolicy+"; frame-ancestors 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		_, _ = w.Write(page)
	default:
		attach("json")
		writeJSON(w, http.StatusOK, rep)
	}
}
