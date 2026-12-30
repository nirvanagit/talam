package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/nirvanagit/talam/internal/server/diagnose"
	"github.com/nirvanagit/talam/internal/server/llm"
	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
)

const (
	diagnoseInterval = 5 * time.Second
	// diagnoseSettle is how long talam waits before it says that it found
	// nothing: agents scan every 30 seconds, and report what is new at once.
	diagnoseSettle = 45 * time.Second
	// diagnoseMaxAge is how long an alert nobody repeats is looked into.
	// Alertmanager repeats one every 4 hours unless told otherwise.
	diagnoseMaxAge = 24 * time.Hour
	maxDiagnoses   = 300
	// maxMatchEvents is how many alerts an incident's trace names. Each pod
	// can raise its own, and they must not push out what the LLM was told.
	maxMatchEvents = 5
	maxMatches     = 10
	// maxDiagnoseCalls is how often the LLM is asked about one firing of an
	// alert, and maxAskedMatches about how many incidents.
	maxDiagnoseCalls = 2
	maxAskedMatches  = 5
)

// diagnosis is a Diagnosis and what the server needs to go on with it.
type diagnosis struct {
	api.Diagnosis
	// Settled is true once enough time has passed to ask the LLM, or to say
	// that nothing was found.
	Settled bool `json:"settled,omitempty"`
	// SentStart is the alert's start as it was sent, which may be nonsense.
	SentStart time.Time `json:"sentStart,omitzero"`
	// Calls counts the LLM calls for this firing, and NotBefore is when the
	// next may be made.
	Calls     int       `json:"calls,omitempty"`
	NotBefore time.Time `json:"notBefore,omitzero"`
	// AnswerKey is what LastAnswer is about. Both outlive the firing, so that
	// an alert that comes and goes with the same problem is asked about once.
	AnswerKey  string `json:"answerKey,omitempty"`
	LastAnswer string `json:"lastAnswer,omitempty"`
}

func (d *diagnosis) active(now time.Time) bool {
	return d.ResolvedAt == nil && now.Sub(d.LastHeard) < diagnoseMaxAge
}

// ReceiveAlert starts, repeats or ends the diagnosis of an alert, and returns
// its ID, or "" for the end of an alert that isn't known. full means that
// there is no room for a new one.
func (s *Store) ReceiveAlert(cluster api.ClusterStatus, from string, a diagnose.Alert, now time.Time) (id string, full bool) {
	id = a.ID(cluster.Cluster)
	a = a.Bounded()
	now = now.UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.Diagnoses[id]
	if a.Status == "resolved" {
		if d == nil {
			return "", false
		}
		if d.ResolvedAt == nil {
			d.ResolvedAt = &now
			if d.State == api.DiagnosisChecking {
				d.State, d.Reason = api.DiagnosisUnknown, "The alert was over before talam had finished looking."
			}
		}
		d.LastHeard = now
		return id, false
	}
	if a.StartsAt.Unix() <= 0 { // none; a year before 0 couldn't even be saved
		a.StartsAt = time.Time{}
	}
	sent := a.StartsAt
	if a.StartsAt.IsZero() || a.StartsAt.After(now) {
		// No usable time. Taking now for each repeat would make each a new
		// firing, with calls of its own.
		a.StartsAt = now
		if d != nil && d.ResolvedAt == nil {
			a.StartsAt = d.StartsAt
		}
	}
	if d == nil {
		if len(s.Diagnoses) >= maxDiagnoses && !s.dropDiagnosisLocked(now) {
			return "", true
		}
		d = &diagnosis{Diagnosis: api.Diagnosis{ID: id, Cluster: cluster.Cluster}}
		s.Diagnoses[id] = d
	}
	// It is back if its end was heard, or missed.
	if d.ReceivedAt.IsZero() || d.ResolvedAt != nil || a.StartsAt.After(d.LastHeard) && !sent.Equal(d.SentStart) {
		d.StartsAt, d.ReceivedAt, d.ResolvedAt, d.SentStart = a.StartsAt.UTC(), now, nil, sent
		d.State, d.Reason, d.Matches = api.DiagnosisChecking, "", nil
		d.Answer, d.AnswerNote, d.Calls, d.Settled, d.NotBefore = "", "", 0, false, time.Time{}
	}
	d.Alert = cmp.Or(a.Name(), "(no name)")
	d.Labels, d.Annotations, d.From, d.LastHeard = a.Labels, a.Annotations, from, now
	s.matchLocked(d, cluster, now)
	return id, false
}

// dropDiagnosisLocked forgets the alert that ended longest ago and reports
// whether there was one. One that still fires is kept: forgetting how often
// the LLM was asked about it would let it ask again.
func (s *Store) dropDiagnosisLocked(now time.Time) bool {
	var drop *diagnosis
	for _, d := range s.Diagnoses {
		if !d.active(now) && (drop == nil || d.LastHeard.Before(drop.LastHeard)) {
			drop = d
		}
	}
	if drop == nil {
		return false
	}
	delete(s.Diagnoses, drop.ID)
	return true
}

// SaveAlerts writes what ReceiveAlert changed.
func (s *Store) SaveAlerts() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.persistLocked()
	return s.persistErr
}

// MatchDiagnoses compares every alert that still fires with the incidents
// that are open now.
func (s *Store) MatchDiagnoses(clusters []api.ClusterStatus, now time.Time) {
	byName := map[string]api.ClusterStatus{}
	for _, c := range clusters {
		byName[c.Cluster] = c
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for _, d := range s.Diagnoses {
		if d.active(now) {
			c, ok := byName[d.Cluster]
			if !ok {
				c = api.ClusterStatus{Cluster: d.Cluster}
			}
			changed = s.matchLocked(d, c, now) || changed
		} else if d.State == api.DiagnosisChecking {
			d.State, d.Reason, changed = api.DiagnosisUnknown, "The alert wasn't sent again for a day, so talam stopped looking.", true
		}
	}
	if changed {
		s.persistLocked()
	}
}

// matchLocked adds the open incidents that fit d, and works out its state.
// What was found once stays, also after the incident is resolved: it may have
// been the cause. It reports whether anything changed.
func (s *Store) matchLocked(d *diagnosis, c api.ClusterStatus, now time.Time) bool {
	target := diagnose.TargetOf(d.Labels)
	hows := map[string]diagnose.How{}
	for _, m := range d.Matches {
		if s.Incidents[m.IncidentID] != nil {
			hows[m.IncidentID] = diagnose.How(m.How)
		}
	}
	for id, inc := range s.Incidents {
		if inc.State != api.IncidentOpen || incidentCluster(*inc) != d.Cluster {
			continue
		}
		for _, f := range latestFindings(inc.Findings) {
			// A policy says what someone requires, not what is broken.
			if strings.HasPrefix(f.AnalyzerID, policyAnalyzerPrefix) {
				continue
			}
			how, ok := target.Match(f)
			if old, had := hows[id]; ok && (!had || how.Rank() < old.Rank()) {
				hows[id] = how
			}
		}
	}
	ids := slices.SortedFunc(maps.Keys(hows), func(a, b string) int {
		x, y := s.Incidents[a], s.Incidents[b]
		return cmp.Or(
			cmp.Compare(hows[a].Rank(), hows[b].Rank()),
			cmp.Compare(severityRank(latestSeverity(x)), severityRank(latestSeverity(y))),
			y.FirstSeen.Compare(x.FirstSeen), // what is new is the better suspect
			strings.Compare(a, b),
		)
	})
	matches := make([]api.DiagnosisMatch, 0, maxMatches)
	for _, id := range ids[:min(len(ids), maxMatches)] {
		matches = append(matches, api.DiagnosisMatch{IncidentID: id, How: string(hows[id])})
		if hows[id] == diagnose.HowNamed && !slices.ContainsFunc(d.Matches, func(m api.DiagnosisMatch) bool { return m.IncidentID == id && m.How == string(diagnose.HowNamed) }) {
			s.traceLocked(id, api.TraceEvent{
				Kind: api.TraceAlertMatched, Actor: d.From,
				Summary: fmt.Sprintf("the alert %s names what this incident is about", d.Alert),
				Detail:  map[string]any{"diagnosisId": d.ID, "labels": d.Labels},
			})
		}
	}
	// An agent that scans every 30 seconds reports a new problem at once, but
	// says only every 5 minutes that nothing changed. So a match needn't wait
	// for its word, and "nothing" must.
	scanned := c.FindingsScannedAt != nil && c.FindingsScannedAt.After(d.ReceivedAt)
	settled := d.Settled || c.Connected && now.Sub(d.ReceivedAt) >= diagnoseSettle &&
		(scanned || c.NextScanAt == nil && len(matches) > 0)
	state, reason := conclude(matches, c, settled, now)
	if state == d.State && reason == d.Reason && settled == d.Settled && slices.Equal(matches, d.Matches) {
		return false
	}
	d.State, d.Reason, d.Settled, d.Matches = state, reason, settled, matches
	return true
}

func severityRank(s mesh.Severity) int {
	return slices.Index([]mesh.Severity{mesh.SeverityCritical, mesh.SeverityWarning, mesh.SeverityInfo}, s)
}

// conclude says what the matches mean. "Found nothing" needs a scan from
// after the alert; without one, talam says that it doesn't know.
func conclude(matches []api.DiagnosisMatch, c api.ClusterStatus, settled bool, now time.Time) (api.DiagnosisState, string) {
	offline := ""
	if !c.Connected {
		offline = " The cluster's agent isn't connected, so this is from its last report."
	}
	switch {
	case len(matches) > 0 && matches[0].How == string(diagnose.HowNamed):
		return api.DiagnosisLikely, "talam found a problem in something this alert names." + offline
	case len(matches) > 0:
		return api.DiagnosisPossible, "talam found nothing wrong with what this alert names, but these problems are close enough to matter." + offline
	case !c.Connected:
		return api.DiagnosisUnknown, "The cluster's agent isn't connected, so talam can't look."
	case settled:
		return api.DiagnosisNothing, "talam checked the mesh configuration and found no problem that fits. The cause may be something it doesn't check, such as the application itself." + failedNote(c.FailedAnalyzers)
	case c.FindingsAppliedAt == nil:
		return api.DiagnosisUnknown, "The cluster's agent hasn't reported a scan yet."
	case outOfDate(c, *cmp.Or(c.FindingsScannedAt, c.FindingsAppliedAt), now):
		return api.DiagnosisUnknown, "The cluster's agent is connected, but hasn't been able to scan since " + cmp.Or(c.FindingsScannedAt, c.FindingsAppliedAt).UTC().Format("2006-01-02 15:04 MST") + ". Its log says why."
	case c.NextScanAt != nil && c.NextScanAt.After(now):
		return api.DiagnosisChecking, "Nothing found so far. This cluster is scanned on a schedule, and talam waits for the next scan at " + c.NextScanAt.UTC().Format("2006-01-02 15:04 MST") + "."
	default:
		return api.DiagnosisChecking, "Nothing found so far. talam waits until the agent confirms a scan from after the alert, which takes up to 6 minutes."
	}
}

func failedNote(analyzers []string) string {
	if len(analyzers) == 0 {
		return ""
	}
	return " These checks failed to run: " + strings.Join(analyzers, ", ") + "."
}

// Diagnosis returns one diagnosis with its incidents as they are now.
func (s *Store) Diagnosis(id string) (api.Diagnosis, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.Diagnoses[id]
	if d == nil {
		return api.Diagnosis{}, false
	}
	return s.viewDiagnosisLocked(d), true
}

// ListDiagnoses returns all of them, newest first.
func (s *Store) ListDiagnoses() []api.Diagnosis {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]api.Diagnosis, 0, len(s.Diagnoses))
	for _, d := range s.Diagnoses {
		out = append(out, s.viewDiagnosisLocked(d))
	}
	slices.SortFunc(out, func(a, b api.Diagnosis) int {
		return cmp.Or(b.ReceivedAt.Compare(a.ReceivedAt), strings.Compare(a.ID, b.ID))
	})
	return out
}

func (s *Store) viewDiagnosisLocked(d *diagnosis) api.Diagnosis {
	out := d.Diagnosis
	out.Matches = make([]api.DiagnosisMatch, 0, len(d.Matches))
	for _, m := range d.Matches {
		inc := s.Incidents[m.IncidentID]
		if inc == nil || len(inc.Findings) == 0 {
			continue
		}
		f := inc.Findings[len(inc.Findings)-1]
		m.State, m.Severity, m.AnalyzerID, m.Resource = inc.State, f.Severity, f.AnalyzerID, f.Resource
		m.FirstSeen, m.Explanation = inc.FirstSeen, inc.Explanation
		out.Matches = append(out.Matches, m)
	}
	return out
}

// question is an alert to ask the LLM about.
type question struct {
	d        api.Diagnosis
	key      string
	problems []llm.Problem
}

// nextQuestion returns the alert to ask about first: one with a likely cause,
// then the one that waits longest. An answer that was given before to the
// same question is used again. note, if not "", says why nothing may be asked
// now; then it is shown with every alert that waits.
func (s *Store) nextQuestion(note string, now time.Time) (question, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var next *question
	changed := false
	setNote := func(d *diagnosis, n string) {
		if d.AnswerNote != n {
			d.AnswerNote, changed = n, true
		}
	}
	answers := map[string]string{}
	for _, d := range s.Diagnoses {
		if d.AnswerKey != "" {
			answers[d.AnswerKey] = d.LastAnswer
		}
	}
	for _, d := range s.Diagnoses {
		if !d.active(now) || !d.Settled || len(d.Matches) == 0 {
			continue
		}
		q := question{d: d.Diagnosis}
		var asked []string
		for _, m := range d.Matches[:min(len(d.Matches), maxAskedMatches)] {
			inc := *s.Incidents[m.IncidentID]
			inc.Findings = slices.Clone(latestFindings(inc.Findings))
			q.problems = append(q.problems, llm.Problem{Incident: inc, How: m.How})
			asked = append(asked, inc.ID+" "+evidenceKey(inc.Findings))
		}
		slices.Sort(asked) // the order may change without anything new
		q.key = diagnose.Subject(d.Labels) + "\n" + strings.Join(asked, "\n")
		if answer, ok := answers[q.key]; ok && q.key != d.AnswerKey { // another pod of the same workload
			d.AnswerKey, d.LastAnswer = q.key, answer
		}
		switch {
		case q.key == d.AnswerKey:
			if d.Answer != d.LastAnswer {
				d.Answer, changed = d.LastAnswer, true
			}
			setNote(d, "")
			continue
		case d.Calls >= maxDiagnoseCalls:
			if d.Answer != "" {
				setNote(d, "The problems have changed since this was written.")
			}
			continue
		case note != "":
			setNote(d, note)
			continue
		case now.Before(d.NotBefore):
			continue
		}
		if next == nil || cmp.Or(cmp.Compare(likely(q.d), likely(next.d)), q.d.ReceivedAt.Compare(next.d.ReceivedAt), strings.Compare(q.d.ID, next.d.ID)) < 0 {
			next = &q
		}
	}
	if changed {
		s.persistLocked()
	}
	if next == nil {
		return question{}, false
	}
	return *next, true
}

func likely(d api.Diagnosis) int {
	if d.State == api.DiagnosisLikely {
		return 0
	}
	return 1
}

// asking counts a call about an alert before it is made, and answered takes
// down how it went.
func (s *Store) asking(id string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d := s.Diagnoses[id]; d != nil {
		d.Calls++
		d.NotBefore = now.Add(time.Minute).UTC()
		s.persistLocked()
	}
}

func (s *Store) answered(q question, answer string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.Diagnoses[q.d.ID]
	if d == nil {
		return
	}
	notMade := errors.Is(err, llm.ErrLimit) // any other failure may have cost money
	if notMade && d.ReceivedAt.Equal(q.d.ReceivedAt) {
		d.Calls = max(0, d.Calls-1)
	}
	switch {
	case err == nil:
		d.AnswerKey, d.LastAnswer = q.key, answer
		if d.ReceivedAt.Equal(q.d.ReceivedAt) { // not back since, perhaps with another cause
			d.Answer, d.AnswerNote = answer, ""
		}
	case !notMade:
		d.AnswerNote = "Asking the LLM failed: " + truncateString(err.Error())
	}
	s.persistLocked()
}

// RunDiagnoses looks into incoming alerts until ctx is done.
func (s *Server) RunDiagnoses(ctx context.Context) {
	ticker := time.NewTicker(diagnoseInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.diagnoseRound(ctx, time.Now())
		}
	}
}

// diagnoseRound matches every alert, then asks the LLM about at most one, so
// that a slow LLM delays no match for longer than one call.
func (s *Server) diagnoseRound(ctx context.Context, now time.Time) {
	s.Store.MatchDiagnoses(s.clusterStatuses(), now)
	s.askRound(ctx, now)
}

func (s *Server) askRound(ctx context.Context, now time.Time) {
	if s.Orchestrator == nil || s.Orchestrator.Gateway == nil {
		return
	}
	l, known := s.Orchestrator.limits()
	// Alerts may use half of the day's calls. The rest is for incidents,
	// whose explanations also help with the next alert.
	leave := l.CallsPerDay - l.CallsPerDay/2
	note := ""
	switch {
	case !known:
		note = "The LLM isn't asked: talam can't read its limits. The server's log says why."
	case l.CallsPerDay == 0:
		note = "The LLM isn't asked: its calls are turned off."
	case !l.Schedule.IsZero():
		note = "The LLM isn't asked about alerts while it has a schedule."
	case s.Store.LLMCallsLeft(l, now) <= leave:
		note = "The LLM isn't asked: alerts may use half of the day's calls, and only the other half is left."
	}
	q, ok := s.Store.nextQuestion(note, now)
	if !ok || s.Store.Durable() != nil { // a call that can't be counted isn't made
		return
	}
	s.Store.asking(q.d.ID, now)
	answer, err := s.Orchestrator.Gateway.Diagnose(ctx, q.d, q.problems, leave)
	if err != nil && ctx.Err() != nil {
		err = errors.New("the server was stopped before the answer came")
	}
	if err != nil {
		s.Log.Warn("the LLM wasn't able to look at an alert", "diagnosis", q.d.ID, "alert", q.d.Alert, "err", err)
	} else {
		s.Log.Info("alert diagnosed", "diagnosis", q.d.ID, "alert", q.d.Alert, "problems", len(q.problems))
	}
	s.Store.answered(q, answer, err)
}

// clusterFor finds which cluster an alert is about: the one in the address
// the sender calls, else the alert's own label, else the only one there is.
func clusterFor(param string, a diagnose.Alert, allowed []api.ClusterStatus) (api.ClusterStatus, string) {
	name := cmp.Or(param, a.Labels["cluster"])
	if name == "" {
		if len(allowed) == 1 {
			return allowed[0], ""
		}
		return api.ClusterStatus{}, `the alert has no "cluster" label; add one, or ?cluster=<name> to the address`
	}
	for _, c := range allowed {
		if c.Cluster == name {
			return c, ""
		}
	}
	return api.ClusterStatus{}, fmt.Sprintf("talam knows no cluster %.100q that this token may use; add ?cluster=<name> to the address to say which one is meant", name)
}

// handleIncomingAlerts takes what Alertmanager or Grafana sends to a webhook
// (ADR-0020). It answers at once: the diagnosis takes up to a minute, longer
// than a sender waits.
func (s *Server) handleIncomingAlerts(w http.ResponseWriter, r *http.Request) {
	var p diagnose.Payload
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes)).Decode(&p); err != nil {
		status := http.StatusBadRequest
		if errors.As(err, new(*http.MaxBytesError)) {
			status = http.StatusRequestEntityTooLarge
		}
		http.Error(w, "this isn't what Alertmanager's webhook sends: "+err.Error(), status)
		return
	}
	if len(p.Alerts) == 0 {
		http.Error(w, `no "alerts" in the request; talam reads what Alertmanager's webhook sends`, http.StatusBadRequest)
		return
	}
	from := principal(r)
	allowed := slices.DeleteFunc(s.clusterStatuses(), func(c api.ClusterStatus) bool { return !from.InCluster(c.Cluster) })
	now := time.Now()
	out := api.DiagnosisReceipt{Accepted: []string{}}
	badCluster := false
	skip := func(a diagnose.Alert, why string) {
		out.Skipped = append(out.Skipped, api.SkippedAlert{Alert: a.Bounded().Name(), Reason: why})
	}
	for i, a := range p.Alerts {
		if i == maxDiagnoses {
			skip(a, fmt.Sprintf("only the first %d alerts of a request are read", maxDiagnoses))
			break
		}
		if a.Status != "firing" && a.Status != "resolved" {
			skip(a, `its "status" is neither "firing" nor "resolved"`)
			continue
		}
		c, why := clusterFor(r.URL.Query().Get("cluster"), a, allowed)
		if why != "" {
			badCluster = true
			skip(a, why)
			continue
		}
		if diagnose.TargetOf(a.Labels).Empty() {
			skip(a, "its labels name no namespace, workload or Service")
			continue
		}
		id, full := s.Store.ReceiveAlert(c, from.Name, a, now)
		if full {
			skip(a, fmt.Sprintf("talam is already looking into %d alerts that still fire", maxDiagnoses))
		} else if id != "" && !slices.Contains(out.Accepted, id) {
			out.Accepted = append(out.Accepted, id)
		}
	}
	level := slog.LevelInfo // one that is always firing, such as Watchdog, is normal
	if badCluster {
		level = slog.LevelWarn
	}
	for _, x := range out.Skipped {
		s.Log.Log(r.Context(), level, "an incoming alert can't be diagnosed", "from", from.Name, "alert", x.Alert, "why", x.Reason)
	}
	if err := s.Store.SaveAlerts(); err != nil {
		s.Log.Error("incoming alerts aren't saved: the store can't be written", "err", err)
		http.Error(w, "the server can't save its state; retry later", http.StatusServiceUnavailable)
		return
	}
	status := http.StatusAccepted
	if badCluster && len(out.Accepted) == 0 {
		// A setting is wrong. An error shows up in the sender's log and
		// metrics; a success would hide it.
		status = http.StatusUnprocessableEntity
	}
	writeJSON(w, status, out)
}

func (s *Server) handleListDiagnoses(w http.ResponseWriter, r *http.Request) {
	p, cluster := principal(r), r.URL.Query().Get("cluster")
	writeJSON(w, http.StatusOK, slices.DeleteFunc(s.Store.ListDiagnoses(), func(d api.Diagnosis) bool {
		return !p.InCluster(d.Cluster) || cluster != "" && d.Cluster != cluster
	}))
}

func (s *Server) handleGetDiagnosis(w http.ResponseWriter, r *http.Request) {
	d, ok := s.Store.Diagnosis(r.PathValue("id"))
	if !ok || !principal(r).InCluster(d.Cluster) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, d)
}
