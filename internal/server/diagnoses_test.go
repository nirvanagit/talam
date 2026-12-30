package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nirvanagit/talam/internal/apiauth"
	"github.com/nirvanagit/talam/internal/server/diagnose"
	"github.com/nirvanagit/talam/internal/server/llm"
	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
)

const am = `{"version":"4","receiver":"talam","status":"firing","groupLabels":{},"externalURL":"http://am","alerts":[%s]}`

func amAlert(status, labels string) string {
	return fmt.Sprintf(`{"status":%q,"labels":{%s},"annotations":{"summary":"5xx"},"startsAt":"2026-12-30T10:00:00Z","endsAt":"0001-01-01T00:00:00Z","generatorURL":"http://prom","fingerprint":"abc"}`, status, labels)
}

func (e *restEnv) receipt(code int, as, path, body string) api.DiagnosisReceipt {
	e.t.Helper()
	var r api.DiagnosisReceipt
	if err := json.Unmarshal([]byte(e.want(code, as, "POST", path, body)), &r); err != nil {
		e.t.Fatal(err)
	}
	return r
}

func alertEnv(t *testing.T) *restEnv {
	e := newRestEnv(t, filepath.Join(t.TempDir(), "store.json"))
	e.add("alertmanager", []apiauth.Role{apiauth.RoleAlerter}, "*")
	e.add("alertmanager-b", []apiauth.Role{apiauth.RoleAlerter}, "b")
	ingest(e.store, "a", []mesh.Finding{finding("a", "x", "web", time.Now())}) // DestinationRule/demo/web
	ingest(e.store, "b", nil)
	return e
}

func TestAlertmanagerWebhook(t *testing.T) {
	e := alertEnv(t)
	web := `"alertname":"High5xx","cluster":"a","namespace":"demo","service":"web"`
	r := e.receipt(202, "alertmanager", "/v1/diagnoses", fmt.Sprintf(am, amAlert("firing", web)))
	if len(r.Accepted) != 1 || len(r.Skipped) != 0 {
		t.Fatalf("%+v", r)
	}
	var d api.Diagnosis
	get := func() {
		t.Helper()
		d = api.Diagnosis{}
		if err := json.Unmarshal([]byte(e.want(200, "viewer", "GET", "/v1/diagnoses/"+r.Accepted[0], "")), &d); err != nil {
			t.Fatal(err)
		}
	}
	get()
	if d.State != api.DiagnosisLikely || len(d.Matches) != 1 || d.Matches[0].Resource.Name != "web" || d.Alert != "High5xx" || d.From != "alertmanager" {
		t.Fatalf("%+v", d)
	}
	// Repeated, it is the same diagnosis; resolved, it is over.
	if again := e.receipt(202, "alertmanager", "/v1/diagnoses", fmt.Sprintf(am, amAlert("firing", web))); again.Accepted[0] != r.Accepted[0] {
		t.Errorf("a repeat got another ID: %+v", again)
	}
	e.receipt(202, "alertmanager", "/v1/diagnoses", fmt.Sprintf(am, amAlert("resolved", web)))
	if get(); d.ResolvedAt == nil || len(d.Matches) != 1 {
		t.Errorf("%+v", d)
	}
	if n := len(e.store.ListDiagnoses()); n != 1 {
		t.Errorf("%d diagnoses", n)
	}
	// It survives a restart.
	s, err := NewStore(e.store.path)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := s.Diagnosis(r.Accepted[0]); !ok || got.State != api.DiagnosisLikely {
		t.Errorf("after a restart: %+v", got)
	}
}

func TestWhichClusterAnAlertIsAbout(t *testing.T) {
	e := alertEnv(t)
	body := func(labels string) string { return fmt.Sprintf(am, amAlert("firing", labels)) }
	const where = `"namespace":"demo"`
	e.receipt(422, "alertmanager", "/v1/diagnoses", body(where))                            // two clusters, none named
	e.receipt(422, "alertmanager", "/v1/diagnoses", body(where+`,"cluster":"eks-1"`))       // not talam's name for it
	e.receipt(202, "alertmanager", "/v1/diagnoses?cluster=a", body(where+`,"cluster":"x"`)) // the address wins
	e.receipt(202, "alertmanager-b", "/v1/diagnoses", body(where))                          // the token has one cluster
	r := e.receipt(422, "alertmanager-b", "/v1/diagnoses", body(where+`,"cluster":"a"`))    // not its own
	if !strings.Contains(r.Skipped[0].Reason, "that this token may use") {
		t.Error(r)
	}
	// An alert about nothing in particular is no reason for an error.
	if r := e.receipt(202, "alertmanager", "/v1/diagnoses?cluster=a", body(`"alertname":"Watchdog"`)); len(r.Accepted) != 0 || len(r.Skipped) != 1 {
		t.Errorf("%+v", r)
	}
	for _, d := range e.store.ListDiagnoses() {
		if d.Labels["cluster"] == "a" {
			t.Errorf("a token for b reached a: %+v", d)
		}
	}
	e.want(400, "alertmanager", "POST", "/v1/diagnoses", `{"hello":1}`)
	e.want(400, "alertmanager", "POST", "/v1/diagnoses", `no`)
	e.want(413, "alertmanager", "POST", "/v1/diagnoses", `{"alerts":[{"labels":{"a":"`+strings.Repeat("x", 1<<20)+`"}}]}`)
}

// The alerter's token is in a monitoring system: it may send, and nothing else.
func TestAlerterCanOnlySend(t *testing.T) {
	e := alertEnv(t)
	id := e.receipt(202, "alertmanager", "/v1/diagnoses?cluster=a", fmt.Sprintf(am, amAlert("firing", `"namespace":"demo"`))).Accepted[0]
	for _, path := range []string{"/v1/incidents", "/v1/diagnoses", "/v1/diagnoses/" + id, "/v1/stats", "/v1/whoami", "/v1/clusters"} {
		e.want(403, "alertmanager", "GET", path, "")
	}
	for _, as := range []string{"viewer", "sre", "argo"} {
		e.want(403, as, "POST", "/v1/diagnoses", fmt.Sprintf(am, amAlert("firing", `"namespace":"demo"`)))
	}
	e.want(401, "", "POST", "/v1/diagnoses", "{}")
	// Someone who may see only b learns nothing about a.
	e.want(404, "team-b", "GET", "/v1/diagnoses/"+id, "")
	if out := e.want(200, "team-b", "GET", "/v1/diagnoses", ""); strings.TrimSpace(out) != "[]" {
		t.Error(out)
	}
}

func TestAlertsAreNotAcknowledgedUnlessSaved(t *testing.T) {
	e := alertEnv(t)
	e.store.SetGuard(func() error { return errors.New("not the leader") })
	e.want(503, "alertmanager", "POST", "/v1/diagnoses?cluster=a", fmt.Sprintf(am, amAlert("firing", `"namespace":"demo"`)))
}

// alertLab drives a Server round by round with a scripted LLM.
type alertLab struct {
	t      *testing.T
	s      *Store
	srv    *Server
	limits llm.Limits
	asked  []string // user prompts
	fail   error
	now    time.Time
	online bool
	next   *time.Time
}

func (*alertLab) Name() string { return "lab" }
func (l *alertLab) Complete(_ context.Context, _, user string) (string, error) {
	l.asked = append(l.asked, user)
	return fmt.Sprintf("answer %d", len(l.asked)), l.fail
}

func newAlertLab(t *testing.T) *alertLab {
	s, err := NewStore(filepath.Join(t.TempDir(), "store.json"))
	if err != nil {
		t.Fatal(err)
	}
	l := &alertLab{t: t, s: s, limits: llm.Limits{CallsPerDay: 100}, now: time.Now(), online: true}
	g := &llm.Gateway{ProviderFunc: func() llm.Provider { return l }, Recorder: s, Budget: func(leave int) error { return s.TakeLLMCall(l.limits, leave, l.now) }}
	l.srv = &Server{Store: s, Log: quiet(), Orchestrator: &Orchestrator{Store: s, Gateway: g, Log: quiet(), Limits: func() (llm.Limits, bool) { return l.limits, true }}}
	ingest(s, "a", nil)
	return l
}

func (l *alertLab) cluster() api.ClusterStatus {
	at := l.now
	return api.ClusterStatus{Cluster: "a", Connected: l.online, FindingsAppliedAt: &at, NextScanAt: l.next}
}

func (l *alertLab) send(status, service string) string {
	return l.s.ReceiveAlert(l.cluster(), "am", diagnose.Alert{Status: status, StartsAt: l.now,
		Labels: map[string]string{"alertname": "A", "namespace": "demo", "service": service}}, l.now)
}

// after moves the clock and runs a round, as RunDiagnoses does.
func (l *alertLab) after(d time.Duration) {
	l.now = l.now.Add(d)
	l.s.MatchDiagnoses([]api.ClusterStatus{l.cluster()}, l.now)
	l.srv.askRound(context.Background(), l.now)
}

func (l *alertLab) want(id string, state api.DiagnosisState, answer string, calls int) api.Diagnosis {
	l.t.Helper()
	d, ok := l.s.Diagnosis(id)
	if !ok || d.State != state || d.Answer != answer || len(l.asked) != calls {
		l.t.Fatalf("want %s, answer %q, %d calls; got %d calls and %+v", state, answer, calls, len(l.asked), d)
	}
	return d
}

func TestNothingFoundNeedsAScanFromAfterTheAlert(t *testing.T) {
	l := newAlertLab(t)
	id := l.send("firing", "web")
	l.want(id, api.DiagnosisChecking, "", 0)
	l.after(30 * time.Second)
	l.want(id, api.DiagnosisChecking, "", 0)
	l.after(30 * time.Second)
	l.want(id, api.DiagnosisNothing, "", 0) // nothing to ask about, so no call

	// A problem that shows later is still found.
	ingest(l.s, "a", []mesh.Finding{finding("a", "x", "web", l.now)})
	l.after(5 * time.Second)
	l.want(id, api.DiagnosisLikely, "answer 1", 1)

	// With a schedule, talam waits for the scan it announced.
	first, second := l.now.Add(6*time.Hour), l.now.Add(30*time.Hour)
	l.next = &first
	id = l.send("firing", "other")
	ingest(l.s, "a", nil)
	l.s.Incidents = map[string]*api.Incident{}
	l.after(5 * time.Hour)
	l.want(id, api.DiagnosisChecking, "", 1)
	l.next = &second
	l.after(2 * time.Hour)
	l.want(id, api.DiagnosisNothing, "", 1)

	// An agent that is gone can't rule anything out.
	l.online = false
	id = l.send("firing", "third")
	l.after(time.Hour)
	l.want(id, api.DiagnosisUnknown, "", 1)
}

func TestAnAlertIsAskedAboutOnce(t *testing.T) {
	l := newAlertLab(t)
	ingest(l.s, "a", []mesh.Finding{finding("a", "x", "web", l.now)})
	id := l.send("firing", "web")
	l.after(5 * time.Second)
	l.want(id, api.DiagnosisLikely, "", 0) // the scan after the alert may find more
	l.after(time.Minute)
	l.want(id, api.DiagnosisLikely, "answer 1", 1)
	if !strings.Contains(l.asked[0], `"match": "named"`) || !strings.Contains(l.asked[0], `"service": "web"`) {
		t.Error(l.asked[0])
	}
	for range 10 {
		l.send("firing", "web")
		l.after(4 * time.Hour)
	}
	l.want(id, api.DiagnosisLikely, "answer 1", 1)

	// It comes and goes with the same problem: the same answer.
	for range 5 {
		l.send("resolved", "web")
		l.after(time.Minute)
		l.send("firing", "web")
		l.want(id, api.DiagnosisLikely, "", 1)
		l.after(time.Minute)
		l.want(id, api.DiagnosisLikely, "answer 1", 1)
	}

	// New problems are worth one more call, not one each.
	for i := range 4 {
		var fs []mesh.Finding
		for j := range i + 1 {
			fs = append(fs, finding("a", fmt.Sprint("y", j), "web", l.now))
		}
		ingest(l.s, "a", fs)
		l.after(2 * time.Minute)
	}
	if len(l.asked) != 1+maxDiagnoseCalls {
		t.Errorf("%d calls", len(l.asked))
	}
	if d, _ := l.s.Diagnosis(id); d.AnswerNote == "" {
		t.Error("nothing says that the answer is about fewer problems")
	}
	kinds := map[api.TraceEventKind]int{}
	for _, m := range l.s.Diagnoses[id].Matches {
		events, _ := l.s.Trace(m.IncidentID)
		for _, ev := range events {
			kinds[ev.Kind]++
		}
	}
	if kinds[api.TraceAlertMatched] == 0 || kinds[api.TraceLLMDiagnose] != 1+maxDiagnoseCalls {
		t.Errorf("trace: %v", kinds)
	}
}

func TestAlertsLeaveHalfOfTheCallsForIncidents(t *testing.T) {
	l := newAlertLab(t)
	l.limits.CallsPerDay = 10
	for i := range 20 {
		ingest(l.s, "a", []mesh.Finding{finding("a", "x", "web", l.now)})
		l.send("firing", fmt.Sprint("web-", i))
	}
	for range 30 {
		l.after(5 * time.Second)
	}
	if len(l.asked) != 5 || l.s.LLMCallsLeft(l.limits, l.now) != 5 {
		t.Fatalf("%d calls, %d left", len(l.asked), l.s.LLMCallsLeft(l.limits, l.now))
	}
	noted := 0
	for _, d := range l.s.ListDiagnoses() {
		if strings.Contains(d.AnswerNote, "half") {
			noted++
		}
	}
	if noted != 15 {
		t.Errorf("%d say why there is no answer", noted)
	}

	l = newAlertLab(t)
	l.limits.CallsPerDay = 0
	ingest(l.s, "a", []mesh.Finding{finding("a", "x", "web", l.now)})
	id := l.send("firing", "web")
	l.after(time.Minute)
	if d := l.want(id, api.DiagnosisLikely, "", 0); !strings.Contains(d.AnswerNote, "turned off") {
		t.Error(d.AnswerNote)
	}
	l.limits = llm.Limits{CallsPerDay: 100, Schedule: daily(t, "0 6 * * *")}
	l.after(time.Minute)
	if d := l.want(id, api.DiagnosisLikely, "", 0); !strings.Contains(d.AnswerNote, "schedule") {
		t.Error(d.AnswerNote)
	}
}

func TestAFailingLLMIsNotAskedForever(t *testing.T) {
	l := newAlertLab(t)
	l.fail = errors.New("boom")
	ingest(l.s, "a", []mesh.Finding{finding("a", "x", "web", l.now)})
	id := l.send("firing", "web")
	for range 100 {
		l.after(time.Minute)
	}
	if d := l.want(id, api.DiagnosisLikely, "", maxDiagnoseCalls); !strings.Contains(d.AnswerNote, "boom") {
		t.Error(d.AnswerNote)
	}
}

func TestWhatWasFoundStays(t *testing.T) {
	l := newAlertLab(t)
	ingest(l.s, "a", []mesh.Finding{finding("a", "x", "web", l.now)})
	id := l.send("firing", "web")
	ingest(l.s, "a", nil) // fixed before anyone looked
	l.after(time.Minute)
	d := l.want(id, api.DiagnosisLikely, "answer 1", 1)
	if len(d.Matches) != 1 || d.Matches[0].State != api.IncidentResolved {
		t.Errorf("%+v", d.Matches)
	}
}

func TestPolicyViolationsAreNotCauses(t *testing.T) {
	l := newAlertLab(t)
	l.s.mu.Lock()
	l.s.ingestLocked("a", []mesh.Finding{finding("a", policyAnalyzerPrefix+"mtls", "web", l.now)}, func(string) bool { return false })
	l.s.mu.Unlock()
	id := l.send("firing", "web")
	l.after(time.Minute)
	l.want(id, api.DiagnosisNothing, "", 0)
}

func TestDiagnosesAreBounded(t *testing.T) {
	l := newAlertLab(t)
	over := l.send("firing", "over")
	l.send("resolved", "over")
	for i := range maxDiagnoses {
		l.now = l.now.Add(time.Second)
		l.send("firing", fmt.Sprint("s", i))
	}
	if n := len(l.s.ListDiagnoses()); n != maxDiagnoses {
		t.Errorf("%d kept", n)
	}
	if _, ok := l.s.Diagnosis(over); ok {
		t.Error("the one that is over must go first")
	}
}

// An incident listed as merely close can later turn out to be about what the
// alert names: its trace says so then, and once.
func TestTheTraceSaysWhenAnAlertNamesAnIncident(t *testing.T) {
	l := newAlertLab(t)
	f := finding("a", "x", "other", l.now)
	incident := ingest(l.s, "a", []mesh.Finding{f})[0].ID
	id := l.send("firing", "web")
	traced := func() (n int) {
		events, _ := l.s.Trace(incident)
		for _, ev := range events {
			if ev.Kind == api.TraceAlertMatched {
				n++
			}
		}
		return n
	}
	l.after(time.Minute)
	if d, _ := l.s.Diagnosis(id); d.State != api.DiagnosisPossible || traced() != 0 {
		t.Fatalf("%d trace events, %+v", traced(), d)
	}
	f.RelatedRefs = []mesh.ResourceRef{{Kind: "Service", Namespace: "demo", Name: "web"}}
	ingest(l.s, "a", []mesh.Finding{f})
	l.after(time.Minute)
	l.after(time.Minute)
	if d, _ := l.s.Diagnosis(id); d.State != api.DiagnosisLikely || traced() != 1 {
		t.Fatalf("%d trace events, %+v", traced(), d)
	}
}
