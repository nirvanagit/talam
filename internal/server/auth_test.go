package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nirvanagit/talam/internal/apiauth"
	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
	"github.com/nirvanagit/talam/pkg/policy"
)

// restEnv is the REST API over TLS with a few principals.
type restEnv struct {
	t      *testing.T
	ts     *httptest.Server
	store  *Store
	dir    string
	w      *apiauth.Watcher
	auth   *Auth
	tokens map[string]string
}

func newRestEnv(t *testing.T, storePath string) *restEnv {
	t.Helper()
	store, err := NewStore(storePath)
	if err != nil {
		t.Fatal(err)
	}
	e := &restEnv{t: t, store: store, dir: t.TempDir(), tokens: map[string]string{}}
	e.w = &apiauth.Watcher{Dir: e.dir, Log: quiet()}
	e.add("viewer", []apiauth.Role{apiauth.RoleViewer}, "*")
	e.add("sre", []apiauth.Role{apiauth.RoleApprover}, "*")
	e.add("argo", []apiauth.Role{apiauth.RoleApplier}, "*")
	e.add("flux", []apiauth.Role{apiauth.RoleApplier}, "*")
	e.add("team-b", []apiauth.Role{apiauth.RoleApprover, apiauth.RoleApplier}, "b")
	e.auth = &Auth{Principals: e.w.Current}
	srv := &Server{Store: store, Policies: NewPolicyRegistry(nil, "", quiet()), Auth: e.auth, Log: quiet()}
	e.ts = httptest.NewTLSServer(srv.Routes())
	t.Cleanup(e.ts.Close)
	return e
}

func (e *restEnv) add(name string, roles []apiauth.Role, clusters ...string) {
	tok, hash, err := apiauth.NewToken()
	if err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.dir, name), []byte(apiauth.Entry(roles, clusters, hash)), 0o600); err != nil {
		e.t.Fatal(err)
	}
	e.tokens[name] = tok
	e.w.Load()
}

func (e *restEnv) do(as, method, path, body string) (int, string) {
	e.t.Helper()
	req, _ := http.NewRequest(method, e.ts.URL+path, strings.NewReader(body))
	if as != "" {
		req.Header.Set("Authorization", "Bearer "+e.tokens[as])
	}
	resp, err := e.ts.Client().Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

func (e *restEnv) want(code int, as, method, path, body string) string {
	e.t.Helper()
	got, out := e.do(as, method, path, body)
	if got != code {
		e.t.Fatalf("%s %s as %q = %d %s, want %d", method, path, as, got, out, code)
	}
	return out
}

// proposal opens an incident in cluster and proposes a fix for it.
func (e *restEnv) proposal(cluster string) (incident, proposal string) {
	news, _ := e.store.IngestFindings(cluster, "", []mesh.Finding{finding(cluster, "a", "x-"+cluster, time.Now())}, func(string) bool { return true })
	p := &api.RemediationProposal{IncidentID: news[0].ID, Cluster: cluster, Summary: "fix"}
	e.store.AddProposal(p)
	return news[0].ID, p.ID
}

func TestEveryAPIRouteRequiresAuthentication(t *testing.T) {
	e := newRestEnv(t, "")
	inc, prop := e.proposal("a")
	e.tokens["bogus"] = "talam_api_nope"
	for _, r := range []string{"GET /v1/incidents", "GET /v1/incidents/" + inc, "GET /v1/incidents/" + inc + "/trace", "GET /v1/incidents/" + inc + "/report", "GET /v1/proposals", "GET /v1/stats",
		"GET /v1/policies", "GET /v1/compliance", "GET /v1/clusters", "GET /v1/alerts", "GET /v1/whoami",
		"POST /v1/proposals/" + prop + "/decision", "POST /v1/proposals/" + prop + "/claim", "POST /v1/proposals/" + prop + "/outcome"} {
		method, path, _ := strings.Cut(r, " ")
		e.want(401, "", method, path, "{}")
		e.want(401, "bogus", method, path, "{}")
	}
	if p := e.store.ListProposals("", ""); p[0].State != api.ProposalPending {
		t.Fatalf("an unauthenticated request changed the proposal: %+v", p[0])
	}
	// The console's files hold no data and are public; nothing else is.
	e.want(200, "", "GET", "/", "")
	e.want(404, "viewer", "GET", "/v1/nope", "")
}

// A server built without Auth must not be an open one.
func TestServerWithoutAuthRefusesEveryone(t *testing.T) {
	store, _ := NewStore("")
	ts := httptest.NewServer((&Server{Store: store, Log: quiet()}).Routes())
	defer ts.Close()
	resp, err := http.Get(ts.URL + "/v1/incidents")
	if err != nil || resp.StatusCode != 401 {
		t.Fatal(resp, err)
	}
	resp, _ = http.Post(ts.URL+"/v1/session", "application/json", strings.NewReader(`{"token":"x"}`))
	if resp.StatusCode != 401 {
		t.Fatal(resp.Status)
	}
}

func TestRolesLimitWhatAPrincipalCanDo(t *testing.T) {
	e := newRestEnv(t, "")
	_, id := e.proposal("a")
	p := "/v1/proposals/" + id
	e.want(200, "viewer", "GET", "/v1/proposals", "")
	e.want(403, "viewer", "POST", p+"/decision", `{"approve":true}`)
	e.want(403, "argo", "POST", p+"/decision", `{"approve":true}`)
	e.want(403, "sre", "POST", p+"/claim", `{}`)
	e.want(403, "sre", "POST", p+"/outcome", `{"success":true}`)
}

// Who decided and who applied come from the token, and a request that still
// tries to name someone is refused rather than silently attributed.
func TestAuditIdentityIsThePrincipal(t *testing.T) {
	e := newRestEnv(t, "")
	_, id := e.proposal("a")
	p := "/v1/proposals/" + id
	if out := e.want(400, "sre", "POST", p+"/decision", `{"approve":true,"decidedBy":"ceo"}`); !strings.Contains(out, "decidedBy") {
		t.Errorf("error doesn't say why: %s", out)
	}
	e.want(200, "sre", "POST", p+"/decision", `{"approve":true}`)
	e.want(400, "argo", "POST", p+"/outcome", `{"success":true,"appliedBy":"x"}`)
	e.want(200, "argo", "POST", p+"/claim", `{}`)
	e.want(204, "argo", "POST", p+"/outcome", `{"success":true,"detail":"synced"}`)
	got := e.store.ListProposals("", "")[0]
	if got.DecidedBy != "sre" || got.AppliedBy != "argo" || got.State != api.ProposalApplied || got.UnapprovedApply {
		t.Fatalf("%+v", got)
	}
}

func TestPrincipalsSeeOnlyTheirClusters(t *testing.T) {
	e := newRestEnv(t, "")
	incA, propA := e.proposal("a")
	incB, propB := e.proposal("b")
	e.store.IngestCompliance(policy.ComplianceReport{Cluster: "a"}, true, nil)
	if out := e.want(200, "viewer", "GET", "/v1/compliance", ""); !strings.Contains(out, `"cluster":"a"`) {
		t.Fatalf("no compliance report to hide: %s", out)
	}
	for _, path := range []string{"/v1/compliance", "/v1/incidents", "/v1/proposals", "/v1/clusters", "/v1/incidents?cluster=a"} {
		if out := e.want(200, "team-b", "GET", path, ""); strings.Contains(out, incA) || strings.Contains(out, propA) || strings.Contains(out, `"cluster":"a"`) {
			t.Errorf("%s shows cluster a to team-b: %s", path, out)
		}
	}
	e.want(404, "team-b", "GET", "/v1/incidents/"+incA, "")
	e.want(404, "team-b", "GET", "/v1/incidents/"+incA+"/trace", "")
	for _, verb := range []string{"decision", "claim", "outcome"} {
		e.want(404, "team-b", "POST", "/v1/proposals/"+propA+"/"+verb, `{}`)
	}
	e.want(200, "team-b", "GET", "/v1/incidents/"+incB, "")
	e.want(200, "team-b", "POST", "/v1/proposals/"+propB+"/decision", `{"approve":true}`)
	var st Stats
	_ = json.Unmarshal([]byte(e.want(200, "team-b", "GET", "/v1/stats", "")), &st)
	if st.OpenIncidents != 1 || len(st.Clusters) != 1 || st.Clusters[0] != "b" {
		t.Errorf("stats count other clusters: %+v", st)
	}
}

func (e *restEnv) browser() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Transport: e.ts.Client().Transport, Jar: jar}
}

func (e *restEnv) browse(c *http.Client, method, path, body string, hdr map[string]string) *http.Response {
	e.t.Helper()
	req, _ := http.NewRequest(method, e.ts.URL+path, strings.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

func TestConsoleSession(t *testing.T) {
	e := newRestEnv(t, "")
	_, id := e.proposal("a")
	c := e.browser()
	if r := e.browse(c, "POST", "/v1/session", `{"token":"wrong"}`, nil); r.StatusCode != 401 || len(r.Cookies()) != 0 {
		t.Fatal("signed in with a wrong token", r.Status)
	}
	r := e.browse(c, "POST", "/v1/session", `{"token":"`+e.tokens["sre"]+`"}`, nil)
	if r.StatusCode != 200 || len(r.Cookies()) != 1 {
		t.Fatal(r.Status)
	}
	ck := r.Cookies()[0]
	if !ck.HttpOnly || !ck.Secure || ck.SameSite != http.SameSiteStrictMode || strings.Contains(ck.Value, e.tokens["sre"]) {
		t.Errorf("cookie = %+v", ck)
	}
	if r := e.browse(c, "GET", "/v1/incidents", "", nil); r.StatusCode != 200 {
		t.Fatal(r.Status)
	}
	// Another site can't use the session, even if the browser sent the cookie.
	if r := e.browse(c, "POST", "/v1/proposals/"+id+"/decision", `{"approve":true}`, map[string]string{"Sec-Fetch-Site": "cross-site"}); r.StatusCode != 403 {
		t.Fatalf("cross-site approval: %s", r.Status)
	}
	// A wrong bearer token isn't rescued by a valid cookie.
	if r := e.browse(c, "GET", "/v1/incidents", "", map[string]string{"Authorization": "Bearer nope"}); r.StatusCode != 401 {
		t.Fatal(r.Status)
	}
	if r := e.browse(c, "POST", "/v1/proposals/"+id+"/decision", `{"approve":true}`, map[string]string{"Sec-Fetch-Site": "same-origin"}); r.StatusCode != 200 {
		t.Fatal(r.Status)
	}
	if by := e.store.ListProposals("", "")[0].DecidedBy; by != "sre" {
		t.Errorf("decided by %q", by)
	}
	if r := e.browse(c, "DELETE", "/v1/session", "", nil); r.StatusCode != 204 {
		t.Fatal(r.Status)
	}
	// The old cookie is dead on the server too, not only cleared.
	if r := e.browse(e.browser(), "GET", "/v1/incidents", "", map[string]string{"Cookie": ck.Name + "=" + ck.Value}); r.StatusCode != 401 {
		t.Fatal("session survived sign-out")
	}
}

func TestRevokingATokenEndsItsConsoleSession(t *testing.T) {
	e := newRestEnv(t, "")
	c := e.browser()
	e.browse(c, "POST", "/v1/session", `{"token":"`+e.tokens["sre"]+`"}`, nil)
	_ = os.Remove(filepath.Join(e.dir, "sre"))
	e.w.Load()
	if r := e.browse(c, "GET", "/v1/incidents", "", nil); r.StatusCode != 401 {
		t.Fatalf("session outlived its token: %s", r.Status)
	}
}

func (e *restEnv) signIn(as string) *http.Client {
	e.t.Helper()
	c := e.browser()
	if r := e.browse(c, "POST", "/v1/session", `{"token":"`+e.tokens[as]+`"}`, nil); r.StatusCode != 200 {
		e.t.Fatalf("signing in as %s: %s", as, r.Status)
	}
	return c
}

// One principal's sign-ins never cost another theirs, and a removed
// principal's sessions free their memory.
func TestConsoleSessionsAreLimitedPerPrincipal(t *testing.T) {
	e := newRestEnv(t, "")
	sre, first := e.signIn("sre"), e.signIn("viewer")
	for range maxSessionsPerPrincipal {
		e.signIn("viewer")
	}
	if r := e.browse(sre, "GET", "/v1/incidents", "", nil); r.StatusCode != 200 {
		t.Errorf("another principal's session was dropped: %s", r.Status)
	}
	if r := e.browse(first, "GET", "/v1/incidents", "", nil); r.StatusCode != 401 {
		t.Errorf("the oldest session is still there: %s", r.Status)
	}
	if n := len(e.auth.sessions); n != maxSessionsPerPrincipal+1 {
		t.Errorf("%d sessions kept", n)
	}
	_ = os.Remove(filepath.Join(e.dir, "viewer"))
	e.w.Load()
	e.signIn("sre")
	if n := len(e.auth.sessions); n != 2 {
		t.Errorf("%d sessions kept after the principal was removed, want sre's 2", n)
	}
}

func TestConsoleSessionExpires(t *testing.T) {
	e := newRestEnv(t, "")
	c := e.signIn("sre")
	e.auth.mu.Lock()
	for id, s := range e.auth.sessions {
		if left := time.Until(s.expires); left > 12*time.Hour || left < 11*time.Hour {
			t.Errorf("session lasts %s", left)
		}
		s.expires = time.Now().Add(-time.Second)
		e.auth.sessions[id] = s
	}
	e.auth.mu.Unlock()
	if r := e.browse(c, "GET", "/v1/incidents", "", nil); r.StatusCode != 401 {
		t.Errorf("an expired session still works: %s", r.Status)
	}
}

func TestRequestBodiesAreLimited(t *testing.T) {
	e := newRestEnv(t, "")
	e.want(413, "", "POST", "/v1/session", `{"token":"`+strings.Repeat("x", maxBodyBytes)+`"}`)
}

// Rejecting is permanent and an outcome ends a claim, so a script that
// forgets the field must hear about it.
func TestDecisionsAndOutcomesMustBeExplicit(t *testing.T) {
	e := newRestEnv(t, "")
	_, id := e.proposal("a")
	for _, body := range []string{`{}`, `null`, `{"reason":"looks good"}`, `{"approve":null}`} {
		e.want(400, "sre", "POST", "/v1/proposals/"+id+"/decision", body)
	}
	for _, body := range []string{`{}`, `null`, `{"detail":"done"}`} {
		e.want(400, "argo", "POST", "/v1/proposals/"+id+"/outcome", body)
	}
	if p := e.store.ListProposals("", "")[0]; p.State != api.ProposalPending || p.UnapprovedApply {
		t.Errorf("changed anyway: %+v", p)
	}
}

// --- Claims -------------------------------------------------------------------

func TestOnlyOneConsumerCanClaimAProposal(t *testing.T) {
	e := newRestEnv(t, "")
	_, id := e.proposal("a")
	p := "/v1/proposals/" + id
	e.want(409, "argo", "POST", p+"/claim", `{}`) // not approved yet
	e.want(200, "sre", "POST", p+"/decision", `{"approve":true}`)
	e.want(400, "argo", "POST", p+"/claim", `{"leaseSeconds":3601}`)
	e.want(400, "argo", "POST", p+"/claim", `{"claimId":"`+strings.Repeat("x", maxClaimID+1)+`"}`)
	e.want(400, "argo", "POST", p+"/outcome", `{"success":true,"claimId":"`+strings.Repeat("x", maxClaimID+1)+`"}`)
	e.want(200, "argo", "POST", p+"/claim", `{"claimId":"run-1"}`)
	e.want(200, "argo", "POST", p+"/claim", `{"claimId":"run-1","leaseSeconds":60}`) // extend
	e.want(409, "argo", "POST", p+"/claim", `{}`)                                    // another worker with the same token
	e.want(409, "argo", "POST", p+"/claim", `{"claimId":"run-2"}`)
	e.want(409, "argo", "POST", p+"/outcome", `{"success":true,"claimId":"run-2"}`)
	e.want(409, "flux", "POST", p+"/claim", `{}`)
	e.want(409, "flux", "POST", p+"/outcome", `{"success":true}`)
	e.want(204, "argo", "POST", p+"/outcome", `{"success":false,"detail":"webhook","claimId":"run-1"}`)
	e.want(409, "argo", "POST", p+"/outcome", `{"success":true,"claimId":"run-2"}`) // not the worker that reported
	e.want(204, "argo", "POST", p+"/outcome", `{"success":true,"claimId":"run-1"}`)
	e.want(204, "argo", "POST", p+"/outcome", `{"success":true}`) // a retry
	e.want(409, "flux", "POST", p+"/outcome", `{"success":false}`)
	e.want(409, "flux", "POST", p+"/claim", `{}`)
}

func TestAnExpiredClaimReturnsToApproved(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.json")
	e := newRestEnv(t, path)
	inc, id := e.proposal("a")
	if _, err := e.store.Decide(id, "sre", api.DecisionRequest{Approve: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.Claim(id, "argo", "", 30*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	// Also after a restart: the lease is part of the stored proposal.
	again, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := again.ListProposals(api.ProposalApproved, ""); len(got) != 1 || got[0].ClaimedBy != "" {
		t.Fatalf("claim didn't expire: %+v", again.ListProposals("", ""))
	}
	p, err := again.Claim(id, "flux", "", 0)
	if err != nil || p.ClaimID == "" {
		t.Fatalf("%+v, %v", p, err)
	}
	// argo did apply it, late: refused while flux holds the claim.
	// But it did change the cluster, so the trace says so, once.
	for range 2 {
		if err := again.RecordOutcome(id, "argo", api.OutcomeRequest{Success: true}); err == nil {
			t.Fatal("outcome accepted from a caller whose claim expired and was taken over")
		}
	}
	kinds := ""
	ev, _ := again.Trace(inc)
	if last := ev[len(ev)-1]; last.Kind != api.TraceProposalOutcome || last.Actor != "argo" || !strings.Contains(last.Error, "claimed by flux") || ev[len(ev)-2].Kind == last.Kind {
		t.Errorf("the refused outcome isn't in the trace once: %+v", ev[len(ev)-2:])
	}
	for _, x := range ev {
		kinds += string(x.Kind) + " "
	}
	if !strings.Contains(kinds, "proposal.claimed proposal.claim_expired proposal.claimed") {
		t.Errorf("trace = %s", kinds)
	}
}

// A claim the disk doesn't have must not look granted: after a restart
// another consumer could claim the same proposal.
func TestAClaimThatCannotBeSavedIsAnError(t *testing.T) {
	e := newRestEnv(t, filepath.Join(t.TempDir(), "s.json"))
	_, id := e.proposal("a")
	e.want(200, "sre", "POST", "/v1/proposals/"+id+"/decision", `{"approve":true}`)
	e.store.SetGuard(func() error { return os.ErrPermission })
	e.want(503, "argo", "POST", "/v1/proposals/"+id+"/claim", `{}`)
}

// --- Health -------------------------------------------------------------------

func TestOnlyTheLeaderIsReady(t *testing.T) {
	h := &Health{}
	ts := httptest.NewServer(h.Routes())
	defer ts.Close()
	get := func(path string) (int, string) {
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if c, _ := get("/healthz"); c != 200 {
		t.Fatal("a standby must be live, or the kubelet restarts it")
	}
	if c, _ := get("/readyz"); c != 503 {
		t.Fatal("a standby is ready")
	}
	store, _ := NewStore("")
	store.IngestFindings("secret-cluster", "", []mesh.Finding{finding("secret-cluster", "a", "x", time.Now())}, func(string) bool { return true })
	h.SetLeading(store, nil)
	if c, _ := get("/readyz"); c != 200 {
		t.Fatal("the leader isn't ready")
	}
	_, m := get("/metrics")
	if !strings.Contains(m, "talam_server_leader 1\n") || !strings.Contains(m, "talam_incidents_open 1\n") || strings.Contains(m, "secret-cluster") {
		t.Errorf("metrics:\n%s", m)
	}
}
