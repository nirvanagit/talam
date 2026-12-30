package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nirvanagit/talam/internal/server/report"
	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
)

func TestIncidentReport(t *testing.T) {
	e := alertEnv(t) // incident DestinationRule/demo/web in a
	inc := e.store.ListIncidents("a")[0]
	e.receipt(202, "alertmanager", "/v1/diagnoses", fmt.Sprintf(am, amAlert("firing", `"alertname":"High5xx","cluster":"a","namespace":"demo","service":"web"`)))
	// It only shares the namespace, so it says nothing about this incident.
	e.receipt(202, "alertmanager", "/v1/diagnoses", fmt.Sprintf(am, amAlert("firing", `"alertname":"Other","cluster":"a","namespace":"demo"`)))
	// The same kind of problem, once in a cluster that not everyone may see.
	ingest(e.store, "a", []mesh.Finding{finding("a", "x", "web", time.Now()), finding("a", "x", "second", time.Now())})
	ingest(e.store, "b", []mesh.Finding{finding("b", "x", "web", time.Now())})

	path := "/v1/incidents/" + inc.ID + "/report"
	var r api.IncidentReport
	if err := json.Unmarshal([]byte(e.want(200, "viewer", "GET", path, "")), &r); err != nil {
		t.Fatal(err)
	}
	if r.IncidentID != inc.ID || r.Cluster != "a" || len(r.Alerts) != 1 || r.Alerts[0].Name != "High5xx" || r.OutOfDateSince == nil {
		t.Errorf("%+v", r)
	}
	if !strings.Contains(strings.Join(r.Prevention, " "), "There are 2.") {
		t.Errorf("similar incidents: %v", r.Prevention)
	}
	// Counting b's incidents would tell team-b's peers in a that b has one.
	var other api.IncidentReport
	b := e.store.ListIncidents("b")[0]
	if err := json.Unmarshal([]byte(e.want(200, "team-b", "GET", "/v1/incidents/"+b.ID+"/report", "")), &other); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(other.Prevention, " "), "same kind") {
		t.Errorf("the report counts incidents in a cluster its reader may not see: %v", other.Prevention)
	}
	e.want(404, "team-b", "GET", path, "")
	e.want(403, "alertmanager", "GET", path, "")
	e.want(404, "viewer", "GET", "/v1/incidents/nope/report", "")
	e.want(400, "viewer", "GET", path+"?format=pdf", "")

	get := func(query string) *http.Response {
		req, _ := http.NewRequest("GET", e.ts.URL+path+query, nil)
		req.Header.Set("Authorization", "Bearer "+e.tokens["viewer"])
		resp, err := e.ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}
	h := get("?format=html").Header
	if h.Get("Content-Type") != "text/html; charset=utf-8" || !strings.HasPrefix(h.Get("Content-Security-Policy"), report.PagePolicy) ||
		!strings.Contains(h.Get("Content-Security-Policy"), "frame-ancestors 'none'") || h.Get("Cache-Control") != "no-store" || h.Get("Content-Disposition") != "" {
		t.Errorf("page headers: %v", h)
	}
	h = get("?format=markdown&download=1").Header
	if h.Get("Content-Disposition") != `attachment; filename="rca-`+inc.ID+`.md"` || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("download headers: %v", h)
	}
}
