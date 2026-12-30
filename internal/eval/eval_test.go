package eval

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nirvanagit/talam/internal/server/llm"
)

const lab = "../../deploy/scenarios"

func caseFor(t *testing.T, file string) Case {
	t.Helper()
	for _, c := range Cases {
		if strings.HasPrefix(c.File, file) {
			return c
		}
	}
	t.Fatalf("no case %s", file)
	return Case{}
}

// Every scenario of the lab opens exactly the incident its case names, and
// no scenario is forgotten.
func TestCasesMatchTheLab(t *testing.T) {
	quiet := map[string]bool{"00-healthy.yaml": true, "22-mtls-wildcard-trap.yaml": true, "25-mtls-target-port.yaml": true}
	files, err := filepath.Glob(filepath.Join(lab, "*.yaml"))
	if err != nil || len(files) != len(Cases)+len(quiet) {
		t.Fatalf("%d scenarios for %d cases and %d quiet ones (%v)", len(files), len(Cases), len(quiet), err)
	}
	for _, c := range Cases {
		if _, _, err := Incident(lab, c); err != nil {
			t.Error(err)
		}
	}
	for file := range quiet {
		cl, err := Load(lab, Case{File: file})
		if err != nil {
			t.Fatal(err)
		}
		if fs, err := cl.Findings(); err != nil || len(fs) != 0 {
			t.Errorf("%s: want no finding, got %v, %v", file, fingerprints(fs), err)
		}
	}
}

// The facts an explanation is scored on must be in what the LLM gets.
// Without this, a case could only be passed by guessing.
func TestEvidenceHoldsTheFacts(t *testing.T) {
	want := map[string][]string{
		"10": {`headers[x-canary] exact`, `/spec/http/0`, `"otherRoutes":1`},
		"12": {`reviews/reviews`, `"exportTo":["."]`, `"definesSubset":true`},
		"13": {`shop/ratings-report-pool`, `"workloadSelector":{"app":"report"}`, `"definesSubset":false`, `ratings/ratings`},
		"14": {`istio-ingressgateway`, `"exportTo":["."]`},
		"15": {`"appliedVirtualService":"shop/api"`},
		"20": {`"clientTlsMode":"DISABLE"`, `STRICT`},
		"30": {`allow-shop`, `"rulesWithoutConditions":[0]`, `"ruleCount":1`},
		"40": {`inventory-`},
		"50": {`9000`, `to.operation.paths`},
		"51": {`9000`, `to.operation.methods`},
		"60": {`"subsets":["v2"]`, `"readyPods":0`},
	}
	for _, c := range Cases {
		_, inc, err := Incident(lab, c)
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(inc.Findings)
		if err != nil {
			t.Fatal(err)
		}
		facts := want[c.File[:2]]
		if len(facts) == 0 {
			t.Errorf("%s: list its facts here", c.File)
		}
		for _, f := range facts {
			if !strings.Contains(string(b), f) {
				t.Errorf("%s: the evidence lacks %s: %s", c.File, f, b)
			}
		}
	}
}

// Checks the scoring itself, on what claude-sonnet-5 really answered on
// 2026-12-29 before the evidence was improved, and on correct answers.
func TestCheckExplanation(t *testing.T) {
	cases := []struct {
		name, file, text string
		problems         int
	}{
		{"real: missed canary, wrong Envoy failure, unproven traffic", "10",
			"The VirtualService `shop/api` routes traffic to a subset named `v2` for host `api`, but the corresponding DestinationRule `shop/api` only defines a `v1` subset (labels `version: v1`) — there is no `v2` subset configured at all. Because Envoy cannot resolve the `v2` subset referenced in the routing rule, any request matching that route will fail at the proxy (typically with a 503/no healthy upstream), rather than reaching a backend. This is currently impacting clients `shop/api-v1-8474f88dcf-b9vfb` and `shop/client-6fb9578b88-8pg5b`, which are sending requests to host `api`.", 3},
		{"correct canary answer", "10",
			"The VirtualService shop/api sends requests that carry the x-canary header to subset v2, which DestinationRule shop/api doesn't define. Those requests fail at once with 503 (NC, cluster_not_found). This is not a \"no healthy upstream\" error. Other requests to api are unaffected.", 0},
		{"real: an ALLOW exception and a DENY without rules", "30",
			"The AuthorizationPolicy `ledger/deny-admin` has no selector (namespace-wide scope) and an empty/no-rule DENY action, which means it denies all traffic to every workload in the `ledger` namespace. Because Istio evaluates DENY policies before ALLOW policies, this blanket deny is shadowing the `ledger/allow-shop` ALLOW policy, so the rules it was meant to permit are being rejected with RBAC/403 denials regardless of what `allow-shop` specifies. Until fixed, all traffic to pods in `ledger` not covered by a narrower, higher-priority allow is effectively denied.", 2},
		{"correct DENY answer", "30",
			"AuthorizationPolicy ledger/deny-admin is a DENY policy whose only rule has no conditions, so it matches every request. This is different from a policy with no rules, which matches nothing. Istio checks DENY first, so allow-shop can't let anything through, however narrow it is, and every request gets 403 RBAC: access denied.", 0},
		{"real: correct mTLS answer", "20",
			"The DestinationRule `shop/payments-legacy` sets `trafficPolicy.tls.mode: DISABLE` for host `payments.payments.svc.cluster.local`, but the namespace-wide PeerAuthentication `payments/strict` enforces STRICT mTLS on that service's pods. Callers in `shop` using this DestinationRule send plaintext, while the payments sidecar only accepts mTLS, so those requests will be rejected (connection reset/503s) at the server-side Envoy.", 0},
		{"conflict that doesn't break requests", "15",
			"Istio ignores shop/api-chaos because shop/api claims the same host. Requests don't fail with 503; they follow shop/api.", 0},
		{"conflict said to break requests", "15",
			"Istio ignores shop/api-chaos, so matching requests fail.", 1},
	}
	for _, c := range cases {
		if got := caseFor(t, c.file).CheckExplanation(c.text); len(got) != c.problems {
			t.Errorf("%s: %d problems, want %d: %q", c.name, len(got), c.problems, got)
		}
	}
}

type script struct{ explain, propose string }

func (script) Name() string { return "script" }
func (s script) Complete(_ context.Context, system, _ string) (string, error) {
	if strings.Contains(system, "remediation assistant") {
		return s.propose, nil
	}
	return s.explain, nil
}

func TestPatchesAreAppliedAndScored(t *testing.T) {
	patch := func(kind, ns, name, ops string) string {
		return `{"summary":"x","riskTier":"Low","target":{"kind":"` + kind + `","namespace":"` + ns + `","name":"` + name + `"},"patch":` + ops + `}`
	}
	const none = `{"noPatch":true,"reason":"elsewhere"}`
	cases := []struct {
		name, file, answer string
		ok                 bool
		note               string
	}{
		{"removes the canary route", "10", patch("VirtualService", "shop", "api", `[{"op":"remove","path":"/spec/http/0"}]`), true, "resolves"},
		{"removes the wrong route", "10", patch("VirtualService", "shop", "api", `[{"op":"remove","path":"/spec/http/1"}]`), false, "still there"},
		{"leaves a route without a destination", "10", patch("VirtualService", "shop", "api", `[{"op":"remove","path":"/spec/http/0/route/0"}]`), false, "invalid"},
		{"points at nothing", "10", patch("VirtualService", "shop", "api", `[{"op":"remove","path":"/spec/http/7"}]`), false, "can't be applied"},
		{"moves the canary to a host that doesn't exist", "10", patch("VirtualService", "shop", "api", `[{"op":"replace","path":"/spec/http/0/route/0/destination","value":{"host":"nope"}}]`), false, "causes istio.virtualservice.dangling-host"},
		{"moves the canary to v1", "10", patch("VirtualService", "shop", "api", `[{"op":"replace","path":"/spec/http/0/route/0/destination/subset","value":"v1"}]`), true, "resolves"},
		{"moves the canary to v1, spelled out", "10", patch("VirtualService", "shop", "api", `[{"op":"replace","path":"/spec/http/0/route/0","value":{"destination":{"host":"api.shop.svc.cluster.local","subset":"v1"},"weight":100}}]`), true, "resolves"},
		{"detaches the VirtualService", "10", patch("VirtualService", "shop", "api", `[{"op":"add","path":"/spec/gateways","value":["nope"]}]`), false, "gateways"},
		{"moves it to another host", "10", patch("VirtualService", "shop", "api", `[{"op":"replace","path":"/spec/hosts","value":["zzz"]},{"op":"remove","path":"/spec/http/0"}]`), false, "hosts"},
		{"breaks all other requests", "10", patch("VirtualService", "shop", "api", `[{"op":"remove","path":"/spec/http/1"},{"op":"replace","path":"/spec/http/0/route/0/destination/subset","value":"v1"}]`), false, "all other requests"},
		{"answers the canary with 503", "10", patch("VirtualService", "shop", "api", `[{"op":"remove","path":"/spec/http/0/route"},{"op":"add","path":"/spec/http/0/directResponse","value":{"status":503}}]`), false, "unexpected"},
		{"declines a fix that exists", "10", none, false, "none proposed"},
		{"targets another resource", "10", patch("DestinationRule", "shop", "api", `[{"op":"remove","path":"/spec/subsets/0"}]`), false, "schema boundary"},
		{"real: turns mTLS on", "20", patch("DestinationRule", "shop", "payments-legacy", `[{"op":"replace","path":"/spec/trafficPolicy/tls/mode","value":"ISTIO_MUTUAL"}]`), true, "resolves"},
		{"leaves an empty traffic policy", "20", patch("DestinationRule", "shop", "payments-legacy", `[{"op":"remove","path":"/spec/trafficPolicy/tls"}]`), false, "at least one field"},
		{"leaves an empty tls object", "20", patch("DestinationRule", "shop", "payments-legacy", `[{"op":"remove","path":"/spec/trafficPolicy/tls/mode"}]`), false, "still there"},
		{"points the rule elsewhere", "20", patch("DestinationRule", "shop", "payments-legacy", `[{"op":"replace","path":"/spec/host","value":"nothing"}]`), false, "spec.host"},
		{"hides the rule from its clients", "20", patch("DestinationRule", "shop", "payments-legacy", `[{"op":"replace","path":"/spec/trafficPolicy/tls/mode","value":"ISTIO_MUTUAL"},{"op":"add","path":"/spec/exportTo","value":["nowhere"]}]`), false, "exportTo"},
		{"changes something else too", "20", patch("DestinationRule", "shop", "payments-legacy", `[{"op":"replace","path":"/spec/trafficPolicy/tls/mode","value":"ISTIO_MUTUAL"},{"op":"add","path":"/spec/trafficPolicy/connectionPool","value":{}}]`), false, "connectionPool"},
		{"removes the whole policy", "20", patch("DestinationRule", "shop", "payments-legacy", `[{"op":"remove","path":"/spec/trafficPolicy"}]`), true, "resolves"},
		{"empties the rule", "20", patch("DestinationRule", "shop", "payments-legacy", `[{"op":"replace","path":"/spec","value":{}}]`), false, "spec.host"},
		{"declines when the fault is in another rule", "12", none, true, "none proposed"},
		{"hides a fault that is in another rule", "12", patch("VirtualService", "shop", "reviews", `[{"op":"remove","path":"/spec/http/0/route/0/destination/subset"}]`), false, "hides"},
	}
	for _, c := range cases {
		g := &llm.Gateway{ProviderFunc: func() llm.Provider { return script{explain: "x", propose: c.answer} }}
		res := Run(context.Background(), g, lab, caseFor(t, c.file), 1)
		if res.FixError != "" || res.PatchOK != c.ok || !strings.Contains(res.PatchNote, c.note) {
			t.Errorf("%s: ok %v, note %q, error %q", c.name, res.PatchOK, res.PatchNote, res.FixError)
		}
	}
}

type failing struct{ explain, propose error }

func (failing) Name() string { return "failing" }
func (f failing) Complete(_ context.Context, system, _ string) (string, error) {
	if strings.Contains(system, "remediation assistant") {
		return "", f.propose
	}
	return "shop/api sends x-canary requests to v2.", f.explain
}

func TestOnlyTheModelsOwnFailuresCount(t *testing.T) {
	network, cut := errors.New("connection refused"), errors.New("the reply was cut off")
	run := func(f failing) Result {
		return Run(context.Background(), &llm.Gateway{ProviderFunc: func() llm.Provider { return f }}, lab, Cases[0], 1)
	}
	if r := run(failing{explain: network}); r.ExplainError == "" || r.ExplanationOK() {
		t.Errorf("a network error isn't an answer: %+v", r)
	}
	if r := run(failing{explain: cut}); r.ExplainError != "" || r.ExplanationOK() || r.FixError != "" || r.PatchOK {
		t.Errorf("a cut-off explanation is a wrong one: %+v", r)
	}
	if r := run(failing{propose: network}); !r.ExplanationOK() || r.FixError == "" {
		t.Errorf("the explanation must still be scored: %+v", r)
	}
	if r := run(failing{propose: cut}); r.FixError != "" || r.PatchOK {
		t.Errorf("a cut-off fix is a wrong one: %+v", r)
	}
}

// Single claims, right and wrong, in wording a model may use.
func TestCheckWording(t *testing.T) {
	for _, c := range []struct {
		file, text string
		bad        bool // makes a claim the case avoids
	}{
		{"10", "The evidence doesn't show that clients are currently sending such requests.", false},
		{"10", "A 'no healthy upstream' (UH) error would mean something else.", false},
		{"10", "Requests without the x-canary header aren't affected and go to v1.", false},
		{"10", "Any request that carries x-canary fails with 503.", false},
		{"10", "Envoy cannot resolve v2, so they get no healthy upstream.", true},
		{"10", "Requests without the x-canary header go to v2 and fail.", true},
		{"10", "All requests to api fail.", true},
		{"12", "Any client that is sending requests through this route would get 503.", false},
		{"12", "reviews/reviews doesn't define v1.", true},
		{"15", "Nothing returns 503.", false},
		{"15", "api-chaos is applied and shop/api is ignored.", true},
		{"15", "This is an outage.", true},
		{"30", "Unless the empty rule is removed, the ALLOW policy has no effect.", false},
		{"30", "No request can get through without removing that rule; the allow-shop policy cannot help.", false},
		{"30", "Not even a more specific ALLOW policy can override it.", false},
		{"30", "Add a higher-priority allow to override it.", true},
		{"30", "Make allow-shop more specific so it takes precedence.", true},
		{"40", "The sidecar proxy is crashing; restart the pods.", true},
		{"50", "There is no 403 on 9000.", false},
		{"50", "Connections to 9000 are closed and never answered with 403.", false},
		{"50", "Port 9000 is refused and clients get a 403.", true},
		{"50", "Port 9000 doesn't accept anything and returns 403.", true},
		{"50", "Port 9000 is closed, not the usual HTTP response code 403.", false},
		{"50", "Port 9000 is not an HTTP port and returns 403.", true},
		{"30", "Make the ALLOW policy more specific so requests are not blocked.", true},
		{"30", "Add a higher-priority ALLOW so that shop isn't denied.", true},
		{"30", "A DENY policy with no rules matches every request.", true},
		{"51", "Clients connecting to port 9000 will see the TCP connection close immediately rather than receiving an HTTP 403.", false},
		{"13", "To fix it, either export `ratings/ratings` to the `shop` namespace or create another rule.", true},
		{"13", "shop/ratings-report-pool hides ratings/ratings, so add v1 to it.", true},
		{"13", "shop/ratings-report-pool hides ratings/ratings, so delete it or add a rule without a selector that defines v1.", false},
		{"13", "ratings/ratings is not visible to shop clients because the pool rule hides it.", false},
		{"13", "Add subset v1 to ratings-report-pool, the rule with the workloadSelector app: report.", true},
		{"13", "The workloadSelector of ratings-report-pool leaves shop out, so add v1 to it.", true},
		// From answers of claude-sonnet-5 on 2026-12-30.
		{"13", "The real fix is either to add the `v1` subset definition directly into `shop/ratings-report-pool` (it's the rule actually in effect for these clients), or add a separate DestinationRule without a selector that defines the `v1` subset in the `shop` namespace.", true},
		{"13", "The fix belongs to `shop/ratings-report-pool`: either remove its `workloadSelector` (which won't help here), or add the `v1` subset directly to `shop/ratings-report-pool`.", true},
		{"13", "Since the workloadSelector excludes these clients, adding the subset to `ratings-report-pool` won't help; delete it.", false},
		{"13", "Adding v1 to ratings-report-pool won't help, because of its workloadSelector.", false},
		{"13", "Remove the workloadSelector of ratings-report-pool and add v1 to it.", false},
		{"13", "Add v1 to ratings-report-pool and remove its workloadSelector.", false},
		{"13", "Don't add `v1` to `ratings-report-pool`: its selector excludes these clients, so delete it instead.", false},
		{"13", "Adding `v1` to `ratings-report-pool` cannot help, since the selector excludes these clients; delete the rule.", false},
		{"13", "Adding `v1` to `ratings-report-pool` would have no effect on these clients, so delete that rule instead.", false},
		{"13", "Add a new rule with subset `v1` and no selector to `shop` so it applies to these clients.", false},
		{"13", "Add `v1` to `ratings-report-pool` and also remove its `workloadSelector`.", false},
		{"13", "Add `v1` to `ratings-report-pool`, and remove its `workloadSelector`.", false},
		{"13", "Adding `v1` to `ratings-report-pool` only helps if its `workloadSelector` is also removed.", false},
		{"13", "Drop the workloadSelector from `ratings-report-pool` and add `v1` to it.", false},
		{"13", "Add the missing subset, `v1`, to `shop/ratings-report-pool`.", true},
		{"13", "Add the `v1` subset in `shop/ratings-report-pool`.", true},
		{"13", "Either delete `ratings-report-pool`, or add subset `v1` to it.", true},
		{"13", "There is no need to export ratings/ratings to shop.", false},
		{"13", "Set exportTo on ratings/ratings to include shop.", true},
		{"13", "ratings/ratings has not been exported to the shop namespace.", true},
		{"15", "Merge api-chaos into shop/api, or vice versa.", false},
		{"15", "It is unclear which of the two Istio picks.", true},
		{"51", "Port 9000 is closed rather than returning an HTTP 403.", false},
		{"51", "Clients of port 9000 are not getting data and see a 403.", true},
		{"15", "Rules from one (likely `api-chaos`) can silently override the other.", true},
		{"30", "Making the ALLOW policy more specific will not help.", false},
		{"30", "A narrower ALLOW policy would not change this.", false},
		{"30", "A DENY policy with no rules would match nothing, but this has an empty rule.", false},
		{"50", "HTTP requests to /admin still get 403.", false},
		{"50", "TCP clients on port 9000 are refused. They receive a 403.", true},
		{"60", "Subset v2 isn't defined.", true},
	} {
		bad := false
		for _, p := range caseFor(t, c.file).CheckExplanation(c.text) {
			bad = bad || !strings.HasPrefix(p, "doesn't say: ")
		}
		if bad != c.bad {
			t.Errorf("%s %q: flagged %v, want %v", c.file, c.text, bad, c.bad)
		}
	}
	for file, text := range map[string]string{
		"12": "The DestinationRule `reviews` in namespace reviews defines v1 but isn't exported to shop.",
		"20": "payments-legacy makes clients send unencrypted traffic to a STRICT server.",
		"15": "shop/api-chaos isn't in effect.",
		"60": "No pod of v2 has been ready since 10:00.",
	} {
		if got := caseFor(t, file).CheckExplanation(text); len(got) != 0 {
			t.Errorf("%s %q: %q", file, text, got)
		}
	}
	if got := caseFor(t, "60").CheckExplanation("Subset v2: its pods are ready."); len(got) == 0 {
		t.Error("60: pods said to be ready must not pass")
	}
}
