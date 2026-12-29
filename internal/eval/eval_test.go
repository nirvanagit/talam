package eval

import (
	"context"
	"encoding/json"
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
		{"declines a fix that exists", "10", none, false, "none proposed"},
		{"targets another resource", "10", patch("DestinationRule", "shop", "api", `[{"op":"remove","path":"/spec/subsets/0"}]`), false, "schema boundary"},
		{"real: turns mTLS on", "20", patch("DestinationRule", "shop", "payments-legacy", `[{"op":"replace","path":"/spec/trafficPolicy/tls/mode","value":"ISTIO_MUTUAL"}]`), true, "resolves"},
		{"declines when the fault is in another rule", "12", none, true, "none proposed"},
		{"hides a fault that is in another rule", "12", patch("VirtualService", "shop", "reviews", `[{"op":"remove","path":"/spec/http/0/route/0/destination/subset"}]`), false, "hides"},
	}
	for _, c := range cases {
		g := &llm.Gateway{ProviderFunc: func() llm.Provider { return script{explain: "x", propose: c.answer} }}
		res := Run(context.Background(), g, lab, caseFor(t, c.file), 1)
		if res.Error != "" || res.PatchOK != c.ok || !strings.Contains(res.PatchNote, c.note) {
			t.Errorf("%s: ok %v, note %q, error %q", c.name, res.PatchOK, res.PatchNote, res.Error)
		}
	}
}

func TestFailedCallsArentScored(t *testing.T) {
	g := &llm.Gateway{ProviderFunc: func() llm.Provider { return script{explain: "", propose: ""} }}
	if res := Run(context.Background(), g, lab, Cases[0], 1); res.Error == "" || res.ExplanationOK() {
		t.Errorf("an empty reply is a failed call, got %+v", res)
	}
}
