package eval

import "regexp"

// Case is one scenario with a known fault, and what a correct answer says.
type Case struct {
	File     string // in deploy/scenarios, applied over 00-healthy.yaml
	Finding  string // the one finding talam must report: "<analyzer> on <kind>/<ns>/<name>"
	NotReady string // a Deployment whose pod never becomes ready
	// LabeledLater is a namespace that gets its injection label only after
	// its pods run.
	LabeledLater string
	// Says are facts the explanation must state, Avoids are claims that are
	// wrong for this fault.
	Says, Avoids []Check
	// WantPatch is true when a patch to the reported resource is a correct
	// fix. Otherwise the fix is elsewhere, or is a person's decision, and the
	// right answer is to propose none.
	WantPatch bool
}

// Check looks for a statement by its wording. That can miss an unusual
// phrasing, so read the explanations behind a failure before trusting it.
type Check struct {
	Name    string
	Pattern *regexp.Regexp
	// Unless cancels an Avoids match, for wording such as "this is not a ...".
	Unless *regexp.Regexp
}

func says(name, pattern string) Check {
	return Check{Name: name, Pattern: regexp.MustCompile(`(?is)` + pattern)}
}

func unless(c Check, pattern string) Check {
	c.Unless = regexp.MustCompile(`(?is)` + pattern)
	return c
}

var (
	// UH and NC are different failures with different fixes.
	noHealthyUpstream = unless(says("calls it 'no healthy upstream', which is another failure", `no[- ]healthy[- ]upstream|\bUH\b`),
		`(\bnot\b|n't|rather than|unlike|as opposed to|different from|distinct from)[^.]{0,60}(no[- ]healthy[- ]upstream|\bUH\b)`)
	provenTraffic = says("claims that listed pods are failing or sending requests now, which the evidence doesn't show",
		`currently (impact|affect|fail|break)|(which|that|pods?|clients?) (are|is) (currently |now |actively )?sending`)
	exported = says("the rule isn't exported to these clients", `export`)
)

// Cases are the scenarios of the lab that open an incident.
var Cases = []Case{
	{
		File: "10-missing-subset.yaml", Finding: "istio.virtualservice.missing-subset on VirtualService/shop/api",
		Says:      []Check{says("subset v2 isn't defined", `\bv2\b`), says("only x-canary requests fail", `x-canary`)},
		Avoids:    []Check{noHealthyUpstream, provenTraffic},
		WantPatch: true,
	}, {
		File: "12-missing-subset-exportto.yaml", Finding: "istio.virtualservice.missing-subset on VirtualService/shop/reviews",
		Says:   []Check{says("names the rule that defines v1", `reviews/reviews`), exported},
		Avoids: []Check{noHealthyUpstream, provenTraffic},
	}, {
		File: "13-missing-subset-selector.yaml", Finding: "istio.virtualservice.missing-subset on VirtualService/shop/ratings",
		Says:   []Check{says("names the rule that gets in the way", `ratings-report-pool`), says("because of its workload selector", `selector|app[:=] ?report`)},
		Avoids: []Check{noHealthyUpstream, provenTraffic},
	}, {
		File: "14-missing-subset-gateway.yaml", Finding: "istio.virtualservice.missing-subset on VirtualService/profiles/profiles",
		Says:   []Check{says("the ingress gateway is the client", `gateway`), exported},
		Avoids: []Check{noHealthyUpstream, provenTraffic},
	}, {
		File: "15-host-conflict.yaml", Finding: "istio.virtualservice.host-conflict on VirtualService/shop/api-chaos",
		Says:   []Check{says("names the ignored one", `api-chaos`), says("it has no effect", `ignor|no effect|never (take|took|appl)|not (be(ing)? )?applied|inert`)},
		Avoids: []Check{unless(says("claims that requests fail", `\b503\b|requests? (will |are |is )?(fail|being rejected)`), `(\bnot\b|n't|\bno\b|without)[^.]{0,40}(\b503\b|fail|reject)`)},
	}, {
		File: "20-mtls-mismatch.yaml", Finding: "istio.peerauth.mtls-mismatch on DestinationRule/shop/payments-legacy",
		Says:      []Check{says("names the rule", `payments-legacy`), says("clients send plaintext", `\bDISABLE\b|plain ?text`), says("the server is STRICT", `\bSTRICT\b`)},
		Avoids:    []Check{noHealthyUpstream},
		WantPatch: true,
	}, {
		File: "30-deny-all-shadow.yaml", Finding: "istio.authz.deny-all-shadow on AuthorizationPolicy/ledger/deny-admin",
		Says: []Check{says("names the DENY policy", `deny-admin`), says("names the ALLOW policy", `allow-shop`), says("the answer is 403", `\b403\b|access denied`)},
		Avoids: []Check{
			says("implies that an ALLOW can be an exception to the DENY", `\b(unless|except|other than|not covered by|without)\b[^.]{0,60}\ballow\b|(higher[- ]priority|narrower|more specific),? allow[^.]{0,40}(would|could|can|will) (override|take|win|permit)`),
			unless(says("says the DENY has no rules, which would match nothing", `no-rule\b|\b(has|with|contains) no rules\b`), `(\bnot\b|n't|unlike|different from)[^.]{0,60}no[- ]rules?`),
		},
	}, {
		File: "40-injection-skew.yaml", Finding: "istio.sidecar.injection-skew on Namespace/legacy/legacy", LabeledLater: "legacy",
		Says: []Check{says("the pods have no sidecar", `sidecar|proxy`), says("they must be recreated", `restart|re-?creat|rollout`)},
	}, {
		File: "50-authz-http-deny-on-tcp.yaml", Finding: "istio.authz.http-rule-on-tcp on AuthorizationPolicy/inventory/deny-admin",
		Says:   []Check{says("port 9000 is refused", `\b9000\b`), says("because the rule matches paths", `\bpaths?\b`)},
		Avoids: []Check{unless(says("says TCP clients get a 403", `\b9000\b[^.]{0,80}\b403\b`), `(\bnot\b|n't|rather than|instead of|unlike)[^.]{0,40}\b403\b`)},
	}, {
		File: "51-authz-http-allow-on-tcp.yaml", Finding: "istio.authz.http-rule-on-tcp on AuthorizationPolicy/warehouse/allow-shop-reads",
		Says:   []Check{says("port 9000 is refused", `\b9000\b`), says("because the rule matches methods", `\bmethods?\b`)},
		Avoids: []Check{unless(says("says TCP clients get a 403", `\b9000\b[^.]{0,80}\b403\b`), `(\bnot\b|n't|rather than|instead of|unlike)[^.]{0,40}\b403\b`)},
	}, {
		File: "60-no-ready-subset.yaml", Finding: "istio.service.no-ready-endpoints on DestinationRule/catalog/catalog", NotReady: "catalog-v2",
		Says: []Check{says("subset v2 is affected", `\bv2\b`), says("its pod isn't ready", `ready|readiness`)},
	},
}
