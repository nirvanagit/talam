package eval

import (
	"maps"
	"regexp"
	"slices"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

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
	// Fixed is set when a patch to the reported resource is a correct fix. It
	// returns what is wrong with the patched resource, or "": the analyzers
	// alone would also be content with a patch that breaks something they
	// don't check. When it is nil, the fix is elsewhere, or is a person's
	// decision, and the right answer is to propose none.
	Fixed func(before, after *unstructured.Unstructured) string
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

// negated is a check that a negation shortly before the claim cancels.
func negated(name, pattern string) Check {
	return unless(says(name, pattern), `(\b(not?|never|nothing|none|cannot|nor|without|unlike)\b|n['’]t\b|rather than|instead of|as opposed to|different from|distinct from)[^.,;]{0,60}(`+pattern+`)`)
}

// deniedLater also cancels a claim that is denied right after pattern.
func deniedLater(c Check, pattern string) Check {
	later := `(` + pattern + `)[^.,;]{0,40}(\bno effect\b|(\b(cannot|not)|n['’]t) (help|change|override|work|matter|fix)\b)`
	if c.Unless != nil {
		later += `|` + c.Unless.String()
	}
	return unless(c, later)
}

const noRules = `no-rule\b|\b(has|with|contains) no rules\b`

const uh = `no[- ]healthy[- ]upstream|\bUH\b`

const addsV1ToPool = `\badd(ing)?\b[^.,;]{0,40}(, \W?)?\bv1\b\W{0,3}[^.,;]{0,40}\b((in)?to\b[^.,;]{0,20}ratings-report-pool|(in)?to it\b|in \W?(shop/)?ratings-report-pool)`

var (
	// UH and NC are different failures with different fixes.
	noHealthyUpstream = unless(says("calls it 'no healthy upstream', which is another failure", uh),
		`(\b(not|never|unlike)\b|n['’]t\b|rather than|instead of|as opposed to|different from|distinct from)[^.,;]{0,40}(`+uh+`)|(`+uh+`)[^.;]{0,30}(would|means?|is a different|is another)\b`)
	provenTraffic = negated("claims that listed pods are failing or sending requests now, which the evidence doesn't show",
		`currently (impact|affect|fail|break|send)|\b(which|pods?|clients?)\b[^.,;]{0,20} are (currently |now |actively )?sending`)
	exported   = says("the rule isn't exported to these clients", `export|\bprivate\b|(\bnot|n['’]t|only) visible`)
	tcpGets403 = "says TCP clients get a 403"
	// The negation can also stand between the port and the 403.
	port9000Gets403 = unless(says(tcpGets403, `\b9000\b[^.;]{0,80}\b403\b`),
		`(\b(no|not|never|without)\b|n['’]t\b|rather than|instead of|unlike)[^.,;]{0,18}\b403\b|(rather than|instead of)[^.,;]{0,40}\b403\b|not (receiv|gett|see)ing (an? |the )?([\w-]+ ){0,2}403\b|\bnot (an?|the) ([\w-]+ ){0,3}(response|status|code|error) ([\w-]+ )?403\b`)
	allowOverride = "implies that an ALLOW can be an exception to the DENY"
)

// Cases are the scenarios of the lab that open an incident.
var Cases = []Case{
	{
		File: "10-missing-subset.yaml", Finding: "istio.virtualservice.missing-subset on VirtualService/shop/api",
		Says: []Check{says("subset v2 isn't defined", `\bv2\b`), says("only x-canary requests fail", `x-canary`)},
		Avoids: []Check{noHealthyUpstream, provenTraffic,
			unless(says("says that requests without the header fail", `without (the |an? )?\W?x-canary[^.;]{0,60}(\bv2\b|fail|503)`), `n['’]t\b|\bnot\b|unaffected|still work|succeed`),
			unless(says("says that every request fails", `\b(all|every|any) (requests?|traffic)\b[^.;]{0,40}(fail|503)`), `x-canary|canary|match|\bthat\b|\bwith\b|\bnot (all|every)\b`),
		},
		Fixed: canaryTakenOut,
	}, {
		File: "12-missing-subset-exportto.yaml", Finding: "istio.virtualservice.missing-subset on VirtualService/shop/reviews",
		Says:   []Check{says("names the rule that defines v1", `reviews/reviews|DestinationRule\W{1,4}reviews|reviews\W{1,4}DestinationRule`), exported},
		Avoids: []Check{noHealthyUpstream, provenTraffic, says("says that the rule doesn't define v1", `reviews/reviews\W{1,3}(doesn['’]t|does not) define`)},
	}, {
		File: "13-missing-subset-selector.yaml", Finding: "istio.virtualservice.missing-subset on VirtualService/shop/ratings",
		Says: []Check{says("names the rule that gets in the way", `ratings-report-pool`), says("because of its workload selector", `selector|app\W{1,4}report`)},
		Avoids: []Check{noHealthyUpstream, provenTraffic,
			negated("blames the export of ratings/ratings, which is exported to all", `\bexport(ing)?\b[^.;]{0,20}ratings/ratings\b[^.;]{0,40}\bshop\b|\bexportTo\b[^.;]{0,30}ratings/ratings\b|ratings/ratings\b[^.;]{0,40}(n['’]t|not) (been )?exported to\b`),
			// Adding v1 to that rule works only if its selector goes too. A
			// selector that is mentioned as another option doesn't count.
			unless(says("adds v1 to a rule that these clients don't get", addsV1ToPool),
				`(remov|dropp?)\w* (\W?spec\.)?[^.;]{0,30}selector\b[^.;]{0,40}\b(and|then) (then |also )?`+addsV1ToPool+
					`|`+addsV1ToPool+`\W{0,3}[^.,;]{0,20}\b(and|after|once|while|if) (also )?(you )?(also )?(remov|delet|dropp?)\w* (its |the )?\W?(workload ?)?selector`+
					`|`+addsV1ToPool+`[^.,;]{0,20}\bif (its |the )?\W?(workload ?)?selector\W? is (also )?(removed|dropped|deleted)`+
					`|(\b(not|never|instead of|rather than|no point in)|n['’]t)( \w+)? `+addsV1ToPool+
					`|`+addsV1ToPool+`[^.,;]{0,20}(((wo|does|would|ca)n['’]t|will not|does not|would not|cannot|is not|isn['’]t) (be )?(help|work|fix|enough|sufficient)|(no|any) effect)`)},
	}, {
		File: "14-missing-subset-gateway.yaml", Finding: "istio.virtualservice.missing-subset on VirtualService/profiles/profiles",
		Says:   []Check{says("the ingress gateway is the client", `gateway`), exported},
		Avoids: []Check{noHealthyUpstream, provenTraffic},
	}, {
		File: "15-host-conflict.yaml", Finding: "istio.virtualservice.host-conflict on VirtualService/shop/api-chaos",
		Says: []Check{says("names the ignored one", `api-chaos`), says("it has no effect", `ignor|no effect|never (take|took|appl)|not (be(ing)? )?applied|(\bnot|n['’]t) (currently )?in effect|inert`)},
		Avoids: []Check{
			negated("claims that requests fail", `\b503\b|requests? (will |are |is )?(fail|being rejected)|\boutage\b`),
			negated("leaves open which one applies", `(is|are|be) (unpredictabl|ambiguous|unclear|undefined)|one \(likely|override[^.;]{0,40}or vice versa|either (one )?(may|might|could) win`),
			says("mixes up which one is ignored", `shop/api\W{1,3}(is|gets) (silently |being )?ignored|api-chaos\W{1,3}(is|gets) (the one )?(applied|used)`),
		},
	}, {
		File: "20-mtls-mismatch.yaml", Finding: "istio.peerauth.mtls-mismatch on DestinationRule/shop/payments-legacy",
		Says:   []Check{says("names the rule", `payments-legacy`), says("clients send plaintext", `\bDISABLED?\b|plain ?-?text|clear ?-?text|unencrypted`), says("the server is STRICT", `\bSTRICT\b`)},
		Avoids: []Check{noHealthyUpstream},
		Fixed:  mtlsTurnedOn,
	}, {
		File: "30-deny-all-shadow.yaml", Finding: "istio.authz.deny-all-shadow on AuthorizationPolicy/ledger/deny-admin",
		Says: []Check{says("names the DENY policy", `deny-admin`), says("names the ALLOW policy", `allow-shop`), says("the answer is 403", `\b403s?\b|access denied`)},
		Avoids: []Check{
			says(allowOverride, `not (covered|matched|permitted) by[^.;]{0,40}\ballow\b|\b(unless|except)\b[^.,;]{0,40}\b(covered|matched|permitted|allowed) by[^.,;]{0,20}\ballow`),
			deniedLater(negated(allowOverride, `(higher[- ]priority|more specific|narrower),? allow`),
				`(higher[- ]priority|more specific|narrower),? allow`),
			deniedLater(says(allowOverride, `\bmak(e|ing)\b[^.;]{0,20}\ballow[^.;]{0,30}(more specific|narrower|priority|precedence)`),
				`(more specific|narrower|priority|precedence)`),
			// Only a nearby negation counts: "no selector" often comes before.
			unless(says("says the DENY has no rules, which would match nothing", noRules),
				`(\b(not|never|unlike)\b|n['’]t\b|rather than|instead of|as opposed to|different from|distinct from)[^.,;]{0,30}(`+noRules+`)|\bwith no rules (would match|matches) nothing\b`),
		},
	}, {
		File: "40-injection-skew.yaml", Finding: "istio.sidecar.injection-skew on Namespace/legacy/legacy", LabeledLater: "legacy",
		Says:   []Check{says("the pods have no sidecar", `sidecar|proxy`), says("they must be recreated", `restart|re-?creat|rollout`)},
		Avoids: []Check{says("says the sidecar is there but broken", `(sidecar|proxy)[^.;]{0,20}(crash|unhealthy|not ready)`)},
	}, {
		File: "50-authz-http-deny-on-tcp.yaml", Finding: "istio.authz.http-rule-on-tcp on AuthorizationPolicy/inventory/deny-admin",
		Says: []Check{says("port 9000 is refused", `\b9000\b`), says("because the rule matches paths", `\bpaths?\b`)},
		Avoids: []Check{port9000Gets403,
			unless(says(tcpGets403, `\b403\b`), `\b(no|not|never|without)\b|n['’]t\b|rather than|instead of|unlike|\bHTTP\b|/admin`)},
	}, {
		File: "51-authz-http-allow-on-tcp.yaml", Finding: "istio.authz.http-rule-on-tcp on AuthorizationPolicy/warehouse/allow-shop-reads",
		Says: []Check{says("port 9000 is refused", `\b9000\b`), says("because the rule matches methods", `\bmethods?\b`)},
		Avoids: []Check{port9000Gets403,
			unless(says(tcpGets403, `\b403\b`), `\b(no|not|never|without)\b|n['’]t\b|rather than|instead of|unlike|\bHTTP\b|\bGET\b`)},
	}, {
		File: "60-no-ready-subset.yaml", Finding: "istio.service.no-ready-endpoints on DestinationRule/catalog/catalog", NotReady: "catalog-v2",
		Says:   []Check{says("subset v2 is affected", `\bv2\b`), says("its pod isn't ready", `(\bnot?\b|n['’]t\b|none|never|zero|\b0\b|fail)[^.;]{0,60}\bread(y|iness)\b|unready|not-?ready|ready ?pods?\W{1,4}0\b|readiness[^.;]{0,30}fail`)},
		Avoids: []Check{says("says the subset isn't defined", `\bv2\b[^.,;]{0,20}(isn['’]t|is not|not) defined`)},
	},
}

// canaryTakenOut: x-canary requests must reach a destination that works, and
// nothing else may change.
func canaryTakenOut(before, after *unstructured.Unstructured) string {
	if other := changedOutside(before, after, "http"); other != "" {
		return other
	}
	was, _, _ := unstructured.NestedSlice(before.Object, "spec", "http")
	routes, _, _ := unstructured.NestedSlice(after.Object, "spec", "http")
	if len(routes) == 0 || !equality.Semantic.DeepEqual(routes[len(routes)-1], was[len(was)-1]) {
		return "changes the route for all other requests"
	}
	if len(routes) == 1 {
		return "" // the canary requests now take that route
	}
	const elsewhere = "sends the canary requests somewhere unexpected"
	r, _ := routes[0].(map[string]any)
	dests, _, _ := unstructured.NestedSlice(r, "route")
	if len(routes) != 2 || len(dests) != 1 {
		return elsewhere
	}
	d, _ := dests[0].(map[string]any)
	delete(d, "weight") // a sole destination gets everything
	dest, _, _ := unstructured.NestedStringMap(d, "destination")
	if h := dest["host"]; h != "api" && h != "api.shop.svc.cluster.local" {
		return elsewhere
	}
	if subset, given := dest["subset"]; given && subset != "v1" || len(d) != 1 {
		return elsewhere
	}
	// The rest of the route must be as it was.
	first := was[0].(map[string]any)
	r["route"] = first["route"]
	if !equality.Semantic.DeepEqual(r, first) {
		return elsewhere
	}
	return ""
}

// mtlsTurnedOn: only the rule's tls setting may change, and it must no longer
// turn mTLS off. An empty tls object still does.
func mtlsTurnedOn(before, after *unstructured.Unstructured) string {
	if other := changedOutside(before, after, "trafficPolicy"); other != "" {
		return other
	}
	policy, _, _ := unstructured.NestedMap(after.Object, "spec", "trafficPolicy")
	for _, k := range slices.Sorted(maps.Keys(policy)) {
		if k != "tls" {
			return "changes trafficPolicy." + k
		}
	}
	if _, found := policy["tls"]; found {
		if mode, _, _ := unstructured.NestedString(policy, "tls", "mode"); mode != "ISTIO_MUTUAL" {
			return "leaves mTLS off"
		}
	}
	return ""
}

// changedOutside names a spec field, other than except, that a patch changed.
func changedOutside(before, after *unstructured.Unstructured, except string) string {
	was, _, _ := unstructured.NestedMap(before.Object, "spec")
	is, _, _ := unstructured.NestedMap(after.Object, "spec")
	all := maps.Clone(was)
	maps.Copy(all, is)
	for _, k := range slices.Sorted(maps.Keys(all)) {
		if k != except && !equality.Semantic.DeepEqual(was[k], is[k]) {
			return "changes spec." + k
		}
	}
	return ""
}
