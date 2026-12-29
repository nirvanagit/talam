package netpol

import (
	"net/netip"
	"testing"

	networkingv1 "k8s.io/api/networking/v1"
	"sigs.k8s.io/yaml"
)

func compileYAML(t *testing.T, specs ...string) *Set {
	t.Helper()
	var list []networkingv1.NetworkPolicy
	for _, s := range specs {
		np := networkingv1.NetworkPolicy{}
		np.Namespace, np.Name = "shop", "p"
		if err := yaml.UnmarshalStrict([]byte(s), &np.Spec); err != nil {
			t.Fatal(err)
		}
		list = append(list, np)
	}
	set, err := Compile(list)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func TestInternet(t *testing.T) {
	p := Pod{Namespace: "shop"}
	egress := func(rules string) string { return "{podSelector: {}, policyTypes: [Egress], egress: " + rules + "}" }
	for name, tc := range map[string]struct {
		specs []string
		pod   Pod
		want  Internet
	}{
		"no policy":                  {nil, p, InternetOpen},
		"ingress policy only":        {[]string{"{podSelector: {}, policyTypes: [Ingress]}"}, p, InternetOpen},
		"other pods' policy":         {[]string{"{podSelector: {matchLabels: {app: x}}, policyTypes: [Egress]}"}, p, InternetOpen},
		"deny all":                   {[]string{egress("[]")}, p, InternetBlocked},
		"deny all, node's network":   {[]string{egress("[]")}, Pod{Namespace: "shop", HostNetwork: true}, InternetOpen},
		"default types with egress":  {[]string{"{podSelector: {}, egress: [{to: [{podSelector: {}}]}]}"}, p, InternetBlocked},
		"empty rule":                 {[]string{egress("[{}]")}, p, InternetOpen},
		"policies add up":            {[]string{egress("[]"), egress("[{to: [{ipBlock: {cidr: 0.0.0.0/0}}]}]")}, p, InternetOpen},
		"private ranges":             {[]string{egress("[{to: [{ipBlock: {cidr: 10.0.0.0/8}}, {ipBlock: {cidr: 192.168.0.0/16}}]}]")}, p, InternetBlocked},
		"all but private and public": {[]string{egress("[{to: [{ipBlock: {cidr: 0.0.0.0/0, except: [0.0.0.0/1, 128.0.0.0/1]}}]}]")}, p, InternetBlocked},
		"split in halves":            {[]string{egress("[{to: [{ipBlock: {cidr: 0.0.0.0/1}}]}]")}, p, InternetOpen},
		"every IPv4 by NAT64":        {[]string{egress("[{to: [{ipBlock: {cidr: '64:ff9b::/96'}}]}]")}, p, InternetOpen},
		"wider than NAT64":           {[]string{egress("[{to: [{ipBlock: {cidr: '64:ff9b::/64'}}]}]")}, p, InternetOpen},
		"wider, without NAT64":       {[]string{egress("[{to: [{ipBlock: {cidr: '64:ff9b::/64', except: ['64:ff9b::/96']}}]}]")}, p, InternetBlocked},
		"one partner by NAT64":       {[]string{egress("[{to: [{ipBlock: {cidr: '64:ff9b::cb00:7100/120'}}]}]")}, p, InternetLimited},
		"one partner":                {[]string{egress("[{to: [{ipBlock: {cidr: 203.0.113.0/24}}]}]")}, p, InternetLimited},
		"one partner and everything": {[]string{egress("[{to: [{ipBlock: {cidr: 203.0.113.0/24}}, {ipBlock: {cidr: 0.0.0.0/0}}]}]")}, p, InternetOpen},
		"HTTPS anywhere":             {[]string{egress("[{ports: [{port: 443}]}]")}, p, InternetOpen},
		"DNS anywhere":               {[]string{egress("[{ports: [{port: 53, protocol: UDP}]}]")}, p, InternetLimited},
		"DNS port and up":            {[]string{egress("[{ports: [{port: 53, endPort: 9000}]}]")}, p, InternetOpen},
		"named port":                 {[]string{egress("[{ports: [{port: web}]}]")}, p, InternetOpen},
		"IPv6 internet":              {[]string{egress("[{to: [{ipBlock: {cidr: '::/0'}}]}]")}, p, InternetOpen},
		"IPv6 private":               {[]string{egress("[{to: [{ipBlock: {cidr: 'fd00::/8'}}]}]")}, p, InternetBlocked},
	} {
		if got, why := compileYAML(t, tc.specs...).Internet(tc.pod); got != tc.want || why == "" {
			t.Errorf("%s: got %d (%s), want %d", name, got, why, tc.want)
		}
	}
}

func TestAllowsAddress(t *testing.T) {
	metadata := netip.MustParseAddrPort("169.254.169.254:80")
	for rules, want := range map[string]bool{
		"[{}]":                                   true,
		"[]":                                     false,
		"[{to: [{ipBlock: {cidr: 0.0.0.0/0}}]}]": true,
		"[{to: [{ipBlock: {cidr: 0.0.0.0/0, except: [169.254.169.254/32]}}]}]": false,
		"[{to: [{ipBlock: {cidr: 0.0.0.0/0, except: [169.254.0.0/16]}}]}]":     false,
		"[{ports: [{port: 443}]}]":               false,
		"[{ports: [{port: 80, protocol: UDP}]}]": false,
		"[{ports: [{port: 1, endPort: 100}]}]":   true,
		"[{ports: [{protocol: TCP}]}]":           true,
		"[{to: [{namespaceSelector: {}}]}]":      false,
	} {
		got, why := compileYAML(t, "{podSelector: {}, policyTypes: [Egress], egress: "+rules+"}").AllowsAddress(Pod{Namespace: "shop"}, metadata)
		if got != want || why == "" {
			t.Errorf("%s: got %v (%s)", rules, got, why)
		}
	}
}

func TestAllowsBetweenPods(t *testing.T) {
	web := Pod{Namespace: "shop", Labels: map[string]string{"app": "web"}, NamespaceLabels: map[string]string{"team": "a"}, IPs: []netip.Addr{netip.MustParseAddr("10.0.0.5")}}
	db := Pod{Namespace: "data", Labels: map[string]string{"app": "db"}, NamespaceLabels: map[string]string{"team": "b"}, IPs: []netip.Addr{netip.MustParseAddr("fd00::7"), netip.MustParseAddr("10.0.1.7")}, NamedPorts: map[string]int32{"sql": 5432}}
	onNode := db
	onNode.HostNetwork = true
	for rules, want := range map[string]bool{
		"[{}]":                              true,
		"[{to: [{podSelector: {}}]}]":       false, // its own namespace only
		"[{to: [{namespaceSelector: {}}]}]": true,
		"[{to: [{namespaceSelector: {matchLabels: {team: b}}, podSelector: {matchLabels: {app: db}}}]}]": true,
		"[{to: [{namespaceSelector: {matchLabels: {team: b}}, podSelector: {matchLabels: {app: x}}}]}]":  false,
		"[{to: [{namespaceSelector: {matchExpressions: [{key: team, operator: NotIn, values: [b]}]}}]}]": false,
		"[{to: [{namespaceSelector: {}}], ports: [{port: sql}]}]":                                        true,
		"[{to: [{namespaceSelector: {}}], ports: [{port: other}]}]":                                      false,
		"[{to: [{ipBlock: {cidr: 10.0.1.0/24}}]}]":                                                       true,
		"[{to: [{ipBlock: {cidr: 10.0.1.0/24, except: [10.0.1.7/32]}}]}]":                                false,
	} {
		set := compileYAML(t, "{podSelector: {}, policyTypes: [Egress], egress: "+rules+"}")
		if got := set.Allows(web, db, 5432); got != want {
			t.Errorf("egress %s: got %v", rules, got)
		}
		if set.Allows(web, onNode, 5432) && rules == "[{to: [{namespaceSelector: {}}]}]" {
			t.Error("a selector matched a pod on the node's network")
		}
	}
	// The receiving side is checked as well.
	in := compileYAML(t, "{podSelector: {}, policyTypes: [Ingress], ingress: [{from: [{podSelector: {}}]}]}")
	if in.Allows(db, web, 80) {
		t.Error("ingress from another namespace is allowed")
	}
}

func TestCompileRefusesWhatItCannotRead(t *testing.T) {
	np := networkingv1.NetworkPolicy{Spec: networkingv1.NetworkPolicySpec{Egress: []networkingv1.NetworkPolicyEgressRule{
		{To: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "nonsense"}}}}}}}
	if _, err := Compile([]networkingv1.NetworkPolicy{np}); err == nil {
		t.Error("no error")
	}
}
