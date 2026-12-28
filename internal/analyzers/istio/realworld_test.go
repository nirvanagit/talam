package istio

import (
	"testing"

	"github.com/nirvanagit/talam/internal/istiostate"
	"github.com/nirvanagit/talam/pkg/mesh"
)

func stateOf(s *mesh.MeshSnapshot) *istiostate.State { return s.BackendState.(*istiostate.State) }

// meshed makes the fixture's httpbin pod a running, injected pod in an
// injection-enabled namespace, as in a real mesh.
func meshed() *mesh.MeshSnapshot {
	s := fixture()
	s.Core.Namespaces = []mesh.Namespace{{Name: "demo", Labels: map[string]string{"istio-injection": "enabled"}}, {Name: "istio-system"}}
	for i := range s.Core.Pods {
		s.Core.Pods[i].Phase = "Running"
		s.Core.Pods[i].Containers = []string{"istio-proxy", "app"}
	}
	s.Core.Pods[1].Containers = []string{"istio-proxy"} // the ingress gateway
	s.Core.Services[0].Ports = []mesh.ServicePort{{Port: 8000, TargetPort: "8000"}}
	return s
}

func TestRealWorldHealthyMeshProducesNoFindings(t *testing.T) {
	s := meshed()
	st := stateOf(s)
	st.VirtualServices[0].Destinations = []istiostate.Destination{{Host: "httpbin", Subset: "v1"}}
	st.DestinationRules[0].TLSMode = "ISTIO_MUTUAL"
	st.PeerAuthentications = []istiostate.PeerAuthentication{{Namespace: "istio-system", Name: "default", Mode: "STRICT"}}
	st.AuthorizationPolicies = []istiostate.AuthorizationPolicy{
		{Namespace: "demo", Name: "allow-get", Action: "ALLOW", RuleCount: 1},
		{Namespace: "demo", Name: "deny-admin", Action: "DENY", RuleCount: 1}, // narrow DENY: has conditions
	}
	for _, a := range All() {
		if f := run(t, a, s); len(f) != 0 {
			t.Errorf("%s fired on a healthy mesh: %+v", a.ID(), f)
		}
	}
}

func TestMissingSubset(t *testing.T) {
	cases := []struct {
		name  string
		dests []istiostate.Destination
		want  int
	}{
		{"defined subset", []istiostate.Destination{{Host: "httpbin", Subset: "v1"}}, 0},
		{"undefined subset", []istiostate.Destination{{Host: "httpbin", Subset: "v2"}}, 1},
		{"FQDN host resolves to the same rule", []istiostate.Destination{{Host: "httpbin.demo.svc.cluster.local", Subset: "v1"}}, 0},
		{"no subset named", []istiostate.Destination{{Host: "httpbin"}}, 0},
		{"no rule for the host at all", []istiostate.Destination{{Host: "reviews", Subset: "v1"}}, 1},
		{"same subset twice reported once", []istiostate.Destination{{Host: "httpbin", Subset: "v2"}, {Host: "httpbin", Subset: "v2"}}, 1},
		{"host in another namespace", []istiostate.Destination{{Host: "httpbin.other", Subset: "v1"}}, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := fixture()
			stateOf(s).VirtualServices[0].Destinations = c.dests
			if got := run(t, MissingSubset{}, s); len(got) != c.want {
				t.Errorf("got %d findings, want %d: %+v", len(got), c.want, got)
			}
		})
	}
}

// istiod picks the DestinationRule for a client's namespace first, so a
// subset-less rule there hides the real one in the Service's namespace.
func TestMissingSubsetUsesTheRuleInEffect(t *testing.T) {
	s := fixture()
	st := stateOf(s)
	st.VirtualServices = []istiostate.VirtualService{{Namespace: "web", Name: "to-httpbin", Hosts: []string{"httpbin.demo.svc.cluster.local"},
		Destinations: []istiostate.Destination{{Host: "httpbin.demo.svc.cluster.local", Subset: "v1"}}}}
	if got := run(t, MissingSubset{}, s); len(got) != 0 {
		t.Fatalf("the Service namespace's rule defines v1: %+v", got)
	}
	st.DestinationRules = append(st.DestinationRules, istiostate.DestinationRule{Namespace: "web", Name: "timeouts", Host: "httpbin.demo.svc.cluster.local"})
	if got := run(t, MissingSubset{}, s); len(got) != 1 || got[0].RelatedRefs[0].Name != "timeouts" {
		t.Fatalf("the client namespace's rule shadows it and has no v1: %+v", got)
	}
}

func TestMTLSMismatch(t *testing.T) {
	strictMesh := []istiostate.PeerAuthentication{{Namespace: "istio-system", Name: "default", Mode: "STRICT"}}
	cases := []struct {
		name   string
		pas    []istiostate.PeerAuthentication
		edit   func(*istiostate.DestinationRule)
		noSide bool
		want   int
	}{
		{"DISABLE toward STRICT", strictMesh, func(d *istiostate.DestinationRule) { d.TLSMode = "DISABLE" }, false, 1},
		{"SIMPLE toward STRICT", strictMesh, func(d *istiostate.DestinationRule) { d.TLSMode = "SIMPLE" }, false, 1},
		{"ISTIO_MUTUAL toward STRICT", strictMesh, func(d *istiostate.DestinationRule) { d.TLSMode = "ISTIO_MUTUAL" }, false, 0},
		{"DISABLE toward PERMISSIVE", nil, func(d *istiostate.DestinationRule) { d.TLSMode = "DISABLE" }, false, 0},
		{"DISABLE but workload PA is PERMISSIVE", append(strictMesh, istiostate.PeerAuthentication{
			Namespace: "demo", Name: "httpbin", Selector: map[string]string{"app": "httpbin"}, Mode: "PERMISSIVE",
		}), func(d *istiostate.DestinationRule) { d.TLSMode = "DISABLE" }, false, 0},
		{"namespace STRICT over mesh PERMISSIVE", []istiostate.PeerAuthentication{
			{Namespace: "istio-system", Name: "default", Mode: "PERMISSIVE"}, {Namespace: "demo", Name: "ns", Mode: "STRICT"},
		}, func(d *istiostate.DestinationRule) { d.TLSMode = "DISABLE" }, false, 1},
		{"port-level DISABLE toward STRICT", strictMesh, func(d *istiostate.DestinationRule) {
			d.PortTLSModes = map[string]string{"8000": "DISABLE"}
		}, false, 1},
		{"port-level PERMISSIVE on the server for that port", append(strictMesh, istiostate.PeerAuthentication{
			Namespace: "demo", Name: "httpbin", Selector: map[string]string{"app": "httpbin"}, Mode: "STRICT", PortModes: map[string]string{"8000": "PERMISSIVE"},
		}), func(d *istiostate.DestinationRule) { d.PortTLSModes = map[string]string{"8000": "DISABLE"} }, false, 0},
		{"subset-level DISABLE toward STRICT", strictMesh, func(d *istiostate.DestinationRule) { d.Subsets[0].TLSMode = "DISABLE" }, false, 1},
		{"server without a sidecar doesn't enforce STRICT", strictMesh, func(d *istiostate.DestinationRule) { d.TLSMode = "DISABLE" }, true, 0},
		{"rule-level DISABLE, server PERMISSIVE on the only target port", append(strictMesh, istiostate.PeerAuthentication{
			Namespace: "demo", Name: "httpbin", Selector: map[string]string{"app": "httpbin"}, Mode: "STRICT", PortModes: map[string]string{"8000": "PERMISSIVE"},
		}), func(d *istiostate.DestinationRule) { d.TLSMode = "DISABLE" }, false, 0},
		{"wildcard *.local DISABLE toward STRICT", strictMesh, func(d *istiostate.DestinationRule) {
			d.Host = "*.local"
			d.Name = "legacy"
			d.Subsets = nil
			d.TLSMode = "DISABLE"
		}, false, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := meshed()
			if c.noSide {
				s.Core.Pods[0].Containers = []string{"app"}
			}
			st := stateOf(s)
			st.PeerAuthentications = c.pas
			c.edit(&st.DestinationRules[0])
			if got := run(t, MTLSMismatch{}, s); len(got) != c.want {
				t.Errorf("got %d findings, want %d: %+v", len(got), c.want, got)
			}
		})
	}
}

// PeerAuthentication port-level settings are keyed by the pod's port, the
// Service's targetPort, not the Service port a DestinationRule names.
func TestMTLSMismatchUsesTargetPort(t *testing.T) {
	s := meshed()
	s.Core.Services[0].Ports = []mesh.ServicePort{{Port: 80, TargetPort: "8080"}}
	st := stateOf(s)
	st.PeerAuthentications = []istiostate.PeerAuthentication{
		{Namespace: "istio-system", Name: "default", Mode: "STRICT"},
		{Namespace: "demo", Name: "httpbin", Selector: map[string]string{"app": "httpbin"}, PortModes: map[string]string{"8080": "PERMISSIVE"}},
	}
	st.DestinationRules[0].PortTLSModes = map[string]string{"80": "DISABLE"}
	if got := run(t, MTLSMismatch{}, s); len(got) != 0 {
		t.Fatalf("pod port 8080 is PERMISSIVE, so DISABLE on service port 80 works: %+v", got)
	}
	st.PeerAuthentications[1].PortModes = map[string]string{"80": "PERMISSIVE"} // keyed by the wrong port: no effect
	got := run(t, MTLSMismatch{}, s)
	if len(got) != 1 || got[0].RawEvidence["servicePorts"].([]string)[0] != "80->8080" {
		t.Fatalf("pod port 8080 is STRICT: want one finding on 80->8080, got %+v", got)
	}
}

func TestMTLSMismatchSkipsGatewaysAndExactlyNamedServices(t *testing.T) {
	s := meshed()
	s.Core.Services = append(s.Core.Services, mesh.Service{Namespace: "istio-system", Name: "ingress", Selector: map[string]string{"istio": "ingressgateway"}})
	st := stateOf(s)
	st.PeerAuthentications = []istiostate.PeerAuthentication{{Namespace: "istio-system", Name: "default", Mode: "STRICT"}}
	st.DestinationRules = append(st.DestinationRules, istiostate.DestinationRule{Namespace: "demo", Name: "to-ingress", Host: "ingress.istio-system.svc.cluster.local", TLSMode: "SIMPLE"})
	if got := run(t, MTLSMismatch{}, s); len(got) != 0 {
		t.Fatalf("PeerAuthentication doesn't govern gateway listeners: %+v", got)
	}
	// A wildcard rule doesn't apply where a rule names the host exactly.
	st.DestinationRules = []istiostate.DestinationRule{
		{Namespace: "demo", Name: "httpbin", Host: "httpbin", TLSMode: "ISTIO_MUTUAL"},
		{Namespace: "istio-system", Name: "legacy", Host: "*.local", TLSMode: "DISABLE"},
	}
	if got := run(t, MTLSMismatch{}, s); len(got) != 0 {
		t.Fatalf("httpbin is configured by its exact rule: %+v", got)
	}
}

func TestDenyAllShadow(t *testing.T) {
	allow := istiostate.AuthorizationPolicy{Namespace: "demo", Name: "allow-frontend", Action: "ALLOW", RuleCount: 1, Selector: map[string]string{"app": "httpbin"}, Targeted: true}
	cases := []struct {
		name string
		aps  []istiostate.AuthorizationPolicy
		want int
	}{
		{"empty-rule DENY in namespace shadows ALLOW", []istiostate.AuthorizationPolicy{allow, {Namespace: "demo", Name: "deny", Action: "DENY", RuleCount: 1, MatchesAll: true}}, 1},
		{"mesh-wide empty-rule DENY shadows ALLOW anywhere", []istiostate.AuthorizationPolicy{allow, {Namespace: "istio-system", Name: "deny", Action: "DENY", RuleCount: 1, MatchesAll: true}}, 1},
		{"DENY with conditions doesn't", []istiostate.AuthorizationPolicy{allow, {Namespace: "demo", Name: "deny", Action: "DENY", RuleCount: 1}}, 0},
		{"dry-run DENY doesn't", []istiostate.AuthorizationPolicy{allow, {Namespace: "demo", Name: "deny", Action: "DENY", RuleCount: 1, MatchesAll: true, DryRun: true}}, 0},
		{"DENY in another namespace doesn't", []istiostate.AuthorizationPolicy{allow, {Namespace: "other", Name: "deny", Action: "DENY", RuleCount: 1, MatchesAll: true}}, 0},
		{"disjoint selectors don't overlap", []istiostate.AuthorizationPolicy{allow, {Namespace: "demo", Name: "deny", Action: "DENY", RuleCount: 1, MatchesAll: true, Selector: map[string]string{"app": "db"}, Targeted: true}}, 0},
		{"lone deny-everything may be deliberate", []istiostate.AuthorizationPolicy{{Namespace: "demo", Name: "deny", Action: "DENY", RuleCount: 1, MatchesAll: true}}, 0},
		{"ALLOW-nothing isn't shadowed (it allows nothing)", []istiostate.AuthorizationPolicy{{Namespace: "demo", Name: "allow-nothing", Action: "ALLOW"}, {Namespace: "demo", Name: "deny", Action: "DENY", RuleCount: 1, MatchesAll: true}}, 0},
		{"root-namespace DENY with a selector applies mesh-wide", []istiostate.AuthorizationPolicy{allow, {Namespace: "istio-system", Name: "deny", Action: "DENY", RuleCount: 1, MatchesAll: true, Selector: map[string]string{"app": "httpbin"}, Targeted: true}}, 1},
		{"root-namespace ALLOW shadowed by a namespaced DENY", []istiostate.AuthorizationPolicy{{Namespace: "istio-system", Name: "allow", Action: "ALLOW", RuleCount: 1}, {Namespace: "demo", Name: "deny", Action: "DENY", RuleCount: 1, MatchesAll: true}}, 1},
		{"compatible selectors but no pod matches both", []istiostate.AuthorizationPolicy{allow, {Namespace: "demo", Name: "deny", Action: "DENY", RuleCount: 1, MatchesAll: true, Selector: map[string]string{"version": "v2"}, Targeted: true}}, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := meshed()
			stateOf(s).AuthorizationPolicies = c.aps
			if got := run(t, DenyAllShadow{}, s); len(got) != c.want {
				t.Errorf("got %d findings, want %d: %+v", len(got), c.want, got)
			}
		})
	}
}

func TestInjectionSkew(t *testing.T) {
	cases := []struct {
		name  string
		nsLbl map[string]string
		pod   mesh.Pod
		want  int
	}{
		{"labeled namespace, pod predates label", map[string]string{"istio-injection": "enabled"}, mesh.Pod{Name: "old", Phase: "Running", Containers: []string{"app"}}, 1},
		{"revision label counts", map[string]string{"istio.io/rev": "1-24"}, mesh.Pod{Name: "old", Phase: "Running", Containers: []string{"app"}}, 1},
		{"injected pod is fine", map[string]string{"istio-injection": "enabled"}, mesh.Pod{Name: "new", Phase: "Running", Containers: []string{"istio-proxy", "app"}}, 0},
		{"pod opted out", map[string]string{"istio-injection": "enabled"}, mesh.Pod{Name: "job", Phase: "Running", Containers: []string{"app"}, Labels: map[string]string{"sidecar.istio.io/inject": "false"}}, 0},
		{"finished pod ignored", map[string]string{"istio-injection": "enabled"}, mesh.Pod{Name: "done", Phase: "Succeeded", Containers: []string{"app"}}, 0},
		{"namespace not labeled", nil, mesh.Pod{Name: "old", Phase: "Running", Containers: []string{"app"}}, 0},
		{"injection explicitly disabled", map[string]string{"istio-injection": "disabled", "istio.io/rev": "1-24"}, mesh.Pod{Name: "old", Phase: "Running", Containers: []string{"app"}}, 0},
		{"ambient namespace", map[string]string{"istio-injection": "enabled", "istio.io/dataplane-mode": "ambient"}, mesh.Pod{Name: "old", Phase: "Running", Containers: []string{"app"}}, 0},
		{"pod opted out by annotation", map[string]string{"istio-injection": "enabled"}, mesh.Pod{Name: "job", Phase: "Running", Containers: []string{"app"}, InjectAnnotation: "false"}, 0},
		{"hostNetwork pod is never injected", map[string]string{"istio-injection": "enabled"}, mesh.Pod{Name: "node-agent", Phase: "Running", Containers: []string{"app"}, HostNetwork: true}, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.pod.Namespace = "shop"
			s := &mesh.MeshSnapshot{Backend: mesh.BackendIstio, Core: mesh.CoreState{
				Namespaces: []mesh.Namespace{{Name: "shop", Labels: c.nsLbl}}, Pods: []mesh.Pod{c.pod},
			}, BackendState: &istiostate.State{}}
			if got := run(t, InjectionSkew{}, s); len(got) != c.want {
				t.Errorf("got %d findings, want %d: %+v", len(got), c.want, got)
			}
		})
	}
}

// Reproduces the scenario lab: a second VirtualService for the same host is
// ignored by Istio, so its broken route is harmless and must not be reported
// as missing-subset; the conflict itself is the finding.
func TestHostConflict(t *testing.T) {
	s := fixture()
	st := stateOf(s)
	st.VirtualServices = []istiostate.VirtualService{
		{Namespace: "demo", Name: "httpbin", CreatedAt: "2026-01-01T00:00:00Z", Hosts: []string{"httpbin"},
			Destinations: []istiostate.Destination{{Host: "httpbin", Subset: "v1"}}},
		{Namespace: "demo", Name: "httpbin-canary", CreatedAt: "2026-02-01T00:00:00Z", Hosts: []string{"httpbin.demo.svc.cluster.local"},
			Destinations: []istiostate.Destination{{Host: "httpbin", Subset: "v2"}}},
	}
	got := run(t, HostConflict{}, s)
	if len(got) != 1 || got[0].Resource.Name != "httpbin-canary" || got[0].RelatedRefs[0].Name != "httpbin" {
		t.Fatalf("want the newer VirtualService reported as ignored in favor of the older: %+v", got)
	}
	if ms := run(t, MissingSubset{}, s); len(ms) != 0 {
		t.Errorf("missing-subset reported a VirtualService Istio ignores: %+v", ms)
	}

	// Gateway-bound VirtualServices are merged by Istio, not conflicting.
	st.VirtualServices[1].Gateways = []string{"demo/web"}
	if got := run(t, HostConflict{}, s); len(got) != 0 {
		t.Errorf("gateway-only VirtualService isn't a mesh conflict: %+v", got)
	}
	// Different exportTo, or different namespaces: each applies to some
	// clients, so it isn't a conflict.
	st.VirtualServices[1].ExportTo = []string{"."}
	if got := run(t, HostConflict{}, s); len(got) != 0 {
		t.Errorf("private vs public VirtualService: %+v", got)
	}
	st.VirtualServices[1].ExportTo = nil
	st.VirtualServices[1].Namespace = "team-b"
	st.VirtualServices[1].Hosts = []string{"httpbin.demo.svc.cluster.local"}
	if got := run(t, HostConflict{}, s); len(got) != 0 {
		t.Errorf("VirtualServices in different namespaces: %+v", got)
	}
	st.VirtualServices[1].Namespace = "demo"
	// Different hosts don't conflict.
	st.VirtualServices[1].Gateways = nil
	st.VirtualServices[1].Hosts = []string{"reviews"}
	if got := run(t, HostConflict{}, s); len(got) != 0 {
		t.Errorf("different hosts: %+v", got)
	}
	// ...and then its broken route is live again, so missing-subset applies.
	if ms := run(t, MissingSubset{}, s); len(ms) != 1 {
		t.Errorf("an applied VirtualService with an undefined subset must be reported: %+v", ms)
	}
}

func TestInjectionSkewFlagsMissingRevision(t *testing.T) {
	s := &mesh.MeshSnapshot{Backend: mesh.BackendIstio, Core: mesh.CoreState{
		Namespaces: []mesh.Namespace{{Name: "shop", Labels: map[string]string{"istio.io/rev": "canary"}}},
		Pods: []mesh.Pod{
			{Namespace: "shop", Name: "old", Phase: "Running", Containers: []string{"app"}},
			{Namespace: "istio-system", Name: "istiod-1", Phase: "Running", Labels: map[string]string{"app": "istiod", "istio.io/rev": "default"}},
		},
	}, BackendState: &istiostate.State{}}
	got := run(t, InjectionSkew{}, s)
	if len(got) != 1 || got[0].RawEvidence["revisionFound"] != false {
		t.Fatalf("restarting won't help without a canary istiod: %+v", got)
	}
	s.Core.Pods[1].Labels["istio.io/rev"] = "canary"
	if got := run(t, InjectionSkew{}, s); len(got) != 1 || got[0].RawEvidence["revisionFound"] != nil {
		t.Fatalf("revision running: plain restart advice expected: %+v", got)
	}
}
