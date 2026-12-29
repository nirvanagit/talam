package istio

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nirvanagit/talam/internal/istiostate"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// tcpMesh is meshed() with httpbin also serving a TCP port: Service port
// 8000 (http) -> 80 and 9000 (tcp-legacy) -> 9000.
func tcpMesh() *mesh.MeshSnapshot {
	s := meshed()
	s.Core.Services[0].Ports = []mesh.ServicePort{
		{Port: 8000, TargetPort: "80", Name: "http"},
		{Port: 9000, TargetPort: "9000", Name: "tcp-legacy"},
	}
	return s
}

func paths() istiostate.AuthzRule {
	return istiostate.AuthzRule{HTTPOnly: []string{"to.operation.paths"}, To: []istiostate.PortCondition{{}}}
}

func TestHTTPRuleOnTCP(t *testing.T) {
	deny := func(r ...istiostate.AuthzRule) istiostate.AuthorizationPolicy {
		return istiostate.AuthorizationPolicy{Namespace: "demo", Name: "deny-admin", Action: "DENY", RuleCount: len(r), Rules: r}
	}
	with := func(r istiostate.AuthzRule, edit func(*istiostate.AuthzRule)) istiostate.AuthzRule {
		edit(&r)
		return r
	}
	cases := []struct {
		name string
		aps  []istiostate.AuthorizationPolicy
		svc  func(*mesh.Service)
		want int
	}{
		{"DENY on paths only", []istiostate.AuthorizationPolicy{deny(paths())}, nil, 1},
		{"DENY on a header only", []istiostate.AuthorizationPolicy{deny(istiostate.AuthzRule{HTTPOnly: []string{"when request.headers[x-user]"}})}, nil, 1},
		{"DENY on requestPrincipals only", []istiostate.AuthorizationPolicy{deny(istiostate.AuthzRule{HTTPOnly: []string{"from.source.requestPrincipals"}, FromTCP: [][]string{{}}})}, nil, 1},
		{"DENY limited to the HTTP port", []istiostate.AuthorizationPolicy{deny(with(paths(), func(r *istiostate.AuthzRule) {
			r.To[0].Ports = []string{"80"}
		}))}, nil, 0},
		{"DENY excluding the TCP port", []istiostate.AuthorizationPolicy{deny(with(paths(), func(r *istiostate.AuthzRule) {
			r.To[0].NotPorts = []string{"9000"}
		}))}, nil, 0},
		{"DENY limited by when destination.port", []istiostate.AuthorizationPolicy{deny(with(paths(), func(r *istiostate.AuthzRule) {
			r.WhenPort = istiostate.PortCondition{Ports: []string{"80"}}
		}))}, nil, 0},
		{"DENY that also names the TCP port", []istiostate.AuthorizationPolicy{deny(with(paths(), func(r *istiostate.AuthzRule) {
			r.To[0].Ports = []string{"80", "9000"}
		}))}, nil, 1},
		{"DENY narrowed by a TCP-capable source", []istiostate.AuthorizationPolicy{deny(with(paths(), func(r *istiostate.AuthzRule) {
			r.FromTCP = [][]string{{"from.source.namespaces"}}
		}))}, nil, 1},
		{"DENY narrowed by a TCP-capable when", []istiostate.AuthorizationPolicy{deny(with(paths(), func(r *istiostate.AuthzRule) {
			r.WhenTCP = []string{"source.namespace"}
		}))}, nil, 1},
		{"DENY where one of two sources is HTTP-only", []istiostate.AuthorizationPolicy{deny(with(paths(), func(r *istiostate.AuthzRule) {
			r.FromTCP = [][]string{{"from.source.namespaces"}, {}}
		}))}, nil, 1},
		{"DENY where one to[] entry is port-limited and the other isn't", []istiostate.AuthorizationPolicy{deny(with(paths(), func(r *istiostate.AuthzRule) {
			r.To = []istiostate.PortCondition{{Ports: []string{"80"}}, {}}
		}))}, nil, 1},
		{"DENY without HTTP-only attributes", []istiostate.AuthorizationPolicy{deny(istiostate.AuthzRule{FromTCP: [][]string{{"from.source.namespaces"}}})}, nil, 0},
		{"dry-run DENY", []istiostate.AuthorizationPolicy{func() istiostate.AuthorizationPolicy { p := deny(paths()); p.DryRun = true; return p }()}, nil, 0},
		{"AUDIT", []istiostate.AuthorizationPolicy{func() istiostate.AuthorizationPolicy { p := deny(paths()); p.Action = "AUDIT"; return p }()}, nil, 0},
		{"DENY in another namespace", []istiostate.AuthorizationPolicy{func() istiostate.AuthorizationPolicy { p := deny(paths()); p.Namespace = "other"; return p }()}, nil, 0},
		{"root-namespace DENY with a selector", []istiostate.AuthorizationPolicy{func() istiostate.AuthorizationPolicy {
			p := deny(paths())
			p.Namespace, p.Selector, p.Targeted = "istio-system", map[string]string{"app": "httpbin"}, true
			return p
		}()}, nil, 1},
		{"only HTTP and sniffed ports", []istiostate.AuthorizationPolicy{deny(paths())}, func(s *mesh.Service) {
			s.Ports = []mesh.ServicePort{{Port: 8000, TargetPort: "80", Name: "http"}, {Port: 9000, TargetPort: "9000"}}
		}, 0},
		{"appProtocol tcp wins over an http name", []istiostate.AuthorizationPolicy{deny(paths())}, func(s *mesh.Service) {
			s.Ports = []mesh.ServicePort{{Port: 9000, TargetPort: "9000", Name: "http-legacy", AppProtocol: "tcp"}}
		}, 1},
		{"appProtocol http wins over a tcp name", []istiostate.AuthorizationPolicy{deny(paths())}, func(s *mesh.Service) {
			s.Ports = []mesh.ServicePort{{Port: 9000, TargetPort: "9000", Name: "tcp-legacy", AppProtocol: "http"}}
		}, 0},
		{"https is served over TCP", []istiostate.AuthorizationPolicy{deny(paths())}, func(s *mesh.Service) {
			s.Ports = []mesh.ServicePort{{Port: 443, TargetPort: "8443", Name: "https"}}
		}, 1},
		{"grpc-web is HTTP", []istiostate.AuthorizationPolicy{deny(paths())}, func(s *mesh.Service) {
			s.Ports = []mesh.ServicePort{{Port: 9000, TargetPort: "9000", Name: "grpc-web-api"}}
		}, 0},
		{"unnamed well-known MySQL port is TCP", []istiostate.AuthorizationPolicy{deny(paths())}, func(s *mesh.Service) {
			s.Ports = []mesh.ServicePort{{Port: 3306, TargetPort: "3306"}}
		}, 1},
		{"UDP isn't proxied", []istiostate.AuthorizationPolicy{deny(paths())}, func(s *mesh.Service) {
			s.Ports = []mesh.ServicePort{{Port: 9000, TargetPort: "9000", Name: "tcp-x", Protocol: "UDP"}}
		}, 0},
		{"pod port declared TCP by one Service and HTTP by another", []istiostate.AuthorizationPolicy{deny(paths())}, func(s *mesh.Service) {
			s.Ports = append(s.Ports, mesh.ServicePort{Port: 9001, TargetPort: "9000", Name: "http-alt"})
		}, 0},

		{"ALLOW with methods only", []istiostate.AuthorizationPolicy{{Namespace: "demo", Name: "allow-get", Action: "ALLOW", RuleCount: 1,
			Rules: []istiostate.AuthzRule{{HTTPOnly: []string{"to.operation.methods"}, FromTCP: [][]string{{"from.source.namespaces"}}, To: []istiostate.PortCondition{{}}}}}}, nil, 1},
		{"ALLOW with methods, plus a TCP rule", []istiostate.AuthorizationPolicy{{Namespace: "demo", Name: "allow-get", Action: "ALLOW", RuleCount: 2,
			Rules: []istiostate.AuthzRule{{HTTPOnly: []string{"to.operation.methods"}, To: []istiostate.PortCondition{{}}}, {FromTCP: [][]string{{"from.source.namespaces"}}}}}}, nil, 0},
		{"ALLOW with methods, plus another policy's TCP rule", []istiostate.AuthorizationPolicy{
			{Namespace: "demo", Name: "allow-get", RuleCount: 1, Rules: []istiostate.AuthzRule{{HTTPOnly: []string{"to.operation.methods"}}}},
			{Namespace: "demo", Name: "allow-tcp", RuleCount: 1, Rules: []istiostate.AuthzRule{{To: []istiostate.PortCondition{{Ports: []string{"9000"}}}}}},
		}, nil, 0},
		{"ALLOW with methods limited to the HTTP port", []istiostate.AuthorizationPolicy{{Namespace: "demo", Name: "allow-get", RuleCount: 1,
			Rules: []istiostate.AuthzRule{{HTTPOnly: []string{"to.operation.methods"}, To: []istiostate.PortCondition{{Ports: []string{"80"}}}}}}}, nil, 0},
		{"ALLOW whose TCP rule is for another port", []istiostate.AuthorizationPolicy{{Namespace: "demo", Name: "allow-get", RuleCount: 2,
			Rules: []istiostate.AuthzRule{{HTTPOnly: []string{"to.operation.methods"}}, {To: []istiostate.PortCondition{{Ports: []string{"80"}}}}}}}, nil, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := tcpMesh()
			if c.svc != nil {
				c.svc(&s.Core.Services[0])
			}
			stateOf(s).AuthorizationPolicies = c.aps
			got := run(t, HTTPRuleOnTCP{}, s)
			if len(got) != c.want {
				t.Fatalf("got %d findings, want %d: %+v", len(got), c.want, got)
			}
		})
	}
}

func TestHTTPRuleOnTCPEvidenceAndSeverity(t *testing.T) {
	s := tcpMesh()
	stateOf(s).AuthorizationPolicies = []istiostate.AuthorizationPolicy{
		{Namespace: "demo", Name: "deny-admin", Action: "DENY", RuleCount: 1, Rules: []istiostate.AuthzRule{paths()}},
		{Namespace: "demo", Name: "allow-get", RuleCount: 1, Rules: []istiostate.AuthzRule{{HTTPOnly: []string{"to.operation.methods"}}}},
	}
	got := run(t, HTTPRuleOnTCP{}, s)
	if len(got) != 2 {
		t.Fatalf("want one finding per policy: %+v", got)
	}
	d, a := got[0], got[1]
	if d.Severity != mesh.SeverityCritical || a.Severity != mesh.SeverityWarning {
		t.Errorf("DENY is Critical, ALLOW Warning: %s, %s", d.Severity, a.Severity)
	}
	if ports := d.RawEvidence["tcpPorts"].([]string); len(ports) != 1 || ports[0] != "demo/httpbin 9000->9000 (TCP)" {
		t.Errorf("tcpPorts = %v", ports)
	}
	if pods := d.RawEvidence["affectedPods"].([]string); len(pods) != 1 || pods[0] != "demo/httpbin-v1" {
		t.Errorf("affectedPods = %v (the gateway must be skipped)", pods)
	}
	if d.RelatedRefs[0] != (mesh.ResourceRef{Kind: "Service", Namespace: "demo", Name: "httpbin"}) {
		t.Errorf("related = %+v", d.RelatedRefs)
	}
}

// A named targetPort resolves per pod through its container ports.
func TestHTTPRuleOnTCPResolvesNamedTargetPort(t *testing.T) {
	s := tcpMesh()
	s.Core.Services[0].Ports[1].TargetPort = "legacy"
	s.Core.Pods[0].NamedPorts = map[string]int32{"legacy": 7000}
	r := paths()
	r.To[0].Ports = []string{"9000"}
	stateOf(s).AuthorizationPolicies = []istiostate.AuthorizationPolicy{{Namespace: "demo", Name: "deny", Action: "DENY", RuleCount: 1, Rules: []istiostate.AuthzRule{r}}}
	if got := run(t, HTTPRuleOnTCP{}, s); len(got) != 0 {
		t.Fatalf("the pod port is 7000, which the rule leaves out: %+v", got)
	}
	r.To[0].Ports = []string{"7000"}
	if got := run(t, HTTPRuleOnTCP{}, s); len(got) != 1 {
		t.Fatalf("the rule covers pod port 7000: %+v", got)
	}
	s.Core.Pods[0].NamedPorts = nil
	if got := run(t, HTTPRuleOnTCP{}, s); len(got) != 0 {
		t.Fatalf("a pod without the named port gets no traffic on it: %+v", got)
	}
}

func TestIstioProtocol(t *testing.T) {
	cases := map[mesh.ServicePort]string{
		{Name: "http"}:          "HTTP",
		{Name: "HTTP2-x"}:       "HTTP2",
		{Name: "grpc-web"}:      "GRPC-Web",
		{Name: "grpc"}:          "GRPC",
		{Name: "tcp-db"}:        "TCP",
		{Name: "redis"}:         "Redis",
		{Name: "web"}:           "",
		{Name: "", Port: 27017}: "TCP",
		{Name: "http", AppProtocol: "kubernetes.io/h2c"}: "HTTP2",
		{Name: "tcp", AppProtocol: "kubernetes.io/wss"}:  "HTTPS",
		{Name: "tcp", Protocol: "UDP"}:                   "UDP",
	}
	for sp, want := range cases {
		if got := istioProtocol(sp); got != want {
			t.Errorf("istioProtocol(%+v) = %q, want %q", sp, got, want)
		}
	}
}

// readyMesh: Service api with one sidecar pod per version, created long
// ago and ready, a rule with subsets v1 and v2, and a route to v2.
func readyMesh(now time.Time) *mesh.MeshSnapshot {
	long := now.Add(-48 * time.Hour).Format(time.RFC3339)
	pod := func(name, version string) mesh.Pod {
		return mesh.Pod{Namespace: "shop", Name: name, Phase: "Running", Ready: true, Containers: []string{"istio-proxy", "api"},
			Labels: map[string]string{"app": "api", "version": version}, CreatedAt: long, StartedAt: long, ReadyChangedAt: long}
	}
	return &mesh.MeshSnapshot{
		Backend: mesh.BackendIstio, Cluster: "test", CollectedAt: now,
		Core: mesh.CoreState{
			Services: []mesh.Service{{Namespace: "shop", Name: "api", Selector: map[string]string{"app": "api"}}},
			Pods:     []mesh.Pod{pod("api-v1-a", "v1"), pod("api-v2-a", "v2")},
		},
		BackendState: &istiostate.State{
			DestinationRules: []istiostate.DestinationRule{{Namespace: "shop", Name: "api", Host: "api", Subsets: []istiostate.Subset{
				{Name: "v1", Labels: map[string]string{"version": "v1"}}, {Name: "v2", Labels: map[string]string{"version": "v2"}},
			}}},
			VirtualServices: []istiostate.VirtualService{{Namespace: "shop", Name: "api", Hosts: []string{"api"},
				Destinations: []istiostate.Destination{{Host: "api", Subset: "v1"}, {Host: "api", Subset: "v2"}}}},
		},
	}
}

func TestNoReadyEndpoints(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) string { return now.Add(-d).Format(time.RFC3339) }
	notReady := func(p *mesh.Pod, since time.Duration) {
		p.Ready = false
		p.ReadyChangedAt = ago(since)
	}
	cases := []struct {
		name     string
		edit     func(*mesh.MeshSnapshot)
		wantKind string // "" for no finding
	}{
		{"healthy", func(*mesh.MeshSnapshot) {}, ""},
		{"routed subset not ready for 11m", func(s *mesh.MeshSnapshot) { notReady(&s.Core.Pods[1], 11*time.Minute) }, "DestinationRule"},
		{"routed subset not ready for 5m (rollout, first deploy or a blip)", func(s *mesh.MeshSnapshot) { notReady(&s.Core.Pods[1], 5*time.Minute) }, ""},
		{"subset not routed to", func(s *mesh.MeshSnapshot) {
			notReady(&s.Core.Pods[1], time.Hour)
			stateOf(s).VirtualServices[0].Destinations = stateOf(s).VirtualServices[0].Destinations[:1]
		}, ""},
		{"a new pod is Pending next to the stuck one", func(s *mesh.MeshSnapshot) {
			notReady(&s.Core.Pods[1], time.Hour)
			p := s.Core.Pods[1]
			p.Name, p.Phase, p.ReadyChangedAt, p.StartedAt, p.CreatedAt = "api-v2-b", "Pending", "", "", ago(time.Minute)
			s.Core.Pods = append(s.Core.Pods, p)
		}, ""},
		{"a pod Pending for 3h next to one not ready for 3h", func(s *mesh.MeshSnapshot) {
			notReady(&s.Core.Pods[1], 3*time.Hour)
			p := s.Core.Pods[1]
			p.Name, p.Phase, p.ReadyChangedAt, p.StartedAt, p.CreatedAt = "api-v2-b", "Pending", "", "", ago(3*time.Hour)
			s.Core.Pods = append(s.Core.Pods, p)
		}, "DestinationRule"},
		{"the subset's only pod Pending for 3h", func(s *mesh.MeshSnapshot) {
			p := &s.Core.Pods[1]
			p.Ready, p.Phase, p.ReadyChangedAt, p.StartedAt, p.CreatedAt = false, "Pending", "", "", ago(3*time.Hour)
		}, "DestinationRule"},
		{"every pod Pending for 3h", func(s *mesh.MeshSnapshot) {
			for i := range s.Core.Pods {
				p := &s.Core.Pods[i]
				p.Ready, p.Phase, p.ReadyChangedAt, p.StartedAt, p.CreatedAt = false, "Pending", "", "", ago(3*time.Hour)
			}
		}, "Service"},
		{"a Pending pod created 5m ago is still starting", func(s *mesh.MeshSnapshot) {
			p := &s.Core.Pods[1]
			p.Ready, p.Phase, p.ReadyChangedAt, p.StartedAt, p.CreatedAt = false, "Pending", "", "", ago(5*time.Minute)
		}, ""},
		{"a stuck rollout next to a ready old pod", func(s *mesh.MeshSnapshot) {
			p := s.Core.Pods[1]
			p.Name = "api-v2-new"
			notReady(&p, time.Hour)
			s.Core.Pods = append(s.Core.Pods, p)
		}, ""},
		{"only a terminating pod is left, not ready", func(s *mesh.MeshSnapshot) {
			notReady(&s.Core.Pods[1], time.Hour)
			s.Core.Pods[1].Terminating = true
		}, ""},
		{"Recreate rollout: old pod terminating, new one starting", func(s *mesh.MeshSnapshot) {
			notReady(&s.Core.Pods[1], time.Hour)
			s.Core.Pods[1].Terminating = true
			p := s.Core.Pods[1]
			p.Name, p.Terminating, p.ReadyChangedAt, p.StartedAt, p.CreatedAt = "api-v2-new", false, ago(time.Minute), ago(time.Minute), ago(time.Minute)
			s.Core.Pods = append(s.Core.Pods, p)
		}, ""},
		{"timing unknown", func(s *mesh.MeshSnapshot) {
			notReady(&s.Core.Pods[1], time.Hour)
			s.Core.Pods[1].ReadyChangedAt, s.Core.Pods[1].StartedAt, s.Core.Pods[1].CreatedAt = "", "", ""
		}, ""},
		{"falls back to the start time", func(s *mesh.MeshSnapshot) {
			notReady(&s.Core.Pods[1], time.Hour)
			s.Core.Pods[1].ReadyChangedAt = ""
		}, "DestinationRule"},
		{"whole Service down: one Service finding, no subset finding", func(s *mesh.MeshSnapshot) {
			notReady(&s.Core.Pods[0], time.Hour)
			notReady(&s.Core.Pods[1], 20*time.Minute)
		}, "Service"},
		{"Service down outside the mesh", func(s *mesh.MeshSnapshot) {
			notReady(&s.Core.Pods[0], time.Hour)
			notReady(&s.Core.Pods[1], time.Hour)
			for i := range s.Core.Pods {
				s.Core.Pods[i].Containers = []string{"api"}
			}
			stateOf(s).DestinationRules, stateOf(s).VirtualServices = nil, nil
		}, ""},
		{"two rules define the routed subset: reported once", func(s *mesh.MeshSnapshot) {
			notReady(&s.Core.Pods[1], time.Hour)
			dr := stateOf(s).DestinationRules[0]
			dr.Namespace, dr.Name, dr.Host = "web", "api-from-web", "api.shop.svc.cluster.local"
			stateOf(s).DestinationRules = append(stateOf(s).DestinationRules, dr)
		}, "DestinationRule"},
		{"Service down, no sidecar but routed by Istio config", func(s *mesh.MeshSnapshot) {
			notReady(&s.Core.Pods[0], time.Hour)
			notReady(&s.Core.Pods[1], time.Hour)
			for i := range s.Core.Pods {
				s.Core.Pods[i].Containers = []string{"api"}
			}
		}, "Service"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := readyMesh(now)
			c.edit(s)
			got := run(t, NoReadyEndpoints{}, s)
			if c.wantKind == "" {
				if len(got) != 0 {
					t.Fatalf("want no finding: %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].Resource.Kind != c.wantKind {
				t.Fatalf("want one %s finding: %+v", c.wantKind, got)
			}
		})
	}
}

func TestNoReadyEndpointsSubsetEvidence(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	s := readyMesh(now)
	s.Core.Pods[1].Ready = false
	s.Core.Pods[1].ReadyChangedAt = now.Add(-15 * time.Minute).Format(time.RFC3339)
	got := run(t, NoReadyEndpoints{}, s)
	if len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	f := got[0]
	if subs := f.RawEvidence["subsets"].([]string); len(subs) != 1 || subs[0] != "v2" {
		t.Errorf("subsets = %v", subs)
	}
	if f.RawEvidence["notReadySince"] != "2026-12-28T11:45:00Z" || f.RawEvidence["graceSeconds"] != 600 {
		t.Errorf("evidence = %+v", f.RawEvidence)
	}
	if len(f.RelatedRefs) != 2 || f.RelatedRefs[1] != (mesh.ResourceRef{Kind: "VirtualService", Namespace: "shop", Name: "api"}) {
		t.Errorf("related = %+v", f.RelatedRefs)
	}
	if got := run(t, NoReadyEndpoints{Grace: 20 * time.Minute}, s); len(got) != 0 {
		t.Errorf("a longer grace period must hold it back: %+v", got)
	}
}

// A Service's named targetPort is resolved per pod for PeerAuthentication
// port-level settings.
func TestMTLSMismatchResolvesNamedTargetPort(t *testing.T) {
	s := meshed()
	s.Core.Services[0].Ports = []mesh.ServicePort{{Port: 80, TargetPort: "http", Name: "http"}}
	s.Core.Pods[0].NamedPorts = map[string]int32{"http": 8080}
	st := stateOf(s)
	st.PeerAuthentications = []istiostate.PeerAuthentication{
		{Namespace: "istio-system", Name: "default", Mode: "STRICT"},
		{Namespace: "demo", Name: "httpbin", Selector: map[string]string{"app": "httpbin"}, PortModes: map[string]string{"8080": "PERMISSIVE"}},
	}
	st.DestinationRules[0].TLSMode = "DISABLE"
	if got := run(t, MTLSMismatch{}, s); len(got) != 0 {
		t.Fatalf("targetPort http is pod port 8080, which is PERMISSIVE: %+v", got)
	}
	s.Core.Pods[0].NamedPorts = map[string]int32{"http": 9090}
	got := run(t, MTLSMismatch{}, s)
	if len(got) != 1 || got[0].RawEvidence["servicePorts"].([]string)[0] != "80->http" {
		t.Fatalf("pod port 9090 is STRICT: %+v", got)
	}
	s.Core.Pods[0].NamedPorts = nil
	if got := run(t, MTLSMismatch{}, s); len(got) != 0 {
		t.Fatalf("a pod without the named port gets no traffic on it: %+v", got)
	}
}

// istiod's MergeSubsetTrafficPolicy: a subset's port-level settings win,
// and a matching port-level entry replaces TLS even when it sets none.
func TestMTLSMismatchPortLevelPrecedence(t *testing.T) {
	cases := []struct {
		name    string
		edit    func(*istiostate.DestinationRule)
		want    int
		setting string
	}{
		{"subset port-level DISABLE", func(d *istiostate.DestinationRule) {
			d.Subsets[0].PortTLSModes = map[string]string{"8000": "DISABLE"}
		}, 1, "subsets[v1].trafficPolicy.portLevelSettings[port 8000].tls"},
		{"subset port-level entry without TLS resets the subset's DISABLE", func(d *istiostate.DestinationRule) {
			d.Subsets[0].TLSMode = "DISABLE"
			d.Subsets[0].PortTLSModes = map[string]string{"8000": ""}
		}, 0, ""},
		{"subset port-level entry for another port", func(d *istiostate.DestinationRule) {
			d.Subsets[0].TLSMode = "DISABLE"
			d.Subsets[0].PortTLSModes = map[string]string{"9999": "ISTIO_MUTUAL"}
		}, 1, "subsets[v1].trafficPolicy.tls"},
		{"rule port-level entry without TLS resets the rule's DISABLE", func(d *istiostate.DestinationRule) {
			d.TLSMode = "DISABLE"
			d.PortTLSModes = map[string]string{"8000": ""}
		}, 0, ""},
		{"subset port-level ISTIO_MUTUAL over rule DISABLE", func(d *istiostate.DestinationRule) {
			d.PortTLSModes = map[string]string{"8000": "DISABLE"}
			d.Subsets[0].PortTLSModes = map[string]string{"8000": "ISTIO_MUTUAL"}
		}, 1, "trafficPolicy.portLevelSettings[port 8000].tls"}, // the rule's own cluster still disables it
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := meshed()
			st := stateOf(s)
			st.PeerAuthentications = []istiostate.PeerAuthentication{{Namespace: "istio-system", Name: "default", Mode: "STRICT"}}
			c.edit(&st.DestinationRules[0])
			got := run(t, MTLSMismatch{}, s)
			if len(got) != c.want {
				t.Fatalf("got %d findings, want %d: %+v", len(got), c.want, got)
			}
			if c.want == 1 && got[0].RawEvidence["setting"] != c.setting {
				t.Errorf("setting = %v, want %s", got[0].RawEvidence["setting"], c.setting)
			}
		})
	}
}

// Of two wildcard rules matching a Service, istiod applies the longer.
func TestMTLSMismatchMostSpecificWildcard(t *testing.T) {
	s := meshed()
	st := stateOf(s)
	st.PeerAuthentications = []istiostate.PeerAuthentication{{Namespace: "istio-system", Name: "default", Mode: "STRICT"}}
	st.DestinationRules = []istiostate.DestinationRule{
		{Namespace: "istio-system", Name: "legacy", Host: "*.local", TLSMode: "DISABLE"},
		{Namespace: "istio-system", Name: "demo-ns", Host: "*.demo.svc.cluster.local", TLSMode: "ISTIO_MUTUAL"},
	}
	if got := run(t, MTLSMismatch{}, s); len(got) != 0 {
		t.Fatalf("*.demo.svc.cluster.local is more specific than *.local: %+v", got)
	}
	st.DestinationRules[0].TLSMode, st.DestinationRules[1].TLSMode = "ISTIO_MUTUAL", "DISABLE"
	got := run(t, MTLSMismatch{}, s)
	if len(got) != 1 || got[0].Resource.Name != "demo-ns" {
		t.Fatalf("want the more specific wildcard reported: %+v", got)
	}
}

// missing-subset follows istiod's choice of rule: exportTo, workload
// selectors, wildcard hosts and merging.
func TestMissingSubsetRuleSelection(t *testing.T) {
	type dr = istiostate.DestinationRule
	v1 := []istiostate.Subset{{Name: "v1", Labels: map[string]string{"version": "v1"}}}
	cases := []struct {
		name     string
		rules    []dr
		clients  []mesh.Pod // sidecar pods in web
		affected int        // 0: no finding
	}{
		{"service namespace rule exported everywhere", []dr{{Namespace: "demo", Name: "httpbin", Host: "httpbin", Subsets: v1}}, nil, 0},
		{"service namespace rule private to demo", []dr{{Namespace: "demo", Name: "httpbin", Host: "httpbin", Subsets: v1, ExportTo: []string{"."}}}, nil, 1},
		{"service namespace rule exported to web by name", []dr{{Namespace: "demo", Name: "httpbin", Host: "httpbin", Subsets: v1, ExportTo: []string{"web"}}}, nil, 0},
		{"root namespace rule exported everywhere", []dr{{Namespace: "istio-system", Name: "httpbin", Host: "httpbin.demo.svc.cluster.local", Subsets: v1}}, nil, 0},
		{"client namespace rule exported elsewhere doesn't shadow", []dr{
			{Namespace: "demo", Name: "httpbin", Host: "httpbin", Subsets: v1},
			{Namespace: "web", Name: "pool", Host: "httpbin.demo.svc.cluster.local", ExportTo: []string{"other"}},
		}, nil, 0},
		{"client namespace wildcard rule shadows the exact one", []dr{
			{Namespace: "demo", Name: "httpbin", Host: "httpbin", Subsets: v1},
			{Namespace: "web", Name: "all-pools", Host: "*.svc.cluster.local"},
		}, nil, 1},
		{"client namespace exact rule beats its wildcard rule", []dr{
			{Namespace: "web", Name: "all-pools", Host: "*.svc.cluster.local"},
			{Namespace: "web", Name: "httpbin", Host: "httpbin.demo.svc.cluster.local", Subsets: v1},
		}, nil, 0},
		{"selector rule in the client namespace applies to the clients it selects", []dr{
			{Namespace: "demo", Name: "httpbin", Host: "httpbin", Subsets: v1},
			{Namespace: "web", Name: "batch-pool", Host: "httpbin.demo.svc.cluster.local", WorkloadSelector: map[string]string{"app": "batch"}, Subsets: v1},
		}, []mesh.Pod{{Name: "batch", Labels: map[string]string{"app": "batch"}}}, 0},
		{"selector rule without the subset breaks only the clients it selects", []dr{
			{Namespace: "web", Name: "catch-all", Host: "httpbin.demo.svc.cluster.local", Subsets: v1},
			{Namespace: "web", Name: "batch-pool", Host: "httpbin.demo.svc.cluster.local", WorkloadSelector: map[string]string{"app": "batch"}},
		}, []mesh.Pod{{Name: "batch", Labels: map[string]string{"app": "batch"}}, {Name: "front", Labels: map[string]string{"app": "front"}}}, 1},
		{"selector-only rule in the client namespace leaves other clients with no rule", []dr{
			{Namespace: "demo", Name: "httpbin", Host: "httpbin", Subsets: v1},
			{Namespace: "web", Name: "batch-pool", Host: "httpbin.demo.svc.cluster.local", WorkloadSelector: map[string]string{"app": "batch"}, Subsets: v1},
		}, []mesh.Pod{{Name: "batch", Labels: map[string]string{"app": "batch"}}, {Name: "front", Labels: map[string]string{"app": "front"}}}, 1},
		{"rules in one namespace with the same exportTo merge", []dr{
			{Namespace: "web", Name: "a", Host: "httpbin.demo.svc.cluster.local", CreatedAt: "2026-01-01T00:00:00Z"},
			{Namespace: "web", Name: "b", Host: "httpbin.demo.svc.cluster.local", CreatedAt: "2026-01-02T00:00:00Z", Subsets: v1},
		}, nil, 0},
		{"rules with different exportTo stay apart, and the last one applies", []dr{
			{Namespace: "demo", Name: "a", Host: "httpbin", CreatedAt: "2026-01-01T00:00:00Z", Subsets: v1},
			{Namespace: "demo", Name: "b", Host: "httpbin", CreatedAt: "2026-01-02T00:00:00Z", ExportTo: []string{"web"}},
		}, nil, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := fixture()
			for _, p := range c.clients {
				p.Namespace, p.Phase, p.Containers = "web", "Running", []string{"istio-proxy", "app"}
				s.Core.Pods = append(s.Core.Pods, p)
			}
			st := stateOf(s)
			st.DestinationRules = c.rules
			st.VirtualServices = []istiostate.VirtualService{{Namespace: "web", Name: "to-httpbin", Hosts: []string{"httpbin.demo.svc.cluster.local"},
				Destinations: []istiostate.Destination{{Host: "httpbin.demo.svc.cluster.local", Subset: "v1"}}}}
			got := run(t, MissingSubset{}, s)
			if c.affected == 0 {
				if len(got) != 0 {
					t.Fatalf("want no finding: %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].RawEvidence["clientsWithThisRouteCount"] != c.affected {
				t.Fatalf("want one finding with %d affected clients: %+v", c.affected, got)
			}
		})
	}
}

// A wildcard rule outside the root namespace reaches Services in its own
// namespace, and other hosts only for sidecar clients in its namespace.
func TestMTLSMismatchWildcardNamespaceScope(t *testing.T) {
	s := meshed()
	st := stateOf(s)
	st.PeerAuthentications = []istiostate.PeerAuthentication{{Namespace: "istio-system", Name: "default", Mode: "STRICT"}}
	st.DestinationRules = []istiostate.DestinationRule{{Namespace: "team", Name: "legacy", Host: "*.svc.cluster.local", TLSMode: "DISABLE"}}
	if got := run(t, MTLSMismatch{}, s); len(got) != 0 {
		t.Fatalf("no client in team uses it, and httpbin isn't in team: %+v", got)
	}
	s.Core.Pods = append(s.Core.Pods, mesh.Pod{Namespace: "team", Name: "caller", Phase: "Running", Containers: []string{"istio-proxy", "app"}})
	if got := run(t, MTLSMismatch{}, s); len(got) != 1 {
		t.Fatalf("team's sidecar calls httpbin with mTLS disabled: %+v", got)
	}
	st.DestinationRules[0].ExportTo = []string{"demo"}
	if got := run(t, MTLSMismatch{}, s); len(got) != 0 {
		t.Fatalf("exported only to demo, so team's own clients don't use it: %+v", got)
	}
}

// A DENY rule that keeps a TCP condition once its HTTP values are dropped
// still refuses every TCP connection matching it: Warning, with what's left.
func TestHTTPRuleOnTCPSourceScopedDeny(t *testing.T) {
	s := tcpMesh()
	r := paths()
	r.FromTCP = [][]string{{"from.source.notNamespaces"}}
	stateOf(s).AuthorizationPolicies = []istiostate.AuthorizationPolicy{{Namespace: "demo", Name: "deny-admin-outside", Action: "DENY", RuleCount: 1, Rules: []istiostate.AuthzRule{r}}}
	got := run(t, HTTPRuleOnTCP{}, s)
	if len(got) != 1 || got[0].Severity != mesh.SeverityWarning {
		t.Fatalf("want one Warning: %+v", got)
	}
	if left := got[0].RawEvidence["remainingConditions"].([]string); len(left) != 1 || left[0] != "from.source.notNamespaces" {
		t.Errorf("remainingConditions = %v", left)
	}
	// A second, unconstrained rule makes it total.
	stateOf(s).AuthorizationPolicies[0].Rules = append(stateOf(s).AuthorizationPolicies[0].Rules, paths())
	if got := run(t, HTTPRuleOnTCP{}, s); len(got) != 1 || got[0].Severity != mesh.SeverityCritical {
		t.Fatalf("want Critical once some rule denies everything: %+v", got)
	}
}

// A gateway-bound VirtualService is applied by the gateway pods, in their
// own namespace, not by sidecars in the VirtualService's namespace.
func TestMissingSubsetGatewayClients(t *testing.T) {
	s := meshed() // demo/web selects the ingress pod in istio-system
	st := stateOf(s)
	st.DestinationRules[0].ExportTo = []string{"."} // demo's sidecars see it, the gateway doesn't
	st.VirtualServices = []istiostate.VirtualService{{Namespace: "demo", Name: "ingress", Hosts: []string{"httpbin.example.com"}, Gateways: []string{"web"},
		Destinations: []istiostate.Destination{{Host: "httpbin", Subset: "v1"}}}}
	got := run(t, MissingSubset{}, s)
	if len(got) != 1 || got[0].RawEvidence["clientsWithThisRoute"].([]string)[0] != "istio-system/ingress" {
		t.Fatalf("the gateway gets no rule for httpbin: %+v", got)
	}
	// With "mesh" too, demo's sidecar is evaluated but is fine.
	st.VirtualServices[0].Gateways = []string{"demo/web", "mesh"}
	if got := run(t, MissingSubset{}, s); len(got) != 1 || got[0].RawEvidence["clientsWithThisRouteCount"] != 1 {
		t.Fatalf("only the gateway is affected: %+v", got)
	}
	// Exported rule: fine for the gateway. A selector rule in demo that
	// would break demo's sidecars doesn't matter to a gateway-only route.
	st.DestinationRules[0].ExportTo = nil
	st.DestinationRules = append(st.DestinationRules, istiostate.DestinationRule{Namespace: "demo", Name: "pool", Host: "httpbin", WorkloadSelector: map[string]string{"app": "batch"}})
	st.VirtualServices[0].Gateways = []string{"web"}
	if got := run(t, MissingSubset{}, s); len(got) != 0 {
		t.Fatalf("gateway-only route, exported rule: %+v", got)
	}
}

// The evidence must tell which rules could serve a client and which never can.
func TestMissingSubsetListsOtherRules(t *testing.T) {
	s := fixture()
	st := stateOf(s)
	host := "httpbin.demo.svc.cluster.local"
	v9 := []istiostate.Subset{{Name: "v9"}}
	st.VirtualServices = []istiostate.VirtualService{{Namespace: "web", Name: "to-httpbin", Hosts: []string{host},
		Destinations: []istiostate.Destination{{Host: host, Subset: "v9", Route: "/spec/http/1", Path: "/spec/http/1/route/0"}},
		Routes:       []istiostate.Route{{Path: "/spec/http/0", Destinations: 1}, {Path: "/spec/http/1", Destinations: 1}}}}
	st.DestinationRules = []istiostate.DestinationRule{
		{Namespace: "web", Name: "in-effect", Host: host},
		{Namespace: "demo", Name: "hidden", Host: "httpbin", Subsets: v9},
		{Namespace: "third", Name: "never", Host: host, Subsets: v9},
		{Namespace: "third", Name: "irrelevant", Host: host},
		{Namespace: "demo", Name: "wildcard", Host: "*.demo.svc.cluster.local", Subsets: v9},
		{Namespace: "demo", Name: "unrelated", Host: "other", Subsets: v9},
	}
	got := run(t, MissingSubset{}, s)
	if len(got) != 1 {
		t.Fatalf("want one finding, got %+v", got)
	}
	ev := got[0].RawEvidence
	lookedUp := map[string]bool{}
	for _, r := range ev["otherRulesForHost"].([]map[string]any) {
		lookedUp[r["destinationRule"].(string)] = r["namespaceIsLookedUp"].(bool)
	}
	if want := map[string]bool{"demo/hidden": true, "demo/wildcard": true, "third/never": false}; !reflect.DeepEqual(lookedUp, want) {
		t.Errorf("other rules = %v, want %v", lookedUp, want)
	}
	if ev["routeCount"] != 1 || ev["otherRoutes"] != 1 || ev["routes"].([]routeEvidence)[0].Path != "/spec/http/1" {
		t.Errorf("routes = %+v", ev)
	}
}

// A host outside the cluster belongs to its ServiceEntry's namespace, where
// Istio looks for exported rules.
func TestMissingSubsetServiceEntryHost(t *testing.T) {
	s := fixture()
	st := stateOf(s)
	st.VirtualServices = []istiostate.VirtualService{{Namespace: "web", Name: "to-api", Hosts: []string{"api.example.com"},
		Destinations: []istiostate.Destination{{Host: "api.example.com", Subset: "v1", Route: "/spec/http/0", Path: "/spec/http/0/route/0"}},
		Routes:       []istiostate.Route{{Path: "/spec/http/0", Destinations: 1}}}}
	st.ServiceEntries = []istiostate.ServiceEntry{{Namespace: "ext", Name: "api", Hosts: []string{"api.example.com"}}}
	st.DestinationRules = []istiostate.DestinationRule{{Namespace: "ext", Name: "api", Host: "api.example.com", Subsets: []istiostate.Subset{{Name: "v1"}}}}
	if got := run(t, MissingSubset{}, s); len(got) != 0 {
		t.Errorf("the exported rule applies, got %+v", got)
	}
	own := st.ServiceEntries
	st.ServiceEntries = append([]istiostate.ServiceEntry{
		{Namespace: "web", Name: "wildcard", Hosts: []string{"*.example.com"}},
		{Namespace: "other", Name: "private", Hosts: []string{"api.example.com"}, ExportTo: []string{"."}},
	}, own...)
	if got := run(t, MissingSubset{}, s); len(got) != 0 {
		t.Errorf("the visible entry with the exact host owns it, got %+v", got)
	}
	st.ServiceEntries = own
	st.DestinationRules[0].ExportTo = []string{"."}
	got := run(t, MissingSubset{}, s)
	if len(got) != 1 {
		t.Fatalf("the rule is private: want one finding, got %+v", got)
	}
	if r := got[0].RawEvidence["otherRulesForHost"].([]map[string]any); len(r) != 1 || r[0]["namespaceIsLookedUp"] != true {
		t.Errorf("other rules = %v", r)
	}
}

func TestOtherRulesKeepsTheOnesThatMatter(t *testing.T) {
	st := &istiostate.State{}
	v1 := []istiostate.Subset{{Name: "v1"}}
	for i := range 12 {
		st.DestinationRules = append(st.DestinationRules, istiostate.DestinationRule{Namespace: "never", Name: string(rune('a' + i)), Host: "api.demo.svc.cluster.local", Subsets: v1})
	}
	st.DestinationRules = append(st.DestinationRules, istiostate.DestinationRule{Namespace: "demo", Name: "hides", Host: "api"})
	got := otherRules(st, buildDRIndexes(st), nil, []client{{namespace: "web"}}, "demo", "api.demo.svc.cluster.local", "v1")
	if len(got) != 13 || got[0]["destinationRule"] != "demo/hides" {
		t.Errorf("the rule that is looked at must come first: %v", got[0])
	}
}

func TestWhyNotUsed(t *testing.T) {
	const host = "api.demo.svc.cluster.local"
	type rule = istiostate.DestinationRule
	mk := func(ns, name, host string, selector map[string]string, exportTo ...string) rule {
		return rule{Namespace: ns, Name: name, Host: host, WorkloadSelector: selector, ExportTo: exportTo}
	}
	report, shop := map[string]string{"app": "report"}, map[string]string{"app": "shop"}
	full, pool := mk("demo", "full", host, nil), mk("web", "pool", host, report)
	sidecar := client{name: "web/shop", namespace: "web", labels: map[string]string{"app": "shop", "tier": "front"}}
	gateway := client{name: "istio-system/gw", namespace: "istio-system", labels: map[string]string{"istio": "gw"}}
	for _, c := range []struct {
		name   string
		client client
		rules  []rule // the first one is the one asked about
		want   string
	}{
		{"shadowed", sidecar, []rule{full, pool}, "hidden by web/pool, which Istio finds first"},
		{"the rule that shadows", sidecar, []rule{pool, full}, "it applies only to pods that a workloadSelector selects, and the client isn't one, but it still hides rules that Istio would look at later"},
		{"private", sidecar, []rule{mk("demo", "p", host, nil, ".")}, "not exported to the client's namespace web"},
		{"private and shadowed", sidecar, []rule{mk("demo", "p", host, nil, "."), pool}, "not exported to the client's namespace web; also hidden by web/pool, which Istio finds first"},
		{"not exported to its own namespace", sidecar, []rule{mk("web", "mine", host, nil, "third"), full}, "not exported to the client's namespace web"},
		{"two selectors match", sidecar, []rule{mk("web", "b", host, shop), mk("web", "a", host, map[string]string{"tier": "front"})}, "web/a is used instead"},
		{"selector loses to a catch-all", sidecar, []rule{pool, mk("web", "all", host, nil)}, "its workloadSelector doesn't select the client; web/all is used instead"},
		{"merged into a selector rule", sidecar, []rule{mk("web", "all", host, nil, "."), pool}, "it applies only to pods that a workloadSelector selects"},
		{"a more specific host nobody here sees", sidecar, []rule{mk("demo", "wild", "*.demo.svc.cluster.local", nil), mk("demo", "exact", host, nil, "third"), mk("istio-system", "r", host, nil)}, "hidden by demo/exact, which has a more specific host"},
		{"wildcard in the client's namespace", sidecar, []rule{mk("web", "wild", "*.demo.svc.cluster.local", nil), mk("web", "exact", host, nil)}, "hidden by web/exact, which has a more specific host"},
		{"selector in another namespace", sidecar, []rule{mk("demo", "s", host, report)}, "a rule with a workloadSelector only applies in its own namespace"},
		{"never looked up", sidecar, []rule{mk("third", "n", host, nil)}, "Istio never looks in its namespace for this client and host"},
		{"public root rule, gateway client", gateway, []rule{mk("istio-system", "pub", host, nil), full}, "hidden by demo/full, which Istio finds first"},
		{"service rule behind a private root rule", gateway, []rule{full, mk("istio-system", "priv", host, nil, ".")}, "hidden by istio-system/priv, which Istio finds first"},
		{"root rule with a dot and others", gateway, []rule{mk("istio-system", "d", host, nil, ".", "web")}, "its exportTo has \".\" next to other namespaces"},
		{"root rule for others only", gateway, []rule{mk("istio-system", "w", host, nil, "web"), full}, "not exported to the client's namespace istio-system; also hidden by demo/full, which Istio finds first"},
	} {
		st := &istiostate.State{DestinationRules: c.rules}
		got := whyNotUsed(buildDRIndexes(st), c.rules[0], []client{c.client}, "demo", host)
		if len(got) != 1 || !strings.HasPrefix(got[0], c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	st := &istiostate.State{DestinationRules: []rule{pool, full}}
	if got := whyNotUsed(buildDRIndexes(st), pool, []client{sidecar, gateway}, "demo", host); len(got) != 2 || !strings.HasPrefix(got[1], "for istio-system/gw: Istio never") {
		t.Errorf("two clients: %q", got)
	}
}
