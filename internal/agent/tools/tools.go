// Package tools is the agent's read-only MCP tools (ADR-0010): live views of
// the mesh that talam-server can ask for over the Tools stream, plus the
// allowlisted tools of MCPServers running in the cluster.
//
// The agent is the safety boundary for its cluster. Every call goes through
// the guard in guard.go, whatever the server says it already checked. Every
// built-in tool returns a projection written field by field below: never a
// whole object, an annotation, an environment variable or anything from a
// Secret.
package tools

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	"github.com/nirvanagit/talam/internal/istiostate"
)

func istioNetworking(resource string) schema.GroupVersionResource {
	return schema.GroupVersionResource{Group: "networking.istio.io", Version: "v1", Resource: resource}
}

var (
	gvrDestinationRules    = istioNetworking("destinationrules")
	gvrVirtualServices     = istioNetworking("virtualservices")
	gvrServiceEntries      = istioNetworking("serviceentries")
	gvrGateways            = istioNetworking("gateways")
	gvrSidecars            = istioNetworking("sidecars")
	gvrPeerAuthentications = schema.GroupVersionResource{Group: "security.istio.io", Version: "v1", Resource: "peerauthentications"}
	gvrServices            = schema.GroupVersionResource{Version: "v1", Resource: "services"}
	gvrPods                = schema.GroupVersionResource{Version: "v1", Resource: "pods"}
)

// maxItems bounds one list call, so a tool can't make the API server send a
// whole large namespace.
const maxItems = 200

type builtins struct{ dyn dynamic.Interface }

type namespaceInput struct {
	Namespace string `json:"namespace" jsonschema:"the namespace to look in"`
}

type objectInput struct {
	Namespace string `json:"namespace" jsonschema:"the object's namespace"`
	Name      string `json:"name" jsonschema:"the object's name"`
}

type podsInput struct {
	Namespace string `json:"namespace" jsonschema:"the namespace to look in"`
	Selector  string `json:"selector,omitempty" jsonschema:"optional label selector, for example app=web,version=v2"`
}

func addBuiltins(s *mcp.Server, dyn dynamic.Interface) {
	b := &builtins{dyn: dyn}
	mcp.AddTool(s, &mcp.Tool{Name: "get_destination_rule",
		Description: "One DestinationRule: its host, subsets in order with their labels, and TLS modes."}, b.destinationRule)
	mcp.AddTool(s, &mcp.Tool{Name: "get_virtual_service",
		Description: "One VirtualService: its hosts, gateways and the destinations (host, subset, port, weight) of every route, with its match conditions: which header, path or port they look at, never the values."}, b.virtualService)
	mcp.AddTool(s, &mcp.Tool{Name: "get_service",
		Description: "One Kubernetes Service: type, selector and ports."}, b.service)
	mcp.AddTool(s, &mcp.Tool{Name: "list_pods",
		Description: "Pods in a namespace: name, labels, phase, readiness and whether they have an Istio sidecar. Shows which workloads carry a subset's labels."}, b.pods)
	mcp.AddTool(s, &mcp.Tool{Name: "list_service_entries",
		Description: "ServiceEntries in a namespace: hosts, ports, location and resolution. Shows whether a host that looks dangling is defined."}, b.serviceEntries)
	mcp.AddTool(s, &mcp.Tool{Name: "list_gateways",
		Description: "Istio Gateways in a namespace: workload selector and servers (port, protocol, hosts, TLS mode)."}, b.gateways)
	mcp.AddTool(s, &mcp.Tool{Name: "list_sidecars",
		Description: "Sidecar resources in a namespace: which workloads they select and which egress hosts they let those workloads see."}, b.sidecars)
	mcp.AddTool(s, &mcp.Tool{Name: "get_mtls_status",
		Description: "Every PeerAuthentication's mTLS mode in a namespace beside every DestinationRule's TLS mode. The two must agree for mTLS to work."}, b.mtlsStatus)
}

type obj = map[string]any

func (b *builtins) destinationRule(ctx context.Context, _ *mcp.CallToolRequest, in objectInput) (*mcp.CallToolResult, any, error) {
	return b.get(ctx, gvrDestinationRules, "DestinationRule", in, func(o obj) obj {
		out := obj{"host": str(o, "spec", "host")}
		put(out, "exportTo", strs(o, "spec", "exportTo"))
		put(out, "tlsMode", str(o, "spec", "trafficPolicy", "tls", "mode"))
		put(out, "workloadLabels", strMap(o, "spec", "workloadSelector", "matchLabels"))
		put(out, "subsets", each(o, func(s obj) obj {
			sub := obj{"name": str(s, "name"), "labels": strMap(s, "labels")}
			put(sub, "tlsMode", str(s, "trafficPolicy", "tls", "mode"))
			return sub
		}, "spec", "subsets"))
		return out
	})
}

func (b *builtins) virtualService(ctx context.Context, _ *mcp.CallToolRequest, in objectInput) (*mcp.CallToolResult, any, error) {
	return b.get(ctx, gvrVirtualServices, "VirtualService", in, func(o obj) obj {
		out := obj{"hosts": strs(o, "spec", "hosts")}
		put(out, "gateways", strs(o, "spec", "gateways"))
		put(out, "exportTo", strs(o, "spec", "exportTo"))
		for _, proto := range []string{"http", "tls", "tcp"} {
			put(out, proto, each(o, func(r obj) obj {
				matches, _, _ := unstructured.NestedSlice(r, "match")
				return obj{"match": istiostate.MatchConditions(matches), "destinations": each(r, func(d obj) obj {
					dst := obj{"host": str(d, "destination", "host")}
					put(dst, "subset", str(d, "destination", "subset"))
					put(dst, "port", num(d, "destination", "port", "number"))
					put(dst, "weight", num(d, "weight"))
					return dst
				}, "route")}
			}, "spec", proto))
		}
		return out
	})
}

func (b *builtins) service(ctx context.Context, _ *mcp.CallToolRequest, in objectInput) (*mcp.CallToolResult, any, error) {
	return b.get(ctx, gvrServices, "Service", in, func(o obj) obj {
		out := obj{"type": str(o, "spec", "type"), "selector": strMap(o, "spec", "selector")}
		if str(o, "spec", "clusterIP") == "None" {
			out["headless"] = true
		}
		put(out, "ports", each(o, func(p obj) obj {
			port := obj{"port": num(p, "port")}
			put(port, "name", str(p, "name"))
			put(port, "protocol", str(p, "protocol"))
			put(port, "appProtocol", str(p, "appProtocol"))
			if tp, ok := p["targetPort"]; ok { // a number or a port name
				port["targetPort"] = fmt.Sprint(tp)
			}
			return port
		}, "spec", "ports"))
		return out
	})
}

func (b *builtins) pods(ctx context.Context, _ *mcp.CallToolRequest, in podsInput) (*mcp.CallToolResult, any, error) {
	items, more, err := b.list(ctx, gvrPods, "Pods", in.Namespace, in.Selector, func(o obj) obj {
		out := obj{"labels": strMap(o, "metadata", "labels"), "phase": str(o, "status", "phase"), "ready": false, "sidecar": false}
		conds, _, _ := unstructured.NestedSlice(o, "status", "conditions")
		for _, c := range conds {
			if m, ok := c.(obj); ok && m["type"] == "Ready" && m["status"] == "True" {
				out["ready"] = true
			}
		}
		// Only the names are looked at. Nothing else of a pod's spec
		// leaves the agent.
		for _, field := range []string{"containers", "initContainers"} {
			cs, _, _ := unstructured.NestedSlice(o, "spec", field)
			for _, c := range cs {
				if m, ok := c.(obj); ok && m["name"] == "istio-proxy" {
					out["sidecar"] = true
				}
			}
		}
		return out
	})
	return listResult("pods", items, more, err)
}

func (b *builtins) serviceEntries(ctx context.Context, _ *mcp.CallToolRequest, in namespaceInput) (*mcp.CallToolResult, any, error) {
	items, more, err := b.list(ctx, gvrServiceEntries, "ServiceEntries", in.Namespace, "", func(o obj) obj {
		out := obj{"hosts": strs(o, "spec", "hosts")}
		put(out, "location", str(o, "spec", "location"))
		put(out, "resolution", str(o, "spec", "resolution"))
		put(out, "exportTo", strs(o, "spec", "exportTo"))
		put(out, "ports", each(o, func(p obj) obj {
			return obj{"number": num(p, "number"), "protocol": str(p, "protocol")}
		}, "spec", "ports"))
		return out
	})
	return listResult("serviceEntries", items, more, err)
}

func (b *builtins) gateways(ctx context.Context, _ *mcp.CallToolRequest, in namespaceInput) (*mcp.CallToolResult, any, error) {
	items, more, err := b.list(ctx, gvrGateways, "Gateways", in.Namespace, "", func(o obj) obj {
		return obj{"selector": strMap(o, "spec", "selector"), "servers": each(o, func(s obj) obj {
			out := obj{"hosts": strs(s, "hosts"), "port": num(s, "port", "number"), "protocol": str(s, "port", "protocol")}
			put(out, "tlsMode", str(s, "tls", "mode"))
			return out
		}, "spec", "servers")}
	})
	return listResult("gateways", items, more, err)
}

func (b *builtins) sidecars(ctx context.Context, _ *mcp.CallToolRequest, in namespaceInput) (*mcp.CallToolResult, any, error) {
	items, more, err := b.list(ctx, gvrSidecars, "Sidecars", in.Namespace, "", func(o obj) obj {
		out := obj{"egress": each(o, func(e obj) obj { return obj{"hosts": strs(e, "hosts")} }, "spec", "egress")}
		put(out, "workloadLabels", strMap(o, "spec", "workloadSelector", "labels"))
		put(out, "outboundTrafficPolicy", str(o, "spec", "outboundTrafficPolicy", "mode"))
		return out
	})
	return listResult("sidecars", items, more, err)
}

func (b *builtins) mtlsStatus(ctx context.Context, _ *mcp.CallToolRequest, in namespaceInput) (*mcp.CallToolResult, any, error) {
	pas, morePA, err := b.list(ctx, gvrPeerAuthentications, "PeerAuthentications", in.Namespace, "", func(o obj) obj {
		out := obj{"mode": str(o, "spec", "mtls", "mode")}
		put(out, "workloadLabels", strMap(o, "spec", "selector", "matchLabels"))
		if ports, _, _ := unstructured.NestedMap(o, "spec", "portLevelMtls"); len(ports) > 0 {
			modes := obj{}
			for port, v := range ports {
				if m, ok := v.(obj); ok {
					modes[port] = str(m, "mode")
				}
			}
			out["portModes"] = modes
		}
		return out
	})
	if err != nil {
		return errResult(err.Error()), nil, nil
	}
	drs, moreDR, err := b.list(ctx, gvrDestinationRules, "DestinationRules", in.Namespace, "", func(o obj) obj {
		return obj{"host": str(o, "spec", "host"), "tlsMode": str(o, "spec", "trafficPolicy", "tls", "mode")}
	})
	if err != nil {
		return errResult(err.Error()), nil, nil
	}
	out := obj{"peerAuthentications": pas, "destinationRuleTLS": drs}
	if morePA || moreDR {
		out["incomplete"] = true
	}
	return jsonResult(out), nil, nil
}

// get fetches one object and returns view's projection of it.
func (b *builtins) get(ctx context.Context, gvr schema.GroupVersionResource, kind string, in objectInput, view func(obj) obj) (*mcp.CallToolResult, any, error) {
	o, err := b.dyn.Resource(gvr).Namespace(in.Namespace).Get(ctx, in.Name, metav1.GetOptions{})
	if err != nil {
		return errResult(fmt.Sprintf("get %s %s/%s: %v", kind, in.Namespace, in.Name, err)), nil, nil
	}
	return jsonResult(view(o.Object)), nil, nil
}

// list returns view's projection of up to maxItems objects, each with its
// name, and whether there were more.
func (b *builtins) list(ctx context.Context, gvr schema.GroupVersionResource, kind, ns, selector string, view func(obj) obj) ([]obj, bool, error) {
	l, err := b.dyn.Resource(gvr).Namespace(ns).List(ctx, metav1.ListOptions{Limit: maxItems, LabelSelector: selector})
	if err != nil {
		return nil, false, fmt.Errorf("list %s in %s: %w", kind, ns, err)
	}
	out := make([]obj, 0, len(l.Items))
	for i := range l.Items {
		v := view(l.Items[i].Object)
		v["name"] = l.Items[i].GetName()
		out = append(out, v)
	}
	return out, l.GetContinue() != "", nil
}

func listResult(key string, items []obj, more bool, err error) (*mcp.CallToolResult, any, error) {
	if err != nil {
		return errResult(err.Error()), nil, nil
	}
	out := obj{key: items}
	if more {
		out["incomplete"] = true // there are more than maxItems
	}
	return jsonResult(out), nil, nil
}

func jsonResult(v any) *mcp.CallToolResult {
	b, err := json.Marshal(v)
	if err != nil {
		return errResult(err.Error())
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(b)}}}
}

func errResult(msg string) *mcp.CallToolResult {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: msg}}}
}

// The accessors below read one field. A missing field or one of another type
// reads as empty, never as an error: users' objects are untrusted input.

func str(o obj, path ...string) string {
	s, _, _ := unstructured.NestedString(o, path...)
	return s
}

func strs(o obj, path ...string) []string {
	s, _, _ := unstructured.NestedStringSlice(o, path...)
	return s
}

func strMap(o obj, path ...string) map[string]string {
	m, _, _ := unstructured.NestedStringMap(o, path...)
	return m
}

func num(o obj, path ...string) int64 {
	n, _, _ := unstructured.NestedInt64(o, path...)
	return n
}

func each(o obj, view func(obj) obj, path ...string) []obj {
	items, _, _ := unstructured.NestedSlice(o, path...)
	out := make([]obj, 0, len(items))
	for _, it := range items {
		if m, ok := it.(obj); ok {
			out = append(out, view(m))
		}
	}
	return out
}

// put sets key unless v is empty, keeping results small.
func put(o obj, key string, v any) {
	switch x := v.(type) {
	case string:
		if x == "" {
			return
		}
	case int64:
		if x == 0 {
			return
		}
	case []string:
		if len(x) == 0 {
			return
		}
	case map[string]string:
		if len(x) == 0 {
			return
		}
	case []obj:
		if len(x) == 0 {
			return
		}
	}
	o[key] = v
}
