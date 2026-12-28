package istio

import (
	"sort"
	"strings"

	"github.com/nirvanagit/talam/internal/istiostate"
)

// This file models how istiod picks the DestinationRule a client sidecar
// uses for a host (pilot/pkg/model: setDestinationRules,
// mergeDestinationRule, PushContext.destinationRule and
// SidecarScope.DestinationRule), with meshConfig defaults: rules exported
// everywhere unless exportTo says otherwise, and istio-system as the root
// namespace.

// consolidatedRule is istiod's ConsolidatedDestRule: rules for one host in
// one namespace index that istiod merged, the first one being the base.
type consolidatedRule struct {
	rules    []istiostate.DestinationRule
	exportTo map[string]bool
	selector map[string]string
	subsets  map[string]bool
}

// drIndex maps a resolved host (an FQDN, or a wildcard as written) to its
// consolidated rules, in istiod's order.
type drIndex map[string][]*consolidatedRule

type drIndexes struct {
	namespaceLocal map[string]drIndex
	exported       map[string]drIndex
	rootLocal      drIndex
}

// resolvedHost turns a rule's host into the name istiod indexes it by. A
// short name is relative to the rule's namespace; "name.namespace" is read
// the same lenient way as elsewhere in talam.
func resolvedHost(host, namespace string) string {
	if strings.HasPrefix(host, "*") {
		return strings.ToLower(host)
	}
	if svc, ns, ok := parseHost(host, namespace); ok {
		return svc + "." + ns + ".svc.cluster.local"
	}
	return strings.ToLower(host)
}

func buildDRIndexes(st *istiostate.State) drIndexes {
	drs := append([]istiostate.DestinationRule(nil), st.DestinationRules...)
	// sortConfigBySelectorAndCreationTime: rules with a workload selector
	// first, then by creation time, name and namespace.
	sort.SliceStable(drs, func(i, j int) bool {
		a, b := drs[i], drs[j]
		if (len(a.WorkloadSelector) > 0) != (len(b.WorkloadSelector) > 0) {
			return len(a.WorkloadSelector) > 0
		}
		if a.CreatedAt != b.CreatedAt {
			return a.CreatedAt < b.CreatedAt
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Namespace < b.Namespace
	})
	idx := drIndexes{namespaceLocal: map[string]drIndex{}, exported: map[string]drIndex{}, rootLocal: drIndex{}}
	root := istiostate.DefaultRootNamespace
	for _, dr := range drs {
		exportTo := map[string]bool{}
		if len(dr.WorkloadSelector) > 0 {
			exportTo["."] = true // rules with a workload selector are never exported
		} else {
			for _, e := range dr.ExportTo {
				exportTo[e] = true
			}
		}
		if len(exportTo) == 0 || exportTo["*"] || exportTo["."] || exportTo[dr.Namespace] {
			if idx.namespaceLocal[dr.Namespace] == nil {
				idx.namespaceLocal[dr.Namespace] = drIndex{}
			}
			idx.namespaceLocal[dr.Namespace].merge(dr, exportTo)
		}
		privateOnly := len(exportTo) == 1 && (exportTo["."] || exportTo[dr.Namespace])
		switch {
		case !privateOnly:
			if idx.exported[dr.Namespace] == nil {
				idx.exported[dr.Namespace] = drIndex{}
			}
			idx.exported[dr.Namespace].merge(dr, exportTo)
		case dr.Namespace == root:
			idx.rootLocal.merge(dr, exportTo)
		}
	}
	return idx
}

// merge follows istiod's mergeDestinationRule with enhanced merging (the
// default): rules merge only with the same exportTo, and only when both or
// neither have the same workload selector; merging adds the newer rule's
// subsets to the older one.
func (ix drIndex) merge(dr istiostate.DestinationRule, exportTo map[string]bool) {
	host := resolvedHost(dr.Host, dr.Namespace)
	fresh := func() *consolidatedRule {
		c := &consolidatedRule{rules: []istiostate.DestinationRule{dr}, exportTo: exportTo, selector: dr.WorkloadSelector, subsets: map[string]bool{}}
		for _, s := range dr.Subsets {
			c.subsets[s.Name] = true
		}
		return c
	}
	list := ix[host]
	if len(list) == 0 {
		ix[host] = []*consolidatedRule{fresh()}
		return
	}
	appendSeparately := true
	for _, mdr := range list {
		switch {
		case sameSet(exportTo, mdr.exportTo):
			appendSeparately = false
		case len(mdr.exportTo) > 0 && superset(exportTo, mdr.exportTo):
			appendSeparately = true
		default:
			appendSeparately = true
			continue
		}
		bothWithout := len(dr.WorkloadSelector) == 0 && len(mdr.selector) == 0
		bothWith := len(dr.WorkloadSelector) > 0 && len(mdr.selector) > 0
		selectorsMatch := sameLabels(dr.WorkloadSelector, mdr.selector)
		if bothWith && !selectorsMatch {
			appendSeparately = true
			continue
		}
		if bothWithout || (bothWith && selectorsMatch) {
			appendSeparately = false
		}
		mdr.rules = append(mdr.rules, dr)
		for _, s := range dr.Subsets {
			mdr.subsets[s.Name] = true
		}
	}
	if appendSeparately {
		ix[host] = append(ix[host], fresh())
	}
}

// lookup is istiod's MostSpecificHostMatch: the exact host, otherwise the
// longest wildcard that matches it.
func (ix drIndex) lookup(fqdn string) []*consolidatedRule {
	if l, ok := ix[fqdn]; ok {
		return l
	}
	best := ""
	for h := range ix {
		if strings.HasPrefix(h, "*") && strings.HasSuffix(fqdn, h[1:]) && (best == "" || len(h) > len(best)) {
			best = h
		}
	}
	if best == "" {
		return nil
	}
	return ix[best]
}

// rulesFor is PushContext.destinationRule: the consolidated rules a sidecar
// in clientNS considers for a host owned by serviceNS, from the first tier
// that has any: the client's namespace, then rules exported to it from the
// Service's namespace, then from the root namespace.
func (idx drIndexes) rulesFor(clientNS, serviceNS, fqdn string) []*consolidatedRule {
	root := istiostate.DefaultRootNamespace
	if clientNS != root {
		if l := idx.namespaceLocal[clientNS].lookup(fqdn); l != nil {
			return l
		}
	} else if l := idx.rootLocal.lookup(fqdn); l != nil {
		return l
	}
	for _, ns := range []string{serviceNS, root} {
		if ns == "" {
			continue
		}
		var out []*consolidatedRule
		for _, c := range idx.exported[ns].lookup(fqdn) {
			if len(c.exportTo) == 0 || c.exportTo["*"] || c.exportTo[clientNS] {
				out = append(out, c)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}

// ruleFor is SidecarScope.DestinationRule for outbound traffic: a rule
// with a workload selector in the client's own namespace that selects the
// client wins; otherwise the last rule without a selector; otherwise none.
func ruleFor(list []*consolidatedRule, clientNS string, clientLabels map[string]string) *consolidatedRule {
	var catchAll *consolidatedRule
	for _, c := range list {
		if len(c.selector) == 0 {
			catchAll = c
			continue
		}
		if c.rules[0].Namespace == clientNS && selects(c.selector, clientLabels) {
			return c
		}
	}
	return catchAll
}

func selects(selector, labels map[string]string) bool {
	for k, v := range selector {
		if labels[k] != v {
			return false
		}
	}
	return true
}

func sameSet(a, b map[string]bool) bool {
	return len(a) == len(b) && superset(a, b)
}

func superset(a, b map[string]bool) bool {
	for k := range b {
		if !a[k] {
			return false
		}
	}
	return true
}

func sameLabels(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}
