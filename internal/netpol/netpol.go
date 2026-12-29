// Package netpol works out what Kubernetes NetworkPolicies allow, as the
// Kubernetes API defines them. It can't tell whether the cluster's network
// plugin enforces them, and doesn't read a plugin's own policy types.
package netpol

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
)

// Pod is what a NetworkPolicy can match a pod by.
type Pod struct {
	Namespace       string
	NamespaceLabels map[string]string
	Labels          map[string]string
	// IPs are its addresses; an ipBlock matches it by any of them.
	IPs []netip.Addr
	// HostNetwork pods aren't subject to NetworkPolicies, and other
	// policies can't select them as a peer. Whether other pods' policies
	// apply to traffic with them depends on the network plugin.
	HostNetwork bool
	NamedPorts  map[string]int32
}

// Set is a cluster's NetworkPolicies, ready to evaluate.
type Set struct {
	byNamespace map[string][]*compiled
	labelKeys   map[string]bool
	blocks      []*block
}

type compiled struct {
	name            string // "namespace/name"
	namespace       string
	selector        labels.Selector
	egress, ingress []rule
	isEgress        bool
	isIngress       bool
}

type rule struct {
	ports    []networkingv1.NetworkPolicyPort
	peers    []peer
	anywhere bool // no peers: every address
}

type peer struct {
	block     *block
	namespace labels.Selector // nil: the policy's own namespace
	pods      labels.Selector // nil: every pod
}

type block struct {
	cidr   netip.Prefix
	except []netip.Prefix
}

// Compile prepares policies. An error means one can't be understood, and
// nothing can be concluded from the rest.
func Compile(policies []networkingv1.NetworkPolicy) (*Set, error) {
	s := &Set{byNamespace: map[string][]*compiled{}, labelKeys: map[string]bool{}}
	seen := map[string]bool{}
	for i := range policies {
		c, err := compile(&policies[i])
		if err != nil {
			return nil, fmt.Errorf("NetworkPolicy %s/%s: %w", policies[i].Namespace, policies[i].Name, err)
		}
		s.byNamespace[c.namespace] = append(s.byNamespace[c.namespace], c)
		s.addLabelKeys(c.selector)
		for _, r := range slices.Concat(c.egress, c.ingress) {
			for _, p := range r.peers {
				s.addLabelKeys(p.pods)
				if p.block != nil && !seen[fmt.Sprint(*p.block)] {
					seen[fmt.Sprint(*p.block)] = true
					s.blocks = append(s.blocks, p.block)
				}
			}
		}
	}
	return s, nil
}

func (s *Set) addLabelKeys(sel labels.Selector) {
	if sel == nil {
		return
	}
	reqs, _ := sel.Requirements()
	for _, r := range reqs {
		s.labelKeys[r.Key()] = true
	}
}

// UsesLabel reports whether a policy selects pods by this label.
func (s *Set) UsesLabel(key string) bool { return s.labelKeys[key] }

// Blocks says which of the policies' address ranges a pod is in. Pods that
// differ in nothing else are treated the same if it is equal.
func (s *Set) Blocks(ips []netip.Addr) string {
	var b strings.Builder
	for i, bl := range s.blocks {
		if bl.containsAny(ips) {
			fmt.Fprintf(&b, "%d ", i)
		}
	}
	return b.String()
}

func compile(np *networkingv1.NetworkPolicy) (*compiled, error) {
	c := &compiled{name: np.Namespace + "/" + np.Name, namespace: np.Namespace}
	var err error
	if c.selector, err = metav1.LabelSelectorAsSelector(&np.Spec.PodSelector); err != nil {
		return nil, err
	}
	for _, t := range np.Spec.PolicyTypes {
		c.isIngress = c.isIngress || t == networkingv1.PolicyTypeIngress
		c.isEgress = c.isEgress || t == networkingv1.PolicyTypeEgress
	}
	if len(np.Spec.PolicyTypes) == 0 { // the API server's default
		c.isIngress, c.isEgress = true, len(np.Spec.Egress) > 0
	}
	for _, r := range np.Spec.Egress {
		cr, err := compileRule(r.Ports, r.To)
		if err != nil {
			return nil, err
		}
		c.egress = append(c.egress, cr)
	}
	for _, r := range np.Spec.Ingress {
		cr, err := compileRule(r.Ports, r.From)
		if err != nil {
			return nil, err
		}
		c.ingress = append(c.ingress, cr)
	}
	return c, nil
}

func compileRule(ports []networkingv1.NetworkPolicyPort, peers []networkingv1.NetworkPolicyPeer) (rule, error) {
	r := rule{ports: ports, anywhere: len(peers) == 0}
	for _, p := range peers {
		var cp peer
		if p.IPBlock != nil {
			cidr, err := netip.ParsePrefix(p.IPBlock.CIDR)
			if err != nil {
				return r, err
			}
			cp.block = &block{cidr: cidr.Masked()}
			for _, e := range p.IPBlock.Except {
				ex, err := netip.ParsePrefix(e)
				if err != nil {
					return r, err
				}
				cp.block.except = append(cp.block.except, ex.Masked())
			}
		}
		var err error
		if p.NamespaceSelector != nil {
			if cp.namespace, err = metav1.LabelSelectorAsSelector(p.NamespaceSelector); err != nil {
				return r, err
			}
		}
		if p.PodSelector != nil {
			if cp.pods, err = metav1.LabelSelectorAsSelector(p.PodSelector); err != nil {
				return r, err
			}
		}
		r.peers = append(r.peers, cp)
	}
	return r, nil
}

// selecting returns the policies that limit p's traffic in one direction.
// With none, the pod isn't isolated and everything is allowed.
func (s *Set) selecting(p Pod, egress bool) []*compiled {
	if p.HostNetwork {
		return nil
	}
	var out []*compiled
	for _, c := range s.byNamespace[p.Namespace] {
		if (egress && c.isEgress || !egress && c.isIngress) && c.selector.Matches(labels.Set(p.Labels)) {
			out = append(out, c)
		}
	}
	return out
}

// Allows reports whether src may open a TCP connection to port on dst: src's
// policies must let it out and dst's must let it in.
func (s *Set) Allows(src, dst Pod, port int32) bool {
	return allowed(s.selecting(src, true), true, src, dst, dst, port) &&
		allowed(s.selecting(dst, false), false, dst, src, dst, port)
}

// allowed evaluates one side. Named ports are the receiving pod's.
func allowed(policies []*compiled, egress bool, self, other, receiver Pod, port int32) bool {
	if len(policies) == 0 {
		return true
	}
	for _, c := range policies {
		for _, r := range c.rules(egress) {
			if r.allowsPort(port, receiver.NamedPorts) && (r.anywhere || r.matchesPod(self.Namespace, other)) {
				return true
			}
		}
	}
	return false
}

func (c *compiled) rules(egress bool) []rule {
	if egress {
		return c.egress
	}
	return c.ingress
}

func (r rule) allowsPort(port int32, named map[string]int32) bool {
	if len(r.ports) == 0 {
		return true
	}
	for _, p := range r.ports {
		if p.Protocol != nil && *p.Protocol != corev1.ProtocolTCP {
			continue
		}
		switch {
		case p.Port == nil:
			return true
		case p.Port.StrVal != "":
			if n, ok := named[p.Port.StrVal]; ok && n == port {
				return true
			}
		case p.EndPort != nil:
			if port >= p.Port.IntVal && port <= *p.EndPort {
				return true
			}
		case p.Port.IntVal == port:
			return true
		}
	}
	return false
}

func (r rule) matchesPod(policyNamespace string, p Pod) bool {
	for _, pe := range r.peers {
		switch {
		case pe.block != nil:
			if pe.block.containsAny(p.IPs) {
				return true
			}
		case p.HostNetwork:
			// Selectors don't match pods on the node's network.
		case pe.namespace == nil && p.Namespace != policyNamespace:
		case pe.namespace != nil && !pe.namespace.Matches(labels.Set(p.NamespaceLabels)):
		case pe.pods == nil || pe.pods.Matches(labels.Set(p.Labels)):
			return true
		}
	}
	return false
}

func (b *block) containsAny(ips []netip.Addr) bool { return slices.ContainsFunc(ips, b.contains) }

func (b *block) contains(a netip.Addr) bool {
	if !a.IsValid() || !b.cidr.Contains(a.Unmap()) {
		return false
	}
	for _, e := range b.except {
		if e.Contains(a.Unmap()) {
			return false
		}
	}
	return true
}

// AllowsAddress reports whether src may open a TCP connection to an address
// outside the pod network, and what decides it.
func (s *Set) AllowsAddress(src Pod, to netip.AddrPort) (bool, string) {
	policies := s.selecting(src, true)
	if len(policies) == 0 {
		return true, notIsolated(src)
	}
	for _, c := range policies {
		for _, r := range c.egress {
			if !r.allowsPort(int32(to.Port()), nil) {
				continue
			}
			if r.anywhere {
				return true, "NetworkPolicy " + c.name + " allows every address"
			}
			for _, p := range r.peers {
				if p.block != nil && p.block.contains(to.Addr()) {
					return true, "NetworkPolicy " + c.name + " allows " + p.block.cidr.String()
				}
			}
		}
	}
	return false, "no rule of " + names(policies) + " allows it"
}

// Internet is how much of the internet a pod may connect to.
type Internet int

const (
	InternetBlocked Internet = iota
	// InternetLimited: only narrow address ranges, or only the DNS port.
	InternetLimited
	InternetOpen
)

// Narrower ranges than these count as named destinations, not "the internet".
const (
	broadIPv4 = 16
	broadIPv6 = 32
)

// Internet reports how much of the internet src may connect to, over TCP or
// UDP, and what decides it.
func (s *Set) Internet(src Pod) (Internet, string) {
	policies := s.selecting(src, true)
	if len(policies) == 0 {
		return InternetOpen, notIsolated(src)
	}
	level, why := InternetBlocked, "no rule of "+names(policies)+" allows a public address"
	for _, c := range policies {
		for _, r := range c.egress {
			l, what := r.internet()
			if l > level {
				level, why = l, "NetworkPolicy "+c.name+" allows "+what
			}
		}
	}
	return level, why
}

func (r rule) internet() (Internet, string) {
	level, what := InternetBlocked, ""
	if r.anywhere {
		level, what = InternetOpen, "every address"
	}
	for _, p := range r.peers {
		if p.block == nil || !p.block.hasPublic() {
			continue
		}
		broad := broadIPv4
		if p.block.cidr.Addr().Is6() {
			broad = broadIPv6
			if nat64.Contains(p.block.cidr.Addr()) && p.block.cidr.Bits() >= nat64.Bits() {
				broad = nat64.Bits() + broadIPv4
			}
		}
		all4 := p.block.cidr.Bits() <= nat64.Bits() && p.block.cidr.Overlaps(nat64) && anyOutside(nat64, p.block.except)
		if p.block.cidr.Bits() < broad || all4 {
			level, what = InternetOpen, p.block.cidr.String()
		} else if level == InternetBlocked {
			level, what = InternetLimited, "only narrow ranges such as "+p.block.cidr.String()
		}
	}
	if level == InternetOpen && r.onlyDNS() {
		return InternetLimited, what + ", but only on port 53 (which can still carry data out)"
	}
	return level, what
}

func (r rule) onlyDNS() bool {
	for _, p := range r.ports {
		if p.Port == nil || p.Port.IntVal != 53 || p.EndPort != nil && *p.EndPort != 53 {
			return false
		}
	}
	return len(r.ports) > 0
}

// notPublic are the IPv4 ranges that aren't on the internet.
var notPublic = prefixes("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3")

// The IPv6 ranges that are: public addresses, and the range that a NAT64
// gateway translates to every IPv4 address.
var (
	publicIPv6 = netip.MustParsePrefix("2000::/3")
	nat64      = netip.MustParsePrefix("64:ff9b::/96")
)

func prefixes(s ...string) (out []netip.Prefix) {
	for _, p := range s {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

func (b *block) hasPublic() bool {
	cidr := b.cidr
	if cidr.Addr().Is4() {
		return anyOutside(cidr, append(notPublic[:len(notPublic):len(notPublic)], b.except...))
	}
	return slices.ContainsFunc([]netip.Prefix{publicIPv6, nat64}, func(public netip.Prefix) bool {
		if !cidr.Overlaps(public) {
			return false
		}
		if cidr.Bits() > public.Bits() {
			public = cidr
		}
		return anyOutside(public, b.except)
	})
}

// anyOutside reports whether p has an address that no prefix in holes has.
func anyOutside(p netip.Prefix, holes []netip.Prefix) bool {
	var inside []netip.Prefix
	for _, h := range holes {
		if !h.Overlaps(p) {
			continue
		}
		if h.Bits() <= p.Bits() {
			return false // h covers all of p
		}
		inside = append(inside, h)
	}
	if len(inside) == 0 {
		return true
	}
	low, high := halves(p)
	return anyOutside(low, inside) || anyOutside(high, inside)
}

func halves(p netip.Prefix) (low, high netip.Prefix) {
	bits := p.Bits()
	b := p.Addr().AsSlice()
	b[bits/8] |= 0x80 >> (bits % 8)
	a, _ := netip.AddrFromSlice(b)
	return netip.PrefixFrom(p.Addr(), bits+1), netip.PrefixFrom(a, bits+1)
}

func notIsolated(p Pod) string {
	if p.HostNetwork {
		return "it uses the node's network, where NetworkPolicies don't apply"
	}
	return "no NetworkPolicy limits its outbound traffic"
}

func names(policies []*compiled) string {
	if len(policies) > 3 {
		return fmt.Sprintf("the %d NetworkPolicies on it", len(policies))
	}
	var n []string
	for _, c := range policies {
		n = append(n, c.name)
	}
	return "NetworkPolicy " + strings.Join(n, ", ")
}
