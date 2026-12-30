package server

import (
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nirvanagit/talam/internal/server/advisories"
	"github.com/nirvanagit/talam/internal/server/alerts"
	"github.com/nirvanagit/talam/internal/server/traffic"
	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// UpdateAlerts runs f on what the alert destinations have been told, and
// saves it if f returns true.
func (s *Store) UpdateAlerts(f func(alerts.State) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if f(s.Alerts) {
		s.persistLocked()
	}
}

// alertCounts returns how many destinations fail, and how many alerts wait.
func (s *Store) alertCounts(now time.Time) (failing, waiting int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.Alerts {
		if d.Error != "" {
			failing++
		}
		waiting += d.Waiting(now, func(string) bool { return true })
	}
	return failing, waiting
}

// incidentAlerts returns an alert for every open incident.
func (s *Store) incidentAlerts() []alerts.Alert {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []alerts.Alert
	for _, inc := range s.Incidents {
		if inc.State != api.IncidentOpen || len(inc.Findings) == 0 {
			continue
		}
		f := inc.Findings[len(inc.Findings)-1]
		rule := f.AnalyzerID
		if strings.HasPrefix(rule, policyAnalyzerPrefix) {
			rule = "a policy" // whoever wrote the policy named it
		}
		out = append(out, alerts.Alert{
			Key: incidentKey + inc.ID, Kind: alerts.KindIncident, Severity: strings.ToLower(string(f.Severity)),
			Title:      fmt.Sprintf("%s on %s in cluster %s", f.AnalyzerID, f.Resource, f.Cluster),
			PlainTitle: fmt.Sprintf("talam opened an incident for %s", rule),
			Cluster:    f.Cluster, Resource: f.Resource.String(), Rule: f.AnalyzerID,
			Path: "#incident=" + inc.ID,
		})
	}
	return out
}

const (
	incidentKey  = "incident/"
	exploitedKey = "exploited/"
	trafficKey   = "traffic/"
)

var kubernetesNames = map[string]struct{ is, a string }{
	mesh.ComponentKubernetes:   {"Kubernetes", "a Kubernetes"},
	mesh.ComponentKubelet:      {"nodes with Kubernetes", "nodes with a Kubernetes"},
	mesh.ComponentIngressNginx: {"ingress-nginx", "an ingress-nginx"},
}

// exploitedAlerts returns an alert for each cluster and each vulnerability
// that attackers are known to use and a version there has.
func exploitedAlerts(sec api.SecurityStatus) []alerts.Alert {
	if !sec.Watching {
		return nil // what was read before may be long out of date
	}
	var out []alerts.Alert
	for _, c := range sec.Clusters {
		seen := map[string]bool{} // by CVE
		add := func(cve, what, plain, fix string, kubernetes bool) {
			if seen[cve] {
				return
			}
			seen[cve] = true
			out = append(out, alerts.Alert{
				Key: exploitedKey + c.Cluster + "/" + cve, Kind: alerts.KindExploited, Severity: alerts.Critical,
				Title:      fmt.Sprintf("Cluster %s runs %s, which has %s. Attackers are known to use it.%s", c.Cluster, what, cve, fix),
				PlainTitle: fmt.Sprintf("A cluster runs %s version with %s. Attackers are known to use it.%s", plain, cve, fix),
				Cluster:    c.Cluster, Rule: cve, Kubernetes: kubernetes, Path: "#security",
			})
		}
		for _, v := range c.Versions {
			for _, cve := range v.KnownExploited {
				fix := ""
				if v.UpgradeTo != "" {
					fix = fmt.Sprintf(" The first release no bulletin lists is %s.", v.UpgradeTo)
				}
				add(cve, "Istio "+v.Version, "an Istio", fix, false)
			}
		}
		for _, v := range c.Kubernetes {
			if v.Verdict != string(advisories.VerdictAffected) {
				continue // a provider's build, which may have the fix
			}
			for _, cve := range v.KnownExploited {
				fix := ""
				if v.UpgradeTo != "" {
					fix = fmt.Sprintf(" The first release no CVE lists is %s.", v.UpgradeTo)
				}
				name := kubernetesNames[v.Component]
				add(cve, name.is+" "+v.Tag, name.a, fix, true)
			}
		}
	}
	return out
}

// exploitedGone reports whether a cluster is known to be rid of a CVE: its
// agent reports now, and the CVE is ruled out for every version it runs.
func exploitedGone(st advisories.State, sec api.SecurityStatus, a alerts.Alert) bool {
	cve := a.Rule
	i := slices.IndexFunc(sec.Clusters, func(c api.ClusterSecurity) bool { return c.Cluster == a.Cluster })
	if !sec.Watching || i < 0 || !sec.Clusters[i].Reported || sec.Clusters[i].OutOfDateSince != nil {
		return false
	}
	if _, listed := st.KEV[cve]; !listed {
		return len(st.KEV) > 0
	}
	inBulletin := false
	for _, b := range st.Bulletins {
		inBulletin = inBulletin || slices.Contains(b.CVEs, cve)
	}
	c := sec.Clusters[i]
	kube, inFeed := st.Kubernetes[cve]
	switch {
	case a.Kubernetes && !inFeed:
		return false // the feed is turned off, or lost it: no evidence
	case inFeed && kube.MayRun(func(component string) bool {
		return slices.ContainsFunc(c.Kubernetes, func(v api.KubernetesVersion) bool { return v.Component == component })
	}):
		return false
	case slices.ContainsFunc(c.Kubernetes, func(v api.KubernetesVersion) bool { return !st.RulesOutKubernetes(v.Component, v.Tag, cve) }):
		return false
	case a.Kubernetes && !inBulletin:
		// It says nothing about the mesh, whose versions may be unreadable
		// for good.
		return true
	}
	return !slices.ContainsFunc(c.Versions, func(v api.MeshVersion) bool { return !st.RulesOut(v.ImageTag, cve) })
}

// sourceName is a name safe to put in a title. A caller can make up its name,
// and one like an address would become a link.
var sourceName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

var trafficTitles = map[traffic.Kind]string{
	traffic.KindNewCaller:  "called something in the cluster it never called before",
	traffic.KindNewOutside: "called an address outside the mesh it never called before",
	traffic.KindPlaintext:  "sent unencrypted calls, which it did not do before",
	traffic.KindDenied:     "got many 401 or 403 answers",
	traffic.KindNotFound:   "got many 404 answers",
	traffic.KindKnownBad:   "called an address that ThreatFox lists as used by attackers",
}

// trafficAlerts returns an alert for each recent unusual traffic event.
func (s *Store) trafficAlerts(now time.Time) []alerts.Alert {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []alerts.Alert
	for cluster, st := range s.Traffic {
		for _, e := range st.Events {
			if now.Sub(e.At()) > alerts.TrafficMaxAge {
				continue
			}
			who := "An unknown caller"
			switch {
			case e.SourceWorkload == "":
			case !sourceName.MatchString(e.SourceNamespace) || !sourceName.MatchString(e.SourceWorkload):
				who = "A caller with an odd name"
			default:
				who = e.SourceNamespace + "/" + e.SourceWorkload
			}
			what := trafficTitles[e.Kind]
			if what == "" {
				what = "did something unusual"
			}
			kind, severity := alerts.KindTraffic, alerts.Warning
			if e.Urgent() {
				kind, severity = alerts.KindThreat, alerts.Critical
			}
			out = append(out, alerts.Alert{
				Key: trafficKey + cluster + "/" + e.ID, Kind: kind, Severity: severity,
				Title:      fmt.Sprintf("%s %s, in cluster %s", who, what, cluster),
				PlainTitle: "A workload " + what,
				Cluster:    cluster, Rule: string(e.Kind), Targets: e.Targets, Path: "#security",
			})
		}
	}
	return out
}

// AlertSnapshot is everything worth an alert now.
func (s *Server) AlertSnapshot(now time.Time) alerts.Snapshot {
	st := s.Store.Advisories()
	sec := securityStatus(st, s.WatchingAdvisories, now, s.clusterStatuses(), s.Store.inventories())
	open := append(s.Store.incidentAlerts(), exploitedAlerts(sec)...)
	open = append(open, s.Store.trafficAlerts(now)...)
	return alerts.Snapshot{Open: open, Resolved: func(a alerts.Alert) bool {
		// Every open incident is in Open. Traffic events don't resolve.
		return a.Kind == alerts.KindIncident || (a.Kind == alerts.KindExploited && exploitedGone(st, sec, a))
	}}
}

// handleAlerts shows where alerts go and whether they arrive (ADR-0016).
func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	if s.Notifier == nil {
		writeJSON(w, http.StatusOK, []api.AlertDestination{})
		return
	}
	writeJSON(w, http.StatusOK, s.Notifier.Status(principal(r).InCluster))
}
