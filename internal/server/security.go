package server

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/nirvanagit/talam/internal/server/advisories"
	"github.com/nirvanagit/talam/internal/server/threatfox"
	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// InventoryEntry is which mesh versions one cluster runs (ADR-0013).
type InventoryEntry struct {
	// ScannedAt is when the agent looked. It resends an unchanged report
	// every few minutes with the time of its newest scan.
	ScannedAt  time.Time            `json:"scannedAt"`
	Version    string               `json:"version"`
	Components []mesh.MeshComponent `json:"components"`
}

// SetInventory replaces a cluster's inventory and reports whether it changed.
func (s *Store) SetInventory(cluster, version string, scannedAt time.Time, components []mesh.MeshComponent) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clusterLocked(cluster).LastSeen = time.Now().UTC()
	e := s.Inventories[cluster]
	s.Inventories[cluster] = &InventoryEntry{ScannedAt: scannedAt, Version: version, Components: components}
	// A report cut to the size limit has the version of the full one, so the
	// version alone doesn't say that nothing changed.
	if e != nil && e.Version == version && slices.Equal(e.Components, components) {
		return false
	}
	s.persistLocked()
	return true
}

// ForgetInventory drops a cluster's inventory: its agent no longer reports
// one, so what is stored would never be corrected.
func (s *Store) ForgetInventory(cluster string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.Inventories[cluster]; ok {
		delete(s.Inventories, cluster)
		s.persistLocked()
	}
}

func (s *Store) inventories() map[string]InventoryEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]InventoryEntry, len(s.Inventories))
	for c, e := range s.Inventories {
		out[c] = *e
	}
	return out
}

// Advisories returns what the vulnerability sources last said. The result is
// shared: don't change it.
func (s *Store) Advisories() advisories.State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Advisory
}

// SetAdvisories replaces what the vulnerability sources last said.
func (s *Store) SetAdvisories(st advisories.State) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Advisory = st
	s.persistLocked()
}

// reportMaxAge is how old the newest reading may be before it is shown as out
// of date. Agents scan every 30 seconds and resend within 5 minutes; for one
// with a schedule it counts from the next scan (outOfDate).
const reportMaxAge = 15 * time.Minute

// recentBulletins is how many of the newest bulletins are listed even if no
// cluster is affected, so a reader can see that the watch is up to date.
const recentBulletins = 10

// securityStatus works out how the published vulnerabilities apply to the
// given clusters. It is computed on every read, so a new bulletin applies at
// once to versions reported long ago.
func securityStatus(st advisories.State, watching bool, now time.Time, clusters []api.ClusterStatus, inventories map[string]InventoryEntry) api.SecurityStatus {
	out := api.SecurityStatus{Watching: watching, Sources: []api.SecuritySource{}, Clusters: []api.ClusterSecurity{}, Bulletins: []api.SecurityBulletin{}, KubernetesCVEs: []api.KubernetesCVE{}}
	for _, id := range advisories.Sources {
		s, checked := st.Sources[id]
		if !checked && len(st.Sources) > 0 {
			continue // turned off
		}
		src := api.SecuritySource{ID: id, Error: s.Error}
		if !s.CheckedAt.IsZero() {
			src.CheckedAt = &s.CheckedAt
		}
		if !s.ReadAt.IsZero() {
			src.ReadAt = &s.ReadAt
		}
		if id == advisories.SourceEPSS {
			src.DataDate = st.EPSSDate
		}
		out.Sources = append(out.Sources, src)
	}

	assessed := map[string]advisories.Assessment{} // by image tag
	affected := map[string][]string{}              // bulletin or CVE ID to clusters
	unreadable := map[string]bool{}                // CVEs that keep a version from being checked
	for _, c := range clusters {
		cs := api.ClusterSecurity{Cluster: c.Cluster, Connected: c.Connected, Versions: []api.MeshVersion{}, Kubernetes: []api.KubernetesVersion{}}
		inv, ok := inventories[c.Cluster]
		cs.Reported, cs.NextScanAt = ok, c.NextScanAt
		if ok && outOfDate(c, inv.ScannedAt, now) {
			cs.OutOfDateSince = &inv.ScannedAt
		}
		at := map[[2]string]int{} // component and tag to index in cs.Versions or cs.Kubernetes
		for _, comp := range inv.Components {
			if mesh.IsKubernetes(comp.Component) {
				addKubernetes(st, &cs, comp, at, affected, unreadable)
				continue
			}
			key := [2]string{comp.Component, comp.ImageTag}
			i, seen := at[key]
			if !seen {
				a, done := assessed[comp.ImageTag]
				if !done {
					a = st.Assess(comp.ImageTag)
					assessed[comp.ImageTag] = a
				}
				v := api.MeshVersion{
					Component: comp.Component, ImageTag: comp.ImageTag, Version: a.Version,
					Verdict: string(a.Verdict), Reason: a.Reason, Bulletins: []string{},
					WorstCVSS: a.WorstCVSS, KnownExploited: a.KnownExploited, UpgradeTo: a.UpgradeTo,
				}
				var cves []string
				for _, b := range a.Bulletins {
					cves = append(cves, b.CVEs...)
					v.Bulletins = append(v.Bulletins, b.ID)
					if !slices.Contains(affected[b.ID], c.Cluster) {
						affected[b.ID] = append(affected[b.ID], c.Cluster)
					}
				}
				v.Likeliest = likeliest(st, cves)
				i = len(cs.Versions)
				at[key] = i
				cs.Versions = append(cs.Versions, v)
			}
			v := &cs.Versions[i]
			v.Pods += comp.Pods
			if comp.Workload != "" {
				v.Workloads = append(v.Workloads, api.MeshWorkload{Namespace: comp.Namespace, Name: comp.Workload, Pods: comp.Pods})
			}
		}
		out.Clusters = append(out.Clusters, cs)
	}

	for i, b := range st.Newest() {
		if i >= recentBulletins && len(affected[b.ID]) == 0 && len(b.Unclear) == 0 {
			continue
		}
		sb := api.SecurityBulletin{
			ID: b.ID, URL: "https://istio.io/latest/news/security/" + strings.ToLower(b.ID) + "/",
			Published: b.Published, Description: b.Description, CVEs: b.CVEs, CVSS: b.CVSS,
			Releases: b.Releases, Unclear: b.Unclear, AffectedClusters: affected[b.ID], Likeliest: likeliest(st, b.CVEs),
		}
		for _, c := range b.CVEs {
			if _, ok := st.KEV[c]; ok {
				sb.KnownExploited = append(sb.KnownExploited, c)
			}
		}
		out.Bulletins = append(out.Bulletins, sb)
	}
	out.KubernetesCVEs = append(out.KubernetesCVEs, kubernetesCVEs(st, affected, unreadable)...)
	return out
}

func likeliest(st advisories.State, cves []string) *api.AttackLikelihood {
	cve, s := st.Likeliest(cves)
	if cve == "" {
		return nil
	}
	return &api.AttackLikelihood{CVE: cve, Score: s.Score, Percentile: s.Percentile}
}

// addKubernetes adds a version of Kubernetes software to cs (ADR-0017).
func addKubernetes(st advisories.State, cs *api.ClusterSecurity, comp mesh.MeshComponent, at map[[2]string]int, affected map[string][]string, unreadable map[string]bool) {
	key := [2]string{comp.Component, comp.ImageTag}
	if i, seen := at[key]; seen {
		cs.Kubernetes[i].Count += comp.Pods
		return
	}
	at[key] = len(cs.Kubernetes)
	a := st.AssessKubernetes(comp.Component, comp.ImageTag)
	v := api.KubernetesVersion{
		Component: comp.Component, Tag: comp.ImageTag, Verdict: string(a.Verdict), Reason: a.Reason, CVEs: []string{},
		WorstCVSS: a.WorstCVSS, KnownExploited: a.KnownExploited, UpgradeTo: a.UpgradeTo, Count: comp.Pods,
	}
	for _, c := range a.CVEs {
		v.CVEs = append(v.CVEs, c.ID)
		if !slices.Contains(affected[c.ID], cs.Cluster) {
			affected[c.ID] = append(affected[c.ID], cs.Cluster)
		}
	}
	for _, id := range a.Unreadable {
		unreadable[id] = true
	}
	v.Likeliest = likeliest(st, v.CVEs)
	cs.Kubernetes = append(cs.Kubernetes, v)
}

// kubernetesCVEs lists the newest CVEs in software talam looks for, those
// that list a version some cluster runs, those to check by hand, and those
// left out, so that a wrong guess about what they concern can be seen.
func kubernetesCVEs(st advisories.State, affected map[string][]string, unreadable map[string]bool) (out []api.KubernetesCVE) {
	recent := 0
	for _, c := range st.NewestKubernetes() {
		// An entry that can't be read is worth a person's time only if it
		// may be about a version that runs.
		check := len(c.Unclear) > 0 || unreadable[c.ID]
		if !c.Other {
			recent++
		}
		if len(affected[c.ID]) == 0 && !check && !c.Other && recent > recentBulletins {
			continue
		}
		k := api.KubernetesCVE{
			ID: c.ID, Published: c.Published, Summary: c.Summary, CVSS: c.CVSS, Likelihood: likeliest(st, []string{c.ID}),
			CheckYourself: check, OtherSoftware: c.Other, AffectedClusters: affected[c.ID],
		}
		if c.Issue > 0 {
			k.URL = fmt.Sprintf("https://github.com/kubernetes/kubernetes/issues/%d", c.Issue)
		}
		_, k.KnownExploited = st.KEV[c.ID]
		for _, r := range c.Ranges {
			k.Affected = append(k.Affected, r.Text)
		}
		for _, e := range slices.Concat(c.Unclear, c.Unreadable) {
			k.Affected = append(k.Affected, e.Text)
		}
		k.Affected = slices.Compact(k.Affected)
		out = append(out, k)
	}
	return out
}

// handleSecurity shows which clusters run mesh versions with published
// vulnerabilities (ADR-0013).
func (s *Server) handleSecurity(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	clusters := slices.DeleteFunc(s.clusterStatuses(), func(c api.ClusterStatus) bool { return !p.InCluster(c.Cluster) })
	out := securityStatus(s.Store.Advisories(), s.WatchingAdvisories, time.Now(), clusters, s.Store.inventories())
	out.ThreatFox = threatList(s.ThreatFox.Status())
	writeJSON(w, http.StatusOK, out)
}

func threatList(st threatfox.Status) api.ThreatList {
	out := api.ThreatList{On: st.On, Listed: st.List.Len(), Error: st.Error}
	if st.On {
		out.CheckedAt = &st.CheckedAt
	}
	if st.List != nil {
		out.ReadAt = &st.List.ReadAt
	}
	return out
}
