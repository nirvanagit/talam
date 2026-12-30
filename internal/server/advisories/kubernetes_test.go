package advisories

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nirvanagit/talam/pkg/mesh"
)

// feed builds a feed from ID, summary and text triples.
func feed(fields ...string) string {
	items := []map[string]string{}
	for i := 0; i < len(fields); i += 3 {
		items = append(items, map[string]string{
			"id": fields[i], "summary": fields[i+1], "content_text": fields[i+2],
			"date_published": "2026-12-08T10:00:00Z", "url": "https://github.com/kubernetes/kubernetes/issues/1234",
		})
	}
	raw, _ := json.Marshal(map[string]any{"items": items})
	return string(raw)
}

func epssFile(rows string) []byte {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	_, _ = zw.Write([]byte("#model_version:v2026.03.14,score_date:2026-12-29T12:00:00Z\ncve,epss,percentile\n" + rows))
	_ = zw.Close()
	return b.Bytes()
}

func kubeState(t *testing.T, fields ...string) State {
	t.Helper()
	cves, unread, err := parseKubernetes([]byte(feed(fields...)))
	if err != nil {
		t.Fatal(err)
	}
	return State{Kubernetes: cves, KubernetesUnread: unread, KEV: map[string]string{"CVE-2026-5001": "2026-12-10"}}
}

// realFeedExceptions are entries whose two sections disagree.
var realFeedExceptions = map[string]bool{
	// Fixed in 1.29.14, but 1.29 isn't listed: the feature was off there.
	"CVE-2025-0426 kubelet 1.29.13": true,
}

// The texts are in the forms the real feed uses.
func TestKubernetesFeedForms(t *testing.T) {
	const cp, node, nginx = mesh.ComponentKubernetes, mesh.ComponentKubelet, mesh.ComponentIngressNginx
	for name, tc := range map[string]struct {
		summary, text string
		want          map[string]Match // "component version"
	}{
		"ranges and an open start": {"data race", "#### Affected Versions\n\n- kube-apiserver v1.37.0 - v1.37.3\n- kube-apiserver v1.36.0 to 1.36.7\n- kube-apiserver <= v1.35.11\n- k8s.io/client-go v0.37.0 - v0.37.3, <= v0.35.11\n\nThe affected code has been present since v1.11.\n\n#### Fixed Versions\n- kube-apiserver v1.30.0\n",
			map[string]Match{cp + " 1.37.3": MatchAffected, cp + " 1.37.4": MatchNotListed, cp + " 1.36.8": MatchNotListed, cp + " 1.30.0": MatchAffected, cp + " 1.38.0": MatchNotListed, node + " 1.36.1": MatchNotListed}},
		"only upper bounds": {"x", "### Affected Versions\nkubelet: <= v1.34.11\nkubelet: <= v1.36.4\nkubelet: = v1.37.0\n### How do I mitigate this vulnerability?\nkubelet <= v1.99.0\n",
			map[string]Match{node + " 1.34.12": MatchNotListed, node + " 1.33.1": MatchAffected, node + " 1.36.0": MatchAffected, node + " 1.37.0": MatchAffected, node + " 1.37.1": MatchNotListed,
				node + " 1.35.3": MatchNotCovered /* between what is listed */, cp + " 1.36.0": MatchNotListed}},
		"no component, so any of them": {"Bypass of seccomp profile enforcement", "**Affected Versions**\nv1.27.0 - v1.27.1\n<=v1.26.4\n\n**Fixed Versions**\nv1.27.2\n",
			map[string]Match{node + " 1.27.1": MatchAffected, cp + " 1.27.1": MatchAffected, node + " 1.27.2": MatchNotListed, nginx + " 1.11.0": MatchNotListed}},
		"the summary names the component": {"ingress-nginx admission controller RCE escalation", "#### Affected Versions\n\n- < v1.11.0\n- v1.11.0 \\- 1.11.4  \n- v1.12.0\n",
			map[string]Match{nginx + " 1.10.9": MatchAffected, nginx + " 1.11.4": MatchAffected, nginx + " 1.11.5": MatchNotListed, nginx + " 1.12.0": MatchAffected, nginx + " 1.12.1": MatchNotListed, cp + " 1.11.1": MatchNotListed}},
		"older than what is listed": {"checkpoint", "#### Affected Versions\n- kubelet v1.32.0 to v1.32.1\n- kubelet v1.31.0 to v1.31.5\n",
			map[string]Match{node + " 1.30.0": MatchNotCovered, node + " 1.31.6": MatchNotListed}},
		"no end, with fixes": {"storage", "#### Affected Versions\n- kubelet >= v1.8.0 (including all later minor versions)\n#### Fixed Versions\n- kubelet master - fixed by #1\n- kubelet v1.28.4 - fixed by #2\n- kubelet v1.27.8 - fixed by #3\n",
			map[string]Match{node + " 1.28.3": MatchAffected, node + " 1.28.4": MatchNotListed, node + " 1.26.0": MatchAffected, node + " 1.33.0": MatchNotListed}},
		"no end and no fix": {"race", "#### Affected Versions\nkube-apiserver >= v1.3\n#### Fixed Versions\n- None.\n", map[string]Match{cp + " 1.33.0": MatchUnclear, node + " 1.33.0": MatchNotListed}},
		"all versions":      {"gitRepo", "**Affected Versions**\nAll versions of Kubernetes\n", map[string]Match{cp + " 1.33.0": MatchUnclear, node + " 1.33.0": MatchUnclear, nginx + " 1.12.0": MatchNotListed}},
		"links and notes":   {"json-patch", "### Affected versions:\n* Kubernetes v1.0.x-1.10.x\n* Kubernetes v1.11.0-1.11.7 (fixed in [v1.11.8](https://x.example/a.md/#v1118))\n<= v0.9.9, resolved in 1.0.0 by https://x.example\n", map[string]Match{cp + " 1.10.99": MatchAffected, cp + " 1.11.7": MatchAffected, cp + " 1.11.8": MatchNotListed}},
		"prior to":          {"x", "#### Affected Versions\n- all kube-apiserver versions prior to v1.16.0\n", map[string]Match{cp + " 1.15.9": MatchAffected, cp + " 1.16.0": MatchNotListed}},
		"fixed in the minor before .0": {"ingress-nginx x", "#### Affected Versions\n- ingress-nginx: < 1.13.8\n- ingress-nginx: < 1.14.4\n- ingress-nginx: < 1.15.0\n",
			map[string]Match{nginx + " 1.14.3": MatchAffected, nginx + " 1.14.4": MatchNotListed, nginx + " 1.14.9": MatchNotListed, nginx + " 1.13.8": MatchNotListed, nginx + " 1.12.0": MatchAffected, nginx + " 1.15.0": MatchNotListed}},
		"only a .0 end":      {"x", "#### Affected Versions\n- kubelet < v1.36.0\n", map[string]Match{node + " 1.35.9": MatchAffected, node + " 1.36.0": MatchNotListed}},
		"unknown form":       {"x", "#### Affected Versions\n- kubelet v1.36.0 through the third patch\n", map[string]Match{node + " 1.36.1": MatchUnreadable, node + " 1.35.0": MatchUnreadable, node + " 1.37.0": MatchNotListed}},
		"no list":            {"ingress-nginx mirror-target", "CVSS:3.1/AV:N\nThis affects ingress-nginx, listening on 127.0.0.1. A fork fixed it in 1.15.2-prime1.\n", map[string]Match{nginx + " 1.15.1": MatchUnreadable, nginx + " 1.16.0": MatchNotListed, node + " 1.10.0": MatchNotListed}},
		"no list, all of it": {"kubelet thing", "All Kubernetes versions are affected. See v1.2.3.\n", map[string]Match{node + " 1.33.0": MatchUnclear}},
	} {
		c := kubeState(t, "CVE-2026-5001", tc.summary, tc.text).Kubernetes["CVE-2026-5001"]
		if c.Other {
			t.Errorf("%s: taken for other software", name)
		}
		for what, want := range tc.want {
			component, version, _ := strings.Cut(what, " ")
			v, _ := parseVersion(version)
			if got := c.Match(component, v); got != want {
				t.Errorf("%s: %s is %s, want %s (%+v)", name, what, got, want, c)
			}
		}
	}
}

// A form the parser doesn't know must never turn into "no CVE lists it".
func TestKubernetesFeedSaysWhatItCannotRead(t *testing.T) {
	const cp, node = mesh.ComponentKubernetes, mesh.ComponentKubelet
	bullet := func(s string) string { return "#### Affected Versions\n\n- " + s + "\n" }
	for text, components := range map[string][]string{
		bullet("kubelet on Windows v1.37.0 - v1.37.3"):                                                 {node},
		bullet("kube-apiserver and kubelet v1.37.0 - v1.37.3"):                                         {cp, node},
		bullet("kube-apiserver/kubelet v1.37.0 - v1.37.3"):                                             {cp, node},
		bullet("controller-manager v1.37.0 - v1.37.3"):                                                 {cp},
		bullet("Kubernetes controller manager <= v1.37.3"):                                             {cp},
		bullet("Kubernetes clusters <= v1.37.3"):                                                       {cp, node},
		bullet("versions <= v1.37.3"):                                                                  {cp, node},
		bullet("Versions v1.37.0 through v1.37.3"):                                                     {cp, node},
		bullet("Kubernetes versions before v1.37.4"):                                                   {cp, node},
		bullet("All versions of kubelet prior to v1.37.4"):                                             {node},
		bullet("kubelet: v1.36.0 - v1.36.7; v1.37.0 - v1.37.3"):                                        {node},
		bullet("kubelet >= v1.37.0 < v1.37.4"):                                                         {node},
		bullet("kubelet v1.37.0, v1.37.1 and v1.37.2"):                                                 {node},
		bullet("kubelet v1.37.0, v1.37.1, and v1.37.2"):                                                {node},
		bullet("kube-apiserver v1.35.0+"):                                                              {cp},
		bullet("kube-apiserver v1.35+"):                                                                {cp},
		bullet("kube-apiserver v1.35.0 and later"):                                                     {cp},
		bullet("kube-apiserver v1.35.0 or newer"):                                                      {cp},
		bullet("kube-apiserver > v1.35.0"):                                                             {cp},
		bullet("kube-apiserver: v1.35.0 - present"):                                                    {cp},
		bullet("All versions since v1.35.0"):                                                           {cp, node},
		bullet("worker nodes v1.37.0 - v1.37.3"):                                                       {cp, node},
		bullet("Kubernetes control-plane <= v1.37.3"):                                                  {cp, node},
		bullet("Unsupported versions <= v1.37"):                                                        {cp, node},
		bullet("EOL versions <= v1.37"):                                                                {cp, node},
		bullet("Current releases <= v1.37"):                                                            {cp, node},
		bullet("Unpatched Kubernetes <= v1.37.3"):                                                      {cp, node},
		bullet("At least v1.35.0"):                                                                     {cp, node},
		bullet("Starting with v1.35.0"):                                                                {cp, node},
		bullet("Introduced in v1.30.0"):                                                                {cp, node},
		"#### Affected Versions\nAll clusters running v1.35.0 or later are affected.\n":                {cp, node},
		"Kubernetes v1.35.0 and later are affected.\n":                                                 {cp, node},
		bullet("kubelet v1.35.0 (and later)"):                                                          {node},
		bullet("kubelet v1.35.0 (and all later versions)"):                                             {node},
		bullet("kubelet v1.35.0 and all newer versions"):                                               {node},
		bullet("kubelet v1.35.0 to latest"):                                                            {node},
		bullet("kubelet v1.35.0 up to the latest"):                                                     {node},
		bullet("kubelet v1.35.0 through current"):                                                      {node},
		bullet("kubelet v1.35.0 and beyond"):                                                           {node},
		bullet("kubelet v1.35.0 and after"):                                                            {node},
		bullet("kubelet v1.35.0 and subsequent releases"):                                              {node},
		bullet("kubelet after v1.35.0"):                                                                {node},
		bullet("v1.37.0 — v1.37.3"):                                                                    {cp, node},
		bullet("v1.37.0 (inclusive) … v1.37.3"):                                                        {cp, node},
		bullet("Kubernetes at or below v1.37.3"):                                                       {cp, node},
		bullet("Kubernetes GA releases <= v1.37.3"):                                                    {cp, node},
		bullet("Kubernetes server v1.37.0 - v1.37.3"):                                                  {cp, node},
		bullet("Kubernetes master v1.37.0 - v1.37.3"):                                                  {cp, node},
		bullet("Kubernetes API v1.37.0 - v1.37.3"):                                                     {cp, node},
		bullet("API Servers v1.37.0 - v1.37.3"):                                                        {cp},
		bullet("kube-api v1.37.0 - v1.37.3"):                                                           {cp},
		bullet("kube-proxies v1.37.0 - v1.37.3"):                                                       {node},
		bullet("k8s.io/kubernetes v1.37.0 - v1.37.3"):                                                  {cp, node},
		bullet("kubelet on Windows 10.0.17763, v1.37.x"):                                               {node},
		"#### Affected Versions\nThis issue was introduced in v1.36.0 and is present up to v1.37.3.\n": {cp, node},
		"#### Affected Versions\n- kubelet v1.36.0 - v1.36.3\n\nThe 1.37 line, up to v1.37.3, has the same problem.\n": {node},
		"#### Affected Versions\n- kubelet v1.36.0 - v1.36.3\n- same for the v1.37.3 patch line\n":                     {node},
		"Kubernetes versions v1.37.0 to v1.37.3 are affected.\n":                                                       {cp, node},
		"Kubelets v1.37.0 to v1.37.3 are affected.\n":                                                                  {node},
		"#### Impacted Versions\n- kubelet v1.37.0 - v1.37.3\n":                                                        {node},
		"#### Affected Versions\nKubernetes versions before v1.37.4\n":                                                 {cp, node},
	} {
		c := kubeState(t, "CVE-2026-5001", "x", text).Kubernetes["CVE-2026-5001"]
		for _, component := range components {
			if got := c.Match(component, Version{1, 37, 2}); got != MatchAffected && got != MatchUnreadable {
				t.Errorf("%q: %s 1.37.2 is %s (%+v)", text, component, got, c)
			}
		}
	}
}

// If the summary names the component, a name talam doesn't know isn't enough
// to leave the entry out.
func TestKubernetesFeedTrustsTheSummary(t *testing.T) {
	c := kubeState(t, "CVE-2026-5001", "Kubelet leaks tokens", "#### Affected Versions\n- The Node Agent v1.37.0 - v1.37.3\n").Kubernetes["CVE-2026-5001"]
	if got := c.Match(mesh.ComponentKubelet, Version{1, 37, 2}); got != MatchUnreadable {
		t.Errorf("%s: %+v", got, c)
	}
	if got := c.Match(mesh.ComponentKubelet, Version{1, 38, 0}); got != MatchNotListed {
		t.Errorf("a newer minor version is %s", got)
	}
}

// What talam reads in every entry of the real feed. Each line was compared
// with the entry's text by hand; a change here needs the same.
func TestRealKubernetesFeedReading(t *testing.T) {
	raw, err := os.ReadFile("testdata/kubernetes-feed-2026-12-29.json")
	if err != nil {
		t.Fatal(err)
	}
	cves, _, err := parseKubernetes(raw)
	if err != nil {
		t.Fatal(err)
	}
	var got strings.Builder
	version := func(v Version) string { return strings.ReplaceAll(v.String(), fmt.Sprint(anyPatch), "x") }
	for _, c := range (State{Kubernetes: cves}).NewestKubernetes() {
		fmt.Fprintf(&got, "%s", c.ID)
		if c.Other {
			got.WriteString(" other software")
		}
		got.WriteString("\n")
		for _, r := range c.Ranges {
			from := version(r.From)
			if r.OpenStart {
				from = "start"
			}
			fmt.Fprintf(&got, "  %s: %s to before %s\n", r.Component, from, version(r.Next))
		}
		for _, e := range c.Unclear {
			fmt.Fprintf(&got, "  %s: in words\n", cmp.Or(e.Component, "nobody named"))
		}
		for _, e := range c.Unreadable {
			top := "any version"
			if e.Highest != nil {
				top = "up to " + version(e.Highest.line())
			}
			fmt.Fprintf(&got, "  %s: unreadable, %s\n", e.Component, top)
		}
	}
	const file = "testdata/kubernetes-feed-2026-12-29.txt"
	if os.Getenv("UPDATE") != "" {
		if err := os.WriteFile(file, []byte(got.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if got.String() != string(want) {
		t.Errorf("read differently than %s; run with UPDATE=1 and check the diff against the entries", file)
	}
}

// The real feed says in two places which releases have a hole: under
// "Affected Versions", which talam reads, and under "Fixed Versions", which
// it reads only for open ranges. So the second checks the first: a fixed
// release must not be affected, and the one before it must be.
func TestRealKubernetesFeed(t *testing.T) {
	raw, err := os.ReadFile("testdata/kubernetes-feed-2026-12-29.json")
	if err != nil {
		t.Fatal(err)
	}
	cves, unread, err := parseKubernetes(raw)
	if err != nil || unread > 0 {
		t.Fatal(unread, err)
	}
	var items struct {
		Items []struct {
			ID      string `json:"id"`
			Summary string `json:"summary"`
			Text    string `json:"content_text"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &items); err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, it := range items.Items {
		c := cves[it.ID]
		if len(c.Ranges) == 0 {
			continue
		}
		_, fixed, _ := sections(it.Text)
		about := mentioned(it.Summary)
		component := func(name string) (string, bool) {
			if strings.Trim(name, " :") == "" && about != "" {
				return about, true
			} else if strings.Trim(name, " :") == "" {
				return componentAny, true
			}
			return kubeName(name)
		}
		for _, on := range []string{mesh.ComponentKubernetes, mesh.ComponentKubelet, mesh.ComponentIngressNginx} {
			for _, as := range []string{on, componentAny} {
				if as == componentAny && on == mesh.ComponentIngressNginx {
					continue
				}
				for _, v := range fixedIn(fixed, as, component) {
					checked++
					if got := c.Match(on, v); got == MatchAffected && !realFeedExceptions[it.ID+" "+on+" "+v.String()] {
						t.Errorf("%s: %s %s has the fix, but is %s", it.ID, on, v, got)
					}
					if v.Patch == 0 {
						continue
					}
					v.Patch--
					if got := c.Match(on, v); got != MatchAffected && !realFeedExceptions[it.ID+" "+on+" "+v.String()] {
						t.Errorf("%s: %s %s lacks the fix, but is %s", it.ID, on, v, got)
					}
				}
			}
		}
	}
	if checked < 150 {
		t.Errorf("only %d fixed releases checked", checked)
	}
	t.Logf("%d fixed releases checked", checked)
}

func TestKubernetesFeedLeavesOutOtherSoftware(t *testing.T) {
	for summary, text := range map[string]string{
		"azure: allows reading":             "#### Affected Versions\n- `cluster-api-provider-azure` **1.19.0** - **1.26.2**\n- `cluster-api-provider-azure` < **1.26.3**\n",
		"C# client":                         "#### Affected Versions\n- All versions of the Kubernetes C# client prior to the next release <=17.0.13\n",
		"VM images":                         "#### Affected Versions\n- Kubernetes Image Builder versions <= v0.1.37\n",
		"kubectl cp path traversal":         "### Affected Versions\n- kubectl v1.34.0 to v1.34.11\n",
		"CSI Driver for NFS path traversal": "#### Affected Versions\n- < v4.13.1\n",
		"Linux kernel":                      "#### Affected Versions\n- Linux <= 5.10\n",
		"load balancers":                    "#### Affected Versions\n- AWS Load Balancer Controller Manager v2.4.1\n",
		"cloud":                             "#### Affected Versions\n- azure cloud-controller-manager v1.37.1\n",
		"kubectl cp symlinks":               "Versions v1.13.10 and v1.14.6 are affected.\n",
	} {
		if c := kubeState(t, "CVE-2026-5001", summary, text).Kubernetes["CVE-2026-5001"]; !c.Other || len(c.Ranges)+len(c.Unclear)+len(c.Unreadable) > 0 {
			t.Errorf("%s: %+v", summary, c)
		}
	}
}

func TestAssessKubernetes(t *testing.T) {
	st := kubeState(t,
		"CVE-2026-5001", "x", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H\n#### Affected Versions\n- kube-apiserver v1.36.0 - v1.36.4\n- kube-apiserver <= v1.35.8\n",
		"CVE-2026-5002", "x", "#### Affected Versions\n- kube-apiserver v1.36.5\n",
		"CVE-2026-5003", "x", "#### Affected Versions\n- kubelet v1.36 and friends\n")
	for tag, want := range map[string]struct {
		verdict   Verdict
		cves      int
		upgrade   string
		exploited int
	}{
		"v1.36.4": {VerdictAffected, 1, "1.36.6", 1}, "v1.36.6": {VerdictNotListed, 0, "", 0}, "v1.34.0": {VerdictAffected, 1, "1.36.6", 1}, // 5002 lists only 1.36
		// A provider may have added the fix to its build, but took none out.
		"v1.36.4-gke.1200": {VerdictUnknown, 1, "", 1}, "v1.36.6+k3s1": {VerdictNotListed, 0, "", 0},
		"v1.36.0-rc.1": {VerdictUnknown, 0, "", 0}, "v1.36.6-rc1+k3s1": {VerdictUnknown, 0, "", 0}, "": {VerdictUnknown, 0, "", 0}, "nonsense": {VerdictUnknown, 0, "", 0},
	} {
		a := st.AssessKubernetes(mesh.ComponentKubernetes, tag)
		if a.Verdict != want.verdict || len(a.CVEs) != want.cves || a.UpgradeTo != want.upgrade || len(a.KnownExploited) != want.exploited || (a.Verdict == VerdictUnknown && a.Reason == "") {
			t.Errorf("%q: %+v", tag, a)
		}
	}
	if a := st.AssessKubernetes(mesh.ComponentKubernetes, "v1.36.4"); a.WorstCVSS == nil || *a.WorstCVSS != 8.8 {
		t.Errorf("CVSS = %v", a.WorstCVSS)
	}
	if a := st.AssessKubernetes(mesh.ComponentKubelet, "v1.36.9"); a.Verdict != VerdictUnknown || !slices.Equal(a.Unreadable, []string{"CVE-2026-5003"}) {
		t.Errorf("with an unreadable entry: %+v", a)
	}
	st.KubernetesUnread = 1
	if a := st.AssessKubernetes(mesh.ComponentKubernetes, "v1.36.6"); a.Verdict != VerdictUnknown {
		t.Errorf("with an entry that has no CVE name: %+v", a)
	}
	if a := (State{}).AssessKubernetes(mesh.ComponentKubernetes, "v1.36.6"); a.Verdict != VerdictUnknown {
		t.Errorf("without a feed: %+v", a)
	}
}

func TestRulesOutKubernetes(t *testing.T) {
	st := kubeState(t, "CVE-2026-5001", "x", "#### Affected Versions\n- kube-apiserver v1.36.0 - v1.36.4\n")
	st.KEV["CVE-2026-1111"], st.KEV["CVE-2026-2222"] = "", ""
	st.Bulletins = map[string]Bulletin{"b": {CVEs: []string{"CVE-2026-1111"}}}
	for _, tc := range []struct {
		tag, cve string
		want     bool
	}{
		{"v1.36.4", "CVE-2026-5001", false}, {"v1.36.5", "CVE-2026-5001", true}, {"v1.35.0", "CVE-2026-5001", false}, {"odd", "CVE-2026-5001", false},
		{"v1.36.4", "CVE-2026-1111", true}, {"v1.36.4", "CVE-2026-7777", true},
		{"v1.36.4", "CVE-2026-2222", true}, // not in Kubernetes' feed
	} {
		if got := st.RulesOutKubernetes(mesh.ComponentKubernetes, tc.tag, tc.cve); got != tc.want {
			t.Errorf("%+v: %t", tc, got)
		}
	}
	st.Kubernetes = nil // never read
	if !st.RulesOutKubernetes(mesh.ComponentKubernetes, "v1.36.4", "CVE-2026-1111") {
		t.Error("an unread feed must not keep Istio's CVE open")
	}
}

func TestKubernetesFeedLimits(t *testing.T) {
	var long strings.Builder
	for i := range 8000 {
		fmt.Fprintf(&long, "- kubelet v1.%d.%d\n", i%1000, i/1000)
	}
	for name, text := range map[string]string{"many ranges": "#### Affected Versions\n" + long.String(), "long text": strings.Repeat("x", maxKubeText+1)} {
		if _, _, err := parseKubernetes([]byte(feed("CVE-2026-5001", "x", text))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Reading takes time in proportion to the text, not to its square.
func TestKubernetesFeedIsReadInTime(t *testing.T) {
	text := "#### Affected Versions\n" + strings.Repeat("- kubelet >= v1.1\n", 4000) + "#### Fixed Versions\n" + strings.Repeat("- kubelet v1.2.3\n", 4000)
	start := time.Now()
	if _, _, err := parseKubernetes([]byte(feed("CVE-2026-5001", "x", text))); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("took %s", took)
	}
}

func TestCVSS(t *testing.T) {
	// Scores from the Kubernetes feed and FIRST's examples.
	for vector, want := range map[string]float64{
		"CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:H": 8.5, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H": 9.9, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N": 9.6,
		"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:L": 2.7, "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0,
	} {
		if got := cvssOf("Rated (" + vector + ")"); got == nil || *got != want {
			t.Errorf("%s: %v, want %v", vector, got, want)
		}
	}
	for _, bad := range []string{"", "CVSS:3.1/AV:N/AC:L", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:Z/C:H/I:H/A:H"} {
		if got := cvssOf(bad); got != nil {
			t.Errorf("%q: %v", bad, *got)
		}
	}
}

func TestParseEPSS(t *testing.T) {
	want := map[string]bool{"CVE-2026-1": true, "CVE-2026-2": true}
	got, date, err := parseEPSS(epssFile("CVE-2026-1,0.93,0.998\nCVE-2026-3,0.1,0.2\n"), want)
	if err != nil || date != "2026-12-29" || len(got) != 1 || got["CVE-2026-1"] != (EPSSScore{0.93, 0.998}) {
		t.Errorf("%v %q %v", got, date, err)
	}
	st := State{EPSS: map[string]EPSSScore{"a": {0.1, 0.5}, "b": {0.2, 0.6}}}
	if cve, s := st.Likeliest([]string{"a", "none", "b"}); cve != "b" || s.Score != 0.2 {
		t.Errorf("likeliest = %s %v", cve, s)
	}
	whole := epssFile("CVE-2026-1,0.93,0.998\n")
	for name, raw := range map[string][]byte{
		"not gzip": []byte("cve,epss,percentile\n"), "cut off": whole[:len(whole)-9], "no rows": epssFile(""), "too few columns": epssFile("CVE-2026-1,0.9\n"),
		"over 1": epssFile("CVE-2026-1,93,0.9\n"), "NaN": epssFile("CVE-2026-1,NaN,0.9\n"),
	} {
		if _, _, err := parseEPSS(raw, want); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
