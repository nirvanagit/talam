package advisories

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nirvanagit/talam/internal/schedule"
)

func TestParseTag(t *testing.T) {
	for tag, want := range map[string]string{
		"1.30.3": "1.30.3", "v1.30.3": "1.30.3", "1.30.3-distroless": "1.30.3", "1.30.3-debug": "1.30.3",
		// Refused: not exactly one of Istio's releases.
		"": "", "latest": "", "1.30": "", "1.30.3-solo": "", "1.30.0-rc.1": "", "1.30-alpha.abc": "", "1.30.3-distroless-x": "", "99999999999999999999.1.1": "",
	} {
		v, err := ParseTag(tag)
		if want == "" {
			if err == nil {
				t.Errorf("%q: got %s, want it refused", tag, v)
			}
		} else if err != nil || v.String() != want {
			t.Errorf("%q: got %s, %v; want %s", tag, v, err, want)
		}
	}
}

func TestParseRange(t *testing.T) {
	for _, tc := range []struct {
		text    string
		in, out []string
	}{
		{"1.30.0 to 1.30.3", []string{"1.30.0", "1.30.3"}, []string{"1.29.9", "1.30.4"}},
		{"1.30 to 1.30.3", []string{"1.30.0"}, []string{"1.30.4"}},
		{"1.30.2", []string{"1.30.2"}, []string{"1.30.1", "1.30.3"}},
		{"All releases prior to 1.28.5", []string{"1.0.0", "1.28.4"}, []string{"1.28.5", "1.29.0"}},
		{"All 1.27 patch releases", []string{"1.27.0", "1.27.99"}, []string{"1.26.9", "1.28.0"}},
	} {
		r, ok := parseRange(tc.text)
		if !ok {
			t.Errorf("%q wasn't read", tc.text)
			continue
		}
		for _, s := range tc.in {
			if v, _ := parseVersion(s); !r.contains(v) {
				t.Errorf("%q should contain %s", tc.text, s)
			}
		}
		for _, s := range tc.out {
			if v, _ := parseVersion(s); r.contains(v) {
				t.Errorf("%q shouldn't contain %s", tc.text, s)
			}
		}
	}
	// Never guessed at.
	for _, s := range []string{"", "All releases 1.6 and later", "All releases since the introduction of X", "1.30.3 to 1.30.0", "1.29.0 to 1.30.2", "1.30.x"} {
		if r, ok := parseRange(s); ok {
			t.Errorf("%q was read as %+v", s, r)
		}
	}
}

func bulletin(releases, cvss, cves string) string {
	return "---\ntitle: T\ndescription: Something   bad.\ncves: [" + cves + "]\ncvss: \"" + cvss + "\"\nreleases: [" + releases + "]\npublishdate: 2026-05-01\n---\nBody <script>\n"
}

func mustParse(t *testing.T, n int, releases, cvss, cves string) Bulletin {
	t.Helper()
	b, err := parseBulletin(fmt.Sprintf("istio-security-2026-%03d/index.md", n), "x", []byte(bulletin(releases, cvss, cves)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func state(bs ...Bulletin) State {
	st := State{Bulletins: map[string]Bulletin{}, KEV: map[string]string{"CVE-2026-1111": "2026-05-02"}}
	for _, b := range bs {
		st.Bulletins[b.ID] = b
	}
	return st
}

func TestParseBulletin(t *testing.T) {
	b := mustParse(t, 1, `"1.30.0 to 1.30.3", "All releases 1.6 and later"`, "N/A", `CVE-2026-1111, cve-2026-1111, N/A, "<b>"`)
	if b.ID != "ISTIO-SECURITY-2026-001" || b.CVSS != nil || len(b.CVEs) != 1 || len(b.Ranges) != 1 || len(b.Unclear) != 1 || b.Description != "Something bad." || b.Published != "2026-05-01" {
		t.Errorf("got %+v", b)
	}
	for name, raw := range map[string]string{
		"empty": "", "no front matter": "hello", "no releases": bulletin("", "1", ""), "not yaml": "---\n\t{\n---\n",
	} {
		if _, err := parseBulletin("istio-security-2026-001/index.md", "x", []byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAssess(t *testing.T) {
	st := state(
		mustParse(t, 1, `"1.28.0 to 1.28.4", "1.29.0 to 1.29.2"`, "5.0", "CVE-2026-2222"),
		mustParse(t, 2, `"1.29.0 to 1.29.4", "1.30.0 to 1.30.1"`, "8.1", "CVE-2026-1111"),
		mustParse(t, 3, `"1.30.2"`, "N/A", ""),
		mustParse(t, 4, `"All releases since forever"`, "9.9", "CVE-2026-1111"),
	)
	for _, tc := range []struct {
		tag, upgrade string
		verdict      Verdict
		bulletins    int
		cvss         float64
		exploited    bool
	}{
		// 003 lists only 1.30, so nothing in 1.29 is known to be clear of it.
		{"1.29.1", "1.30.3", VerdictAffected, 2, 8.1, true},
		// 1.30.1's own bulletin ends at 1.30.2, which the next one lists.
		{"1.30.0", "1.30.3", VerdictAffected, 1, 8.1, true},
		{"1.30.2", "1.30.3", VerdictAffected, 1, 0, false},
		// Listed by none and covered by all. 004 can't be read, and doesn't
		// change that: it is shown for a person to check.
		{"1.30.3", "", VerdictNotListed, 0, 0, false},
		{"1.31.0", "", VerdictNotListed, 0, 0, false},
		// Not listed, but too old for the newer bulletins to say.
		{"1.29.5", "1.30.3", VerdictUnknown, 0, 0, false},
		{"1.20.0", "1.30.3", VerdictUnknown, 0, 0, false},
		{"1.30.3-vendor", "", VerdictUnknown, 0, 0, false},
	} {
		a := st.Assess(tc.tag)
		cvss := 0.0
		if a.WorstCVSS != nil {
			cvss = *a.WorstCVSS
		}
		if a.Verdict != tc.verdict || a.UpgradeTo != tc.upgrade || len(a.Bulletins) != tc.bulletins || cvss != tc.cvss || (len(a.KnownExploited) > 0) != tc.exploited {
			t.Errorf("%s: got %+v", tc.tag, a)
		}
		if a.Verdict == VerdictUnknown && a.Reason == "" {
			t.Errorf("%s: unknown without a reason", tc.tag)
		}
	}
	if a := (State{}).Assess("1.30.3"); a.Verdict != VerdictUnknown {
		t.Errorf("with nothing read: %+v", a)
	}
}

// A format nobody has seen yet must never read as "not listed".
func TestAssessDoesNotReassureAboutWhatItCannotRead(t *testing.T) {
	clear := mustParse(t, 1, `"1.30.0 to 1.30.3"`, "5", "")
	for _, s := range []string{"1.29.0 to 1.30.5", "1.30.0 - 1.30.5", "1.30.0 through 1.30.5", "1.30.5 and earlier"} {
		if a := state(clear, mustParse(t, 2, `"`+s+`"`, "5", "")).Assess("1.30.4"); a.Verdict != VerdictUnknown || a.Reason == "" {
			t.Errorf("%q: %+v", s, a)
		}
	}
	for _, s := range []string{"All releases 1.6 and later", "All releases since the introduction of X"} {
		if a := state(clear, mustParse(t, 2, `"`+s+`"`, "5", "")).Assess("1.30.4"); a.Verdict != VerdictNotListed || a.Reason == "" {
			t.Errorf("%q: %+v", s, a)
		}
	}
	partly := state(mustParse(t, 2, `"1.30.0 to 1.30.3", "1.30.4 - 1.30.6"`, "5", ""))
	if a := partly.Assess("1.30.2"); a.Verdict != VerdictAffected || a.UpgradeTo != "" || a.Reason == "" {
		t.Errorf("partly readable bulletin: %+v", a)
	}
	st := state(clear)
	st.Unread = []string{"ISTIO-SECURITY-2026-002"}
	if a := st.Assess("1.30.4"); a.Verdict != VerdictUnknown {
		t.Errorf("with a bulletin unread: %+v", a)
	}
	if a := st.Assess("1.30.3"); a.Verdict != VerdictAffected || a.UpgradeTo != "" {
		t.Errorf("with a bulletin unread: %+v", a)
	}
}

type memStore struct {
	mu sync.Mutex
	st State
}

func (m *memStore) Advisories() State     { m.mu.Lock(); defer m.mu.Unlock(); return m.st }
func (m *memStore) SetAdvisories(s State) { m.mu.Lock(); defer m.mu.Unlock(); m.st = s }

// fakeSources serves an index, its files and the KEV list.
type fakeSources struct {
	files     map[string]string // dir to content
	served    map[string]string // overrides what the file host returns
	kev       string
	kube      string
	epss      []byte
	truncated bool
	fetched   int
}

func (f *fakeSources) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/index":
		var tree []string
		for dir, content := range f.files {
			tree = append(tree, fmt.Sprintf(`{"path":%q,"type":"blob","sha":%q}`, dir+"/index.md", gitBlob([]byte(content))))
		}
		tree = append(tree, `{"path":"_index.md","type":"blob","sha":"x"}`, `{"path":"../../etc/istio-security-2026-001/index.md","type":"blob","sha":"x"}`)
		fmt.Fprintf(w, `{"truncated":%t,"tree":[%s]}`, f.truncated, strings.Join(tree, ","))
	case r.URL.Path == "/kev":
		_, _ = io.WriteString(w, f.kev)
	case r.URL.Path == "/kube":
		_, _ = io.WriteString(w, f.kube)
	case r.URL.Path == "/epss":
		_, _ = w.Write(f.epss)
	default:
		f.fetched++
		dir := strings.Split(strings.TrimPrefix(r.URL.Path, "/files/"), "/")[0]
		content, ok := f.served[dir]
		if !ok {
			content, ok = f.files[dir]
		}
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, content)
	}
}

func TestWatcher(t *testing.T) {
	const one, two = "istio-security-2026-001", "istio-security-2026-002"
	src := &fakeSources{
		files: map[string]string{one: bulletin(`"1.30.0 to 1.30.3"`, "7", ""), two: bulletin(`"1.30.4"`, "7", "")},
		kev:   `{"vulnerabilities":[{"cveID":"CVE-2026-1111","dateAdded":"2026-05-02"},{"cveID":"junk"}]}`,
		kube:  feed("CVE-2026-5001", "kubelet leak", "#### Affected Versions\n- kubelet <= v1.36.2\n"),
		epss:  epssFile("CVE-2026-5001,0.5,0.99\nCVE-2026-9999,0.1,0.2\n"),
	}
	ts := httptest.NewServer(src)
	defer ts.Close()
	store := &memStore{}
	w := &Watcher{Store: store, Log: slog.New(slog.DiscardHandler), IstioIndex: ts.URL + "/index", IstioFiles: ts.URL + "/files/", KEV: ts.URL + "/kev",
		Kubernetes: ts.URL + "/kube", EPSS: ts.URL + "/epss"}
	ctx := context.Background()
	check := func(ok bool) State {
		t.Helper()
		if got := w.Check(ctx); got != ok {
			t.Fatalf("Check = %t, sources %+v", got, store.st.Sources)
		}
		return store.st
	}

	st := check(true)
	if len(st.Bulletins) != 2 || len(st.KEV) != 1 || src.fetched != 2 {
		t.Fatalf("got %d bulletins, %d KEV, %d fetches", len(st.Bulletins), len(st.KEV), src.fetched)
	}
	if len(st.Kubernetes) != 1 || len(st.EPSS) != 1 || st.EPSS["CVE-2026-5001"].Score != 0.5 || st.EPSSDate != "2026-12-29" {
		t.Fatalf("kubernetes = %+v, epss = %+v made on %q", st.Kubernetes, st.EPSS, st.EPSSDate)
	}
	// Unchanged files aren't fetched again.
	if check(true); src.fetched != 2 {
		t.Errorf("fetched %d files, want 2", src.fetched)
	}
	// A different parser reads them again.
	store.st.Parser--
	if check(true); src.fetched != 4 {
		t.Errorf("fetched %d files after a parser change, want 4", src.fetched)
	}

	// The file host still serves the old file: the old copy stays, reported.
	readAt := store.st.Sources[SourceIstio].ReadAt
	src.served = map[string]string{one: src.files[one]}
	src.files[one] = bulletin(`"1.30.0 to 1.30.5"`, "7", "")
	st = check(false)
	if b := st.Bulletins["ISTIO-SECURITY-2026-001"]; b.Releases[0] != "1.30.0 to 1.30.3" {
		t.Errorf("got %v", b.Releases)
	}
	if s := st.Sources[SourceIstio]; s.Error == "" || !s.ReadAt.Equal(readAt) {
		t.Errorf("a stale file wasn't reported: %+v", s)
	}
	if len(st.Unread) != 1 || st.Unread[0] != "ISTIO-SECURITY-2026-001" {
		t.Errorf("unread = %v", st.Unread)
	}
	// Once it catches up, the new one is read.
	src.served = nil
	if st = check(true); len(st.Unread) != 0 || st.Bulletins["ISTIO-SECURITY-2026-001"].Releases[0] != "1.30.0 to 1.30.5" {
		t.Error("the changed bulletin wasn't read")
	}

	// Failures keep what was read, and one source's doesn't hide the other's.
	src.kev = `{"vulnerabilities":[]}`
	st = check(false)
	if len(st.KEV) != 1 || st.Sources[SourceKEV].Error == "" || st.Sources[SourceIstio].Error != "" {
		t.Errorf("empty KEV list: %d kept, sources %+v", len(st.KEV), st.Sources)
	}
	src.kev = `{"vulnerabilities":[{"cveID":"CVE-2026-1111"}]}`
	kube, epss := src.kube, src.epss
	src.kube, src.epss = `{"items":[]}`, epss[:len(epss)/2]
	st = check(false)
	if len(st.Kubernetes) != 1 || len(st.EPSS) != 1 || st.Sources[SourceKubernetes].Error == "" || st.Sources[SourceEPSS].Error == "" || st.Sources[SourceKEV].Error != "" {
		t.Errorf("empty feed and cut-off scores: %+v", st.Sources)
	}
	src.kube, src.epss = kube, epss
	// A valid feed that lost most of its entries is cut off, not new.
	many := map[string]KubeCVE{}
	for i := range 20 {
		many[fmt.Sprint(i)] = KubeCVE{}
	}
	store.st.Kubernetes = many
	if st = check(false); len(st.Kubernetes) != 20 || !strings.Contains(st.Sources[SourceKubernetes].Error, "shrank") {
		t.Errorf("a feed that shrank: %d left, %+v", len(st.Kubernetes), st.Sources[SourceKubernetes])
	}
	off := *w
	off.Kubernetes, off.EPSS = "", ""
	if !off.Check(ctx) || store.st.Kubernetes != nil || store.st.EPSS != nil || len(store.st.Sources) != 2 {
		t.Errorf("turned off: %+v", store.st)
	}
	files := src.files
	src.files = nil
	if st = check(false); len(st.Bulletins) != 2 {
		t.Errorf("an empty index dropped the bulletins: %d left", len(st.Bulletins))
	}
	src.files, src.truncated = files, true
	if st = check(false); len(st.Bulletins) != 2 {
		t.Errorf("a truncated index dropped bulletins: %d left", len(st.Bulletins))
	}
}

func TestWatcherRunStops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w := &Watcher{Store: &memStore{}, Log: slog.New(slog.DiscardHandler), Schedule: schedule.Every(time.Hour)}
	done := make(chan struct{})
	go func() { w.Run(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run didn't stop")
	}
}
