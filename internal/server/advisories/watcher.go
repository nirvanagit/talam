package advisories

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"time"

	"github.com/nirvanagit/talam/internal/schedule"
	"github.com/nirvanagit/talam/internal/version"
)

// Source IDs.
const (
	SourceIstio = "istio"
	SourceKEV   = "cisa-kev"
	// SourceKubernetes is the Kubernetes project's official CVE feed.
	SourceKubernetes = "kubernetes"
	SourceEPSS       = "first-epss"
)

// Sources in the order they are shown.
var Sources = []string{SourceIstio, SourceKubernetes, SourceKEV, SourceEPSS}

// Default addresses. The index is one GitHub API call, which needs no
// account at this rate; the files come from GitHub's raw file host. CISA
// publishes its list in a GitHub repository too, so for these two a firewall
// needs only api.github.com and raw.githubusercontent.com open. Kubernetes'
// feed and the EPSS scores each have a host of their own.
const (
	DefaultIstioIndex = "https://api.github.com/repos/istio/istio.io/git/trees/master:content/en/news/security?recursive=1"
	DefaultIstioFiles = "https://raw.githubusercontent.com/istio/istio.io/master/content/en/news/security/"
	DefaultKEV        = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
	DefaultKubernetes = "https://kubernetes.io/docs/reference/issues-security/official-cve-feed/index.json"
	DefaultEPSS       = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
)

const (
	maxIndexBytes    = 8 << 20
	maxBulletinBytes = 1 << 20
	maxKEVBytes      = 32 << 20
	maxKubeBytes     = 32 << 20
	maxBulletins     = 2000
)

// SourceState is when a source was last read, and why not since.
type SourceState struct {
	// CheckedAt is the last attempt, ReadAt the last complete success.
	CheckedAt time.Time `json:"checkedAt"`
	ReadAt    time.Time `json:"readAt"`
	Error     string    `json:"error,omitempty"`
}

// State is everything read from the sources. Treat it as immutable: the
// watcher replaces it rather than changing it.
type State struct {
	Bulletins map[string]Bulletin `json:"bulletins,omitempty"` // by ID
	// Parser is the parserVersion that read Bulletins.
	Parser int `json:"parser,omitempty"`
	// Unread are the bulletins the index lists whose current text couldn't be
	// read. Until they are, no version can be called unlisted.
	Unread []string `json:"unread,omitempty"`
	// KEV is CISA's known exploited vulnerabilities: CVE to date added.
	KEV map[string]string `json:"kev,omitempty"`
	// Kubernetes is the project's CVE feed, by CVE. KubernetesUnread is how
	// many of its entries had no usable CVE name.
	Kubernetes       map[string]KubeCVE `json:"kubernetes,omitempty"`
	KubernetesUnread int                `json:"kubernetesUnread,omitempty"`
	// EPSS has the scores of the CVEs above, made on EPSSDate.
	EPSS     map[string]EPSSScore `json:"epss,omitempty"`
	EPSSDate string               `json:"epssDate,omitempty"`

	Sources map[string]SourceState `json:"sources,omitempty"`
}

// Store keeps the state across restarts.
type Store interface {
	Advisories() State
	SetAdvisories(State)
}

// Watcher reads the sources on a schedule. It downloads whole lists and
// sends nothing about the fleet.
type Watcher struct {
	Store Store
	Log   *slog.Logger
	// The sources' addresses, so a server without internet access can read a
	// mirror. Without an address, Kubernetes and EPSS aren't read at all.
	IstioIndex, IstioFiles, KEV, Kubernetes, EPSS string

	Schedule schedule.Schedule
	Retry    time.Duration // after a failure; 15m
	Client   *http.Client
}

// Run checks at once and then on Schedule, sooner after a failure.
func (w *Watcher) Run(ctx context.Context) {
	if w.Retry == 0 {
		w.Retry = 15 * time.Minute
	}
	for {
		ok := w.Check(ctx)
		now := time.Now()
		next := w.Schedule.Next(now)
		if retry := now.Add(w.Retry); !ok && retry.Before(next) {
			next = retry
		}
		if !schedule.Wait(ctx, next) {
			return
		}
	}
}

// Check reads every source once and reports whether all of them succeeded.
// A failure keeps what was read before and is recorded, so stale data is
// shown as stale and never as "nothing found".
func (w *Watcher) Check(ctx context.Context) bool {
	old := w.Store.Advisories()
	st := old
	st.Sources = maps.Clone(old.Sources)
	if st.Sources == nil {
		st.Sources = map[string]SourceState{}
	}
	bulletins, unread, istioErr := w.readIstio(ctx, old)
	if bulletins != nil {
		st.Bulletins, st.Parser, st.Unread = bulletins, parserVersion, unread
	}
	kev, kevErr := w.readKEV(ctx)
	if kevErr == nil {
		st.KEV = kev
	}
	errs := map[string]error{SourceIstio: istioErr, SourceKEV: kevErr}
	if w.Kubernetes != "" {
		kube, unread, err := w.readKubernetes(ctx, len(old.Kubernetes))
		if errs[SourceKubernetes] = err; err == nil {
			st.Kubernetes, st.KubernetesUnread = kube, unread
		}
	} else { // turned off: what was read before would only get older
		st.Kubernetes, st.KubernetesUnread = nil, 0
		delete(st.Sources, SourceKubernetes)
	}
	if w.EPSS != "" {
		// Last, because it keeps only the scores of what the others list.
		scores, date, err := w.readEPSS(ctx, st)
		if errs[SourceEPSS] = err; err == nil {
			st.EPSS, st.EPSSDate = scores, date
		}
	} else {
		st.EPSS, st.EPSSDate = nil, ""
		delete(st.Sources, SourceEPSS)
	}
	if ctx.Err() != nil {
		return false // shutting down: not the sources' fault
	}
	now := time.Now().UTC()
	ok := true
	for id, err := range errs {
		s := st.Sources[id]
		s.CheckedAt, s.Error = now, ""
		if err != nil {
			ok = false
			s.Error = shorten(err.Error(), maxDescription)
			w.Log.Warn("vulnerability source couldn't be read; keeping what was read before", "source", id, "lastRead", s.ReadAt, "err", err)
		} else {
			s.ReadAt = now
		}
		st.Sources[id] = s
	}
	w.Store.SetAdvisories(st)
	w.Log.Info("vulnerability sources checked", "bulletins", len(st.Bulletins), "kubernetesCVEs", len(st.Kubernetes), "knownExploited", len(st.KEV), "scored", len(st.EPSS))
	return ok
}

// readIstio returns the current bulletins, reusing those whose file hasn't
// changed. If only some can't be read it returns the rest, with the previous
// copy of the failed ones, the failed ones' IDs, and an error.
func (w *Watcher) readIstio(ctx context.Context, old State) (_ map[string]Bulletin, unread []string, _ error) {
	raw, err := w.get(ctx, w.IstioIndex, maxIndexBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("listing bulletins: %w", err)
	}
	var index struct {
		Truncated bool `json:"truncated"`
		Tree      []struct {
			Path string `json:"path"`
			Type string `json:"type"`
			SHA  string `json:"sha"`
		} `json:"tree"`
	}
	if err := json.Unmarshal(raw, &index); err != nil {
		return nil, nil, fmt.Errorf("listing bulletins: %w", err)
	}
	if index.Truncated {
		return nil, nil, errors.New("listing bulletins: the list is incomplete")
	}
	out := map[string]Bulletin{}
	var failed []error
	for _, f := range index.Tree {
		if f.Type != "blob" || !bulletinPathRE.MatchString(f.Path) {
			continue
		}
		if len(out) == maxBulletins {
			return nil, nil, fmt.Errorf("listing bulletins: more than %d", maxBulletins)
		}
		b, err := w.readBulletin(ctx, f.Path, f.SHA, old)
		if err != nil {
			failed = append(failed, fmt.Errorf("%s: %w", f.Path, err))
			unread = append(unread, bulletinID(f.Path))
			if b.ID == "" {
				continue // never read before
			}
			b.Blob = "" // read it again next time, whichever parser read it
		}
		out[b.ID] = b
	}
	if len(out) == 0 {
		return nil, nil, errors.Join(append([]error{errors.New("no bulletin could be read")}, failed...)...)
	}
	if len(failed) > 0 {
		return out, unread, fmt.Errorf("%d bulletin(s) couldn't be read: %w", len(failed), errors.Join(failed...))
	}
	return out, nil, nil
}

// readBulletin returns one bulletin: from old if its file is unchanged, else
// read again. On an error it returns the old copy, if there is one.
func (w *Watcher) readBulletin(ctx context.Context, path, sha string, old State) (Bulletin, error) {
	prev := old.Bulletins[bulletinID(path)]
	if prev.Blob == sha && old.Parser == parserVersion {
		return prev, nil
	}
	u, err := url.JoinPath(w.IstioFiles, path)
	if err != nil {
		return prev, err
	}
	raw, err := w.get(ctx, u, maxBulletinBytes)
	if err != nil {
		return prev, err
	}
	// The file host caches, so it can serve an older file than the index
	// lists. Without this check that file would be kept as the current one.
	if got := gitBlob(raw); got != sha {
		return prev, errors.New("the file isn't the version the index lists")
	}
	b, err := parseBulletin(path, sha, raw)
	if err != nil {
		return prev, err
	}
	return b, nil
}

// gitBlob is the hash git gives a file with this content.
func gitBlob(raw []byte) string {
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", len(raw))
	h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))
}

func (w *Watcher) readKEV(ctx context.Context) (map[string]string, error) {
	raw, err := w.get(ctx, w.KEV, maxKEVBytes)
	if err != nil {
		return nil, err
	}
	var list struct {
		Vulnerabilities []struct {
			CVE   string `json:"cveID"`
			Added string `json:"dateAdded"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	out := make(map[string]string, len(list.Vulnerabilities))
	for _, v := range list.Vulnerabilities {
		if cveRE.MatchString(v.CVE) {
			out[v.CVE] = dateRE.FindString(v.Added)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("the list is empty")
	}
	return out, nil
}

func (w *Watcher) readKubernetes(ctx context.Context, before int) (map[string]KubeCVE, int, error) {
	raw, err := w.get(ctx, w.Kubernetes, maxKubeBytes)
	if err != nil {
		return nil, 0, err
	}
	cves, unread, err := parseKubernetes(raw)
	// Entries stay in the feed for good. One that lost many is cut off, and
	// would turn vulnerable versions into unlisted ones.
	if err == nil && len(cves) < before*9/10 {
		return nil, 0, fmt.Errorf("the feed shrank from %d CVEs to %d, so it is probably incomplete", before, len(cves))
	}
	return cves, unread, err
}

func (w *Watcher) readEPSS(ctx context.Context, st State) (map[string]EPSSScore, string, error) {
	raw, err := w.get(ctx, w.EPSS, maxEPSSBytes)
	if err != nil {
		return nil, "", err
	}
	want := map[string]bool{}
	for _, b := range st.Bulletins {
		for _, c := range b.CVEs {
			want[c] = true
		}
	}
	for c := range st.Kubernetes {
		want[c] = true
	}
	return parseEPSS(raw, want)
}

func (w *Watcher) get(ctx context.Context, address string, limit int64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "talam-server/"+version.Version) // GitHub's API requires one
	client := w.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", req.URL.Host, resp.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("the answer is over %d bytes", limit)
	}
	return raw, nil
}
