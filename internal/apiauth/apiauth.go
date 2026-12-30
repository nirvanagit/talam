// Package apiauth authenticates callers of talam-server's REST API and
// console: people, talamctl, and the external systems that apply approved
// fixes (ADR-0010). Agents don't use it; they authenticate on Telltale.
//
// A principal is one key of a mounted Secret (talam-api-tokens). Its value
// says what the principal may do and which token hashes identify it:
//
//	roles=approver
//	clusters=*
//	sha256:<hex>
//
// The server never holds a plaintext token.
package apiauth

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nirvanagit/talam/internal/telltale"
)

// Role is one thing a principal may do. Every role but alerter includes reading.
type Role string

const (
	RoleViewer   Role = "viewer"   // read incidents, proposals, traces, compliance
	RoleApprover Role = "approver" // approve and reject proposals
	RoleApplier  Role = "applier"  // claim approved proposals and report outcomes
	// RoleAlerter may only send alerts to be diagnosed (ADR-0020). Its token
	// is kept in a monitoring system, so it can't read what talam knows.
	RoleAlerter Role = "alerter"
)

// Roles lists every role, for validation and help text.
var Roles = []Role{RoleViewer, RoleApprover, RoleApplier, RoleAlerter}

// AllClusters in a principal's cluster list grants every cluster.
const AllClusters = "*"

// maxTokens is how many tokens one principal may have: the current one and
// the next, during a rotation.
const maxTokens = 2

const tokenPrefix = "talam_api_"

// NewToken returns a new random API token (256 bits) and its hash.
func NewToken() (token, hash string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	token = tokenPrefix + base64.RawURLEncoding.EncodeToString(b)
	return token, telltale.HashToken(token), nil
}

// Principal is an authenticated caller.
type Principal struct {
	Name     string   `json:"name"`
	Roles    []Role   `json:"roles"`
	Clusters []string `json:"clusters"`
}

// Can reports whether the principal holds role. Every role but alerter may read.
func (p *Principal) Can(role Role) bool {
	if p == nil {
		return false
	}
	return slices.Contains(p.Roles, role) ||
		role == RoleViewer && slices.ContainsFunc(p.Roles, func(r Role) bool { return r != RoleAlerter })
}

// InCluster reports whether the principal may see and act on cluster.
func (p *Principal) InCluster(cluster string) bool {
	return p != nil && (slices.Contains(p.Clusters, AllClusters) || (cluster != "" && slices.Contains(p.Clusters, cluster)))
}

// Entry renders the Secret value for a principal, as Load reads it.
func Entry(roles []Role, clusters []string, hash string) string {
	rs := make([]string, len(roles))
	for i, r := range roles {
		rs[i] = string(r)
	}
	return "roles=" + strings.Join(rs, ",") + "\nclusters=" + strings.Join(clusters, ",") + "\n" + hash + "\n"
}

// Set maps token hashes to principals.
type Set struct {
	byHash map[string]*Principal
	// Problems lists refused entries, for logging. Never contains a token or
	// a hash.
	Problems []string
}

// Lookup returns the principal a token authenticates, and the token's hash.
func (s *Set) Lookup(token string) (p *Principal, hash string, ok bool) {
	if s == nil || token == "" {
		return nil, "", false
	}
	hash = telltale.HashToken(token)
	p, ok = s.byHash[hash]
	return p, hash, ok
}

// ByHash returns the principal a token hash currently authenticates. Console
// sessions hold a hash, so removing a token or changing its roles takes
// effect on open sessions too.
func (s *Set) ByHash(hash string) (*Principal, bool) {
	if s == nil {
		return nil, false
	}
	p, ok := s.byHash[hash]
	return p, ok
}

// Names returns the principals with at least one token, sorted.
func (s *Set) Names() []string {
	seen := map[string]bool{}
	for _, p := range s.byHash {
		seen[p.Name] = true
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

var (
	nameRE = regexp.MustCompile(`^[A-Za-z0-9]([-._A-Za-z0-9]{0,126}[A-Za-z0-9])?$`)
	hashRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// Load reads a principal directory (a mounted Secret). A missing directory
// is an empty set: nobody can use the API until tokens are installed. An
// entry with anything wrong in it is refused as a whole and described in
// Problems, because half of a permission entry may mean the opposite of
// what its author intended.
func Load(dir string) (*Set, error) {
	set := &Set{byHash: map[string]*Principal{}}
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return set, nil
	}
	if err != nil {
		return nil, err
	}
	shared := map[string]bool{}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") || e.IsDir() {
			continue // ..data and friends of a mounted Secret
		}
		if !nameRE.MatchString(name) {
			set.Problems = append(set.Problems, fmt.Sprintf("%q: not a valid principal name", name))
			continue
		}
		p, hashes, err := readEntry(filepath.Join(dir, name), name)
		if err != nil {
			set.Problems = append(set.Problems, fmt.Sprintf("%q: %v; principal refused", name, err))
			continue
		}
		for _, h := range hashes {
			if shared[h] {
				continue
			}
			if other, dup := set.byHash[h]; dup {
				set.Problems = append(set.Problems, fmt.Sprintf("%q and %q share a token; it is refused for both", other.Name, name))
				delete(set.byHash, h)
				shared[h] = true
				continue
			}
			set.byHash[h] = p
		}
	}
	return set, nil
}

func readEntry(path, name string) (*Principal, []string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	p := &Principal{Name: name}
	var hashes []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if hashRE.MatchString(line) {
			if !slices.Contains(hashes, line) {
				hashes = append(hashes, line)
			}
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if !ok || (key != "roles" && key != "clusters") {
			// Not echoed: it may be a token pasted by mistake.
			return nil, nil, fmt.Errorf("line %d is not roles=, clusters= or a token hash", n)
		}
		if seen[key] {
			return nil, nil, fmt.Errorf("%s= appears twice", key)
		}
		seen[key] = true
		for _, v := range strings.Split(val, ",") {
			if v = strings.TrimSpace(v); v == "" {
				continue
			}
			if key == "clusters" {
				p.Clusters = append(p.Clusters, v)
				continue
			}
			if !slices.Contains(Roles, Role(v)) {
				return nil, nil, fmt.Errorf("line %d names an unknown role", n)
			}
			p.Roles = append(p.Roles, Role(v))
		}
	}
	if err := sc.Err(); err != nil {
		return nil, nil, err
	}
	switch {
	case len(p.Roles) == 0:
		return nil, nil, fmt.Errorf("no roles")
	case len(p.Clusters) == 0:
		return nil, nil, fmt.Errorf("no clusters (use clusters=* for all)")
	case len(hashes) == 0:
		return nil, nil, fmt.Errorf("no token hash")
	case len(hashes) > maxTokens:
		return nil, nil, fmt.Errorf("%d tokens, at most %d are allowed (current and next)", len(hashes), maxTokens)
	}
	return p, hashes, nil
}

// Watcher keeps a Set current by re-reading its directory.
type Watcher struct {
	Dir string
	Log *slog.Logger

	mu  sync.RWMutex
	cur *Set
	sig string
}

// Current returns the last loaded set; an empty one before the first load.
func (w *Watcher) Current() *Set {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.cur == nil {
		return &Set{}
	}
	return w.cur
}

// Load re-reads the directory. On a read error the previous set is kept.
func (w *Watcher) Load() {
	set, err := Load(w.Dir)
	if err != nil {
		w.Log.Warn("api auth: reading principals failed; keeping the previous set", "dir", w.Dir, "err", err)
		return
	}
	sig := set.signature()
	w.mu.Lock()
	changed := w.cur == nil || sig != w.sig
	w.cur, w.sig = set, sig
	w.mu.Unlock()
	if !changed {
		return
	}
	// Names only: never a token or a hash.
	w.Log.Info("api auth: principals loaded", "principals", set.Names())
	for _, p := range set.Problems {
		w.Log.Warn("api auth: principal entry problem", "problem", p)
	}
	if len(set.byHash) == 0 {
		w.Log.Warn("api auth: no principals; every REST and console request is refused until talam-api-tokens has one")
	}
}

// Run loads now and then every interval until ctx is done.
func (w *Watcher) Run(ctx context.Context, interval time.Duration) {
	w.Load()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.Load()
		}
	}
}

func (s *Set) signature() string {
	lines := make([]string, 0, len(s.byHash))
	for h, p := range s.byHash {
		lines = append(lines, fmt.Sprintf("%s %s %v %v", h, p.Name, p.Roles, p.Clusters))
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n") + "|" + strings.Join(s.Problems, "\n")
}
