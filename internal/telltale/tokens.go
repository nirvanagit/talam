// Package telltale holds what talam-agent, talam-server and talamctl share
// about the Telltale protocol (ADR-0010): bearer tokens and their hashes,
// TLS material, and conversion between talam's Go types and the wire
// messages in api/telltale/v1.
package telltale

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Protocol constants shared by both ends.
const (
	// AuthHeader is the gRPC metadata key carrying "Bearer <token>".
	AuthHeader = "authorization"

	CapReport = "report.v1" // required: the Report stream itself
	CapPolicy = "policy.v1" // PolicySet down, ComplianceReport up (ADR-0011)
	CapProbe  = "probe.v1"  // Welcome only; the stream isn't registered
	CapTools  = "tools.v1"  // the agent opens a Tools stream and answers MCP calls on it
	// CapFollowUps says the cluster's owner lets the LLM choose a capped
	// number of tool calls (TalamAgent.spec.tools.llmFollowUps).
	CapFollowUps = "tools.follow-ups.v1"
	// CapInventory: the agent reports which mesh versions the cluster runs
	// (ADR-0013), once the server has accepted it.
	CapInventory = "inventory.v1"
	// CapKubernetes: the inventory also has the versions of Kubernetes and
	// ingress-nginx (ADR-0017). A server that doesn't accept it would take
	// them for Istio's.
	CapKubernetes = "inventory.kubernetes.v1"
	// CapReach: the agent reports what each workload could reach if it were
	// taken over (ADR-0014), once the server has accepted it.
	CapReach = "reach.v1"
	// CapTraffic: the agent reports who calls whom (ADR-0015).
	CapTraffic = "traffic.v1"
	// CapCheckPrefix advertises one policy check the agent can evaluate,
	// e.g. "check:istio.mtls.strict".
	CapCheckPrefix = "check:"

	// MaxTokensPerCluster is how many tokens the server accepts for one
	// cluster at a time: the current one and the next, during a rotation.
	MaxTokensPerCluster = 2

	tokenPrefix = "talam_tt_"
	hashPrefix  = "sha256:"
)

// NewToken returns a new random agent token (256 bits) and its hash, which
// is what the server stores.
func NewToken() (token, hash string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	token = tokenPrefix + base64.RawURLEncoding.EncodeToString(b)
	return token, HashToken(token), nil
}

// HashToken returns "sha256:<hex>" of a token. Tokens are 256 random bits,
// so a fast hash is enough: the hash only has to be one-way, not slow.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hashPrefix + hex.EncodeToString(sum[:])
}

var (
	// clusterNameRE matches what a Secret data key allows and what a
	// cluster is reasonably called.
	clusterNameRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,61}[a-z0-9])?$`)
	hashRE        = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// TokenSet maps token hashes to the cluster they authenticate. It is built
// from a directory with one file per cluster (a mounted Secret): the file
// name is the cluster's name and each non-empty, non-comment line is one
// token hash. The server never sees a plaintext token at rest.
type TokenSet struct {
	byHash map[string]string
	// Problems lists entries that were ignored, for logging. Never contains
	// a token or a hash.
	Problems []string
}

// Lookup returns the cluster a token authenticates.
func (s *TokenSet) Lookup(token string) (cluster string, hash string, ok bool) {
	if s == nil || token == "" {
		return "", "", false
	}
	h := HashToken(token)
	cluster, ok = s.byHash[h]
	return cluster, h, ok
}

// Valid reports whether a hash is still accepted for cluster.
func (s *TokenSet) Valid(hash, cluster string) bool {
	return s != nil && s.byHash[hash] == cluster
}

// Clusters returns the clusters with at least one token, sorted.
func (s *TokenSet) Clusters() []string {
	seen := map[string]bool{}
	for _, c := range s.byHash {
		seen[c] = true
	}
	out := make([]string, 0, len(seen))
	for c := range seen {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// Len is the number of accepted token hashes.
func (s *TokenSet) Len() int { return len(s.byHash) }

// LoadTokenSet reads a token directory. A missing directory is an empty set:
// no agent can connect until tokens are installed. Entries that are invalid
// are skipped and described in Problems, so one bad entry can't lock out
// every other cluster. A cluster with more than MaxTokensPerCluster hashes
// is rejected entirely: that is a misconfiguration, and failing closed
// makes it visible instead of silently accepting an old token.
func LoadTokenSet(dir string) (*TokenSet, error) {
	set := &TokenSet{byHash: map[string]string{}}
	shared := map[string]bool{}
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return set, nil
	}
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		name := e.Name()
		// Kubernetes mounts Secrets through ..data symlinks; skip those and
		// anything else hidden.
		if strings.HasPrefix(name, ".") || e.IsDir() {
			continue
		}
		if !clusterNameRE.MatchString(name) {
			set.Problems = append(set.Problems, fmt.Sprintf("%q: not a valid cluster name", name))
			continue
		}
		hashes, bad, err := readHashes(filepath.Join(dir, name))
		if err != nil {
			set.Problems = append(set.Problems, fmt.Sprintf("%q: %v", name, err))
			continue
		}
		if bad > 0 {
			set.Problems = append(set.Problems, fmt.Sprintf("%q: %d line(s) are not token hashes as talamctl prints them, and were ignored", name, bad))
		}
		if len(hashes) > MaxTokensPerCluster {
			set.Problems = append(set.Problems, fmt.Sprintf("%q: %d tokens, at most %d are allowed (current and next); cluster rejected", name, len(hashes), MaxTokensPerCluster))
			continue
		}
		for _, h := range hashes {
			if shared[h] {
				continue
			}
			if other, dup := set.byHash[h]; dup && other != name {
				// A token must identify exactly one cluster.
				set.Problems = append(set.Problems, fmt.Sprintf("%q and %q share a token; it is rejected for both", name, other))
				delete(set.byHash, h)
				shared[h] = true
				continue
			}
			set.byHash[h] = name
		}
	}
	return set, nil
}

func readHashes(path string) (hashes []string, bad int, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	seen := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.ToLower(line)
		if !hashRE.MatchString(line) {
			bad++
			continue
		}
		if !seen[line] {
			seen[line] = true
			hashes = append(hashes, line)
		}
	}
	return hashes, bad, sc.Err()
}
