// Package telltaletest builds throwaway Telltale credentials for tests: a
// CA, a server certificate, and per-cluster tokens in the directory layout
// the server and agent read.
package telltaletest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nirvanagit/talam/internal/telltale"
)

// ServerName is the name the test server certificate is issued for.
const ServerName = "talam-server.test"

// PKI is a CA and a server certificate signed by it, on disk.
type PKI struct {
	CAPEM   []byte
	TLSDir  string // tls.crt, tls.key
	TokDir  string // one file per cluster with its token hashes
	tokens  map[string][]string
	CertRld *telltale.CertReloader
}

// New creates a CA and a server certificate in t.TempDir().
func New(t testing.TB) *PKI {
	t.Helper()
	caCert, caKey, err := telltale.NewCA("test CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, key, err := telltale.NewServerCert(caCert, caKey, []string{ServerName, "127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	p := &PKI{CAPEM: caCert, TLSDir: filepath.Join(dir, "tls"), TokDir: filepath.Join(dir, "tokens"), tokens: map[string][]string{}}
	must(t, os.MkdirAll(p.TLSDir, 0o700))
	must(t, os.MkdirAll(p.TokDir, 0o700))
	must(t, os.WriteFile(filepath.Join(p.TLSDir, telltale.TLSCertFile), cert, 0o600))
	must(t, os.WriteFile(filepath.Join(p.TLSDir, telltale.TLSKeyFile), key, 0o600))
	p.CertRld = &telltale.CertReloader{CertPath: filepath.Join(p.TLSDir, telltale.TLSCertFile), KeyPath: filepath.Join(p.TLSDir, telltale.TLSKeyFile)}
	return p
}

// AddToken issues a new token for cluster, registers its hash (alongside
// any existing ones) and returns it.
func (p *PKI) AddToken(t testing.TB, cluster string) string {
	t.Helper()
	tok, hash, err := telltale.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	p.tokens[cluster] = append(p.tokens[cluster], hash)
	p.writeTokens(t, cluster)
	return tok
}

// Revoke removes every token of cluster.
func (p *PKI) Revoke(t testing.TB, cluster string) {
	t.Helper()
	delete(p.tokens, cluster)
	must(t, os.Remove(filepath.Join(p.TokDir, cluster)))
}

func (p *PKI) writeTokens(t testing.TB, cluster string) {
	must(t, os.WriteFile(filepath.Join(p.TokDir, cluster), []byte(strings.Join(p.tokens[cluster], "\n")+"\n"), 0o600))
}

// AgentCredentials writes an agent credentials directory (token, ca.crt)
// and returns its path.
func (p *PKI) AgentCredentials(t testing.TB, token string) string {
	t.Helper()
	dir := t.TempDir()
	WriteAgentCredentials(t, dir, token, p.CAPEM)
	return dir
}

// WriteAgentCredentials (re)writes token and ca.crt in dir.
func WriteAgentCredentials(t testing.TB, dir, token string, caPEM []byte) {
	t.Helper()
	must(t, os.WriteFile(filepath.Join(dir, telltale.TokenFile), []byte(token+"\n"), 0o600))
	must(t, os.WriteFile(filepath.Join(dir, telltale.CAFile), caPEM, 0o600))
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
