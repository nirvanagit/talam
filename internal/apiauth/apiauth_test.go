package apiauth

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func token(t *testing.T) (tok, hash string) {
	t.Helper()
	tok, hash, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	return tok, hash
}

func TestEntryRoundTripsAndScopes(t *testing.T) {
	dir := t.TempDir()
	tok, hash := token(t)
	write(t, dir, "argo", Entry([]Role{RoleApplier}, []string{"prod-a", "prod-b"}, hash))
	set, err := Load(dir)
	if err != nil || len(set.Problems) != 0 {
		t.Fatal(err, set.Problems)
	}
	p, _, ok := set.Lookup(tok)
	if !ok || p.Name != "argo" {
		t.Fatalf("lookup = %+v %v", p, ok)
	}
	if !p.Can(RoleApplier) || !p.Can(RoleViewer) || p.Can(RoleApprover) {
		t.Errorf("roles = %v", p.Roles)
	}
	if !p.InCluster("prod-a") || p.InCluster("prod-c") || p.InCluster("") {
		t.Errorf("clusters = %v", p.Clusters)
	}
	if _, _, ok := set.Lookup(tok + "x"); ok {
		t.Error("a wrong token was accepted")
	}
	if _, _, ok := set.Lookup(hash); ok {
		t.Error("the stored hash was accepted as a token")
	}
}

// Anything wrong in an entry refuses the principal, and no problem text
// repeats the file's content: it may be a token pasted by mistake.
func TestBadEntriesAreRefusedWithoutLeaking(t *testing.T) {
	tok, h1 := token(t)
	_, h2 := token(t)
	_, h3 := token(t)
	for name, body := range map[string]string{
		"no-roles":        "clusters=*\n" + h1,
		"no-clusters":     "roles=viewer\n" + h1,
		"no-hash":         "roles=viewer\nclusters=*\n",
		"unknown-role":    "roles=viewer,root\nclusters=*\n" + h1,
		"plaintext-token": "roles=viewer\nclusters=*\n" + tok,
		"three-tokens":    "roles=viewer\nclusters=*\n" + h1 + "\n" + h2 + "\n" + h3,
		"roles-twice":     "roles=viewer\nroles=approver\nclusters=*\n" + h1,
		"unknown-key":     "role=viewer\nclusters=*\n" + h1,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir, name, body)
			set, err := Load(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(set.byHash) != 0 || len(set.Problems) != 1 {
				t.Fatalf("accepted %v, problems %v", set.Names(), set.Problems)
			}
			if strings.Contains(set.Problems[0], tok) || strings.Contains(set.Problems[0], "sha256:") {
				t.Errorf("problem leaks a credential: %s", set.Problems[0])
			}
		})
	}
}

func TestSharedTokenIsRefusedForEveryone(t *testing.T) {
	dir := t.TempDir()
	tok, h := token(t)
	for _, n := range []string{"a", "b", "c"} {
		write(t, dir, n, Entry([]Role{RoleViewer}, []string{"*"}, h))
	}
	set, _ := Load(dir)
	if _, _, ok := set.Lookup(tok); ok || len(set.Problems) == 0 {
		t.Fatalf("a shared token identifies someone; problems %v", set.Problems)
	}
}

func TestWatcherPicksUpRevocationAndLogsNoSecrets(t *testing.T) {
	dir := t.TempDir()
	tok, h := token(t)
	write(t, dir, "sre", Entry([]Role{RoleApprover}, []string{"*"}, h))
	var buf bytes.Buffer
	w := &Watcher{Dir: dir, Log: slog.New(slog.NewTextHandler(&buf, nil))}
	if _, _, ok := w.Current().Lookup(tok); ok {
		t.Fatal("accepted before the first load")
	}
	w.Load()
	if _, _, ok := w.Current().Lookup(tok); !ok {
		t.Fatal("not accepted after loading")
	}
	_ = os.Remove(filepath.Join(dir, "sre"))
	w.Load()
	if _, _, ok := w.Current().Lookup(tok); ok {
		t.Fatal("still accepted after removal")
	}
	if strings.Contains(buf.String(), tok) || strings.Contains(buf.String(), "sha256:") {
		t.Errorf("credentials in the log: %s", buf.String())
	}
}
