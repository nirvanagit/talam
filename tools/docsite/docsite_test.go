package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func build(t *testing.T) map[string][]byte {
	t.Helper()
	s, err := load("../..")
	if err != nil {
		t.Fatal(err)
	}
	files, err := s.render()
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// Every page renders, and every link in it leads somewhere: render fails
// otherwise.
func TestPages(t *testing.T) {
	files := build(t)
	for _, g := range nav {
		for _, p := range g.pages {
			html := string(files[dir(p.src)+"index.html"])
			for _, want := range []string{"<h1", `<header>`, `<footer`, `aria-current="page"`, siteURL + "docs/" + dir(p.src)} {
				if !strings.Contains(html, want) {
					t.Errorf("%s has no %s", p.src, want)
				}
			}
			for _, not := range []string{"Related:", "Read this page on the", "```", "language-mermaid", `href="#start"`} {
				if strings.Contains(html, not) {
					t.Errorf("%s contains %q", p.src, not)
				}
			}
		}
	}
}

func TestFrontPageLinksToRealPages(t *testing.T) {
	files := build(t)
	index, err := os.ReadFile("../../site/index.html")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, m := range localHref.FindAllStringSubmatch(string(index), -1) {
		link, ok := strings.CutPrefix(m[1], "docs/")
		if !ok {
			continue
		}
		n++
		page, id, _ := strings.Cut(link, "#")
		html, ok := files[page+"index.html"]
		if !ok || (id != "" && !strings.Contains(string(html), `id="`+id+`"`)) {
			t.Errorf("site/index.html links to docs/%s, which doesn't exist", link)
		}
	}
	if n == 0 {
		t.Error("the front page doesn't link to the documentation")
	}
}

// Other files in the repository send people to the website too.
func TestLinksFromTheRepository(t *testing.T) {
	files := build(t)
	for _, dirName := range []string{"README.md", "SECURITY.md", "deploy", "internal", "cmd", "scripts"} {
		err := filepath.WalkDir(filepath.Join("../..", dirName), func(p string, e os.DirEntry, err error) error {
			if err != nil || e.IsDir() {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, part := range strings.Split(string(b), siteURL+"docs/")[1:] {
				link := part
				if i := strings.IndexAny(part, " \n\t\"'`),:."); i >= 0 {
					link = part[:i]
				}
				page, id, _ := strings.Cut(link, "#")
				html, ok := files[page+"index.html"]
				if !ok || (id != "" && !strings.Contains(string(html), `id="`+id+`"`)) {
					t.Errorf("%s links to docs/%s on the website, which doesn't exist", p, link)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestGitHubAnchors(t *testing.T) {
	g := &githubIDs{seen: map[string]int{}}
	for _, c := range [][2]string{
		{"An agent, one per cluster: `TalamAgent`", "an-agent-one-per-cluster-talamagent"},
		{"1. A payment call breaks", "1-a-payment-call-breaks"},
		{"[0.3.0] - 2026-12-30", "030---2026-12-30"},
		{"With a [link](x.md)", "with-a-link"},
		{"Added", "added"},
		{"Added", "added-1"},
	} {
		if got := string(g.Generate([]byte(c[0]), 0)); got != c[1] {
			t.Errorf("%q: got %q, want %q", c[0], got, c[1])
		}
	}
}

func TestReleaseNotes(t *testing.T) {
	in := "[a](alerts.md) [b](api/crds.md#talamagent) [c](decisions/0016-alerts.md) [d](https://x.example/) [e](#unreleased) [f](../deploy/policies/)"
	want := "[a](" + siteURL + "docs/alerts/) [b](" + siteURL + "docs/api/crds/#talamagent) [c](" + repoURL +
		"blob/v9.9.9/docs/decisions/0016-alerts.md) [d](https://x.example/) [e](" + siteURL + "docs/changelog/#unreleased) [f](" + repoURL + "tree/v9.9.9/deploy/policies)"
	if got := absoluteLinks(in, "v9.9.9"); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}
