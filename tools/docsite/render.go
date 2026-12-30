package main

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"errors"
	"fmt"
	"html"
	"image"
	_ "image/png" // for the size of the screenshots
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/renderer"
	gmhtml "github.com/yuin/goldmark/renderer/html"
	"github.com/yuin/goldmark/text"
	"github.com/yuin/goldmark/util"
)

const (
	siteURL = "https://nirvanagit.github.io/talam/"
	repoURL = "https://github.com/nirvanagit/talam/"
)

//go:embed docs.css
var docsCSS string

//go:embed docs.js
var docsJS string

// site is everything the pages are made of.
type site struct {
	root           string
	style          string // site/index.html's own CSS
	icon           string
	header, footer string
	docs           map[string]*doc // by path relative to docs/
}

type doc struct {
	page
	group string
	title string
	body  []byte
	tree  ast.Node
	ids   map[string]bool
	toc   []heading
}

type heading struct {
	level    int
	id, text string
}

var md = goldmark.New(
	goldmark.WithExtensions(extension.GFM),
	goldmark.WithParserOptions(parser.WithAutoHeadingID()),
	// The pages are this repository's own files, so their HTML is trusted.
	goldmark.WithRendererOptions(gmhtml.WithUnsafe(), renderer.WithNodeRenderers(util.Prioritized(codeRenderer{}, 100))),
)

func load(root string) (*site, error) {
	index, err := os.ReadFile(filepath.Join(root, "site", "index.html"))
	if err != nil {
		return nil, err
	}
	s := &site{root: root, docs: map[string]*doc{}}
	for _, part := range []struct {
		to          *string
		first, last string
	}{
		{&s.style, "<style>", "</style>"},
		{&s.icon, `<link rel="icon"`, ">"},
		{&s.header, "<header>", "</header>"},
		{&s.footer, "<footer", "</footer>"},
	} {
		_, rest, ok1 := strings.Cut(string(index), part.first)
		body, _, ok2 := strings.Cut(rest, part.last)
		if !ok1 || !ok2 {
			return nil, fmt.Errorf("site/index.html has no %s", part.first)
		}
		*part.to = part.first + body + part.last
	}
	s.style = strings.TrimSuffix(strings.TrimPrefix(s.style, "<style>"), "</style>")

	for _, g := range nav {
		for _, p := range g.pages {
			raw, err := os.ReadFile(filepath.Join(root, "docs", filepath.FromSlash(p.src)))
			if err != nil {
				return nil, err
			}
			d, err := parse(p, raw)
			if err != nil {
				return nil, fmt.Errorf("docs/%s: %w", p.src, err)
			}
			d.group = g.title
			s.docs[p.src] = d
		}
	}
	return s, nil
}

// pointer is the line that sends readers on GitHub to the website.
func pointer(src string) string {
	return "_Read this page on the [talam website](" + siteURL + "docs/" + dir(src) + ")._"
}

func parse(p page, raw []byte) (*doc, error) {
	if !bytes.Contains(raw, []byte("\n\n"+pointer(p.src)+"\n\n")) {
		return nil, fmt.Errorf("put this line under the title: %s", pointer(p.src))
	}
	raw = bytes.Replace(raw, []byte(pointer(p.src)+"\n\n"), nil, 1)
	d := &doc{page: p, body: raw, ids: map[string]bool{}}
	ctx := parser.NewContext(parser.WithIDs(&githubIDs{seen: map[string]int{}}))
	d.tree = md.Parser().Parse(text.NewReader(raw), parser.WithContext(ctx))

	// "Related" lists how the files in the repository depend on each other.
	for n := d.tree.FirstChild(); n != nil; n = n.NextSibling() {
		if n.Kind() == ast.KindParagraph && strings.HasPrefix(plain(n, raw), "Related:") {
			d.tree.RemoveChild(d.tree, n)
			break
		}
	}
	err := ast.Walk(d.tree, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		h, ok := n.(*ast.Heading)
		if !ok || !entering {
			return ast.WalkContinue, nil
		}
		id, _ := h.AttributeString("id")
		t := plain(h, raw)
		d.ids[string(id.([]byte))] = true
		if h.Level == 1 && d.title == "" {
			d.title = t
		} else if h.Level == 2 || h.Level == 3 {
			d.toc = append(d.toc, heading{h.Level, string(id.([]byte)), t})
		}
		return ast.WalkSkipChildren, nil
	})
	if d.title == "" {
		return nil, errors.New("no title")
	}
	return d, err
}

// githubIDs gives headings the anchors GitHub gives them, so one link works
// in both places.
type githubIDs struct{ seen map[string]int }

func (g *githubIDs) Generate(value []byte, _ ast.NodeKind) []byte {
	// value is the heading's Markdown source.
	src := linkText.ReplaceAllString(string(value), "$1")
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(src)) {
		switch {
		case unicode.IsLetter(r), unicode.IsDigit(r), r == '-', r == '_':
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('-')
		}
	}
	id := b.String()
	n := g.seen[id]
	g.seen[id]++
	if n > 0 {
		id = fmt.Sprintf("%s-%d", id, n)
	}
	return []byte(id)
}

func (g *githubIDs) Put([]byte) {}

var linkText = regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`)

func plain(n ast.Node, src []byte) string {
	var b strings.Builder
	_ = ast.Walk(n, func(c ast.Node, entering bool) (ast.WalkStatus, error) {
		if t, ok := c.(*ast.Text); ok && entering {
			b.Write(t.Segment.Value(src))
			if t.SoftLineBreak() {
				b.WriteByte(' ')
			}
		} else if t, ok := c.(*ast.String); ok && entering {
			b.Write(t.Value)
		}
		return ast.WalkContinue, nil
	})
	return b.String()
}

// dir is a page's directory on the website: "api/crds.md" is "api/crds/".
func dir(src string) string {
	return strings.TrimSuffix(strings.TrimSuffix(src, ".md"), "/README") + "/"
}

// relative is the link from one directory under docs/ to a path under docs/.
func relative(from, to string) string {
	r, err := filepath.Rel("/"+from, "/"+to)
	if err != nil {
		panic(err) // both are absolute
	}
	r = filepath.ToSlash(r) + "/"
	if path.Ext(to) != "" {
		r = strings.TrimSuffix(r, "/")
	}
	return r
}

// render returns the files under docs/ on the website.
func (s *site) render() (map[string][]byte, error) {
	files := map[string][]byte{
		"docs.css": []byte(s.style + docsCSS),
		"docs.js":  []byte(docsJS),
	}
	var errs []error
	var order []*doc
	for _, g := range nav {
		for _, p := range g.pages {
			order = append(order, s.docs[p.src])
		}
	}
	for i, d := range order {
		images, err := s.resolveLinks(d)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		sizes := map[string]string{}
		for _, name := range images {
			b, err := os.ReadFile(filepath.Join(s.root, "docs", filepath.FromSlash(name)))
			if err != nil {
				errs = append(errs, err)
				continue
			}
			c, _, err := image.DecodeConfig(bytes.NewReader(b))
			if err != nil {
				errs = append(errs, fmt.Errorf("docs/%s: %w", name, err))
			}
			files[name] = b
			sizes[relative(dir(d.src), name)] = fmt.Sprintf(` width="%d" height="%d"`, c.Width, c.Height)
		}
		var b bytes.Buffer
		if err := md.Renderer().Render(&b, d.body, d.tree); err != nil {
			errs = append(errs, fmt.Errorf("docs/%s: %w", d.src, err))
			continue
		}
		var prev, next *doc
		if i > 0 {
			prev = order[i-1]
		}
		if i+1 < len(order) {
			next = order[i+1]
		}
		files[dir(d.src)+"index.html"] = s.page(d, tidy(b.String(), sizes), prev, next)
	}
	files["index.html"] = s.overview()
	return files, errors.Join(errs...)
}

// resolveLinks points a page's links to where their targets are published:
// the website, or GitHub for files that aren't. It returns the images used.
func (s *site) resolveLinks(d *doc) ([]string, error) {
	var images []string
	var errs []error
	here := path.Dir("docs/" + d.src)
	err := ast.Walk(d.tree, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		var dest *[]byte
		switch n := n.(type) {
		case *ast.Link:
			dest = &n.Destination
		case *ast.Image:
			dest = &n.Destination
		default:
			return ast.WalkContinue, nil
		}
		link := string(*dest)
		bad := func(why string) { errs = append(errs, fmt.Errorf("docs/%s: link %s: %s", d.src, link, why)) }
		u, err := url.Parse(link)
		if err != nil {
			bad(err.Error())
			return ast.WalkContinue, nil
		}
		if u.Scheme != "" {
			return ast.WalkContinue, nil
		}
		target := "docs/" + d.src
		if u.Path != "" {
			target = path.Join(here, u.Path)
		}
		info, err := os.Stat(filepath.Join(s.root, filepath.FromSlash(target)))
		if err != nil {
			bad("no such file")
			return ast.WalkContinue, nil
		}
		name, inDocs := strings.CutPrefix(target, "docs/")
		to := s.docs[name]
		_, isImage := n.(*ast.Image)
		switch {
		case isImage && inDocs:
			images = append(images, name)
			link = relative(dir(d.src), name)
		case to != nil:
			if u.Fragment != "" && !to.ids[u.Fragment] {
				bad("no such heading")
			}
			link = relative(dir(d.src), dir(name))
			if to == d {
				link = ""
			}
			if u.Fragment != "" {
				link += "#" + u.Fragment
			}
		case target == "docs/README.md" || target == "docs":
			link = relative(dir(d.src), "")
		default:
			link = onGitHub(target, u.Fragment, info.IsDir(), "main")
		}
		*dest = []byte(link)
		return ast.WalkContinue, nil
	})
	return images, errors.Join(append(errs, err)...)
}

func onGitHub(target, fragment string, isDir bool, ref string) string {
	kind := "blob/"
	if isDir {
		kind = "tree/"
	}
	link := repoURL + kind + ref + "/" + target
	if fragment != "" {
		link += "#" + fragment
	}
	return link
}

var mdLink = regexp.MustCompile(`\]\(([^)\s]+)\)`)

// absoluteLinks makes links relative to docs/ work anywhere, such as on a
// release's page: published pages on the website, others at the tag ref.
func absoluteLinks(notes, ref string) string {
	published := map[string]bool{}
	for _, g := range nav {
		for _, p := range g.pages {
			published[p.src] = true
		}
	}
	return mdLink.ReplaceAllStringFunc(notes, func(m string) string {
		u, err := url.Parse(m[2 : len(m)-1])
		if err != nil || u.Scheme != "" {
			return m
		}
		name := path.Clean(u.Path)
		if u.Path == "" {
			name = "changelog.md"
		}
		if !published[name] {
			return "](" + onGitHub(path.Join("docs", name), u.Fragment, strings.HasSuffix(u.Path, "/"), ref) + ")"
		}
		link := siteURL + "docs/" + dir(name)
		if u.Fragment != "" {
			link += "#" + u.Fragment
		}
		return "](" + link + ")"
	})
}

// codeRenderer draws commands like the front page does, with a copy button,
// and Mermaid diagrams as pictures made beforehand.
type codeRenderer struct{}

func (codeRenderer) RegisterFuncs(r renderer.NodeRendererFuncRegisterer) {
	r.Register(ast.KindFencedCodeBlock, func(w util.BufWriter, src []byte, n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		b := n.(*ast.FencedCodeBlock)
		code := b.Lines().Value(src)
		text := html.EscapeString(strings.TrimRight(string(code), "\n"))
		switch string(b.Language(src)) {
		case "mermaid":
			svg, err := diagram(code)
			if err != nil {
				return ast.WalkStop, err
			}
			fmt.Fprintf(w, "%s%s</figure>\n", diagramTag, svg)
		case "bash", "sh":
			fmt.Fprintf(w, "<div class=\"cmd\"><pre tabindex=\"0\"><code>%s</code></pre></div>\n", text)
		default:
			fmt.Fprintf(w, "<pre class=\"box\" tabindex=\"0\"><code>%s</code></pre>\n", text)
		}
		return ast.WalkSkipChildren, nil
	})
}

// writeDiagramSources writes every Mermaid diagram of the published pages to
// to, named as its picture has to be.
func writeDiagramSources(root, to string) error {
	s, err := load(root)
	if err != nil {
		return err
	}
	for _, d := range s.docs {
		err := ast.Walk(d.tree, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
			b, ok := n.(*ast.FencedCodeBlock)
			if !ok || !entering || string(b.Language(d.body)) != "mermaid" {
				return ast.WalkContinue, nil
			}
			src := b.Lines().Value(d.body)
			name := strings.TrimSuffix(diagramName(src), ".svg") + ".mmd"
			return ast.WalkContinue, os.WriteFile(filepath.Join(to, name), src, 0o644)
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func diagramName(source []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(bytes.TrimSpace(source)))[:12] + ".svg"
}

func diagram(source []byte) ([]byte, error) {
	svg, err := diagrams.ReadFile("diagrams/" + diagramName(source))
	if err != nil {
		return nil, fmt.Errorf("a Mermaid diagram is new or changed; draw it with `make docs-diagrams` and commit the result (%s)", diagramName(source))
	}
	return svg, nil
}

var headingTag = regexp.MustCompile(`<h([234]) id="([^"]+)">(.*?)</h[234]>`)

// tidy adds what Markdown can't say: links on headings, and tables and
// pictures that fit a small screen.
func tidy(body string, sizes map[string]string) string {
	// Tables and diagrams scroll sideways, so they take the keyboard's focus
	// and need a name: that of their section.
	section := "this page"
	body = named.ReplaceAllStringFunc(body, func(m string) string {
		switch m {
		case "<table>":
			return `<div class="table" tabindex="0" role="region" aria-label="Table: ` + section + `"><table>`
		case diagramTag:
			return `<figure class="diagram scroll" tabindex="0" role="group" aria-label="Diagram: ` + section + `">`
		}
		section = strings.TrimSpace(anyTag.ReplaceAllString(headingTag.FindStringSubmatch(m)[3], ""))
		section = strings.ReplaceAll(section, `"`, "&quot;")
		return m
	})
	body = headingTag.ReplaceAllString(body, `<h$1 id="$2">$3 <a class="here" href="#$2" aria-label="Link to this section">#</a></h$1>`)
	body = strings.ReplaceAll(body, "</table>", "</table></div>")
	// The size reserves the space, or a link to a section below a picture
	// would miss it once the picture has loaded.
	return picture.ReplaceAllStringFunc(body, func(m string) string {
		p := picture.FindStringSubmatch(m)
		return `<a class="shot" href="` + p[1] + `"><img loading="lazy" src="` + p[1] + `"` + sizes[p[1]] + p[2] + `></a>`
	})
}

const diagramTag = `<figure class="diagram scroll">`

var (
	named  = regexp.MustCompile(headingTag.String() + `|<table>|` + diagramTag)
	anyTag = regexp.MustCompile(`<[^>]*>`)
)

var picture = regexp.MustCompile(`<img src="([^"]+)"([^>]*)>`)
