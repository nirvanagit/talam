package main

import (
	"embed"
	"fmt"
	"html"
	"regexp"
	"strings"
)

//go:embed diagrams/*.svg
var diagrams embed.FS

var localHref = regexp.MustCompile(`href="([^"]*)"`)

// fromHome rewrites links of the front page for a page that is up levels
// below it.
func fromHome(part, up string) string {
	return localHref.ReplaceAllStringFunc(part, func(m string) string {
		link := m[6 : len(m)-1]
		if strings.Contains(link, ":") {
			return m
		}
		return `href="` + up + strings.TrimSuffix(link, "#top") + `"`
	})
}

func (s *site) shell(d *doc, title, about, dirName, main string) []byte {
	up := strings.Repeat("../", strings.Count("docs/"+dirName, "/"))
	docs := strings.TrimPrefix(up, "../")
	if docs == "" {
		docs = "./"
	}
	e := html.EscapeString
	header := strings.Replace(fromHome(s.header, up), `href="`+up+`docs/"`, `href="`+up+`docs/" aria-current="true"`, 1)

	var menu strings.Builder
	current := func(on bool) string {
		if on {
			return ` aria-current="page"`
		}
		return ""
	}
	fmt.Fprintf(&menu, `<ul><li><a href="%s"%s>Overview</a></li></ul>`, docs, current(d == nil))
	for _, g := range nav {
		fmt.Fprintf(&menu, "<h2>%s</h2><ul>", e(g.title))
		for _, p := range g.pages {
			fmt.Fprintf(&menu, `<li><a href="%s"%s>%s</a></li>`, relative(dirName, dir(p.src)), current(d != nil && d.src == p.src), e(p.label))
		}
		menu.WriteString("</ul>")
	}
	return fmt.Appendf(nil, `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>%[1]s · talam docs</title>
<meta name="description" content="%[2]s">
<link rel="canonical" href="%[3]sdocs/%[4]s">
<meta property="og:type" content="article">
<meta property="og:title" content="%[1]s · talam docs">
<meta property="og:description" content="%[2]s">
<meta property="og:url" content="%[3]sdocs/%[4]s">
<meta name="viewport" content="width=device-width, initial-scale=1">
%[5]s
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap">
<link rel="stylesheet" href="%[6]sdocs.css">
<script src="%[6]sdocs.js" defer></script>
</head>
<body class="docs">
<a class="skip" href="#content">Skip to the page</a>
%[7]s
<div class="layout">
<details class="menu" open><summary>All pages</summary><nav aria-label="Documentation">%[8]s</nav></details>
%[9]s
</div>
%[10]s
</body>
</html>
`, e(title), e(about), siteURL, dirName, s.icon, docs, header, menu.String(), main, fromHome(s.footer, up))
}

func (s *site) page(d *doc, body string, prev, next *doc) []byte {
	e := html.EscapeString
	var toc strings.Builder
	if len(d.toc) > 2 {
		toc.WriteString(`<nav class="toc" aria-label="On this page"><h2>On this page</h2><ul>`)
		for _, h := range d.toc {
			if h.level == 3 && len(d.toc) > 24 {
				continue
			}
			fmt.Fprintf(&toc, `<li class="l%d"><a href="#%s">%s</a></li>`, h.level, e(h.id), e(h.text))
		}
		toc.WriteString("</ul></nav>")
	}
	var turn strings.Builder
	if prev != nil {
		fmt.Fprintf(&turn, `<a href="%s"><span>Previous</span>%s</a>`, relative(dir(d.src), dir(prev.src)), e(prev.label))
	}
	if next != nil {
		fmt.Fprintf(&turn, `<a class="next" href="%s"><span>Next</span>%s</a>`, relative(dir(d.src), dir(next.src)), e(next.label))
	}
	main := fmt.Sprintf(`<main id="content"><p class="crumb">%s</p>
<article>%s</article>
<nav class="turn" aria-label="Previous and next page">%s</nav>
<p class="fine">Something wrong or missing? <a href="%sissues/new">Tell us</a>, or <a href="%sedit/main/docs/%s">suggest a change</a>.</p>
</main>
%s`, e(d.group), body, turn.String(), repoURL, repoURL, d.src, toc.String())
	return s.shell(d, d.title, d.about, dir(d.src), main)
}

// overview is the documentation's first page: every page, by what it's for.
func (s *site) overview() []byte {
	e := html.EscapeString
	var b strings.Builder
	b.WriteString(`<main id="content"><h1>Documentation</h1>
<p class="lead">New to talam? Read the <a href="user-guide/">user guide</a>, then <a href="getting-started/">try it</a> on your own machine. You need to know <code>kubectl</code>, but you don't need to be an Istio expert.</p>
<p class="lead">These pages describe the newest version. The <a href="changelog/">changelog</a> says what isn't in a release yet, under “Unreleased”.</p>
`)
	for _, g := range nav {
		fmt.Fprintf(&b, `<section><h2>%s</h2><ul class="cards">`, e(g.title))
		for _, p := range g.pages {
			fmt.Fprintf(&b, `<li><a href="%s">%s</a><p>%s</p></li>`, dir(p.src), e(p.label), e(p.about))
		}
		b.WriteString("</ul></section>\n")
	}
	fmt.Fprintf(&b, `<p class="fine">Working on talam itself? The <a href="%stree/main/docs">design records and contributor notes</a> are in the repository.</p></main>`, repoURL)
	return s.shell(nil, "Documentation", "How to try, install, configure and use talam.", "", b.String())
}
