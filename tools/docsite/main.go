// docsite builds the project website: site/ as it is, plus the user
// documentation, rendered from the Markdown in docs/ in the same design. It
// takes the colours, header and footer from site/index.html, so the two can't
// drift apart. A link to a page, heading or image that doesn't exist is an
// error.
//
//	go -C tools/docsite run . -out ../../_site
//	go -C tools/docsite run . -release-notes -ref v1.2.3 < notes.md
package main

import (
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
)

func main() {
	root := flag.String("root", "../..", "the repository")
	out := flag.String("out", "../../_site", "where to write the website; replaced if it exists")
	notes := flag.Bool("release-notes", false, "make the links in a changelog section on standard input absolute")
	ref := flag.String("ref", "main", "with -release-notes, the tag that links to the repository use")
	mermaid := flag.String("mermaid", "", "write the source of each diagram to this directory, for make docs-diagrams")
	serve := flag.String("serve", "", "show the website in this directory at http://localhost:8000/talam/")
	flag.Parse()
	if *serve != "" {
		fmt.Println("http://localhost:8000/talam/")
		h := http.StripPrefix("/talam/", http.FileServer(http.Dir(*serve)))
		fmt.Fprintln(os.Stderr, "docsite:", http.ListenAndServe("localhost:8000", h))
		os.Exit(1)
	}
	if *mermaid != "" {
		if err := writeDiagramSources(*root, *mermaid); err != nil {
			fmt.Fprintln(os.Stderr, "docsite:", err)
			os.Exit(1)
		}
		return
	}
	if err := run(*root, *out, *ref, *notes); err != nil {
		fmt.Fprintln(os.Stderr, "docsite:", err)
		os.Exit(1)
	}
}

func run(root, out, ref string, notes bool) error {
	if notes {
		in, err := io.ReadAll(os.Stdin)
		if err != nil {
			return err
		}
		fmt.Print(absoluteLinks(string(in), ref))
		return nil
	}
	s, err := load(root)
	if err != nil {
		return err
	}
	files, err := s.render()
	if err != nil {
		return err
	}
	// Only replace a directory that an earlier run wrote.
	if _, err := os.Stat(out); err == nil {
		if _, err := os.Stat(filepath.Join(out, "docs", "docs.css")); err != nil {
			return fmt.Errorf("%s exists and isn't a built website; remove it first", out)
		}
		if err := os.RemoveAll(out); err != nil {
			return err
		}
	}
	if err := os.CopyFS(out, os.DirFS(filepath.Join(root, "site"))); err != nil {
		return err
	}
	for name, content := range files {
		p := filepath.Join(out, "docs", filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, content, 0o644); err != nil {
			return err
		}
	}
	fmt.Printf("%d files in %s\n", len(files), out)
	return nil
}
