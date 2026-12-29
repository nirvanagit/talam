package alerts

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/smtp"
	"net/textproto"
	"strings"
	"time"
)

type email struct {
	c Config
	view
}

// send talks to the mail server over TLS only: from the first byte on port
// 465, with STARTTLS elsewhere.
func (e email) send(ctx context.Context, m Message) error {
	host, port, _ := net.SplitHostPort(e.c.Server)
	conf := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, RootCAs: e.c.roots}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", e.c.Server)
	if err != nil {
		return failure{why: "no answer from the mail server: " + reason(err)}
	}
	raw := conn
	defer raw.Close()
	// net/smtp knows no context.
	defer context.AfterFunc(ctx, func() { raw.Close() })()
	step := func(what string, err error) error {
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		f := failure{why: what + " failed: " + reason(err)}
		var reply *textproto.Error
		f.refused = errors.As(err, &reply) && reply.Code >= 500
		return f
	}
	if port == "465" {
		conn = tls.Client(conn, conf)
	}
	cl, err := smtp.NewClient(conn, host)
	if err != nil {
		return step("connecting to the mail server", err)
	}
	if port != "465" {
		if ok, _ := cl.Extension("STARTTLS"); !ok {
			return failure{why: "the mail server doesn't offer encryption (STARTTLS)", refused: true}
		}
		if err := cl.StartTLS(conf); err != nil {
			return step("encrypting the connection to the mail server", err)
		}
	}
	if e.c.Username != "" {
		if err := cl.Auth(smtp.PlainAuth("", e.c.Username, e.c.Password, host)); err != nil {
			return step("signing in to the mail server", err)
		}
	}
	if err := cl.Mail(e.c.from.Address); err != nil {
		return step("sending as the from address", err)
	}
	var rejected error // one wrong address must not cost the others the alert
	accepted := 0
	for i, to := range e.c.to {
		err := step(fmt.Sprintf("sending to entry %d of to", i+1), cl.Rcpt(to.Address))
		switch f, _ := err.(failure); {
		case err == nil:
			accepted++
		case !f.refused:
			return err
		default:
			rejected = f
		}
	}
	if accepted == 0 {
		return rejected
	}
	w, err := cl.Data()
	if err == nil {
		_, err = w.Write(e.message(m, time.Now()))
	}
	if err == nil {
		err = w.Close()
	}
	if err != nil {
		return step("sending the email", err)
	}
	_ = cl.Quit() // it has been accepted
	if f, ok := rejected.(failure); ok {
		return failure{why: "the others got it, but " + f.why, delivered: true}
	}
	return nil
}

func (e email) message(m Message, now time.Time) []byte {
	to := make([]string, len(e.c.to))
	for i, a := range e.c.to {
		to[i] = a.String()
	}
	subject := "talam: " + headline(m)
	if !m.Daily && len(m.Items) == 1 {
		it := e.of(m.Items[0])
		subject = "[" + it.Severity + "] " + it.Title
		if !it.ResolvedAt.IsZero() {
			subject = "[resolved] " + it.Title
		}
	}
	id := make([]byte, 12)
	_, _ = rand.Read(id)
	_, domain, _ := strings.Cut(e.c.from.Address, "@")
	var b bytes.Buffer
	for _, h := range [][2]string{
		{"From", e.c.from.String()}, {"To", strings.Join(to, ", ")},
		{"Subject", mime.QEncoding.Encode("utf-8", subject)},
		{"Date", now.Format(time.RFC1123Z)},
		{"Message-ID", "<" + hex.EncodeToString(id) + "@" + domain + ">"},
		{"Auto-Submitted", "auto-generated"}, // no out-of-office replies
		{"MIME-Version", "1.0"},
		{"Content-Type", "text/plain; charset=utf-8"},
		{"Content-Transfer-Encoding", "quoted-printable"},
	} {
		fmt.Fprintf(&b, "%s: %s\r\n", h[0], h[1])
	}
	b.WriteString("\r\n")
	q := quotedprintable.NewWriter(&b)
	_, _ = q.Write([]byte(strings.ReplaceAll(e.body(m), "\n", "\r\n")))
	_ = q.Close()
	return b.Bytes()
}

const maxEmailLines = 200

func (e email) body(m Message) string {
	var b strings.Builder
	list := func(title string, items []Item) {
		if len(items) == 0 {
			return
		}
		fmt.Fprintf(&b, "%s (%d)\n\n", title, len(items))
		for i, it := range items {
			if i == maxEmailLines {
				fmt.Fprintf(&b, "...and %d more\n\n", len(items)-i)
				break
			}
			it = e.of(it)
			fmt.Fprintf(&b, "* [%s] %s\n", it.Severity, it.Title)
			for _, t := range it.Targets {
				// Mail programs turn addresses into links, and this one may
				// be an attacker's.
				fmt.Fprintf(&b, "    %s\n", strings.ReplaceAll(t, ".", "[.]"))
			}
			fmt.Fprintf(&b, "  Since %s", it.OpenedAt.Format("2006-01-02 15:04 UTC"))
			if !it.ResolvedAt.IsZero() {
				fmt.Fprintf(&b, ", resolved %s", it.ResolvedAt.Format("2006-01-02 15:04 UTC"))
			}
			b.WriteString("\n")
			if link := e.link(it); link != "" {
				fmt.Fprintf(&b, "  %s\n", link)
			}
			b.WriteString("\n")
		}
	}
	var fresh, resolved []Item
	for _, it := range m.Items {
		if it.ResolvedAt.IsZero() {
			fresh = append(fresh, it)
		} else {
			resolved = append(resolved, it)
		}
	}
	list("New", fresh)
	list("Resolved", resolved)
	list("Still open", m.StillOpen)
	return b.String()
}
