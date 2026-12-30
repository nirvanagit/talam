// Package threatfox reads ThreatFox, abuse.ch's list of addresses that
// malware uses (ADR-0018). The whole list is downloaded and looked up here,
// so no address a cluster calls is ever sent anywhere.
package threatfox

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/nirvanagit/talam/internal/schedule"
	"github.com/nirvanagit/talam/internal/version"
)

// DefaultURL is the full list. ThreatFox wants the user's own key in the
// address itself.
const (
	DefaultURL = "https://threatfox-api.abuse.ch/v2/files/exports/" + keyMark + "/full.csv.zip"
	keyMark    = "{key}"
)

const (
	maxZip      = 128 << 20
	maxUnzipped = 512 << 20
	maxLine     = 64 << 10
	maxEntries  = 2_000_000
	maxText     = 100
	maxKeyFile  = 4 << 10
)

// Threat is one listed address.
type Threat struct {
	ID int `json:"id"`
	// Use is what the address is for, such as "botnet_cc".
	Use     string `json:"use"`
	Malware string `json:"malware,omitempty"`
	// Confidence is 0 to 100, as whoever reported it judged.
	Confidence int `json:"confidence"`
	// Compromised is set for someone's real address that attackers took
	// over, so ordinary calls to it are possible.
	Compromised bool   `json:"compromised,omitempty"`
	Listed      string `json:"listed,omitempty"` // the day it was first seen
}

// List is one download. It is never changed.
type List struct {
	addresses map[netip.AddrPort]Threat
	domains   map[string]Threat
	ReadAt    time.Time
}

// Len is how many addresses are listed.
func (l *List) Len() int {
	if l == nil {
		return 0
	}
	return len(l.addresses) + len(l.domains)
}

// Lookup finds an address, such as "1.2.3.4:443", or a host name.
//
// Only the listed port of an address matches, because one address can serve
// many unrelated sites. Only the listed name matches, not names under it:
// anyone can get a name under a hosting company's domain.
func (l *List) Lookup(target string) (Threat, bool) {
	if l == nil {
		return Threat{}, false
	}
	if a, err := netip.ParseAddrPort(target); err == nil {
		t, ok := l.addresses[plain(a)]
		return t, ok
	}
	if a, err := netip.ParseAddr(strings.Trim(target, "[]")); err == nil {
		// The host of a plain HTTP request leaves out port 80.
		t, ok := l.addresses[plain(netip.AddrPortFrom(a, 80))]
		return t, ok
	}
	t, ok := l.domains[domain(target)]
	return t, ok
}

func plain(a netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(a.Addr().Unmap().WithZone(""), a.Port())
}

func domain(host string) string {
	if h, port, ok := strings.Cut(host, ":"); ok && port != "" {
		host = h
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// Status is what the reader last did.
type Status struct {
	On        bool // there is a key, or a mirror that needs none
	CheckedAt time.Time
	Error     string
	List      *List // the last good one, nil before that
}

// Reader keeps the list current.
type Reader struct {
	// URL is where the list is; {key} in it stands for the key.
	URL string
	// KeyFile holds the user's ThreatFox key. It is read before each
	// download. While it is missing or empty, nothing is downloaded.
	KeyFile  string
	Schedule schedule.Schedule
	Log      *slog.Logger
	// OnList is called with each new list.
	OnList func(*List)
	Client *http.Client

	status atomic.Pointer[Status]
}

// Status returns what the reader last did.
func (r *Reader) Status() Status {
	if r == nil {
		return Status{}
	}
	if s := r.status.Load(); s != nil {
		return *s
	}
	return Status{}
}

const (
	keyCheck   = time.Minute
	retryAfter = 15 * time.Minute
)

// Run downloads the list at once and then on Schedule, sooner after a failure. A key that is
// added, changed or removed is noticed within a minute.
func (r *Reader) Run(ctx context.Context) {
	last, next := "", time.Time{}
	for {
		key, err := r.key()
		// Without the monotonic clock, which stops while the machine sleeps.
		if now := time.Now().Round(0); key != last || err != nil || !now.Before(next) {
			last = key
			ok := r.Check(ctx, key, err)
			next = r.Schedule.Next(now)
			if retry := now.Add(retryAfter); !ok && retry.Before(next) {
				next = retry
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(keyCheck):
		}
	}
}

var keyRE = regexp.MustCompile(`^[A-Za-z0-9_-]{8,256}$`)

// key returns the key, "" if there is none. Errors never contain it.
func (r *Reader) key() (string, error) {
	if !strings.Contains(r.URL, keyMark) {
		return "", nil
	}
	f, err := os.Open(r.KeyFile)
	if r.KeyFile == "" || errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", errors.New("the key file can't be read")
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxKeyFile))
	if err != nil {
		return "", errors.New("the key file can't be read")
	}
	key := strings.TrimSpace(string(raw))
	if key != "" && !keyRE.MatchString(key) {
		return "", errors.New("the key file doesn't hold one ThreatFox key")
	}
	return key, nil
}

// Check downloads the list once and reports whether that worked, or whether
// it is turned off. A failure keeps the last list.
func (r *Reader) Check(ctx context.Context, key string, keyErr error) bool {
	old := r.Status()
	if keyErr == nil && key == "" && strings.Contains(r.URL, keyMark) {
		if old.On {
			r.Log.Info("threatfox: turned off, there is no key")
			r.OnList(nil)
		}
		r.status.Store(&Status{})
		return true
	}
	list, err := (*List)(nil), keyErr
	if err == nil {
		list, err = r.download(ctx, key)
	}
	if ctx.Err() != nil {
		return false
	}
	s := Status{On: true, CheckedAt: time.Now().UTC(), List: old.List}
	if err != nil {
		s.Error = hide(err.Error(), key)
		if s.Error != old.Error {
			r.Log.Warn("threatfox: couldn't read the list; keeping the last one", "err", s.Error, "listed", old.List.Len())
		}
		r.status.Store(&s)
		return false
	}
	list.ReadAt = s.CheckedAt
	s.List = list
	r.status.Store(&s)
	r.Log.Info("threatfox: list read", "listed", list.Len())
	r.OnList(list)
	return true
}

// hide takes the key out of a text. The errors here are written without it;
// this is for what a library or the other side adds.
func hide(s, key string) string {
	if key != "" {
		s = strings.ReplaceAll(s, key, "***")
	}
	return s
}

func (r *Reader) download(ctx context.Context, key string) (*List, error) {
	address := strings.ReplaceAll(r.URL, keyMark, key)
	if u, err := url.Parse(address); err != nil || u.Host == "" || key != "" && u.Scheme != "https" {
		return nil, errors.New("the list's address must be a URL, with https if it has a key in it")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, errors.New("the list's address isn't a URL")
	}
	req.Header.Set("User-Agent", "talam-server/"+version.Version)
	client := http.Client{}
	if r.Client != nil {
		client = *r.Client
	}
	// A redirect would take the key, in its Referer, to another address.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // without the address, which has the key in it
		}
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %d %s%s", req.URL.Host, resp.StatusCode, http.StatusText(resp.StatusCode), reason(resp.Body, key))
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxZip+1))
	if err != nil {
		return nil, errors.New("the download broke off")
	}
	if len(raw) > maxZip {
		return nil, fmt.Errorf("the list is over %d MiB", maxZip>>20)
	}
	return parseZip(raw)
}

// reason returns what a refusal says, such as that the account's email address
// isn't confirmed. It leaves out web pages, long answers and any that repeat
// part of the key. Without a key, the answer is a mirror's: its address may
// hold a secret that isn't known here, so nothing is shown.
func reason(body io.Reader, key string) string {
	const maxRead, maxShown, part = 4 << 10, 200, 6
	if len(key) < part {
		return ""
	}
	raw, err := io.ReadAll(io.LimitReader(body, maxRead+1))
	if err != nil || len(raw) > maxRead {
		return ""
	}
	text := strings.Map(func(c rune) rune {
		if !unicode.IsPrint(c) {
			return ' '
		}
		return c
	}, strings.ToValidUTF8(string(raw), ""))
	text = strings.Join(strings.Fields(text), " ")
	if text == "" || text[0] == '<' {
		return ""
	}
	lower, k := strings.ToLower(text), strings.ToLower(key)
	for i := range len(k) - part + 1 {
		if strings.Contains(lower, k[i:i+part]) {
			return ""
		}
	}
	if c := []rune(text); len(c) > maxShown {
		text = string(c[:maxShown]) + "…"
	}
	return ": " + text
}

func parseZip(raw []byte) (*List, error) {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, errors.New("the answer isn't a zip file; is the key right?")
	}
	i := slices.IndexFunc(zr.File, func(f *zip.File) bool { return strings.HasSuffix(f.Name, ".csv") })
	if i < 0 {
		return nil, errors.New("the zip file holds no .csv file")
	}
	f, err := zr.File[i].Open()
	if err != nil {
		return nil, errors.New("the zip file can't be opened")
	}
	defer f.Close()
	limited := &io.LimitedReader{R: f, N: maxUnzipped}
	list, err := Parse(limited)
	if err == nil && limited.N <= 0 {
		return nil, fmt.Errorf("the unzipped list is over %d MiB", maxUnzipped>>20)
	}
	return list, err
}

// Parse reads the CSV. Its header is the last comment line before the rows.
// Hashes of files and full URLs are left out: a mesh sees neither.
//
// A changed format must fail, not look like a list without attackers.
func Parse(r io.Reader) (*List, error) {
	limited := &lines{r: r}
	br := bufio.NewReader(limited)
	var column map[string]int
	for {
		c, err := br.Peek(1)
		if err != nil {
			return nil, errors.New("the list is empty")
		}
		if c[0] != '#' && c[0] != '\r' && c[0] != '\n' {
			break
		}
		line, err := br.ReadString('\n')
		if err != nil && err != io.EOF {
			return nil, errors.New("the list can't be read")
		}
		limited.record = 0
		if strings.Contains(line, "ioc_value") {
			column = map[string]int{}
			for i, name := range strings.Split(strings.TrimLeft(line, "# "), ",") {
				column[strings.Trim(name, "\" \r\n")] = i
			}
		}
	}
	for _, name := range []string{"ioc_id", "ioc_value", "ioc_type", "threat_type", "confidence_level", "is_compromised"} {
		if _, ok := column[name]; !ok {
			return nil, fmt.Errorf("the list has no %s column", name)
		}
	}
	cr := csv.NewReader(br)
	cr.Comment, cr.TrimLeadingSpace, cr.LazyQuotes, cr.ReuseRecord, cr.FieldsPerRecord = '#', true, true, true, -1
	list := &List{addresses: map[netip.AddrPort]Threat{}, domains: map[string]Threat{}}
	names := map[string]string{} // each malware name once, not once a row
	rows, wanted, bad := 0, 0, 0
	for {
		row, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errors.New("the list is cut off or isn't CSV")
		}
		limited.record = 0
		if rows++; rows > maxEntries {
			return nil, fmt.Errorf("the list has over %d entries", maxEntries)
		}
		get := func(name string) string {
			if i, ok := column[name]; ok && i < len(row) {
				return strings.TrimSpace(row[i])
			}
			return ""
		}
		text := func(name string) string {
			s := short(get(name))
			if have, ok := names[s]; ok {
				return have
			}
			s = strings.Clone(s)
			names[s] = s
			return s
		}
		kind := get("ioc_type")
		if kind != "ip:port" && kind != "domain" {
			continue
		}
		wanted++
		t := Threat{Use: text("threat_type"), Malware: text("malware_printable"), Compromised: truth(get("is_compromised"))}
		id, err1 := strconv.Atoi(get("ioc_id"))
		confidence, err2 := strconv.Atoi(get("confidence_level"))
		if err1 != nil || err2 != nil || id < 0 || confidence < 0 || confidence > 100 {
			bad++
			continue
		}
		t.ID, t.Confidence = id, confidence
		if day, _, _ := strings.Cut(get("first_seen_utc"), " "); dayRE.MatchString(day) {
			t.Listed = strings.Clone(day)
		}
		if kind == "ip:port" {
			a, err := netip.ParseAddrPort(get("ioc_value"))
			if err != nil {
				bad++
				continue
			}
			keep(list.addresses, plain(a), t)
			continue
		}
		name := domain(get("ioc_value"))
		if !domainRE.MatchString(name) {
			bad++
			continue
		}
		keep(list.domains, strings.Clone(name), t)
	}
	if bad > wanted/10 {
		return nil, fmt.Errorf("%d of %d addresses can't be read; the format may have changed", bad, wanted)
	}
	if len(list.addresses) == 0 || len(list.domains) == 0 {
		return nil, errors.New("the list lacks IP addresses or domains; the format may have changed")
	}
	return list, nil
}

var (
	dayRE    = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	domainRE = regexp.MustCompile(`^[a-z0-9_]([-a-z0-9_.]{0,251}[a-z0-9])?$`)
)

// keep prefers the surest report, if an address was reported twice. If any
// says that it was taken over from someone else, it counts as that.
func keep[K comparable](m map[K]Threat, k K, t Threat) {
	have, twice := m[k]
	if twice {
		t.Compromised = t.Compromised || have.Compromised
		if have.Confidence >= t.Confidence {
			have.Compromised = t.Compromised
			t = have
		}
	}
	m[k] = t
}

// lines fails on a line over maxLine or a record of twice that, because each
// is read into memory whole. A quoted field can have many lines.
type lines struct {
	r      io.Reader
	n      int // bytes since the last newline
	record int // bytes since the last record; its reader sets it to 0
}

func (l *lines) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	for rest := p[:n]; ; {
		i := bytes.IndexByte(rest, '\n')
		if i < 0 {
			l.n += len(rest)
			break
		}
		if l.n+i > maxLine {
			return 0, errLongLine
		}
		l.n, rest = 0, rest[i+1:]
	}
	if l.record += n; l.n > maxLine || l.record > 2*maxLine {
		return 0, errLongLine
	}
	return n, err
}

var errLongLine = errors.New("a line is too long")

func truth(s string) bool {
	return strings.EqualFold(s, "true") || s == "1"
}

func short(s string) string {
	if len(s) > maxText {
		s = s[:maxText]
	}
	return strings.ToValidUTF8(s, "")
}
