package alerts

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"sigs.k8s.io/yaml"
)

// Type is how a destination is reached.
type Type string

const (
	TypeWebhook   Type = "webhook"
	TypeSlack     Type = "slack"
	TypePagerDuty Type = "pagerduty"
	TypeEmail     Type = "email"
)

// Config is one destination's settings: one key of the talam-alerts Secret,
// in YAML. The key is the destination's name.
type Config struct {
	Type Type `json:"type"`

	// What to send. Incidents is the least urgent severity, or "none".
	Incidents string `json:"incidents,omitempty"`
	Exploited *bool  `json:"exploited,omitempty"`
	// Threats is calls to an address that is, with some certainty, an
	// attacker's own. Traffic is every other unusual call.
	Threats  *bool    `json:"threats,omitempty"`
	Traffic  bool     `json:"traffic,omitempty"`
	Clusters []string `json:"clusters,omitempty"`
	// When is "immediately" or "daily HH:MM", in UTC.
	When string `json:"when,omitempty"`
	// HideNames leaves out clusters, namespaces, resources and addresses.
	HideNames bool `json:"hideNames,omitempty"`

	// URL is where a webhook or Slack destination is posted to. For
	// PagerDuty it is optional: the EU region has its own.
	URL string `json:"url,omitempty"`
	// Secret signs what a webhook destination gets (Standard Webhooks).
	Secret string `json:"secret,omitempty"`
	// RoutingKey is a PagerDuty integration key.
	RoutingKey string `json:"routingKey,omitempty"`

	// Email.
	Server   string   `json:"server,omitempty"` // host:port
	Username string   `json:"username,omitempty"`
	Password string   `json:"password,omitempty"`
	From     string   `json:"from,omitempty"`
	To       []string `json:"to,omitempty"`

	// CA is a PEM bundle to trust instead of the system's, for a receiver
	// with a private certificate.
	CA string `json:"ca,omitempty"`

	daily      bool
	at         time.Duration // of the daily summary, since midnight UTC
	signingKey []byte
	roots      *x509.CertPool
	from       *mail.Address
	to         []*mail.Address
	sum        [32]byte
}

const (
	Immediately        = "immediately"
	defaultPagerDuty   = "https://events.pagerduty.com/v2/enqueue"
	defaultEmailWhen   = "daily 08:00"
	allClusters        = "*"
	noIncidents        = "none"
	maxDestinations    = 50
	maxDestinationSize = 64 << 10
)

var (
	nameRE       = regexp.MustCompile(`^[A-Za-z0-9]([-._A-Za-z0-9]{0,61}[A-Za-z0-9])?$`)
	settingRE    = regexp.MustCompile(`^[A-Za-z]{1,24}$`)
	routingKeyRE = regexp.MustCompile(`^[A-Za-z0-9]{32}$`)
)

// Parse reads one destination. Errors name the setting and never its value,
// because most of them are secrets.
func Parse(raw []byte) (Config, error) {
	var c Config
	if err := yaml.UnmarshalStrict(raw, &c); err != nil {
		if _, name, ok := strings.Cut(err.Error(), `unknown field "`); ok {
			name, _, _ = strings.Cut(name, `"`)
			if !settingRE.MatchString(name) { // "url:https://…" without a space is one name
				return c, errors.New("unknown setting; is there a space after every colon?")
			}
			return c, fmt.Errorf("unknown setting %q", name)
		}
		return c, errors.New("not valid YAML settings")
	}
	c.sum = sha256.Sum256(raw)
	if c.Incidents == "" {
		c.Incidents = Critical
	}
	if c.Incidents != noIncidents && !slices.Contains(severities, c.Incidents) {
		return c, errors.New("incidents must be critical, warning, info or none")
	}
	yes := true
	if c.Exploited == nil {
		c.Exploited = &yes
	}
	if c.Threats == nil {
		c.Threats = &yes
	}
	if c.Incidents == noIncidents && !*c.Exploited && !*c.Threats && !c.Traffic {
		return c, errors.New("nothing to send: incidents, exploited, threats and traffic are all off")
	}
	if len(c.Clusters) == 0 {
		c.Clusters = []string{allClusters}
	}
	if err := c.parseWhen(); err != nil {
		return c, err
	}
	if c.CA != "" {
		c.roots = x509.NewCertPool()
		if !c.roots.AppendCertsFromPEM([]byte(c.CA)) {
			return c, errors.New("ca holds no PEM certificate")
		}
	}
	return c, c.parseAddress()
}

func (c *Config) parseWhen() error {
	if c.When == "" {
		c.When = Immediately
		if c.Type == TypeEmail {
			c.When = defaultEmailWhen
		}
	}
	if c.When == Immediately {
		return nil
	}
	clock, ok := strings.CutPrefix(c.When, "daily ")
	at, err := time.Parse("15:04", clock)
	if !ok || err != nil {
		return errors.New(`when must be "immediately" or "daily HH:MM" (UTC)`)
	}
	if c.Type == TypePagerDuty {
		return errors.New("pagerduty can't be a daily summary")
	}
	c.daily = true
	c.at = time.Duration(at.Hour())*time.Hour + time.Duration(at.Minute())*time.Minute
	return nil
}

func (c *Config) parseAddress() error {
	// A setting of another type is a mistake worth pointing out.
	for _, f := range []struct {
		name  string
		set   bool
		types []Type
	}{
		{"url", c.URL != "", []Type{TypeWebhook, TypeSlack, TypePagerDuty}},
		{"secret", c.Secret != "", []Type{TypeWebhook}},
		{"routingKey", c.RoutingKey != "", []Type{TypePagerDuty}},
		{"server", c.Server != "", []Type{TypeEmail}},
		{"username", c.Username != "", []Type{TypeEmail}},
		{"password", c.Password != "", []Type{TypeEmail}},
		{"from", c.From != "", []Type{TypeEmail}},
		{"to", len(c.To) > 0, []Type{TypeEmail}},
	} {
		if f.set && !slices.Contains(f.types, c.Type) && c.known() {
			return fmt.Errorf("%s isn't a setting of type %s", f.name, c.Type)
		}
	}
	switch c.Type {
	case TypeWebhook:
		if c.Secret != "" {
			key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(c.Secret, "whsec_"))
			if err != nil || len(key) < 24 || len(key) > 64 {
				return errors.New("secret must be whsec_ and 24 to 64 random bytes in base64")
			}
			c.signingKey = key
		}
		return checkURL(c.URL)
	case TypeSlack:
		return checkURL(c.URL)
	case TypePagerDuty:
		if c.URL == "" {
			c.URL = defaultPagerDuty
		}
		if !routingKeyRE.MatchString(c.RoutingKey) {
			return errors.New("routingKey must be the 32-character integration key of an Events API v2 integration")
		}
		return checkURL(c.URL)
	case TypeEmail:
		return c.parseEmail()
	default:
		return errors.New("type must be webhook, slack, pagerduty or email")
	}
}

func (c *Config) known() bool {
	return slices.Contains([]Type{TypeWebhook, TypeSlack, TypePagerDuty, TypeEmail}, c.Type)
}

func (c *Config) parseEmail() error {
	host, port, err := net.SplitHostPort(c.Server)
	if err != nil || host == "" || port == "" {
		return errors.New("server must be host:port, for example smtp.example.com:587")
	}
	if (c.Username == "") != (c.Password == "") {
		return errors.New("username and password go together")
	}
	if c.from, err = mail.ParseAddress(c.From); err != nil {
		return errors.New("from must be an email address")
	}
	if len(c.To) == 0 {
		return errors.New("to must list at least one email address")
	}
	for i, t := range c.To {
		a, err := mail.ParseAddress(t)
		if err != nil {
			return fmt.Errorf("entry %d of to isn't an email address", i+1)
		}
		c.to = append(c.to, a)
	}
	return nil
}

// checkURL allows https only: the address itself is often the credential.
func checkURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("url must be an https:// address")
	}
	return nil
}

// wants reports whether the destination asked for alerts like a.
func (c Config) wants(a Alert) bool {
	if !slices.Contains(c.Clusters, allClusters) && !slices.Contains(c.Clusters, a.Cluster) {
		return false
	}
	switch a.Kind {
	case KindIncident:
		least := slices.Index(severities, c.Incidents) // -1 for none
		is := slices.Index(severities, a.Severity)
		return is >= 0 && is <= least
	case KindExploited:
		return *c.Exploited
	case KindThreat:
		return *c.Threats
	case KindTraffic:
		return c.Traffic
	}
	return false
}

// lastSummary is the newest daily time that isn't after now.
func (c Config) lastSummary(now time.Time) time.Time {
	now = now.UTC()
	t := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).Add(c.at)
	if t.After(now) {
		t = t.AddDate(0, 0, -1)
	}
	return t
}

// Set is the destinations of one directory.
type Set struct {
	Configs map[string]Config
	// Problems says why a destination was refused, by name.
	Problems map[string]string
}

// Load reads a directory with one file per destination (a mounted Secret). A
// missing directory means no destinations: alerts are off.
func Load(dir string) (Set, error) {
	set := Set{Configs: map[string]Config{}, Problems: map[string]string{}}
	entries, err := os.ReadDir(dir)
	if dir == "" || os.IsNotExist(err) {
		return set, nil
	}
	if err != nil {
		return set, err
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") || e.IsDir() {
			continue // ..data and friends of a mounted Secret
		}
		if len(set.Configs)+len(set.Problems) == maxDestinations {
			return set, fmt.Errorf("more than %d destinations", maxDestinations)
		}
		if !nameRE.MatchString(name) {
			set.Problems[Clean(name)] = "not a valid name: use letters, digits, '-', '.' and '_', at most 63"
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return set, err
		}
		if len(raw) > maxDestinationSize {
			set.Problems[name] = "too large"
			continue
		}
		c, err := Parse(raw)
		if err != nil {
			set.Problems[name] = err.Error()
			continue
		}
		set.Configs[name] = c
	}
	return set, nil
}
