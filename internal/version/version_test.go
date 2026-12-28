package version

import "testing"

func TestImage(t *testing.T) {
	defer func(v string) { Version = v }(Version)

	Version = "dev"
	if got := Image("talam-agent"); got != "talam-agent:local" {
		t.Errorf("dev build: %s", got)
	}
	Version = "v0.1.0"
	if got := Image("talam-agent"); got != "ghcr.io/nirvanagit/talam-agent:v0.1.0" {
		t.Errorf("release build: %s", got)
	}
}
