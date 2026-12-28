// Package version identifies a talam build. Release builds set Version with
//
//	-ldflags "-X github.com/nirvanagit/talam/internal/version.Version=v0.1.0"
//
// and local builds keep "dev".
package version

// Version is the release tag the binary was built from, or "dev".
var Version = "dev"

// Registry is where release images are published.
const Registry = "ghcr.io/nirvanagit"

// Image returns the image for a talam component built alongside this
// binary: the matching release image for a release build, or the
// "<name>:local" image `make kind-load` produces for a dev build.
func Image(name string) string {
	if Version == "dev" {
		return name + ":local"
	}
	return Registry + "/" + name + ":" + Version
}
