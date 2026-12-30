#!/usr/bin/env bash
# Renders the release install bundle from deploy/:
#
#   talam-crds.yaml     the CRDs, applied first and waited on
#   talam-install.yaml  namespace, operator and server, pointing at release
#                       images
#   baseline-policies.yaml
#
# CRDs ship separately so that upgrading or removing the components never
# touches them, and with them every talam object in the cluster.
#
#   scripts/render-install.sh v0.1.0 dist
#
# Called by `make release-manifests` and the release workflow.
set -euo pipefail

VERSION="${1:?usage: render-install.sh <version> <outdir>}"
OUT="${2:?usage: render-install.sh <version> <outdir>}"
REGISTRY="${REGISTRY:-ghcr.io/nirvanagit}"

if [[ ! "$VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "version must look like v0.1.0, got: $VERSION" >&2
  exit 1
fi

cd "$(dirname "$0")/.."
mkdir -p "$OUT"

bundle() { # bundle <title> <files...>
  local title="$1"; shift
  echo "# talam ${VERSION}: ${title} (https://github.com/nirvanagit/talam)"
  for f in "$@"; do
    echo "---"
    echo "# Source: $f"
    # Drop a leading document separator; we add our own.
    sed -e '1{/^---$/d;}' "$f"
  done
}

bundle "CRDs. Apply before talam-install.yaml." deploy/crds/*.yaml > "$OUT/talam-crds.yaml"

bundle "components. Apply after talam-crds.yaml." \
  deploy/namespace.yaml \
  deploy/operator/rbac.yaml \
  deploy/operator/deployment.yaml \
  deploy/server/rbac.yaml \
  deploy/server/deployment.yaml |
  sed -E "s#(image: |-agent-image=)(talam-[a-z-]+):local#\1${REGISTRY}/\2:${VERSION}#" \
  > "$OUT/talam-install.yaml"

cp deploy/policies/baseline.yaml "$OUT/baseline-policies.yaml"

if grep -n ':local' "$OUT/talam-install.yaml"; then
  echo "unreplaced local image reference in $OUT/talam-install.yaml" >&2
  exit 1
fi
if grep -q '^kind: CustomResourceDefinition' "$OUT/talam-install.yaml"; then
  echo "a CRD ended up in $OUT/talam-install.yaml" >&2
  exit 1
fi
echo "wrote $OUT/talam-crds.yaml, $OUT/talam-install.yaml and $OUT/baseline-policies.yaml (${VERSION})"
