#!/usr/bin/env bash
# Renders the release install bundle from deploy/: one manifest with the CRDs,
# namespace, operator, server and mesh-mcp, pointing at the release images.
#
#   scripts/render-install.sh v0.1.0 dist
#
# writes dist/talam-install.yaml and dist/baseline-policies.yaml. Called by
# `make release-manifests` and the release workflow.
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

files=(
  deploy/crds/*.yaml
  deploy/namespace.yaml
  deploy/operator/rbac.yaml
  deploy/operator/deployment.yaml
  deploy/server/rbac.yaml
  deploy/server/deployment.yaml
  deploy/mesh-mcp/rbac.yaml
  deploy/mesh-mcp/deployment.yaml
  deploy/mesh-mcp/mcpserver-sample.yaml
)

{
  echo "# talam ${VERSION} — https://github.com/nirvanagit/talam"
  echo "# kubectl apply -f talam-install.yaml"
  for f in "${files[@]}"; do
    echo "---"
    echo "# Source: $f"
    # Drop leading document separators; we add our own.
    sed -e '1{/^---$/d;}' "$f"
  done
} | sed -E \
  -e "s#image: (talam-[a-z-]+):local#image: ${REGISTRY}/\1:${VERSION}#" \
  > "$OUT/talam-install.yaml"

cp deploy/policies/baseline.yaml "$OUT/baseline-policies.yaml"

if grep -n ':local' "$OUT/talam-install.yaml"; then
  echo "unreplaced local image reference in $OUT/talam-install.yaml" >&2
  exit 1
fi
echo "wrote $OUT/talam-install.yaml and $OUT/baseline-policies.yaml (${VERSION})"
