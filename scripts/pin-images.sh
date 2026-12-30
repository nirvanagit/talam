#!/usr/bin/env bash
# Pins every talam image in a rendered install file to an exact build, and
# fails if one is left that only has a tag: the containers' own images, and
# the agent's, which the operator gets as -agent-image.
#
#   scripts/pin-images.sh dist/talam-install.yaml talam-agent=sha256:... talam-server=sha256:... ...
#
# Called by the release workflow with the digests it pushed, and by ci with
# made-up ones.
set -euo pipefail

FILE="${1:?usage: pin-images.sh <file> <name>=<digest>...}"; shift
REGISTRY="${REGISTRY:-ghcr.io/nirvanagit}"

for pair in "$@"; do
  name="${pair%%=*}" digest="${pair#*=}"
  [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "no digest for $name, got: $digest" >&2; exit 1; }
  sed -E "s#((image: |-agent-image=)${REGISTRY}/${name}:[^@[:space:]]+)\$#\1@${digest}#" "$FILE" > "$FILE.pinned"
  if cmp -s "$FILE" "$FILE.pinned"; then
    rm "$FILE.pinned"; echo "$FILE has no unpinned $name image" >&2; exit 1
  fi
  mv "$FILE.pinned" "$FILE"
done

grep -nE '^ *(- )?(image: |-agent-image=)' "$FILE"
if grep -E '^ *(- )?(image: |-agent-image=)' "$FILE" | grep -v '@sha256:' >&2; then
  echo "unpinned image in $FILE" >&2; exit 1
fi
