#!/usr/bin/env bash
# Creates the Telltale credentials (ADR-0010) for a local single-cluster
# install, once. Called by `make deploy`; https://nirvanagit.github.io/talam/docs/install/ shows the same
# steps for a real cluster.
#
#   talam-server-tls         server certificate for talam-server (+ ca.crt)
#   talam-agent-tokens       one key per cluster: the hash of its agent token
#   talam-agent-credentials  the agent's token and the CA bundle
#   talam-api-tokens         REST API principals: here "admin", whose token is
#                            written to $TELLTALE_DIR/api-admin.token
#
# Secrets that already exist are left alone, so re-running `make deploy`
# rotates nothing, except a server certificate within 30 days of expiry: it
# is reissued by the same CA, so agents need no change. Secrets are created with `kubectl create`, not `apply`,
# so their data isn't copied into a last-applied annotation. The CA key
# stays on this machine in $TELLTALE_DIR (gitignored) and never enters the
# cluster.
set -euo pipefail
cd "$(dirname "$0")/.."

KUBECTL="${KUBECTL:-kubectl --context kind-${KIND_CLUSTER:-talam-demo}}"
NS="${NAMESPACE:-talam-system}"
CLUSTER="${CLUSTER:-kind-local}"
DIR="${TELLTALE_DIR:-.telltale}"
TALAMCTL="${TALAMCTL:-bin-host/talamctl}"
HOSTS="talam-server,talam-server.${NS},talam-server.${NS}.svc,talam-server.${NS}.svc.cluster.local,localhost,127.0.0.1"

exists() { $KUBECTL -n "$NS" get secret "$1" >/dev/null 2>&1; }
umask 077
mkdir -p "$DIR"

if exists talam-server-tls; then
  command -v openssl >/dev/null || { echo "telltale: openssl is needed to check when talam-server-tls expires" >&2; exit 1; }
  secret_file() { $KUBECTL -n "$NS" get secret talam-server-tls -o jsonpath="{.data.$1}" | base64 -d; }
  # Read it first: a failed read must stop the script, not look like expiry.
  CERT=$(secret_file 'tls\.crt')
  openssl x509 -noout <<<"$CERT"
  if openssl x509 -noout -checkend $((30 * 24 * 3600)) <<<"$CERT" >/dev/null; then
    echo "telltale: talam-server-tls exists; keeping it"
  elif [ -f "$DIR/ca/ca.key" ] && [ "$(secret_file 'ca\.crt')" = "$(cat "$DIR/ca/ca.crt")" ]; then
    $TALAMCTL telltale server-cert -ca "$DIR/ca" -out "$DIR/server" -hosts "$HOSTS"
    $KUBECTL -n "$NS" create secret generic talam-server-tls --type=kubernetes.io/tls \
      --from-file=tls.crt="$DIR/server/tls.crt" --from-file=tls.key="$DIR/server/tls.key" \
      --from-file=ca.crt="$DIR/ca/ca.crt" --dry-run=client -o yaml | $KUBECTL replace -f - >/dev/null
    echo "telltale: talam-server-tls was about to expire; reissued it with the same CA"
  else
    echo "telltale: WARNING: talam-server-tls expires within 30 days and its CA key isn't in $DIR/ca; every agent is locked out once it expires" >&2
  fi
else
  [ -f "$DIR/ca/ca.crt" ] || $TALAMCTL telltale ca -out "$DIR/ca"
  $TALAMCTL telltale server-cert -ca "$DIR/ca" -out "$DIR/server" -hosts "$HOSTS"
  $KUBECTL -n "$NS" create secret generic talam-server-tls --type=kubernetes.io/tls \
    --from-file=tls.crt="$DIR/server/tls.crt" --from-file=tls.key="$DIR/server/tls.key" \
    --from-file=ca.crt="$DIR/ca/ca.crt"
fi

# The agents' CA bundle comes from the server's Secret, so it matches even
# if $DIR was lost since that Secret was created.
$KUBECTL -n "$NS" get secret talam-server-tls -o jsonpath='{.data.ca\.crt}' | base64 -d > "$DIR/ca-bundle.crt"

if exists talam-api-tokens; then
  echo "telltale: talam-api-tokens exists; keeping it"
else
  if [ -f "$DIR/api-admin.token" ]; then mv -f "$DIR/api-admin.token" "$DIR/api-admin.token.old"; fi
  $TALAMCTL auth token -roles approver,applier -clusters '*' -out "$DIR/api-admin.token" > "$DIR/api-admin.entry"
  $KUBECTL -n "$NS" create secret generic talam-api-tokens --from-file=admin="$DIR/api-admin.entry"
  echo "telltale: created API principal admin; its token is in $DIR/api-admin.token"
fi

has_hash() { [ -n "$($KUBECTL -n "$NS" get secret talam-agent-tokens -o jsonpath="{.data.${CLUSTER//./\\.}}" 2>/dev/null)" ]; }
if exists talam-agent-credentials && has_hash; then
  echo "telltale: token for cluster ${CLUSTER} exists; keeping it"
  exit 0
fi

# talamctl refuses to overwrite a token file; this one is being replaced.
if [ -f "$DIR/${CLUSTER}.token" ]; then mv -f "$DIR/${CLUSTER}.token" "$DIR/${CLUSTER}.token.old"; fi
HASH=$($TALAMCTL telltale token -out "$DIR/${CLUSTER}.token")
if exists talam-agent-tokens; then
  $KUBECTL -n "$NS" patch secret talam-agent-tokens --type merge -p "{\"stringData\":{\"${CLUSTER}\":\"${HASH}\"}}"
else
  $KUBECTL -n "$NS" create secret generic talam-agent-tokens --from-literal="${CLUSTER}=${HASH}"
fi
$KUBECTL -n "$NS" delete secret talam-agent-credentials --ignore-not-found >/dev/null
$KUBECTL -n "$NS" create secret generic talam-agent-credentials \
  --from-file=token="$DIR/${CLUSTER}.token" --from-file=ca.crt="$DIR/ca-bundle.crt"
echo "telltale: created a token for cluster ${CLUSTER}"
